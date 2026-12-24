use super::linux_netlink::Netlink;
use ipnet::Ipv4Net;
use netlink_packet_route::{
    AddressFamily, RouteNetlinkMessage as Msg,
    route::{RouteAttribute as A, RouteMessage, RouteProtocol, RouteScope, RouteType},
    rule::{RuleAction, RuleAttribute as R, RuleFlags, RuleMessage},
};
use std::{collections::BTreeMap, io, net::Ipv4Addr};

pub(crate) const TRANSPORT_MARK: u32 = 0x564e5400;
use crate::context::config::{LanMode, LanPolicy};
const SMART: u32 = 40227;
const LAN: u32 = 40228;
const STRICT: u32 = 40229;
const FULL: u32 = 40230;
const FIRST: u32 = 30100;
const TABLE: u32 = 40226;
// Mark new entries so recovery can distinguish them from unrelated rules.
const VNT_PROTOCOL: RouteProtocol = RouteProtocol::Other(226);
const MAIN: u32 = 254;
const TRANSPORT: u32 = 30222;
// Recognize obsolete direct rules during stale cleanup only.
const LEGACY_DIRECT: u32 = 30223;
const SUPPRESS: u32 = 30224;
const TUNNEL: u32 = 30225;
const SHARED: u32 = 30226;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct ClientPolicySpec {
    pub shared_smart: bool,
    pub source_only: bool,
    pub policies: Vec<LanPolicy>,
    pub smart: Vec<Ipv4Net>,
    pub full_direct: Vec<Ipv4Net>,
    pub lan: Vec<Ipv4Net>,
    pub lan_proxy_ifaces: Vec<String>,
    pub local_forced_tunnel_dns: Vec<Ipv4Net>,
    pub tunnel_local_ip: Option<Ipv4Addr>,
}

fn rule(
    priority: u32,
    table: u32,
    src: Option<Ipv4Net>,
    dst: Option<Ipv4Net>,
    iface: Option<&str>,
) -> RuleMessage {
    let mut r = RuleMessage::default();
    r.header.family = AddressFamily::Inet;
    r.header.action = RuleAction::ToTable;
    r.header.table = u8::try_from(table).unwrap_or(0);
    r.attributes.extend([
        R::Table(table),
        R::Priority(priority),
        R::Protocol(VNT_PROTOCOL),
    ]);
    if let Some(net) = src.filter(|n| n.prefix_len() != 0) {
        r.header.src_len = net.prefix_len();
        r.attributes.push(R::Source(net.network().into()));
    }
    if let Some(net) = dst.filter(|n| n.prefix_len() != 0) {
        r.header.dst_len = net.prefix_len();
        r.attributes.push(R::Destination(net.network().into()));
    }
    if let Some(name) = iface {
        r.attributes.push(R::Iifname(name.into()));
    }
    if priority == SUPPRESS {
        r.attributes.push(R::SuppressPrefixLen(0));
    }
    if priority == TRANSPORT {
        r.attributes.push(R::FwMark(TRANSPORT_MARK));
    }
    r
}

fn policy(spec: &ClientPolicySpec) -> Vec<RuleMessage> {
    // FIB_RULE_INVERT negates *all* selectors. Keep marked transport out of
    // the tunnel before testing positive source, iif and local DNS selectors.
    let restricted = !spec.lan_proxy_ifaces.is_empty();
    let mut rules = Vec::new();
    if !spec.policies.is_empty() {
        let mut bypass = rule(FIRST, MAIN, None, None, None);
        bypass.attributes.push(R::FwMark(TRANSPORT_MARK));
        rules.push(bypass);
        // Scope both the lookup and the MAIN fallback to the same ingress.
        for iface in spec
            .lan_proxy_ifaces
            .iter()
            .map(|name| Some(name.as_str()))
            .chain((!restricted).then_some(None))
        {
            for p in &spec.policies {
                let base = FIRST + 1 + 3 * u32::from(32 - p.src.prefix_len());
                let src = Some(p.src);
                if p.mode == LanMode::Tunnel {
                    rules.push(rule(base, STRICT, src, None, iface));
                    let mut reject = rule(base + 1, STRICT, src, None, iface);
                    reject.header.action = RuleAction::Unreachable;
                    rules.push(reject);
                    continue;
                }
                let table = match p.mode {
                    LanMode::Direct => None,
                    LanMode::Smart => Some(SMART),
                    LanMode::Lan => Some(LAN),
                    LanMode::Full => Some(FULL),
                    LanMode::Tunnel => unreachable!("handled before local routes"),
                };
                if let Some(table) = table {
                    let mut local = rule(base, MAIN, src, None, iface);
                    local.attributes.push(R::SuppressPrefixLen(0));
                    rules.push(local);
                    rules.push(rule(base + 1, table, src, None, iface));
                }
                rules.push(rule(base + 2, MAIN, src, None, iface));
            }
        }
    }
    if spec.source_only {
        // Route local VNT split-DNS overseas sockets (bound to tunnel_local_ip)
        // into TABLE so per-device smart/full policies work even in direct mode
        // without affecting direct LAN clients or router WAN traffic.
        if let Some(vip) = spec.tunnel_local_ip
            && !spec.local_forced_tunnel_dns.is_empty()
        {
            rules.push(rule(
                TUNNEL,
                TABLE,
                Some(Ipv4Net::new_assert(vip, 32)),
                None,
                None,
            ));
        }
        return rules;
    }
    // Source prefixes are already unique after parsing. Only deduplicate
    // global selectors, which may repeat after interface expansion.
    let mut global = Vec::new();
    if restricted {
        global.push(rule(TRANSPORT, MAIN, None, None, None));
    }
    global.push(rule(SUPPRESS, MAIN, None, None, None));
    let mut add_lookup = |priority, table| {
        if !restricted {
            let mut tunnel = rule(priority, table, None, None, None);
            tunnel.header.flags = RuleFlags::Invert;
            tunnel.attributes.push(R::FwMark(TRANSPORT_MARK));
            global.push(tunnel);
        }
        if restricted {
            for iface in &spec.lan_proxy_ifaces {
                global.push(rule(priority, table, None, None, Some(iface)));
            }
            for &dst in &spec.local_forced_tunnel_dns {
                global.push(rule(priority, table, None, Some(dst), Some("lo")));
            }
        }
    };
    // Forced DNS uses the global selectors only. A miss falls through
    // to the same SMART table that per-device policies use.
    if !spec.shared_smart || !spec.local_forced_tunnel_dns.is_empty() {
        add_lookup(TUNNEL, TABLE);
    }
    if spec.shared_smart {
        add_lookup(SHARED, SMART);
    }
    let mut unique = Vec::new();
    for r in global {
        if !unique.contains(&r) {
            unique.push(r);
        }
    }
    rules.extend(unique);
    rules
}

fn route((table, net): (u32, Ipv4Net), via: Option<Ipv4Addr>, index: u32) -> RouteMessage {
    let mut m = RouteMessage::default();
    m.header.address_family = AddressFamily::Inet;
    m.header.destination_prefix_length = net.prefix_len();
    m.header.protocol = VNT_PROTOCOL;
    m.header.scope = RouteScope::Universe;
    m.attributes.push(A::Table(table));
    if net.prefix_len() != 0 {
        m.attributes.push(A::Destination(net.network().into()));
    }
    if let Some(gw) = via {
        m.header.kind = RouteType::Unicast;
        m.attributes.extend([A::Gateway(gw.into()), A::Oif(index)]);
    } else {
        m.header.kind = RouteType::Throw;
    }
    m
}

type Routes = BTreeMap<(u32, Ipv4Net), Option<Ipv4Addr>>;
fn desired_routes(
    gateway: Ipv4Addr,
    direct: &[Ipv4Net],
    forced: &[Ipv4Net],
    spec: &ClientPolicySpec,
) -> Routes {
    let mut desired = Routes::new();
    // The kernel selects the TUN device. The inner IPv4 source selects
    // the actual overlay peer in HybridOutbound, even for a shared table.
    {
        let split = if spec.shared_smart {
            direct
        } else {
            &spec.smart
        };
        for n in split {
            desired.insert((SMART, n.trunc()), None);
        }
        desired.insert((SMART, Ipv4Net::default()), Some(gateway));
        if spec
            .policies
            .iter()
            .any(|policy| policy.mode == LanMode::Tunnel)
        {
            desired.insert((STRICT, Ipv4Net::default()), Some(gateway));
        }
        if spec
            .policies
            .iter()
            .any(|policy| policy.mode == LanMode::Full)
        {
            for net in &spec.full_direct {
                desired.insert((FULL, net.trunc()), None);
            }
            desired.insert((FULL, Ipv4Net::default()), Some(gateway));
        }
        for n in &spec.lan {
            desired.insert((LAN, n.trunc()), Some(gateway));
        }
    }
    if !spec.source_only {
        if !spec.shared_smart {
            for net in direct {
                desired.insert((TABLE, net.trunc()), None);
            }
            desired.insert((TABLE, Ipv4Net::default()), Some(gateway));
        }
        for net in forced {
            desired.insert((TABLE, net.trunc()), Some(gateway));
        }
    } else if spec.tunnel_local_ip.is_some() {
        for net in forced {
            desired.insert((TABLE, net.trunc()), Some(gateway));
        }
    }
    desired
}

pub(super) struct DefaultRoute {
    nl: Netlink,
    index: u32,
    routes: Routes,
    rules: Vec<RuleMessage>,
    direct_count: usize,
}

fn remove(nl: &mut Netlink, msg: Msg) -> io::Result<()> {
    match nl.change(msg, false) {
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::ESRCH | libc::ENOENT | libc::ENODEV)
            ) =>
        {
            Ok(())
        }
        result => result,
    }
}

impl DefaultRoute {
    pub(super) fn install(
        gateway: Ipv4Addr,
        index: u32,
        direct: &[Ipv4Net],
        forced: &[Ipv4Net],
        spec: &ClientPolicySpec,
    ) -> io::Result<Self> {
        let mut nl = Netlink::new()?;
        cleanup(&mut nl)?;
        let mut state = Self {
            nl,
            index,
            routes: Routes::new(),
            rules: Vec::new(),
            direct_count: 0,
        };
        state.update(gateway, direct, forced, spec)?;
        Ok(state)
    }

    pub(super) fn installed_route_count(&self) -> usize {
        self.routes.len()
    }

    pub(super) fn direct_count(&self) -> usize {
        self.direct_count
    }

    pub(super) fn update(
        &mut self,
        gateway: Ipv4Addr,
        direct: &[Ipv4Net],
        forced: &[Ipv4Net],
        spec: &ClientPolicySpec,
    ) -> io::Result<()> {
        let desired = desired_routes(gateway, direct, forced, spec);
        let rules = policy(spec);
        let mut undo = Vec::new();
        let result = (|| {
            for (&net, &via) in &desired {
                let old = self.routes.get(&net);
                if old == Some(&via) {
                    continue;
                }
                let new = route(net, via, self.index);
                self.nl.change(Msg::NewRoute(new.clone()), old.is_some())?;
                undo.push(match old {
                    Some(&prev) => Msg::NewRoute(route(net, prev, self.index)),
                    None => Msg::DelRoute(new),
                });
            }
            for r in &rules {
                if !self.rules.contains(r) {
                    self.nl.change(Msg::NewRule(r.clone()), false)?;
                    undo.push(Msg::DelRule(r.clone()));
                }
            }
            for r in self.rules.iter().rev() {
                if !rules.contains(r) {
                    remove(&mut self.nl, Msg::DelRule(r.clone()))?;
                    undo.push(Msg::NewRule(r.clone()));
                }
            }
            for (&net, &via) in &self.routes {
                if !desired.contains_key(&net) {
                    let old = route(net, via, self.index);
                    remove(&mut self.nl, Msg::DelRoute(old.clone()))?;
                    undo.push(Msg::NewRoute(old));
                }
            }
            Ok(())
        })();
        if let Err(e) = result {
            for msg in undo.into_iter().rev() {
                let replace = matches!(msg, Msg::NewRoute(_));
                if let Err(err) = self.nl.change(msg, replace) {
                    log::warn!("VNT routing rollback failed: {err}");
                }
            }
            return Err(e);
        }
        self.direct_count = if spec.source_only { 0 } else { direct.len() };
        self.routes = desired;
        self.rules = rules;
        Ok(())
    }
}

impl Drop for DefaultRoute {
    fn drop(&mut self) {
        for r in self.rules.drain(..).rev() {
            if let Err(e) = remove(&mut self.nl, Msg::DelRule(r)) {
                log::warn!("cannot remove VNT rule: {e}");
            }
        }
        for (&net, &via) in &self.routes {
            if let Err(e) = remove(&mut self.nl, Msg::DelRoute(route(net, via, self.index))) {
                log::warn!("cannot remove VNT route {net:?}: {e}");
            }
        }
    }
}

// Accept the former iproute2 inverted-mark rules during migration. Reject
// unfamiliar selectors even at our own priorities before deleting anything.
fn owned_rule(r: &RuleMessage) -> io::Result<bool> {
    let mut priority = 0;
    let mut table = u32::from(r.header.table);
    let mut mark = None;
    let mut mask = u32::MAX;
    let mut suppress = u32::MAX;
    let mut iface = None;
    let mut extra = false;
    for a in &r.attributes {
        match a {
            R::Priority(v) => priority = *v,
            R::Table(v) => table = *v,
            R::FwMark(v) => mark = Some(*v),
            R::FwMask(v) => mask = *v,
            R::SuppressPrefixLen(v) => suppress = *v,
            R::Iifname(v) => iface = Some(v.as_str()),
            R::Protocol(VNT_PROTOCOL | RouteProtocol::Boot | RouteProtocol::Unspec)
            | R::Source(_)
            | R::Destination(_) => {}
            _ => extra = true,
        }
    }
    if (FIRST..=FIRST + 96).contains(&priority) && r.attributes.contains(&R::Protocol(VNT_PROTOCOL))
    {
        return Ok(!extra
            && (matches!(table, MAIN | SMART | LAN | STRICT | FULL)
                && r.header.action == RuleAction::ToTable
                || table == STRICT
                    && r.header.action == RuleAction::Unreachable
                    && r.header.src_len != 0
                    && mark.is_none())
            && (priority != FIRST || iface.is_none())
            && r.header.dst_len == 0
            && (mark.is_none() || mark == Some(TRANSPORT_MARK)));
    }
    if !(TRANSPORT..=TUNNEL).contains(&priority)
        && !(priority == SHARED && table == SMART)
        && table != TABLE
        && !mark.is_some_and(|m| m & mask == TRANSPORT_MARK & mask)
    {
        return Ok(false);
    }
    let flags = r.header.flags & !RuleFlags::IifDetached;
    let plain = flags.is_empty() && mark.is_none();
    let all = r.header.src_len == 0 && r.header.dst_len == 0 && iface.is_none();
    let valid = match priority {
        TRANSPORT => table == MAIN && flags.is_empty() && mark == Some(TRANSPORT_MARK) && all,
        LEGACY_DIRECT => table == MAIN && plain && r.header.dst_len == 0 && iface.is_none(),
        SUPPRESS => table == MAIN && plain && all,
        TUNNEL | SHARED => {
            ((priority == TUNNEL && table == TABLE)
                || (priority == SHARED
                    && table == SMART
                    && r.attributes.contains(&R::Protocol(VNT_PROTOCOL))))
                && (plain || (flags == RuleFlags::Invert && mark == Some(TRANSPORT_MARK)))
                && (r.header.dst_len == 0 || (iface == Some("lo") && r.header.src_len == 0))
        }
        _ => false,
    };
    if !valid
        || extra
        || mask != u32::MAX
        || r.header.tos != 0
        || r.header.action != RuleAction::ToTable
        || suppress != if priority == SUPPRESS { 0 } else { u32::MAX }
    {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("conflicting policy rule at priority {priority}"),
        ));
    }
    Ok(true)
}

fn cleanup(nl: &mut Netlink) -> io::Result<usize> {
    let rules: Vec<_> = nl
        .rules()?
        .into_iter()
        .filter_map(|r| match owned_rule(&r) {
            Ok(true) => Some(Ok(r)),
            Ok(false) => None,
            Err(e) => Some(Err(e)),
        })
        .collect::<io::Result<_>>()?;
    let mut routes = nl.routes(AddressFamily::Inet, TABLE)?;
    for table in [SMART, LAN, STRICT, FULL] {
        let extra = nl.routes(AddressFamily::Inet, table)?;
        if extra.iter().any(|r| r.header.protocol != VNT_PROTOCOL) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("routing table {table} is in use"),
            ));
        }
        routes.extend(extra);
    }
    // Legacy iproute2 did not tag its rules. Only reclaim untagged selectors
    // alongside the old inverted mark or the dedicated transport bypass.
    let has_mark = rules
        .iter()
        .any(|r| r.attributes.contains(&R::FwMark(TRANSPORT_MARK)));
    let ambiguous = !has_mark
        && rules
            .iter()
            .any(|r| !r.attributes.contains(&R::Protocol(VNT_PROTOCOL)));
    if ambiguous
        || routes.iter().any(|r| {
            r.header.kind != RouteType::Throw
                || !matches!(r.header.protocol, VNT_PROTOCOL | RouteProtocol::Boot)
        })
    {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "VNT routing table 40226 is in use",
        ));
    }
    let count = rules.len() + routes.len();
    for r in rules.into_iter().rev() {
        remove(nl, Msg::DelRule(r))?;
    }
    for r in routes {
        remove(nl, Msg::DelRoute(r))?;
    }
    Ok(count)
}

pub(crate) fn cleanup_stale_policy_routes() -> io::Result<usize> {
    cleanup(&mut Netlink::new()?)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::nat::NetInput;
    use crate::system_subnet_routes::prepare;
    use rustp2p_core::socket::bind_udp;
    use std::net::UdpSocket;

    #[test]
    fn shared_split_keeps_only_global_dns_overrides_in_default_table() {
        let gateway = "10.26.0.2".parse().unwrap();
        let direct = ["1.0.0.0/8".parse().unwrap(), "2.0.0.0/8".parse().unwrap()];
        let dns = "1.1.1.1/32".parse().unwrap();
        let mut spec = ClientPolicySpec {
            shared_smart: true,
            local_forced_tunnel_dns: vec![dns],
            policies: crate::context::config::parse_lan_policies(
                &["192.168.60.2-192.168.60.10 smart 10.26.0.3".into()],
                None,
            )
            .unwrap(),
            ..Default::default()
        };
        let routes = desired_routes(gateway, &direct, &[dns], &spec);
        assert_eq!(routes.len(), direct.len() + 2);
        for net in direct {
            assert_eq!(routes[&(SMART, net)], None);
            assert!(!routes.contains_key(&(TABLE, net)));
        }
        assert_eq!(routes[&(TABLE, dns)], Some(gateway));
        assert!(!routes.contains_key(&(SMART, dns)));
        assert_eq!(routes[&(SMART, Ipv4Net::default())], Some(gateway));
        for restricted in [false, true] {
            if restricted {
                spec.lan_proxy_ifaces.push("lan".into());
            }
            let rules = policy(&spec);
            assert!(rules.iter().all(|r| owned_rule(r).unwrap()));
            assert!(
                rules
                    .iter()
                    .any(|r| r.attributes.contains(&R::Priority(TUNNEL))
                        && r.attributes.contains(&R::Table(TABLE)))
            );
            assert!(
                rules
                    .iter()
                    .any(|r| r.attributes.contains(&R::Priority(SHARED))
                        && r.attributes.contains(&R::Table(SMART)))
            );
        }
        spec.local_forced_tunnel_dns.clear();
        assert!(
            !policy(&spec)
                .iter()
                .any(|r| r.attributes.contains(&R::Table(TABLE)))
        );
        spec.shared_smart = false;
        spec.smart = direct.to_vec();
        let full = desired_routes(gateway, &[], &[], &spec);
        assert_eq!(full[&(TABLE, Ipv4Net::default())], Some(gateway));
        assert_eq!(full[&(SMART, direct[0])], None);
    }

    #[test]
    fn tunnel_only_uses_separate_table_and_rejects_on_lookup_miss() {
        let gateway = Ipv4Addr::new(10, 26, 0, 2);
        let source = "192.168.60.15/32".parse().unwrap();
        let direct = "192.168.0.0/16".parse().unwrap();
        let spec = ClientPolicySpec {
            policies: vec![LanPolicy {
                src: source,
                mode: LanMode::Tunnel,
                gateway: Some(gateway),
            }],
            lan_proxy_ifaces: vec!["br-vntonly".into()],
            ..Default::default()
        };
        let rules = policy(&spec);
        assert_eq!(
            rules[1],
            rule(FIRST + 1, STRICT, Some(source), None, Some("br-vntonly"))
        );
        let mut reject = rule(FIRST + 2, STRICT, Some(source), None, Some("br-vntonly"));
        reject.header.action = RuleAction::Unreachable;
        assert_eq!(rules[2], reject);
        assert!(owned_rule(&reject).unwrap());
        let routes = desired_routes(gateway, &[direct], &[], &spec);
        assert_eq!(routes[&(STRICT, Ipv4Net::default())], Some(gateway));
        assert_eq!(routes[&(TABLE, direct)], None);
        assert!(!routes.contains_key(&(STRICT, direct)));
    }

    #[test]
    fn source_global_uses_only_explicit_direct_routes() {
        let gateway = Ipv4Addr::new(10, 26, 0, 2);
        let source = "192.168.60.15/32".parse().unwrap();
        let manual = "192.168.80.0/24".parse().unwrap();
        let geoip = "223.5.5.0/24".parse().unwrap();
        let spec = ClientPolicySpec {
            policies: vec![LanPolicy {
                src: source,
                mode: LanMode::Full,
                gateway: Some(gateway),
            }],
            full_direct: vec![manual],
            smart: vec![geoip],
            ..Default::default()
        };
        let rules = policy(&spec);
        assert!(rules[1].attributes.contains(&R::SuppressPrefixLen(0)));
        assert_eq!(rules[2], rule(FIRST + 2, FULL, Some(source), None, None));
        assert_eq!(rules[3], rule(FIRST + 3, MAIN, Some(source), None, None));
        assert!(owned_rule(&rules[2]).unwrap());
        let routes = desired_routes(gateway, &[geoip], &[], &spec);
        assert_eq!(routes[&(FULL, Ipv4Net::default())], Some(gateway));
        assert_eq!(routes[&(FULL, manual)], None);
        assert!(!routes.contains_key(&(FULL, geoip)));
    }

    #[test]
    fn lan_policies_overlap_and_cleanup() {
        use crate::context::config::{VirtualIp, parse_lan_policies};
        let ip = Some(VirtualIp::new("10.26.0.8".parse().unwrap(), 24).unwrap());
        let policies = parse_lan_policies(
            &[
                "192.168.1.0/24 smart 10.26.0.2".into(),
                "192.168.1.7/32 direct".into(),
                "192.168.1.0/25 lan 10.26.0.3".into(),
            ],
            ip,
        )
        .unwrap();
        assert_eq!(policies[0].mode, LanMode::Direct);
        assert_eq!(policies[1].mode, LanMode::Lan);
        let rules = policy(&ClientPolicySpec {
            policies,
            source_only: true,
            ..Default::default()
        });
        assert!(rules.iter().all(|r| owned_rule(r).unwrap()));
        assert!(rules[1].attributes.contains(&R::Table(MAIN)));
        assert!(rules[3].attributes.contains(&R::Table(LAN)));
        assert!(rules[6].attributes.contains(&R::Table(SMART)));
        assert!(
            !rules
                .iter()
                .any(|r| r.attributes.contains(&R::Table(TABLE)))
        );
        for bad in [
            "192.168.1.0/24 smart",
            "192.168.1.0/24 lan 10.26.0.8",
            "192.168.1.0/24 smart 10.27.0.2",
            "0.0.0.0/0 direct",
        ] {
            assert!(parse_lan_policies(&[bad.into()], ip).is_err());
        }
        assert!(
            parse_lan_policies(
                &[
                    "192.168.1.1/24 direct".into(),
                    "192.168.1.2/24 lan 10.26.0.2".into()
                ],
                ip
            )
            .is_err()
        );
    }
    fn ip(args: &[&str]) -> String {
        let output = std::process::Command::new("/bin/ip")
            .arg("-4")
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }
    fn selected_route(peer: Ipv4Addr, mark: Option<u32>) -> serde_json::Value {
        let address = peer.to_string();
        let mut args = vec!["-j", "route", "get", &address];
        let mark = mark.map(|mark| format!("{mark:#x}"));
        if let Some(mark) = &mark {
            args.extend(["mark", mark]);
        }
        serde_json::from_str::<Vec<_>>(&ip(&args))
            .unwrap()
            .remove(0)
    }

    #[test]
    #[ignore = "run with CAP_NET_ADMIN in a fresh network namespace"]
    fn default_route_preserves_open_transport_and_external_route_changes() {
        ip(&["link", "add", "uplink", "type", "dummy"]);
        ip(&["link", "add", "overlay", "type", "dummy"]);
        ip(&["addr", "add", "192.0.2.2/24", "dev", "uplink"]);
        ip(&["addr", "add", "198.51.100.2/24", "dev", "overlay"]);
        ip(&["link", "set", "uplink", "up"]);
        ip(&["link", "set", "overlay", "up"]);
        ip(&["route", "add", "default", "via", "192.0.2.1"]);
        ip(&["route", "add", "203.0.113.0/25", "via", "192.0.2.1"]);

        let overlay = getifaddrs::if_nametoindex("overlay").unwrap();
        let interface = crate::utils::socket::mark_transport_interface(None).unwrap();
        let udp = bind_udp("0.0.0.0:0".parse().unwrap(), Some(&interface)).unwrap();
        let peer = Ipv4Addr::new(203, 0, 113, 200);
        assert_eq!(udp.mark().unwrap(), TRANSPORT_MARK);
        let udp: UdpSocket = udp.into();
        udp.connect((peer, 29872)).unwrap();
        assert_eq!(udp.local_addr().unwrap().ip().to_string(), "192.0.2.2");

        let input = |target| NetInput {
            net: "0.0.0.0/0".parse().unwrap(),
            target_ip: Ipv4Addr::new(198, 51, 100, target),
        };
        let mut unprotected = prepare(overlay, None).unwrap();
        unprotected.apply(vec![input(1)]);
        assert_eq!(selected_route(peer, None)["dev"], "uplink");

        let mut reconciler = prepare(overlay, interface.default_route_active.clone()).unwrap();
        reconciler.apply(vec![input(1)]);
        assert_eq!(selected_route(peer, None)["dev"], "overlay");
        assert_eq!(selected_route(peer, interface.mark)["dev"], "uplink");
        assert_eq!(
            selected_route(Ipv4Addr::new(203, 0, 113, 10), None)["dev"],
            "uplink"
        );
        assert_eq!(udp.send(b"probe").unwrap(), 5);
        assert_eq!(udp.local_addr().unwrap().ip().to_string(), "192.0.2.2");
        assert!(
            DefaultRoute::install(
                input(1).target_ip,
                overlay,
                &[],
                &[],
                &ClientPolicySpec::default()
            )
            .is_err()
        );

        reconciler.apply(vec![input(3)]);
        assert_eq!(selected_route(peer, None)["gateway"], "198.51.100.3");
        ip(&["route", "replace", "default", "via", "192.0.2.3"]);
        assert_eq!(selected_route(peer, interface.mark)["gateway"], "192.0.2.3");

        reconciler.apply(vec![]);
        assert_eq!(selected_route(peer, None)["dev"], "uplink");
        reconciler.apply(vec![input(1)]);
        drop(reconciler);
        assert_eq!(selected_route(peer, None)["dev"], "uplink");
    }

    #[test]
    fn policy_handles_selectors_marks_and_conflicts() {
        let spec = ClientPolicySpec {
            shared_smart: false,
            source_only: false,
            policies: vec![],
            smart: vec![],
            full_direct: vec![],
            lan: vec![],
            lan_proxy_ifaces: vec!["lan".into()],
            local_forced_tunnel_dns: vec!["1.1.1.1/32".parse().unwrap()],
            tunnel_local_ip: None,
        };
        let rules = policy(&spec);
        assert_eq!(rules.len(), 4);
        for r in &rules {
            assert!(owned_rule(r).unwrap());
        }
        assert_eq!(rules[2].header.src_len, 0);
        assert!(rules[2].attributes.contains(&R::Iifname("lan".into())));
        assert!(rules[2].header.flags.is_empty());
        assert_eq!(rules[3].header.dst_len, 32);
        let mut other = rule(100, 200, None, None, None);
        assert!(!owned_rule(&other).unwrap());
        other
            .attributes
            .extend([R::FwMark(0x564e0000), R::FwMask(0xffff0000)]);
        assert!(owned_rule(&other).is_err());
        assert!(owned_rule(&rule(SUPPRESS, 200, None, None, None)).is_err());
        let mut old = rule(TUNNEL, TABLE, None, None, None);
        old.header.flags = RuleFlags::Invert;
        old.attributes.push(R::FwMark(TRANSPORT_MARK));
        assert!(owned_rule(&old).unwrap());

        let source_dns_spec = ClientPolicySpec {
            shared_smart: false,
            source_only: true,
            policies: crate::context::config::parse_lan_policies(
                &["192.168.60.209 smart 192.168.226.22".into()],
                None,
            )
            .unwrap(),
            smart: vec![],
            full_direct: vec![],
            lan: vec![],
            lan_proxy_ifaces: vec![],
            local_forced_tunnel_dns: vec!["1.1.1.1/32".parse().unwrap()],
            tunnel_local_ip: Some(Ipv4Addr::new(192, 168, 226, 60)),
        };
        let source_rules = policy(&source_dns_spec);
        assert!(source_rules.iter().any(|r| {
            r.attributes.contains(&R::Table(TABLE))
                && r.attributes.contains(&R::Source(Ipv4Addr::new(192, 168, 226, 60).into()))
                && r.header.src_len == 32
        }));
        let gw = Ipv4Addr::new(192, 168, 226, 22);
        let forced = vec!["1.1.1.1/32".parse().unwrap()];
        let routes = desired_routes(gw, &[], &forced, &source_dns_spec);
        assert_eq!(routes.get(&(TABLE, forced[0])), Some(&Some(gw)));
    }
    #[test]
    #[ignore = "run with CAP_NET_ADMIN in a fresh network namespace"]
    fn split_policy_rollback_and_stale_cleanup() {
        use crate::system_subnet_routes::{Route, RouteBackend, SystemRouteBackend};
        ip(&["link", "set", "lo", "up"]);
        for (dev, addr) in [
            ("wan", "192.0.2.2/24"),
            ("tun", "198.51.100.2/24"),
            ("lan", "10.10.0.1/24"),
        ] {
            ip(&["link", "add", dev, "type", "dummy"]);
            ip(&["addr", "add", addr, "dev", dev]);
            ip(&["link", "set", dev, "up"]);
        }
        ip(&["route", "add", "default", "via", "192.0.2.1"]);
        let index = getifaddrs::if_nametoindex("tun").unwrap();
        let mut backend = SystemRouteBackend::new().unwrap();
        for (addr, prefix) in [("10.20.0.0", 16), ("fd23::", 96)] {
            let r = Route::new(addr.parse().unwrap(), prefix).with_if_index(index);
            backend.add(&r).unwrap();
            assert!(backend.contains(&r).unwrap());
            assert_eq!(
                backend.add(&r).unwrap_err().kind(),
                io::ErrorKind::AlreadyExists
            );
            backend.delete(&r).unwrap();
            assert!(!backend.contains(&r).unwrap());
        }
        let gw = "198.51.100.1".parse().unwrap();
        let direct = ["1.0.0.0/8".parse().unwrap()];
        let dns = ["1.1.1.1/32".parse().unwrap()];
        let spec = ClientPolicySpec {
            shared_smart: false,
            source_only: false,
            policies: vec![],
            smart: vec![],
            full_direct: vec![],
            lan: vec![],
            lan_proxy_ifaces: vec!["lan".into()],
            local_forced_tunnel_dns: dns.to_vec(),
            tunnel_local_ip: None,
        };
        let mut state = DefaultRoute::install(gw, index, &direct, &dns, &spec).unwrap();
        assert!(cleanup_stale_policy_routes().is_err());
        let forwarded =
            |src: &str, dst: &str| ip(&["route", "get", dst, "from", src, "iif", "lan"]);
        let mut mixed = spec.clone();
        mixed.policies = crate::context::config::parse_lan_policies(
            &[
                "10.10.0.128/25 smart 198.51.100.1".into(),
                "10.10.0.130/32 direct".into(),
                "10.10.0.131/32 lan 198.51.100.3".into(),
            ],
            None,
        )
        .unwrap();
        mixed.smart = direct.to_vec();
        assert!(policy(&mixed).iter().all(|r| owned_rule(r).unwrap()));
        mixed.lan = vec!["172.16.0.0/16".parse().unwrap()];
        state.update(gw, &direct, &dns, &mixed).unwrap();
        assert!(forwarded("10.10.0.129", "8.8.8.8").contains("dev tun"));
        assert!(forwarded("10.10.0.129", "1.2.3.4").contains("dev wan"));
        assert!(forwarded("10.10.0.130", "8.8.8.8").contains("dev wan"));
        assert!(forwarded("10.10.0.131", "8.8.8.8").contains("dev wan"));
        assert!(forwarded("10.10.0.131", "172.16.1.1").contains("dev tun"));

        // Shared GeoIP table, with a DNS exception only for global selectors.
        mixed.shared_smart = true;
        mixed.smart.clear();
        state.update(gw, &direct, &dns, &mixed).unwrap();
        assert!(forwarded("10.10.0.2", "1.1.1.1").contains("dev tun"));
        assert!(forwarded("10.10.0.129", "1.1.1.1").contains("dev wan"));
        assert!(forwarded("10.10.0.2", "1.2.3.4").contains("dev wan"));
        assert!(forwarded("10.10.0.2", "8.8.8.8").contains("dev tun"));
        mixed.source_only = true;
        mixed.shared_smart = false;
        mixed.smart = direct.to_vec();
        state.update(gw, &[], &[], &mixed).unwrap();
        assert!(forwarded("10.10.0.2", "172.16.1.1").contains("dev wan"));
        assert!(forwarded("10.10.0.131", "172.16.1.1").contains("dev tun"));
        assert!(forwarded("10.10.0.129", "1.2.3.4").contains("dev wan"));
        assert!(forwarded("10.10.0.2", "8.8.8.8").contains("dev wan"));
        assert!(forwarded("10.10.0.129", "8.8.8.8").contains("dev tun"));
        // Reuse the same source and priorities while changing destination tables.
        // A stale rule could keep directing new connections to the previous mode.
        let mut switching = mixed.clone();
        switching.policies.truncate(1);
        switching.policies[0].src = "10.10.0.129/32".parse().unwrap();
        switching.full_direct = direct.to_vec();
        for _ in 0..6 {
            for (mode, public_dev, direct_dev) in [
                (LanMode::Smart, "tun", "wan"),
                (LanMode::Direct, "wan", "wan"),
                (LanMode::Tunnel, "tun", "tun"),
                (LanMode::Full, "tun", "wan"),
                (LanMode::Lan, "wan", "wan"),
                (LanMode::Smart, "tun", "wan"),
            ] {
                switching.policies[0].mode = mode;
                state.update(gw, &[], &[], &switching).unwrap();
                let public = forwarded("10.10.0.129", "8.8.8.8");
                let direct = forwarded("10.10.0.129", "1.2.3.4");
                assert!(
                    public.contains(&format!("dev {public_dev}")),
                    "{mode:?}: {public}"
                );
                assert!(
                    direct.contains(&format!("dev {direct_dev}")),
                    "{mode:?}: {direct}"
                );
                let rule_count = state
                    .nl
                    .rules()
                    .unwrap()
                    .iter()
                    .filter(|rule| owned_rule(rule).unwrap())
                    .count();
                assert_eq!(rule_count, policy(&switching).len(), "{mode:?}");
            }
        }

        let mut other_iface = mixed.clone();
        other_iface.lan_proxy_ifaces = vec!["wan".into()];
        state.update(gw, &[], &[], &other_iface).unwrap();
        assert!(forwarded("10.10.0.129", "8.8.8.8").contains("dev wan"));
        state.update(gw, &direct, &dns, &spec).unwrap();
        assert!(forwarded("10.10.0.129", "8.8.8.8").contains("dev tun"));
        assert!(forwarded("10.10.0.2", "8.8.8.8").contains("dev tun"));
        assert!(forwarded("10.10.0.3", "8.8.8.8").contains("dev tun"));
        assert!(forwarded("10.10.0.200", "8.8.8.8").contains("dev tun"));
        assert!(forwarded("10.10.0.2", "1.2.3.4").contains("dev wan"));
        let peer = "1.1.1.1".parse().unwrap();
        assert_eq!(selected_route(peer, None)["dev"], "tun");
        assert_eq!(selected_route(peer, Some(TRANSPORT_MARK))["dev"], "wan");
        let mut invalid = spec.clone();
        invalid
            .lan_proxy_ifaces
            .push("invalid-interface-name-too-long".into());
        assert!(
            state
                .update("198.51.100.3".parse().unwrap(), &direct, &dns, &invalid)
                .is_err()
        );
        assert_eq!(selected_route(peer, None)["gateway"], "198.51.100.1");
        state
            .update(gw, &direct, &dns, &ClientPolicySpec::default())
            .unwrap();
        assert_eq!(
            selected_route("8.8.8.8".parse().unwrap(), None)["dev"],
            "tun"
        );
        state.update(gw, &direct, &dns, &spec).unwrap();
        assert_eq!(
            selected_route("8.8.8.8".parse().unwrap(), None)["dev"],
            "wan"
        );
        ip(&["link", "del", "tun"]);
        state.rules.clear();
        state.routes.clear();
        drop(state);
        assert_eq!(cleanup_stale_policy_routes().unwrap(), 5);
        assert_eq!(cleanup_stale_policy_routes().unwrap(), 0);
        ip(&[
            "rule",
            "add",
            "priority",
            "30223",
            "from",
            "10.1.0.0/16",
            "lookup",
            "main",
        ]);
        assert!(cleanup_stale_policy_routes().is_err());
        assert!(ip(&["rule", "show"]).contains("10.1.0.0/16"));
    }
}
