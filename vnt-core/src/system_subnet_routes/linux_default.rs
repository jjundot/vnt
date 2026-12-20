use super::linux_netlink::Netlink;
use ipnet::Ipv4Net;
use netlink_packet_route::{
    AddressFamily, RouteNetlinkMessage as Msg,
    route::{RouteAttribute as A, RouteMessage, RouteProtocol, RouteScope, RouteType},
    rule::{RuleAction, RuleAttribute as R, RuleFlags, RuleMessage},
};
use std::{collections::BTreeMap, io, net::Ipv4Addr};

pub(crate) const TRANSPORT_MARK: u32 = 0x564e5400;
const TABLE: u32 = 40226;
// Mark new entries so recovery can distinguish them from unrelated rules.
const VNT_PROTOCOL: RouteProtocol = RouteProtocol::Other(226);
const MAIN: u32 = 254;
const TRANSPORT: u32 = 30222;
const DIRECT: u32 = 30223;
const SUPPRESS: u32 = 30224;
const TUNNEL: u32 = 30225;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct ClientPolicySpec {
    pub lan_direct_src: Vec<Ipv4Net>,
    pub lan_proxy_src: Vec<Ipv4Net>,
    pub lan_proxy_ifaces: Vec<String>,
    pub local_forced_tunnel_dns: Vec<Ipv4Net>,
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
    let restricted = !spec.lan_proxy_src.is_empty() || !spec.lan_proxy_ifaces.is_empty();
    let mut rules = Vec::new();
    if restricted {
        rules.push(rule(TRANSPORT, MAIN, None, None, None));
    }
    for &src in &spec.lan_direct_src {
        rules.push(rule(DIRECT, MAIN, Some(src), None, None));
    }
    rules.push(rule(SUPPRESS, MAIN, None, None, None));
    if !restricted {
        let mut tunnel = rule(TUNNEL, TABLE, None, None, None);
        tunnel.header.flags = RuleFlags::Invert;
        tunnel.attributes.push(R::FwMark(TRANSPORT_MARK));
        rules.push(tunnel);
    }
    let sources = &spec.lan_proxy_src;
    let interfaces = &spec.lan_proxy_ifaces;
    if restricted {
        for i in 0..interfaces.len().max(1) {
            for j in 0..sources.len().max(1) {
                rules.push(rule(
                    TUNNEL,
                    TABLE,
                    sources.get(j).copied(),
                    None,
                    interfaces.get(i).map(String::as_str),
                ));
            }
        }

        for &dst in &spec.local_forced_tunnel_dns {
            rules.push(rule(TUNNEL, TABLE, None, Some(dst), Some("lo")));
        }
    }
    let mut unique = Vec::new();
    for r in rules {
        if !unique.contains(&r) {
            unique.push(r);
        }
    }
    unique
}

fn route(net: Ipv4Net, via: Option<Ipv4Addr>, index: u32) -> RouteMessage {
    let mut m = RouteMessage::default();
    m.header.address_family = AddressFamily::Inet;
    m.header.destination_prefix_length = net.prefix_len();
    m.header.protocol = VNT_PROTOCOL;
    m.header.scope = RouteScope::Universe;
    m.attributes.push(A::Table(TABLE));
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

type Routes = BTreeMap<Ipv4Net, Option<Ipv4Addr>>;
pub(super) struct DefaultRoute {
    nl: Netlink,
    index: u32,
    routes: Routes,
    rules: Vec<RuleMessage>,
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
        };
        state.update(gateway, direct, forced, spec)?;
        Ok(state)
    }

    pub(super) fn installed_route_count(&self) -> usize {
        self.routes.len()
    }

    pub(super) fn direct_count(&self) -> usize {
        self.routes.values().filter(|via| via.is_none()).count()
    }

    pub(super) fn update(
        &mut self,
        gateway: Ipv4Addr,
        direct: &[Ipv4Net],
        forced: &[Ipv4Net],
        spec: &ClientPolicySpec,
    ) -> io::Result<()> {
        let mut desired = Routes::new();
        for net in direct {
            desired.insert(net.trunc(), None);
        }
        for net in forced {
            desired.insert(net.trunc(), Some(gateway));
        }
        desired.insert(Ipv4Net::default(), Some(gateway));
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
                log::warn!("cannot remove VNT route {net}: {e}");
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
    if !(TRANSPORT..=TUNNEL).contains(&priority)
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
        DIRECT => table == MAIN && plain && r.header.dst_len == 0 && iface.is_none(),
        SUPPRESS => table == MAIN && plain && all,
        TUNNEL => {
            table == TABLE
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
    let routes = nl.routes(AddressFamily::Inet, TABLE)?;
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
            lan_direct_src: vec!["192.168.1.3/32".parse().unwrap()],
            lan_proxy_src: vec!["192.168.1.5/24".parse().unwrap()],
            lan_proxy_ifaces: vec!["lan".into()],
            local_forced_tunnel_dns: vec!["1.1.1.1/32".parse().unwrap()],
        };
        let rules = policy(&spec);
        assert_eq!(rules.len(), 5);
        for r in &rules {
            assert!(owned_rule(r).unwrap());
        }
        assert_eq!(rules[3].header.src_len, 24);
        assert!(rules[3].attributes.contains(&R::Iifname("lan".into())));
        assert!(rules[3].header.flags.is_empty());
        assert_eq!(rules[4].header.dst_len, 32);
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
            lan_proxy_src: vec!["10.10.0.0/25".parse().unwrap()],
            lan_proxy_ifaces: vec!["lan".into()],
            lan_direct_src: vec!["10.10.0.3/32".parse().unwrap()],
            local_forced_tunnel_dns: dns.to_vec(),
        };
        let mut state = DefaultRoute::install(gw, index, &direct, &dns, &spec).unwrap();
        assert!(cleanup_stale_policy_routes().is_err());
        let forwarded =
            |src: &str, dst: &str| ip(&["route", "get", dst, "from", src, "iif", "lan"]);
        assert!(forwarded("10.10.0.2", "8.8.8.8").contains("dev tun"));
        assert!(forwarded("10.10.0.3", "8.8.8.8").contains("dev wan"));
        assert!(forwarded("10.10.0.200", "8.8.8.8").contains("dev wan"));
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
        assert_eq!(cleanup_stale_policy_routes().unwrap(), 6);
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
