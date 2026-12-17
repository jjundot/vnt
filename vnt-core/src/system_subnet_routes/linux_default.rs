use ipnet::Ipv4Net;
use std::collections::HashSet;
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::process::{Command, Output, Stdio};

pub(crate) const TRANSPORT_MARK: u32 = 0x564e5400;
const TABLE: &str = "40226";
const DIRECT_SRC_PRIORITY: &str = "30223";
const MAIN_PRIORITY: &str = "30224";
const TUNNEL_PRIORITY: &str = "30225";

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct ClientPolicySpec {
    pub lan_direct_src: Vec<Ipv4Net>,
    pub lan_proxy_src: Vec<Ipv4Net>,
    pub lan_proxy_ifaces: Vec<String>,
    pub local_forced_tunnel_dns: Vec<Ipv4Net>,
}

/// Owns only entries successfully added by this instance. Rules are removed
/// before the table is flushed so a subsequent instance can claim it safely
/// and thousands of `geoip:cn` throw entries are cleaned in O(1) time.
pub(super) struct DefaultRoute {
    gateway: Ipv4Addr,
    if_index: u32,
    installed: Vec<Entry>,
    installed_throw: HashSet<Ipv4Net>,
    installed_forced_tunnel: HashSet<Ipv4Net>,
    installed_policy_rules: Vec<Vec<String>>,
}

#[derive(Clone, Copy)]
enum Entry {
    Route,
    MainRule,
}

impl DefaultRoute {
    pub(super) fn install(gateway: Ipv4Addr, if_index: u32) -> io::Result<Self> {
        reclaim_stale_or_check_policy_resources()?;
        let mut route = Self {
            gateway,
            if_index,
            installed: Vec::with_capacity(2),
            installed_throw: HashSet::new(),
            installed_forced_tunnel: HashSet::new(),
            installed_policy_rules: Vec::new(),
        };
        for entry in [Entry::Route, Entry::MainRule] {
            route.apply(entry, "add")?;
            route.installed.push(entry);
        }
        // Install default catch-all tunnel rule initially; `reconcile_client_policy`
        // refines it immediately if LAN source/interface filters are configured.
        route.reconcile_client_policy(&ClientPolicySpec::default())?;
        Ok(route)
    }

    pub(super) fn reconcile_client_policy(&mut self, spec: &ClientPolicySpec) -> io::Result<()> {
        let desired = build_desired_policy_rules(spec);
        if desired == self.installed_policy_rules {
            return Ok(());
        }
        let existing_set: HashSet<&Vec<String>> = self.installed_policy_rules.iter().collect();
        let desired_set: HashSet<&Vec<String>> = desired.iter().collect();

        // Add newly required rules before removing old ones to avoid any routing gap.
        let mut added_now: Vec<Vec<String>> = Vec::new();
        for rule_args in &desired {
            if !existing_set.contains(rule_args) {
                let mut cmd = Vec::with_capacity(rule_args.len() + 2);
                cmd.push("rule");
                cmd.push("add");
                cmd.extend(rule_args.iter().map(String::as_str));
                if let Err(error) = run(&cmd) {
                    // Roll back rules added in this batch on failure.
                    for rollback in added_now {
                        let mut del_cmd = vec!["rule", "del"];
                        del_cmd.extend(rollback.iter().map(String::as_str));
                        let _ = run(&del_cmd);
                    }
                    return Err(error);
                }
                added_now.push(rule_args.clone());
            }
        }

        for old_args in &self.installed_policy_rules {
            if !desired_set.contains(old_args) {
                let mut cmd = Vec::with_capacity(old_args.len() + 2);
                cmd.push("rule");
                cmd.push("del");
                cmd.extend(old_args.iter().map(String::as_str));
                if let Err(error) = run(&cmd) {
                    log::warn!("cannot remove stale VNT policy rule {old_args:?}: {error}");
                }
            }
        }

        self.installed_policy_rules = desired;
        Ok(())
    }

    pub(super) fn gateway(&self) -> Ipv4Addr {
        self.gateway
    }

    pub(super) fn installed_route_count(&self) -> usize {
        1 + self.installed_throw.len() + self.installed_forced_tunnel.len()
    }

    pub(super) fn replace_gateway(&mut self, gateway: Ipv4Addr) -> io::Result<()> {
        self.apply_route("replace", gateway)?;
        self.gateway = gateway;
        if !self.installed_forced_tunnel.is_empty() {
            let interface = getifaddrs::if_indextoname(self.if_index)?;
            let gw = gateway.to_string();
            let lines: Vec<String> = self
                .installed_forced_tunnel
                .iter()
                .map(|net| format!("route replace {net} via {gw} dev {interface} table {TABLE}"))
                .collect();
            run_batch(&lines)?;
        }
        Ok(())
    }

    /// Reconciles `throw` direct bypass routes (e.g. `geoip:cn`) and high-priority
    /// forced-tunnel routes (e.g. tunnel DNS `/32`) inside VNT's isolated routing
    /// table `40226`. Traffic matching a `throw` entry falls back to the OS `main`
    /// table and automatically exits through the current physical default gateway.
    pub(super) fn reconcile_split(
        &mut self,
        direct_cidrs: &[Ipv4Net],
        forced_tunnel_cidrs: &[Ipv4Net],
    ) -> io::Result<()> {
        let desired_forced: HashSet<Ipv4Net> =
            forced_tunnel_cidrs.iter().map(|net| net.trunc()).collect();
        let mut desired_throw: HashSet<Ipv4Net> =
            direct_cidrs.iter().map(|net| net.trunc()).collect();
        // Avoid exact-prefix collision between `throw` and forced-tunnel routes.
        for forced in &desired_forced {
            desired_throw.remove(forced);
        }

        if desired_throw == self.installed_throw && desired_forced == self.installed_forced_tunnel {
            return Ok(());
        }

        let interface = getifaddrs::if_indextoname(self.if_index)?;
        let gw = self.gateway.to_string();
        let mut lines = Vec::new();

        for stale in self.installed_throw.difference(&desired_throw) {
            lines.push(format!("route del throw {stale} table {TABLE}"));
        }
        for stale in self.installed_forced_tunnel.difference(&desired_forced) {
            lines.push(format!(
                "route del {stale} via {gw} dev {interface} table {TABLE}"
            ));
        }
        for added in desired_throw.difference(&self.installed_throw) {
            lines.push(format!("route replace throw {added} table {TABLE}"));
        }
        for added in desired_forced.difference(&self.installed_forced_tunnel) {
            lines.push(format!(
                "route replace {added} via {gw} dev {interface} table {TABLE}"
            ));
        }

        if !lines.is_empty() {
            run_batch(&lines)?;
        }
        self.installed_throw = desired_throw;
        self.installed_forced_tunnel = desired_forced;
        Ok(())
    }

    fn apply_route(&self, operation: &str, gateway: Ipv4Addr) -> io::Result<()> {
        let interface = getifaddrs::if_indextoname(self.if_index)?;
        let gateway = gateway.to_string();
        run(&[
            "route", operation, "default", "via", &gateway, "dev", &interface, "table", TABLE,
        ])?;
        Ok(())
    }

    fn apply(&self, entry: Entry, operation: &str) -> io::Result<()> {
        match entry {
            Entry::Route => self.apply_route(operation, self.gateway)?,
            Entry::MainRule => {
                run(&[
                    "rule",
                    operation,
                    "priority",
                    MAIN_PRIORITY,
                    "lookup",
                    "main",
                    "suppress_prefixlength",
                    "0",
                ])?;
            }
        }
        Ok(())
    }
}

impl Drop for DefaultRoute {
    fn drop(&mut self) {
        // Remove policy rules first so traffic immediately returns to the main table,
        // then flush the entire isolated table in a single O(1) kernel call.
        for rule_args in self.installed_policy_rules.drain(..).rev() {
            let mut cmd = Vec::with_capacity(rule_args.len() + 2);
            cmd.push("rule");
            cmd.push("del");
            cmd.extend(rule_args.iter().map(String::as_str));
            if let Err(error) = run(&cmd) {
                log::warn!("cannot remove VNT policy rule {rule_args:?}: {error}");
            }
        }
        while let Some(entry) = self.installed.pop() {
            match entry {
                Entry::Route => {
                    if let Err(error) = flush_table() {
                        log::warn!("cannot flush VNT routing table {TABLE}: {error}");
                        let _ = self.apply(Entry::Route, "del");
                    }
                }
                Entry::MainRule => {
                    if let Err(error) = self.apply(entry, "del") {
                        log::warn!("cannot remove VNT default route rule: {error}");
                    }
                }
            }
        }
    }
}

/// Builds the exact deterministic list of `ip -4 rule add ...` arguments for
/// LAN client exclusion (`30223`), LAN source/interface whitelist (`30225`),
/// and local host overseas-DNS routing protection (`iif lo to <dns>/32`).
fn build_desired_policy_rules(spec: &ClientPolicySpec) -> Vec<Vec<String>> {
    let mark = format!("{TRANSPORT_MARK:#x}");
    let mut rules = Vec::new();

    // 1. Explicit direct-only LAN source CIDRs (blacklist): bypass table 40226.
    for net in &spec.lan_direct_src {
        let cidr = net.trunc().to_string();
        rules.push(vec![
            "priority".into(),
            DIRECT_SRC_PRIORITY.into(),
            "from".into(),
            cidr,
            "lookup".into(),
            "main".into(),
        ]);
    }

    // 2. Tunnel routing rules at priority 30225.
    let has_src = !spec.lan_proxy_src.is_empty();
    let has_ifaces = !spec.lan_proxy_ifaces.is_empty();
    match (has_src, has_ifaces) {
        (false, false) => {
            rules.push(vec![
                "priority".into(),
                TUNNEL_PRIORITY.into(),
                "not".into(),
                "fwmark".into(),
                mark,
                "lookup".into(),
                TABLE.into(),
            ]);
        }
        (true, false) => {
            for net in &spec.lan_proxy_src {
                rules.push(vec![
                    "priority".into(),
                    TUNNEL_PRIORITY.into(),
                    "from".into(),
                    net.trunc().to_string(),
                    "not".into(),
                    "fwmark".into(),
                    mark.clone(),
                    "lookup".into(),
                    TABLE.into(),
                ]);
            }
            push_local_dns_tunnel_rules(&mut rules, &spec.local_forced_tunnel_dns, &mark);
        }
        (false, true) => {
            for iface in &spec.lan_proxy_ifaces {
                rules.push(vec![
                    "priority".into(),
                    TUNNEL_PRIORITY.into(),
                    "iif".into(),
                    iface.clone(),
                    "not".into(),
                    "fwmark".into(),
                    mark.clone(),
                    "lookup".into(),
                    TABLE.into(),
                ]);
            }
            push_local_dns_tunnel_rules(&mut rules, &spec.local_forced_tunnel_dns, &mark);
        }
        (true, true) => {
            for iface in &spec.lan_proxy_ifaces {
                for net in &spec.lan_proxy_src {
                    rules.push(vec![
                        "priority".into(),
                        TUNNEL_PRIORITY.into(),
                        "iif".into(),
                        iface.clone(),
                        "from".into(),
                        net.trunc().to_string(),
                        "not".into(),
                        "fwmark".into(),
                        mark.clone(),
                        "lookup".into(),
                        TABLE.into(),
                    ]);
                }
            }
            push_local_dns_tunnel_rules(&mut rules, &spec.local_forced_tunnel_dns, &mark);
        }
    }

    rules
}

fn push_local_dns_tunnel_rules(rules: &mut Vec<Vec<String>>, dns_cidrs: &[Ipv4Net], mark: &str) {
    // When LAN forwarding is restricted to a whitelist or macvlan interface,
    // ensure locally originated overseas DNS queries from VNT's built-in split DNS
    // (`iif lo`) still enter table 40226 instead of leaking to the physical WAN.
    for net in dns_cidrs {
        rules.push(vec![
            "priority".into(),
            TUNNEL_PRIORITY.into(),
            "iif".into(),
            "lo".into(),
            "to".into(),
            net.trunc().to_string(),
            "not".into(),
            "fwmark".into(),
            mark.to_owned(),
            "lookup".into(),
            TABLE.into(),
        ]);
    }
}

/// Removes stale VNT policy rules (`priority 30223/30224/30225` matching VNT's
/// table/mark/direct-src rules) and flushes VNT's dedicated routing table `40226`.
/// Safe to invoke even if no VNT routes are currently installed.
pub(crate) fn cleanup_stale_policy_routes() -> io::Result<usize> {
    let mut cleaned = 0usize;
    let rules = run(&["rule", "show"])?;
    let rules = String::from_utf8_lossy(&rules.stdout);

    let mut direct_src_count = 0usize;
    let mut main_count = 0usize;
    let mut tunnel_count = 0usize;
    for rule in rules.lines() {
        if is_vnt_direct_src_rule(rule) {
            direct_src_count += 1;
        } else if is_vnt_main_rule(rule) {
            main_count += 1;
        } else if is_vnt_tunnel_rule(rule) {
            tunnel_count += 1;
        }
    }
    for _ in 0..tunnel_count {
        if run(&["rule", "del", "priority", TUNNEL_PRIORITY, "lookup", TABLE]).is_ok() {
            cleaned += 1;
        } else {
            break;
        }
    }
    for _ in 0..main_count {
        if run(&[
            "rule",
            "del",
            "priority",
            MAIN_PRIORITY,
            "lookup",
            "main",
            "suppress_prefixlength",
            "0",
        ])
        .is_ok()
        {
            cleaned += 1;
        } else {
            break;
        }
    }
    for _ in 0..direct_src_count {
        if run(&[
            "rule",
            "del",
            "priority",
            DIRECT_SRC_PRIORITY,
            "lookup",
            "main",
        ])
        .is_ok()
        {
            cleaned += 1;
        } else {
            break;
        }
    }

    let table = read_policy_table()?;
    let line_count = table.lines().filter(|line| !line.trim().is_empty()).count();
    if line_count != 0 {
        flush_table()?;
        cleaned += line_count;
    }
    Ok(cleaned)
}

fn flush_table() -> io::Result<()> {
    let args = ["route", "flush", "table", TABLE];
    let output = command(&args)?;
    // A failed flush is harmless only if a fresh dump confirms no routes remain.
    if output.status.success() || read_policy_table().is_ok_and(|table| table.is_empty()) {
        return Ok(());
    }
    Err(command_error(&args, &output))
}

fn run_batch(lines: &[String]) -> io::Result<()> {
    if lines.is_empty() {
        return Ok(());
    }
    let mut script = String::with_capacity(lines.len() * 40);
    for line in lines {
        script.push_str(line);
        script.push('\n');
    }
    let mut child = Command::new("ip")
        .env("LC_ALL", "C")
        .args(["-4", "-force", "-batch", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    // Fallback for minimal environments (e.g., BusyBox ip) where `-batch` is unsupported.
    if stderr.contains("unrecognized") || stderr.contains("Usage") || stderr.contains("unknown") {
        for line in lines {
            let args: Vec<&str> = line.split_ascii_whitespace().collect();
            let _ = run(&args);
        }
        return Ok(());
    }
    Err(io::Error::other(format!(
        "ip -4 -batch failed: {}",
        stderr.trim()
    )))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PolicyResourceState {
    Clean,
    /// Exact VNT rules/table leftover from a previous unclean exit (`kill -9`):
    /// the kernel already removed `default dev <tun>` when the TUN fd closed,
    /// leaving only VNT rules and/or `throw` routes.
    StaleVntLeftover,
    /// Active VNT instance (still has a `default` route in table 40226) or
    /// unrelated third-party rule using our priority/table/mark.
    Conflict,
}

fn is_vnt_direct_src_rule(rule: &str) -> bool {
    let priority = rule.split_once(':').map(|(p, _)| p.trim());
    priority == Some(DIRECT_SRC_PRIORITY) && rule.contains("from ") && rule.contains("lookup main")
}

fn is_vnt_main_rule(rule: &str) -> bool {
    let priority = rule.split_once(':').map(|(p, _)| p.trim());
    priority == Some(MAIN_PRIORITY)
        && rule.contains("lookup main")
        && rule.contains("suppress_prefixlength 0")
}

fn is_vnt_tunnel_rule(rule: &str) -> bool {
    let priority = rule.split_once(':').map(|(p, _)| p.trim());
    priority == Some(TUNNEL_PRIORITY)
        && rule.contains("not ")
        && has_transport_mark(rule)
        && rule.split_ascii_whitespace().any(|field| field == TABLE)
}

fn classify_policy_resources(rules_output: &str, table_output: &str) -> PolicyResourceState {
    let mut saw_vnt_rule = false;
    for rule in rules_output.lines() {
        let priority = rule.split_once(':').map(|(p, _)| p.trim());
        let conflicts = matches!(
            priority,
            Some(DIRECT_SRC_PRIORITY | MAIN_PRIORITY | TUNNEL_PRIORITY)
        ) || rule.split_ascii_whitespace().any(|field| field == TABLE)
            || has_transport_mark(rule);
        if !conflicts {
            continue;
        }
        if is_vnt_direct_src_rule(rule) || is_vnt_main_rule(rule) || is_vnt_tunnel_rule(rule) {
            saw_vnt_rule = true;
        } else {
            return PolicyResourceState::Conflict;
        }
    }

    let mut saw_table_entry = false;
    for line in table_output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        saw_table_entry = true;
        // An active VNT instance always has a `default ... dev <tun>` route in table 40226.
        // Only `throw` routes survive a SIGKILL/crash after the TUN interface disappears.
        // ip -N prints the Linux RTN_THROW route type as 9.
        if !matches!(trimmed.split_ascii_whitespace().next(), Some("throw" | "9")) {
            return PolicyResourceState::Conflict;
        }
    }

    if saw_vnt_rule || saw_table_entry {
        PolicyResourceState::StaleVntLeftover
    } else {
        PolicyResourceState::Clean
    }
}

fn policy_table_entries(dump: &str) -> impl Iterator<Item = &str> {
    dump.lines().filter(|line| {
        let mut fields = line.split_ascii_whitespace();
        fields.find(|field| *field == "table").is_some() && fields.next() == Some(TABLE)
    })
}

fn read_policy_table() -> io::Result<String> {
    let dump = run(&["-N", "route", "show", "table", "all"])?;
    Ok(policy_table_entries(&String::from_utf8_lossy(&dump.stdout))
        .collect::<Vec<_>>()
        .join("\n"))
}

fn inspect_policy_resources() -> io::Result<PolicyResourceState> {
    let rules = run(&["rule", "show"])?;
    let rules = String::from_utf8_lossy(&rules.stdout);
    let table = read_policy_table()?;
    Ok(classify_policy_resources(&rules, &table))
}

fn reclaim_stale_or_check_policy_resources() -> io::Result<()> {
    match inspect_policy_resources()? {
        PolicyResourceState::Clean => Ok(()),
        PolicyResourceState::StaleVntLeftover => {
            log::warn!(
                "检测到上次异常退出残留的 VNT Linux 策略路由（table {TABLE} 无活跃 default 路由），自动清理后继续安装"
            );
            let cleaned = cleanup_stale_policy_routes()?;
            log::info!("已自动清理 {cleaned} 条残留 VNT 策略路由/规则");
            match inspect_policy_resources()? {
                PolicyResourceState::Clean => Ok(()),
                _ => Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "VNT default-route rule priority, table, or transport mark is still in use after cleanup",
                )),
            }
        }
        PolicyResourceState::Conflict => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "VNT default-route rule priority, table, or transport mark is already in use",
        )),
    }
}

fn has_transport_mark(rule: &str) -> bool {
    let mut fields = rule.split_ascii_whitespace();
    let Some(mark) = fields
        .find(|field| *field == "fwmark")
        .and_then(|_| fields.next())
    else {
        return false;
    };
    let (value, mask) = mark.split_once('/').unwrap_or((mark, "0xffffffff"));
    let parse = |number: &str| {
        number
            .strip_prefix("0x")
            .map_or_else(|| number.parse(), |hex| u32::from_str_radix(hex, 16))
    };
    matches!((parse(value), parse(mask)), (Ok(value), Ok(mask)) if TRANSPORT_MARK & mask == value & mask)
}

fn command(args: &[&str]) -> io::Result<Output> {
    Command::new("ip")
        .env("LC_ALL", "C")
        .arg("-4")
        .args(args)
        .output()
}

fn run(args: &[&str]) -> io::Result<Output> {
    let output = command(args)?;
    if output.status.success() {
        return Ok(output);
    }
    Err(command_error(args, &output))
}

fn command_error(args: &[&str], output: &Output) -> io::Error {
    io::Error::other(format!(
        "ip -4 {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nat::NetInput;
    use crate::system_subnet_routes::prepare;
    use rustp2p_core::socket::bind_udp;
    use std::net::UdpSocket;

    #[test]
    fn numeric_route_dump_filters_exact_table_and_keeps_conflict_detection() {
        let unrelated = "default via 192.168.1.1 dev wan\n2 127.0.0.1 dev lo table 255\ndefault dev tun0 table 402260";
        assert_eq!(policy_table_entries(unrelated).count(), 0);

        let stale = "9 223.5.5.0/24 table 40226";
        let active = "default via 192.168.226.69 dev tun0 table 40226";
        let dump = format!("{unrelated}\n{stale}\n{active}");
        assert_eq!(
            policy_table_entries(&dump).collect::<Vec<_>>(),
            [stale, active]
        );
        assert_eq!(
            classify_policy_resources("", stale),
            PolicyResourceState::StaleVntLeftover
        );
        assert_eq!(
            classify_policy_resources("", active),
            PolicyResourceState::Conflict
        );
    }

    fn ip(args: &[&str]) -> String {
        String::from_utf8(run(args).unwrap().stdout).unwrap()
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
    fn recognizes_conflicting_mark_masks() {
        assert!(has_transport_mark(
            "100: from all fwmark 0x564e5400 lookup 200"
        ));
        assert!(has_transport_mark(
            "101: from all fwmark 0x564e0000/0xffff0000 lookup 201"
        ));
        assert!(!has_transport_mark(
            "100: from all fwmark 0x10000 lookup 200"
        ));
        assert!(!has_transport_mark("32766: from all lookup main"));
    }

    #[test]
    fn classifies_clean_stale_leftover_and_active_conflicts() {
        let clean_rules = "0:\tfrom all lookup local\n32766:\tfrom all lookup main\n";
        assert_eq!(
            classify_policy_resources(clean_rules, ""),
            PolicyResourceState::Clean
        );

        let vnt_rules = concat!(
            "0:\tfrom all lookup local\n",
            "30224:\tfrom all lookup main suppress_prefixlength 0\n",
            "30225:\tnot from all fwmark 0x564e5400 lookup 40226\n",
            "32766:\tfrom all lookup main\n",
        );
        // After SIGKILL: TUN disappeared so `default dev vnt-tun` is gone, only `throw` remains.
        let stale_table = "throw 1.1.8.0/24\nthrow 223.5.0.0/16\n";
        assert_eq!(
            classify_policy_resources(vnt_rules, stale_table),
            PolicyResourceState::StaleVntLeftover
        );
        assert_eq!(
            classify_policy_resources(vnt_rules, ""),
            PolicyResourceState::StaleVntLeftover
        );

        // Active VNT instance: `default via ... dev vnt-tun` is still present -> must conflict!
        let active_table = "default via 10.26.0.2 dev vnt-tun\nthrow 223.5.0.0/16\n";
        assert_eq!(
            classify_policy_resources(vnt_rules, active_table),
            PolicyResourceState::Conflict
        );

        // Third-party rule occupying priority 30224 -> must conflict!
        let third_party = "30224:\tfrom 192.168.1.0/24 lookup 200\n";
        assert_eq!(
            classify_policy_resources(third_party, ""),
            PolicyResourceState::Conflict
        );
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
        assert!(DefaultRoute::install(input(1).target_ip, overlay).is_err());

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
    fn builds_lan_source_and_iif_policy_rules_with_local_dns_protection() {
        let default_rules = build_desired_policy_rules(&ClientPolicySpec::default());
        assert_eq!(default_rules.len(), 1);
        assert_eq!(default_rules[0][1], TUNNEL_PRIORITY);
        assert!(default_rules[0].contains(&"40226".to_string()));

        // Blacklist + macvlan iif whitelist + local overseas DNS protection.
        let spec = ClientPolicySpec {
            lan_direct_src: vec!["192.168.60.10/32".parse().unwrap()],
            lan_proxy_src: vec![],
            lan_proxy_ifaces: vec!["vnt_lan".into()],
            local_forced_tunnel_dns: vec!["1.1.1.1/32".parse().unwrap()],
        };
        let rules = build_desired_policy_rules(&spec);
        assert_eq!(rules.len(), 3);
        assert_eq!(
            rules[0],
            vec!["priority", "30223", "from", "192.168.60.10/32", "lookup", "main"]
        );
        assert_eq!(
            rules[1],
            vec!["priority", "30225", "iif", "vnt_lan", "not", "fwmark", "0x564e5400", "lookup", "40226"]
        );
        assert_eq!(
            rules[2],
            vec!["priority", "30225", "iif", "lo", "to", "1.1.1.1/32", "not", "fwmark", "0x564e5400", "lookup", "40226"]
        );

        // Stale leftover detection should recognize 30223 + multi-30225 rules.
        let sample_rules = "\
0:\tfrom all lookup local
30223:\tfrom 192.168.60.10 lookup main
30224:\tfrom all lookup main suppress_prefixlength 0
30225:\tfrom all iif vnt_lan not fwmark 0x564e5400 lookup 40226
30225:\tfrom all to 1.1.1.1 iif lo not fwmark 0x564e5400 lookup 40226
32766:\tfrom all lookup main
";
        assert_eq!(
            classify_policy_resources(sample_rules, ""),
            PolicyResourceState::StaleVntLeftover
        );
    }
}
