use std::io;
use std::net::Ipv4Addr;
use std::process::{Command, Output};

pub(crate) const TRANSPORT_MARK: u32 = 0x564e5400;
const TABLE: &str = "40226";
const MAIN_PRIORITY: &str = "30224";
const TUNNEL_PRIORITY: &str = "30225";

/// Owns only entries successfully added by this instance. Rules are removed
/// before the table is released so a subsequent instance can claim it safely.
pub(super) struct DefaultRoute {
    gateway: Ipv4Addr,
    if_index: u32,
    installed: Vec<Entry>,
}

#[derive(Clone, Copy)]
enum Entry {
    Route,
    MainRule,
    TunnelRule,
}

impl DefaultRoute {
    pub(super) fn install(gateway: Ipv4Addr, if_index: u32) -> io::Result<Self> {
        check_policy_resources()?;
        let mut route = Self {
            gateway,
            if_index,
            installed: Vec::with_capacity(3),
        };
        for entry in [Entry::Route, Entry::MainRule, Entry::TunnelRule] {
            route.apply(entry, "add")?;
            route.installed.push(entry);
        }
        Ok(route)
    }

    pub(super) fn gateway(&self) -> Ipv4Addr {
        self.gateway
    }

    pub(super) fn replace_gateway(&mut self, gateway: Ipv4Addr) -> io::Result<()> {
        self.apply_route("replace", gateway)?;
        self.gateway = gateway;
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
            Entry::TunnelRule => {
                let mark = format!("{TRANSPORT_MARK:#x}");
                run(&[
                    "rule",
                    operation,
                    "priority",
                    TUNNEL_PRIORITY,
                    "not",
                    "fwmark",
                    &mark,
                    "lookup",
                    TABLE,
                ])?;
            }
        }
        Ok(())
    }
}

impl Drop for DefaultRoute {
    fn drop(&mut self) {
        while let Some(entry) = self.installed.pop() {
            if let Err(error) = self.apply(entry, "del") {
                log::warn!("cannot remove VNT default route or rule: {error}");
            }
        }
    }
}

fn check_policy_resources() -> io::Result<()> {
    let rules = run(&["rule", "show"])?;
    let rules = String::from_utf8_lossy(&rules.stdout);
    if rules.lines().any(|rule| {
        let priority = rule.split_once(':').map(|(priority, _)| priority);
        matches!(priority, Some(MAIN_PRIORITY | TUNNEL_PRIORITY))
            || rule.split_ascii_whitespace().any(|field| field == TABLE)
            || has_transport_mark(rule)
    }) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "VNT default-route rule priority, table, or transport mark is already in use",
        ));
    }
    let table = command(&["route", "show", "table", TABLE])?;
    if table.status.success() && !table.stdout.iter().all(u8::is_ascii_whitespace) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "VNT default-route table is already in use",
        ));
    }
    if !table.status.success()
        && !String::from_utf8_lossy(&table.stderr).contains("FIB table does not exist")
    {
        return Err(command_error(&["route", "show", "table", TABLE], &table));
    }
    Ok(())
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
}
