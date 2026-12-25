use arc_swap::ArcSwap;
use ipnet::Ipv4Net;
use parking_lot::Mutex;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;
use std::sync::Arc;

pub mod cidr_set;
pub(crate) mod internal_nat;
pub(crate) mod subnet_mapping;
pub(crate) mod subnet_packet;

pub use cidr_set::DirectRouteRule;
pub use subnet_mapping::{SubnetMapping, SubnetMappingTable, advertised_subnets};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct NetInput {
    pub net: Ipv4Net,
    pub target_ip: Ipv4Addr,
}
impl FromStr for NetInput {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let parts: Vec<&str> = s.split(',').map(|x| x.trim()).collect();
        if parts.len() != 2 {
            return Err("格式错误，应为 net,target_ip  例如: 192.168.0.0/24,10.26.0.2".into());
        }

        let net = Ipv4Net::from_str(parts[0]).map_err(|e| format!("网络段格式错误: {}", e))?;

        let target_ip =
            Ipv4Addr::from_str(parts[1]).map_err(|e| format!("目标 IP 格式错误: {}", e))?;

        Ok(NetInput { net, target_ip })
    }
}
impl fmt::Display for NetInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{},{}", self.net, self.target_ip)
    }
}
impl Serialize for NetInput {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for NetInput {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[derive(Clone)]
pub struct SubnetExternalRoute {
    route_table: Arc<Mutex<SubnetRouteTables>>,
    applied_routes: Arc<ArcSwap<Vec<NetInput>>>,
    fast_lookup: Arc<ArcSwap<cidr_set::FastIpv4RouteTable>>,
    specific_fast_lookup: Arc<ArcSwap<cidr_set::FastIpv4RouteTable>>,
    changes: tokio::sync::watch::Sender<Vec<NetInput>>,
}

#[derive(Default)]
struct SubnetRouteTables {
    static_routes: Vec<NetInput>,
    automatic_routes: Vec<NetInput>,
    gossip_routes: Vec<NetInput>,
    effective_routes: Vec<NetInput>,
}

impl Default for SubnetExternalRoute {
    fn default() -> Self {
        let (changes, _) = tokio::sync::watch::channel(Vec::new());
        Self {
            route_table: Arc::new(Mutex::new(SubnetRouteTables::default())),
            applied_routes: Arc::new(ArcSwap::from_pointee(Vec::new())),
            fast_lookup: Arc::new(ArcSwap::from_pointee(
                cidr_set::FastIpv4RouteTable::default(),
            )),
            specific_fast_lookup: Arc::new(ArcSwap::from_pointee(
                cidr_set::FastIpv4RouteTable::default(),
            )),
            changes,
        }
    }
}
impl SubnetExternalRoute {
    pub fn new(route_table: Vec<NetInput>) -> Self {
        let route = Self::default();
        route.set_route_table(route_table);
        route
    }
    pub fn set_route_table(&self, route_table: Vec<NetInput>) {
        let routes = {
            let mut tables = self.route_table.lock();
            tables.static_routes = route_table;
            rebuild_routes(&mut tables);
            tables.effective_routes.clone()
        };
        self.publish(routes);
    }
    pub fn set_automatic_routes(&self, route_table: Vec<NetInput>) {
        let routes = {
            let mut tables = self.route_table.lock();
            tables.automatic_routes = route_table;
            rebuild_routes(&mut tables);
            tables.effective_routes.clone()
        };
        self.publish(routes);
    }
    pub fn route(&self, ip: &Ipv4Addr) -> Option<Ipv4Addr> {
        self.fast_lookup.load().lookup(ip)
    }
    /// Looks up explicit non-default (`prefix_len > 0`) subnet routes only,
    /// excluding `0.0.0.0/0`.
    pub fn specific_route(&self, ip: &Ipv4Addr) -> Option<Ipv4Addr> {
        self.specific_fast_lookup.load().lookup(ip)
    }
    pub fn all_route(&self) -> Vec<NetInput> {
        self.route_table.lock().effective_routes.clone()
    }
    /// 纯读预演：计算替换为新 `static_routes` 且按 `auto_sync_subnet` 保留或清空
    /// 自动学习路由后的完整有效路由表，不修改当前运行态。
    pub fn preview_routes(
        &self,
        static_routes: &[NetInput],
        auto_sync_subnet: bool,
    ) -> Vec<NetInput> {
        let tables = self.route_table.lock();
        let mut temp = SubnetRouteTables {
            static_routes: static_routes.to_vec(),
            automatic_routes: if auto_sync_subnet {
                tables.automatic_routes.clone()
            } else {
                Vec::new()
            },
            gossip_routes: if auto_sync_subnet {
                tables.gossip_routes.clone()
            } else {
                Vec::new()
            },
            effective_routes: Vec::new(),
        };
        rebuild_routes(&mut temp);
        temp.effective_routes
    }
    /// 当前已应用到转发面的完整路由快照（`apply_routes` 提交的值）。
    pub fn applied_routes(&self) -> Vec<NetInput> {
        self.applied_routes.load_full().as_ref().clone()
    }
    pub fn static_routes(&self) -> Vec<NetInput> {
        self.route_table.lock().static_routes.clone()
    }
    pub fn set_gossip_routes(&self, route_table: Vec<NetInput>) {
        let routes = {
            let mut tables = self.route_table.lock();
            tables.gossip_routes = route_table;
            rebuild_routes(&mut tables);
            tables.effective_routes.clone()
        };
        self.publish(routes);
    }
    pub fn automatic_routes(&self) -> Vec<NetInput> {
        let tables = self.route_table.lock();
        let mut routes = tables.automatic_routes.clone();
        routes.extend(tables.gossip_routes.clone());
        routes
    }
    pub fn reset_route(&self, route_table: Vec<NetInput>) {
        self.set_route_table(route_table);
    }
    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<Vec<NetInput>> {
        self.changes.subscribe()
    }

    /// Commits the exact route snapshot selected by the network-information
    /// state machine. Source updates never change packet forwarding directly.
    pub(crate) fn apply_routes(&self, mut routes: Vec<NetInput>) {
        routes.sort_by_key(|route| {
            (
                std::cmp::Reverse(route.net.prefix_len()),
                route.net,
                route.target_ip,
            )
        });
        routes.dedup();
        let pairs: Vec<(Ipv4Net, Ipv4Addr)> = routes
            .iter()
            .map(|route| (route.net, route.target_ip))
            .collect();
        let specific_pairs: Vec<(Ipv4Net, Ipv4Addr)> = pairs
            .iter()
            .copied()
            .filter(|(net, _)| net.prefix_len() > 0)
            .collect();
        self.fast_lookup
            .store(Arc::new(cidr_set::FastIpv4RouteTable::build(&pairs)));
        self.specific_fast_lookup
            .store(Arc::new(cidr_set::FastIpv4RouteTable::build(&specific_pairs)));
        self.applied_routes.store(Arc::new(routes));
    }

    fn publish(&self, routes: Vec<NetInput>) {
        self.changes.send_if_modified(|current| {
            if *current == routes {
                false
            } else {
                *current = routes;
                true
            }
        });
    }
}

fn rebuild_routes(tables: &mut SubnetRouteTables) {
    let mut routes = tables.static_routes.clone();
    let mut learned = tables.automatic_routes.clone();
    learned.extend(tables.gossip_routes.clone());
    // Locally configured routes are authoritative. A learned route which
    // overlaps one of them must not win merely because it has a longer prefix.
    learned.retain(|learned| {
        !tables
            .static_routes
            .iter()
            .any(|static_route| ipv4_nets_overlap(static_route.net, learned.net))
    });
    learned.sort_by_key(|route| (route.net, route.target_ip));
    learned.dedup_by_key(|route| route.net);
    routes.extend(learned);
    routes.sort_by_key(|route| std::cmp::Reverse(route.net.prefix_len()));
    tables.effective_routes = routes;
}

fn ipv4_nets_overlap(left: Ipv4Net, right: Ipv4Net) -> bool {
    left.contains(&right.network()) || right.contains(&left.network())
}

#[derive(Clone)]
pub struct AllowSubnetExternalRoute {
    route_table: Arc<ArcSwap<Vec<Ipv4Net>>>,
}
impl AllowSubnetExternalRoute {
    pub fn new(mut route_table: Vec<Ipv4Net>) -> Self {
        route_table.sort_by_key(|r| r.prefix_len());
        Self {
            route_table: Arc::new(ArcSwap::from_pointee(route_table)),
        }
    }
    pub fn allow(&self, ip: &Ipv4Addr) -> bool {
        let route_table = self.route_table.load();
        if route_table.is_empty() {
            return false;
        }
        for net in route_table.iter() {
            if net.contains(ip) {
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::{NetInput, SubnetExternalRoute};

    #[test]
    fn static_and_automatic_routes_are_replaced_independently() {
        let static_route = "192.168.0.0/24,10.26.0.2".parse::<NetInput>().unwrap();
        let automatic_route = "172.16.0.0/16,10.26.0.3".parse::<NetInput>().unwrap();
        let routes = SubnetExternalRoute::new(vec![static_route.clone()]);
        routes.set_automatic_routes(vec![automatic_route.clone()]);
        assert_eq!(routes.static_routes(), vec![static_route.clone()]);
        assert_eq!(routes.automatic_routes(), vec![automatic_route.clone()]);
        assert!(routes.all_route().contains(&automatic_route));

        routes.set_automatic_routes(Vec::new());
        assert!(routes.automatic_routes().is_empty());
        assert_eq!(routes.all_route(), vec![static_route]);
    }

    #[test]
    fn overlapping_routes_use_longest_prefix() {
        let routes = SubnetExternalRoute::new(Vec::new());
        routes.set_automatic_routes(vec![
            "192.168.0.0/24,10.26.0.2".parse::<NetInput>().unwrap(),
            "192.168.0.0/25,10.26.0.4".parse::<NetInput>().unwrap(),
        ]);
        routes.apply_routes(routes.all_route());

        assert_eq!(
            routes.route(&"192.168.0.20".parse().unwrap()),
            Some("10.26.0.4".parse().unwrap())
        );
        assert_eq!(
            routes.route(&"192.168.0.200".parse().unwrap()),
            Some("10.26.0.2".parse().unwrap())
        );
    }

    #[test]
    fn static_routes_override_overlapping_gossip_routes() {
        let static_route = "192.168.0.0/24,10.26.0.9".parse::<NetInput>().unwrap();
        let gossip_route = "192.168.0.0/25,10.26.0.2".parse::<NetInput>().unwrap();
        let routes = SubnetExternalRoute::new(vec![static_route.clone()]);

        routes.set_gossip_routes(vec![gossip_route]);
        routes.apply_routes(routes.all_route());

        assert_eq!(
            routes.route(&"192.168.0.20".parse().unwrap()),
            Some(static_route.target_ip)
        );
        assert_eq!(routes.all_route(), vec![static_route]);
    }

    #[test]
    fn desired_route_changes_do_not_change_forwarding_until_apply() {
        let routes = SubnetExternalRoute::new(Vec::new());
        let input = "192.168.50.0/24,10.26.0.7".parse::<NetInput>().unwrap();
        routes.set_automatic_routes(vec![input]);
        let destination = "192.168.50.10".parse().unwrap();
        assert_eq!(routes.route(&destination), None);

        routes.apply_routes(routes.all_route());
        assert_eq!(
            routes.route(&destination),
            Some("10.26.0.7".parse().unwrap())
        );
    }
}
