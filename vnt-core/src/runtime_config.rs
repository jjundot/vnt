use crate::compression::PacketCompression;
use crate::context::config::{
    ClientRelayAllowRule, Config, P2pConnectionMode, P2pTransport, PeerAddress, PunchRule,
    TurnRule, allows_client_relay_pair,
};
#[cfg(feature = "fec")]
use crate::fec::FecEncoder;
use crate::nat::{AllowSubnetExternalRoute, SubnetMappingTable};
use arc_swap::ArcSwap;
use std::sync::Arc;

/// Immutable packet-processing policy. Each packet handler loads this once so
/// one packet cannot observe fields from two configuration revisions.
#[derive(Clone)]
pub(crate) struct RuntimePolicy {
    pub lan_policies: crate::context::lan_trie::LanTrie,
    pub turn: Arc<Vec<TurnRule>>,
    pub punch_model: Arc<Vec<PunchRule>>,
    pub p2p_transports: Option<Vec<P2pTransport>>,
    pub p2p_connection_modes: Option<Vec<P2pConnectionMode>>,
    pub peer_address: Arc<Vec<PeerAddress>>,
    pub packet_compression: PacketCompression,
    pub subnet_mapping: SubnetMappingTable,
    pub relay_subnets: AllowSubnetExternalRoute,
    #[cfg(feature = "fec")]
    pub fec_encoder: Option<FecEncoder>,
    pub auto_sync_subnet: bool,
    pub no_broadcast: bool,
    pub allow_ikev2: bool,
    pub allow_wireguard: bool,
    #[cfg(feature = "quic")]
    pub allow_mapping: bool,
    pub allow_reverse_proxy: bool,
    pub no_punch: bool,
    pub allow_client_relay: bool,
    pub client_relay_allow: Arc<Vec<ClientRelayAllowRule>>,
    pub no_nat: bool,
    #[cfg(feature = "quic")]
    pub rtx: bool,
    pub udp_stun: Arc<Vec<String>>,
    pub tcp_stun: Arc<Vec<String>>,
}

impl RuntimePolicy {
    pub fn allows_route(&self, route: &crate::tunnel_core::p2p::route_table::Route) -> bool {
        let mode = if route.is_direct() {
            P2pConnectionMode::Direct
        } else {
            P2pConnectionMode::ClientRelay
        };
        self.allows_mode(mode) && self.allows_hop(route.route_key())
    }

    pub fn allows_hop(&self, key: rustp2p_core::route_table::RouteKey) -> bool {
        self.allows_transport(P2pTransport::from_endpoint(key.protocol().is_tcp(), key.peer_addr()))
    }

    pub fn allows_transport(&self, transport: P2pTransport) -> bool {
        self.p2p_transports
            .as_ref()
            .is_none_or(|list| list.contains(&transport))
    }

    pub fn allows_server_relay(&self, transport: Option<P2pTransport>) -> bool {
        self.allows_mode(P2pConnectionMode::ServerRelay)
            && (self.p2p_transports.is_none()
                || transport.is_some_and(|value| self.allows_transport(value)))
    }

    pub fn allows_mode(&self, mode: P2pConnectionMode) -> bool {
        self.p2p_connection_modes
            .as_ref()
            .is_none_or(|list| list.contains(&mode))
    }

    pub fn allows_client_relay_packet(&self, src: std::net::Ipv4Addr, dest: std::net::Ipv4Addr) -> bool {
        self.allow_client_relay && allows_client_relay_pair(&self.client_relay_allow, &src, &dest)
    }

    pub fn punch_disabled_globally(&self) -> bool {
        self.no_punch
            || (!self.allows_mode(P2pConnectionMode::Direct)
                && !self.allows_mode(P2pConnectionMode::ClientRelay))
            || self.p2p_transports.as_ref().is_some_and(Vec::is_empty)
    }

    pub fn allows_punch_with(&self, peer: std::net::Ipv4Addr) -> bool {
        !self.punch_disabled_globally()
            && crate::context::config::allow_punch(&self.turn, &peer)
    }

    pub fn from_config_with_handles(
        config: &Config,
        #[cfg(feature = "fec")] fec_encoder: Option<FecEncoder>,
        subnet_mapping: SubnetMappingTable,
        _allow_subnet: AllowSubnetExternalRoute,
        relay_subnets: AllowSubnetExternalRoute,
    ) -> Self {
        Self {
            lan_policies: crate::context::config::parse_lan_policies(
                &config.lan_policies,
                config.ip,
            )
            .unwrap_or_default()
            .into(),
            turn: Arc::new(config.turn.clone()),
            punch_model: Arc::new(config.punch_model.clone()),
            p2p_transports: config.p2p_transports.clone(),
            p2p_connection_modes: config.p2p_connection_modes.clone(),
            peer_address: Arc::new(config.peer_address.clone()),
            packet_compression: PacketCompression::new(config.compress),
            subnet_mapping,
            relay_subnets,
            #[cfg(feature = "fec")]
            fec_encoder,
            auto_sync_subnet: config.auto_sync_subnet,
            no_broadcast: config.no_broadcast,
            allow_ikev2: config.allow_ikev2,
            allow_wireguard: config.allow_wireguard,
            #[cfg(feature = "quic")]
            allow_mapping: config.allow_port_mapping,
            allow_reverse_proxy: config.allow_reverse_proxy,
            no_punch: config.no_punch,
            allow_client_relay: config
                .allow_client_relay
                .unwrap_or(!cfg!(target_os = "android")),
            client_relay_allow: Arc::new(config.client_relay_allow.clone()),
            no_nat: config.no_nat,
            #[cfg(feature = "quic")]
            rtx: config.rtx,
            udp_stun: Arc::new(config.udp_stun.clone()),
            tcp_stun: Arc::new(config.tcp_stun.clone()),
        }
    }
}

#[derive(Clone)]
pub(crate) struct RuntimePolicyStore {
    policy: Arc<ArcSwap<RuntimePolicy>>,
    #[cfg(target_os = "android")]
    android_gateways: Arc<parking_lot::RwLock<Vec<std::net::Ipv4Addr>>>,
    peer_revision: Arc<tokio::sync::watch::Sender<u64>>,
    stun_revision: Arc<tokio::sync::watch::Sender<u64>>,
    punch_revision: Arc<tokio::sync::watch::Sender<u64>>,
    relay_revision: Arc<tokio::sync::watch::Sender<u64>>,
    reverse_proxy: Arc<tokio::sync::watch::Sender<bool>>,
}

impl RuntimePolicyStore {
    pub fn new(policy: RuntimePolicy) -> Self {
        let (peer_revision, _) = tokio::sync::watch::channel(0);
        let (stun_revision, _) = tokio::sync::watch::channel(0);
        let (punch_revision, _) = tokio::sync::watch::channel(0);
        let (relay_revision, _) = tokio::sync::watch::channel(0);
        let (reverse_proxy, _) = tokio::sync::watch::channel(policy.allow_reverse_proxy);
        Self {
            policy: Arc::new(ArcSwap::from_pointee(policy)),
            #[cfg(target_os = "android")]
            android_gateways: Default::default(),
            peer_revision: Arc::new(peer_revision),
            stun_revision: Arc::new(stun_revision),
            punch_revision: Arc::new(punch_revision),
            relay_revision: Arc::new(relay_revision),
            reverse_proxy: Arc::new(reverse_proxy),
        }
    }

    #[cfg(target_os = "android")]
    pub(crate) fn android_gateway_tag(&self, gateway: std::net::Ipv4Addr) -> anyhow::Result<u8> {
        let mut gateways = self.android_gateways.write();
        if let Some(index) = gateways.iter().position(|ip| *ip == gateway) {
            return Ok(index as u8 + 1);
        }
        anyhow::ensure!(gateways.len() < 63, "Android NAT 会话最多支持 63 个出口网关");
        gateways.push(gateway);
        Ok(gateways.len() as u8)
    }

    #[cfg(target_os = "android")]
    pub(crate) fn android_gateway(&self, tag: u8) -> Option<std::net::Ipv4Addr> {
        let index = tag.checked_sub(1)? as usize;
        self.android_gateways.read().get(index).copied()
    }

    #[inline]
    pub fn load(&self) -> arc_swap::Guard<Arc<RuntimePolicy>> {
        self.policy.load()
    }

    pub fn store(&self, policy: RuntimePolicy) {
        let current = self.policy.load();
        let peer_changed = current.peer_address != policy.peer_address;
        let stun_changed =
            current.udp_stun != policy.udp_stun || current.tcp_stun != policy.tcp_stun;
        let paths_changed = current.p2p_transports != policy.p2p_transports
            || current.p2p_connection_modes != policy.p2p_connection_modes;
        let peer_changed = peer_changed || paths_changed;
        let punch_changed = current.no_punch != policy.no_punch || paths_changed;
        let relay_changed = current.allow_client_relay != policy.allow_client_relay
            || current.client_relay_allow != policy.client_relay_allow;
        drop(current);
        let allow_reverse_proxy = policy.allow_reverse_proxy;
        self.policy.store(Arc::new(policy));
        self.reverse_proxy.send_if_modified(|previous| {
            let changed = *previous != allow_reverse_proxy;
            *previous = allow_reverse_proxy;
            changed
        });
        if peer_changed {
            self.peer_revision
                .send_modify(|revision| *revision = revision.wrapping_add(1));
        }
        if stun_changed {
            self.stun_revision
                .send_modify(|revision| *revision = revision.wrapping_add(1));
        }
        if punch_changed {
            self.punch_revision
                .send_modify(|revision| *revision = revision.wrapping_add(1));
        }
        if relay_changed {
            self.relay_revision
                .send_modify(|revision| *revision = revision.wrapping_add(1));
        }
    }

    pub fn subscribe_reverse_proxy(&self) -> tokio::sync::watch::Receiver<bool> {
        self.reverse_proxy.subscribe()
    }

    pub fn subscribe_peer(&self) -> tokio::sync::watch::Receiver<u64> {
        self.peer_revision.subscribe()
    }

    pub fn subscribe_stun(&self) -> tokio::sync::watch::Receiver<u64> {
        self.stun_revision.subscribe()
    }

    pub fn subscribe_punch(&self) -> tokio::sync::watch::Receiver<u64> {
        self.punch_revision.subscribe()
    }

    pub fn subscribe_relay(&self) -> tokio::sync::watch::Receiver<u64> {
        self.relay_revision.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn policy_from(config: &Config) -> RuntimePolicy {
        RuntimePolicy::from_config_with_handles(
            config,
            #[cfg(feature = "fec")]
            None,
            SubnetMappingTable::default(),
            AllowSubnetExternalRoute::new(Vec::new()),
            AllowSubnetExternalRoute::new(Vec::new()),
        )
    }

    #[test]
    fn server_relay_only_and_no_punch_disable_punching_globally() {
        let peer = Ipv4Addr::new(10, 26, 0, 9);
        assert!(policy_from(&Config::default()).allows_punch_with(peer));

        let no_punch = Config {
            no_punch: true,
            ..Config::default()
        };
        assert!(no_punch.is_punch_disabled_globally());
        assert!(policy_from(&no_punch).punch_disabled_globally());
        assert!(!policy_from(&no_punch).allows_punch_with(peer));

        let server_only = Config {
            p2p_connection_modes: Some(vec![P2pConnectionMode::ServerRelay]),
            ..Config::default()
        };
        assert!(server_only.is_punch_disabled_globally());
        assert!(policy_from(&server_only).punch_disabled_globally());
        assert!(!policy_from(&server_only).allows_punch_with(peer));

        let turn_gateway = Config {
            turn: vec!["10.26.0.0/24,10.26.0.1".parse().unwrap()],
            ..Config::default()
        };
        assert!(!policy_from(&turn_gateway).punch_disabled_globally());
        assert!(!policy_from(&turn_gateway).allows_punch_with(peer));
        assert!(policy_from(&turn_gateway).allows_punch_with(Ipv4Addr::new(10, 26, 0, 1)));
    }
}
