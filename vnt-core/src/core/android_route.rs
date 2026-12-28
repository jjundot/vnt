use crate::context::config::{Config, LanMode, LanPolicy, VirtualIp, parse_lan_policies};
use crate::core::android_tun_dns::ANDROID_TUN_DNS_IP;
#[cfg(target_os = "android")]
use crate::dns_router::{DnsRouterMode, effective_domestic_dns};
use crate::dns_router::{RoutePolicyMode, effective_overseas_dns};
use crate::nat::{DirectRouteRule, NetInput, cidr_set};
use anyhow::ensure;
use ipnet::Ipv4Net;
use serde::Serialize;
use std::net::Ipv4Addr;

#[derive(Serialize)]
pub struct AndroidRoutePlan {
    vpn: Vec<Ipv4Net>,
    lan: Vec<Ipv4Net>,
    smart: Vec<Ipv4Net>,
    full: Vec<Ipv4Net>,
    policies: Vec<LanPolicy>,
    gateway_tags: std::collections::BTreeMap<Ipv4Addr, u8>,
    overseas_dns: Vec<Ipv4Addr>,
    dns_port: Option<u16>,
    tun_dns_ip: Option<Ipv4Addr>,
    block_ipv6: bool,
    split_dns: bool,
}

impl AndroidRoutePlan {
    fn build(
        config: &Config,
        routes: &[NetInput],
        virtual_ip: VirtualIp,
        mode: Option<RoutePolicyMode>,
        hotspot: bool,
        local: &[Ipv4Net],
        cn: &[Ipv4Net],
    ) -> anyhow::Result<Self> {
        let policies = if hotspot {
            parse_lan_policies(&config.lan_policies, Some(virtual_ip))?
        } else {
            Vec::new()
        };
        ensure!(
            policies.is_empty() || config.no_nat,
            "子网设备规则需要系统级热点接管和 no_nat"
        );
        let smart_global = mode == Some(RoutePolicyMode::Smart);
        let split_dns = smart_global || policies.iter().any(|p| p.mode == LanMode::Smart);
        let lan: Vec<_> = std::iter::once(virtual_ip.network())
            .chain(
                routes
                    .iter()
                    .filter(|r| r.net.prefix_len() > 0)
                    .map(|r| r.net),
            )
            .collect();
        let default = routes.iter().find(|r| r.net.prefix_len() == 0);
        if split_dns || mode == Some(RoutePolicyMode::Full) {
            if let Some(default) = default {
                let gateway = default.target_ip;
                ensure!(
                    virtual_ip.network().contains(&gateway)
                        && gateway != virtual_ip.ip()
                        && gateway != virtual_ip.network().network()
                        && gateway != virtual_ip.network().broadcast(),
                    "智能分流或全局模式需要有效的 0.0.0.0/0,远端 VNT 网关"
                );
            } else {
                ensure!(
                    config.auto_sync_subnet,
                    "智能分流或全局模式需要有效的 0.0.0.0/0,远端 VNT 网关"
                );
            }
        }
        let overseas_dns = effective_overseas_dns(&config.overseas_dns, &config.dns);
        let tun_dns_ip = (split_dns && !hotspot).then_some(ANDROID_TUN_DNS_IP);
        let block_ipv6 = !hotspot && mode == Some(RoutePolicyMode::Full);
        let force = lan
            .iter()
            .copied()
            .chain(overseas_dns.iter().map(|ip| Ipv4Net::new_assert(*ip, 32)))
            .chain(tun_dns_ip.map(|ip| Ipv4Net::new_assert(ip, 32)));
        let direct = cidr_set::reserved_non_routable_cidrs()
            .into_iter()
            .chain(cidr_set::private_non_routable_cidrs())
            .chain(local.iter().copied())
            .chain(config.direct_route.iter().filter_map(|r| match r {
                DirectRouteRule::Cidr(net) => Some(*net),
                DirectRouteRule::GeoIpCn => None,
            }));
        let smart = if split_dns {
            ensure!(!cn.is_empty(), "未加载 geoip:cn 数据");
            cidr_set::compute_complement_cidrs(
                direct.clone().chain(cn.iter().copied()),
                force.clone(),
            )
        } else {
            Vec::new()
        };
        let full = if mode == Some(RoutePolicyMode::Full)
            || (mode == Some(RoutePolicyMode::Smart) && !hotspot)
            || policies.iter().any(|p| p.mode == LanMode::Full)
        {
            cidr_set::compute_complement_cidrs(direct, force)
        } else {
            Vec::new()
        };
        // On non-root Android Smart mode, keep `plan.vpn` lightweight (`full`: ~20 CIDRs
        // instead of 4,000+ geoip:cn exclude prefixes) so Android `LinkProperties` never
        // overflows Binder IPC (`TransactionTooLargeException` / `DeadSystemRuntimeException`).
        // `geoip:cn` and `direct_route` traffic is bypassed in userspace inside `AndroidTunDnsBridge`.
        let vpn = match mode {
            Some(RoutePolicyMode::Smart) if !hotspot => full.clone(),
            Some(RoutePolicyMode::Smart) => smart.clone(),
            Some(RoutePolicyMode::Full) => full.clone(),
            Some(RoutePolicyMode::Direct | RoutePolicyMode::Lan) => lan.clone(),
            None => std::iter::once(virtual_ip.network())
                .chain(routes.iter().map(|r| r.net))
                .collect(),
        };
        Ok(Self {
            vpn,
            lan,
            smart,
            full,
            policies,
            gateway_tags: Default::default(),
            overseas_dns,
            dns_port: None,
            tun_dns_ip,
            block_ipv6,
            split_dns,
        })
    }
}

#[cfg(target_os = "android")]
impl super::NetworkManager {
    pub(crate) async fn android_route_plan(
        &self,
        mode: Option<RoutePolicyMode>,
        hotspot: bool,
        local: &[Ipv4Net],
        pending: Option<&crate::network_info::RuntimeChange>,
        start_dns: bool,
        kernel_nat: bool,
    ) -> anyhow::Result<AndroidRoutePlan> {
        let current = self.current_network().await?;
        let virtual_ip = pending
            .and_then(|change| change.config.ip)
            .unwrap_or(VirtualIp::new(current.ip, current.prefix_len)?);
        let config = pending.map_or(self.config.as_ref(), |change| &change.config);
        let needs_default_exit = matches!(
            mode,
            Some(RoutePolicyMode::Smart | RoutePolicyMode::Full)
        ) || (hotspot && !config.lan_policies.is_empty());
        let routes = match pending {
            Some(change) => change.routes.clone(),
            None => {
                let applied = self.app_state.subnet_route.applied_routes();
                if start_dns
                    && !applied.is_empty()
                    && (!needs_default_exit || applied.iter().any(|r| r.net.prefix_len() == 0))
                {
                    applied
                } else {
                    let current = self.current_routes();
                    if !current.is_empty() { current } else { applied }
                }
            }
        };
        let controller = &self.route_controller;
        let geoip = controller.geoip();
        if mode == Some(RoutePolicyMode::Smart) || hotspot && !config.lan_policies.is_empty() {
            geoip.initialize_builtin_if_empty();
        }
        let mut plan = AndroidRoutePlan::build(
            config,
            &routes,
            virtual_ip,
            mode,
            hotspot,
            local,
            &geoip.cidrs(),
        )?;
        if start_dns {
            geoip.update_config(
                config.geoip_url.clone(),
                config.geoip_update_interval_hours,
            );
            self.android_tun_dns
                .set_reject_external_ipv6(plan.block_ipv6);
            if hotspot && kernel_nat {
                for policy in &plan.policies {
                    if policy.mode != LanMode::Direct && let Some(gateway) = policy.gateway {
                        plan.gateway_tags.insert(gateway, self.runtime_policy.android_gateway_tag(gateway)?);
                    }
                }
            }
            if plan.split_dns {
                let dns_mode = if mode == Some(RoutePolicyMode::Smart) {
                    DnsRouterMode::SmartSplit
                } else {
                    DnsRouterMode::Direct
                };
                if hotspot {
                    self.android_tun_dns.set_dns_handler(None);
                    self.android_tun_dns.disable_direct_bypass().await;
                    plan.dns_port = Some(
                        controller
                            .start_android_dns(
                                config,
                                virtual_ip.ip(),
                                dns_mode,
                                effective_domestic_dns(&config.domestic_dns),
                                plan.overseas_dns.clone(),
                                plan.policies.clone(),
                            )
                            .await?,
                    );
                } else {
                    controller.start_android_tun_dns(
                        config,
                        virtual_ip.ip(),
                        dns_mode,
                        effective_domestic_dns(&config.domestic_dns),
                        plan.overseas_dns.clone(),
                        plan.policies.clone(),
                        self.android_tun_dns.clone(),
                    );
                    let mtu = config.mtu.unwrap_or(super::DEFAULT_MTU);
                    let direct_cidrs: Vec<Ipv4Net> = config
                        .direct_route
                        .iter()
                        .filter_map(|r| match r {
                            DirectRouteRule::Cidr(net) => Some(*net),
                            DirectRouteRule::GeoIpCn => None,
                        })
                        .collect();
                    let force_tunnel: Vec<Ipv4Net> = plan
                        .lan
                        .iter()
                        .copied()
                        .chain(plan.overseas_dns.iter().map(|ip| Ipv4Net::new_assert(*ip, 32)))
                        .chain(plan.tun_dns_ip.map(|ip| Ipv4Net::new_assert(ip, 32)))
                        .collect();
                    let bypass_rules = crate::core::android_tun_dns::DirectBypassRules::new(
                        geoip.clone(),
                        direct_cidrs,
                        force_tunnel,
                    );
                    self.android_tun_dns
                        .enable_direct_bypass(
                            &self.task_group,
                            mtu,
                            bypass_rules,
                            controller.physical_interface(),
                        )
                        .await?;
                }
            } else {
                self.android_tun_dns.set_dns_handler(None);
                self.android_tun_dns.disable_direct_bypass().await;
                controller.stop_split_dns();
            }
        }
        Ok(plan)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn routes() -> Vec<NetInput> {
        vec![
            "0.0.0.0/0,10.26.0.2".parse().unwrap(),
            "1.2.3.0/24,10.26.0.3".parse().unwrap(),
        ]
    }

    fn cn() -> Vec<Ipv4Net> {
        vec!["1.0.0.0/8".parse().unwrap(), "223.0.0.0/8".parse().unwrap()]
    }

    fn virtual_ip() -> VirtualIp {
        "10.26.0.8/24".parse().unwrap()
    }

    fn includes(routes: &[Ipv4Net], address: &str) -> bool {
        let address: Ipv4Addr = address.parse().unwrap();
        routes.iter().any(|route| route.contains(&address))
    }

    #[test]
    fn smart_keeps_overlay_explicit_subnets_and_resolvers_inside_the_tunnel() {
        let config = Config {
            overseas_dns: vec![Ipv4Addr::new(1, 1, 1, 1)],
            direct_route: vec!["9.9.9.9".parse().unwrap()],
            ..Config::default()
        };
        let plan = AndroidRoutePlan::build(
            &config,
            &routes(),
            virtual_ip(),
            Some(RoutePolicyMode::Smart),
            false,
            &["192.168.8.0/24".parse().unwrap()],
            &cn(),
        )
        .unwrap();
        assert!(plan.split_dns);
        assert_eq!(plan.tun_dns_ip, Some(ANDROID_TUN_DNS_IP));
        assert!(!plan.block_ipv6);
        // Non-root Smart keeps `plan.vpn` lightweight (equal to `full`), while `plan.smart`
        // preserves the kernel-level geoip:cn complement for hotspot policy routing.
        assert_eq!(plan.vpn, plan.full);
        for address in ["10.26.0.2", "1.2.3.2", "1.1.1.1", "8.8.8.8", "198.18.0.2"] {
            assert!(includes(&plan.vpn, address), "vpn {address}");
            assert!(includes(&plan.smart, address), "smart {address}");
        }
        let full_plan = AndroidRoutePlan::build(
            &config,
            &routes(),
            virtual_ip(),
            Some(RoutePolicyMode::Full),
            false,
            &["192.168.8.0/24".parse().unwrap()],
            &cn(),
        )
        .unwrap();
        assert!(!full_plan.split_dns);
        assert_eq!(full_plan.tun_dns_ip, None);
        assert!(full_plan.block_ipv6);
        for address in [
            "223.5.5.5",
            "1.8.0.1",
            "192.168.8.1",
            "192.168.31.128",
            "192.168.1.62",
            "10.99.0.1",
            "172.16.5.5",
            "100.64.1.1",
            "9.9.9.9",
        ] {
            assert!(!includes(&plan.smart, address), "smart {address}");
        }
        for address in ["192.168.8.1", "192.168.31.128", "10.99.0.1", "172.16.5.5", "100.64.1.1", "9.9.9.9"] {
            assert!(!includes(&plan.vpn, address), "vpn {address}");
            assert!(!includes(&full_plan.vpn, address), "full {address}");
        }
        assert!(includes(&full_plan.vpn, "10.26.0.2"));
    }

    #[test]
    fn hotspot_policies_use_core_prefix_order_and_preserve_source_contract() {
        let config = Config {
            no_nat: true,
            lan_policies: vec![
                "192.168.43.0/24 smart 10.26.0.2".into(),
                "192.168.43.10-192.168.43.11 full 10.26.0.3".into(),
            ],
            ..Config::default()
        };
        let plan = AndroidRoutePlan::build(
            &config,
            &routes(),
            virtual_ip(),
            Some(RoutePolicyMode::Direct),
            true,
            &[],
            &cn(),
        )
        .unwrap();
        assert_eq!(plan.policies[0].src.to_string(), "192.168.43.10/31");
        assert_eq!(plan.policies[0].mode, LanMode::Full);
        assert!(plan.split_dns);
        assert!(!includes(&plan.vpn, "8.8.8.8"));
        assert!(includes(&plan.full, "223.5.5.5"));
        assert!(!includes(&plan.smart, "223.5.5.5"));
        assert!(
            AndroidRoutePlan::build(
                &Config {
                    no_nat: false,
                    ..config
                },
                &routes(),
                virtual_ip(),
                Some(RoutePolicyMode::Direct),
                true,
                &[],
                &cn(),
            )
            .is_err()
        );
    }

    #[test]
    fn smart_rejects_missing_or_self_referential_default_exit() {
        for routes in [vec![], vec!["0.0.0.0/0,10.26.0.8".parse().unwrap()]] {
            assert!(
                AndroidRoutePlan::build(
                    &Config::default(),
                    &routes,
                    virtual_ip(),
                    Some(RoutePolicyMode::Smart),
                    false,
                    &[],
                    &cn(),
                )
                .is_err()
            );
        }
        // When auto_sync_subnet is enabled, startup must succeed before the server delivers
        // the synced 0.0.0.0/0 exit route; self-referential 0.0.0.0/0 is still rejected.
        let auto_sync_cfg = Config {
            auto_sync_subnet: true,
            ..Config::default()
        };
        assert!(
            AndroidRoutePlan::build(
                &auto_sync_cfg,
                &[],
                virtual_ip(),
                Some(RoutePolicyMode::Smart),
                false,
                &[],
                &cn(),
            )
            .is_ok()
        );
        assert!(
            AndroidRoutePlan::build(
                &auto_sync_cfg,
                &["0.0.0.0/0,10.26.0.8".parse().unwrap()],
                virtual_ip(),
                Some(RoutePolicyMode::Smart),
                false,
                &[],
                &cn(),
            )
            .is_err()
        );
    }
}
