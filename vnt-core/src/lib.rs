pub(crate) mod compression;
pub mod context;
pub mod core;
pub mod crypto;
pub mod dns_router;
pub(crate) mod ethernet;
pub(crate) mod event_script;
#[cfg(feature = "fec")]
pub(crate) mod fec;
pub mod geoip;
pub mod log_manager;
pub mod managed_config;
pub mod nat;
pub mod network_info;
pub mod protocol;
#[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
pub mod system_subnet_routes;
#[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
pub use system_subnet_routes::{CleanupReport, SystemRouteSummary, cleanup_stale_system_routes};
pub mod tls;
pub(crate) mod tun;
pub mod tunnel_core;
pub mod utils;
pub mod virtual_ipv6;

pub mod api;
pub(crate) mod enhanced_tunnel;
pub mod port_mapping;
pub(crate) mod runtime_config;

#[cfg(feature = "internal-bench")]
#[doc(hidden)]
pub mod internal_bench {
    pub use crate::tunnel_core::p2p::route_table::{Route, RouteTable};
}

#[cfg(feature = "updater")]
pub mod updater;
