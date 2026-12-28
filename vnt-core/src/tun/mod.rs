#[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
pub(crate) mod dns;
#[cfg(any(target_os = "android", test))]
mod android_tcp_nat;
mod general;
mod mss;
pub use general::*;
mod sender;
pub use sender::*;

pub mod enhanced_tun;
