//! Low-level socket creation and management.
//!
//! This module provides functions for creating and configuring UDP and TCP sockets
//! with support for interface binding, port reuse, and other socket options.
//!
//! # Examples
//!
//! ```rust,no_run
//! use rustp2p_core::socket::{bind_udp, LocalInterface};
//! use std::net::SocketAddr;
//!
//! # fn main() -> std::io::Result<()> {
//! let addr: SocketAddr = "0.0.0.0:0".parse().unwrap();
//! let socket = bind_udp(addr, None)?;
//! # Ok(())
//! # }
//! ```

#[cfg(windows)]
use crate::socket::windows::ignore_conn_reset;
use socket2::Protocol;
use std::io;
use std::net::SocketAddr;

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;
pub(crate) trait SocketTrait {
    fn set_ip_unicast_if(&self, _interface: &LocalInterface, _is_ipv6: bool) -> io::Result<()> {
        Ok(())
    }
}

/// Network interface identifier for binding sockets.
///
/// On Linux/Android, this uses the interface name (e.g., "eth0").
/// On Windows, macOS, and iOS, this uses the interface index. Platforms
/// without a supported socket option return [`io::ErrorKind::Unsupported`]
/// when the interface is applied.
///
/// # Examples
///
/// ```rust
/// use rustp2p_core::socket::LocalInterface;
///
/// // On Linux/Android
/// #[cfg(any(target_os = "linux", target_os = "android"))]
/// let iface = LocalInterface::new("eth0".to_string());
///
/// // On Windows, macOS, and iOS
/// #[cfg(any(windows, target_os = "macos", target_os = "ios"))]
/// let iface = LocalInterface::new(2); // interface index
/// ```
#[derive(Clone, Debug)]
pub struct LocalInterface {
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    pub index: u32,
    #[cfg(windows)]
    pub tunnel_index: Option<std::sync::Arc<std::sync::atomic::AtomicU32>>,
    #[cfg(windows)]
    pub preferred_index: Option<std::sync::Arc<std::sync::atomic::AtomicU32>>,
    #[cfg(windows)]
    pub preferred_ipv6_index: Option<std::sync::Arc<std::sync::atomic::AtomicU32>>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub name: String,
    #[cfg(target_os = "linux")]
    pub mark: Option<u32>,
    #[cfg(any(target_os = "linux", windows))]
    pub default_route_active: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}

impl LocalInterface {
    #[cfg(windows)]
    pub fn interface_index(&self) -> u32 {
        self.preferred_index.as_ref().map_or(self.index, |index| {
            index.load(std::sync::atomic::Ordering::Acquire)
        })
    }

    #[cfg(windows)]
    pub fn interface_index_for(&self, is_ipv6: bool) -> u32 {
        if is_ipv6 {
            self.preferred_ipv6_index
                .as_ref()
                .map_or(self.index, |index| {
                    index.load(std::sync::atomic::Ordering::Acquire)
                })
        } else {
            self.interface_index()
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    pub fn new(index: u32) -> Self {
        Self {
            index,
            #[cfg(windows)]
            tunnel_index: None,
            #[cfg(windows)]
            preferred_index: None,
            #[cfg(windows)]
            preferred_ipv6_index: None,
            #[cfg(windows)]
            default_route_active: None,
        }
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn new(name: String) -> Self {
        Self {
            name,
            #[cfg(target_os = "linux")]
            mark: None,
            #[cfg(target_os = "linux")]
            default_route_active: None,
        }
    }
}

pub(crate) fn bind_udp_ops(
    addr: SocketAddr,
    only_v6: bool,
    default_interface: Option<&LocalInterface>,
) -> io::Result<socket2::Socket> {
    let socket = if addr.is_ipv4() {
        let socket = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(Protocol::UDP),
        )?;
        if let Some(default_interface) = default_interface {
            socket.set_ip_unicast_if(default_interface, false)?;
        }
        socket
    } else {
        let socket = socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::DGRAM,
            Some(Protocol::UDP),
        )?;
        socket.set_only_v6(only_v6)?;
        if let Some(default_interface) = default_interface {
            socket.set_ip_unicast_if(default_interface, true)?;
        }
        socket
    };
    #[cfg(windows)]
    if let Err(e) = ignore_conn_reset(&socket) {
        log::warn!("ignore_conn_reset {e:?}")
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    Ok(socket)
}

pub fn bind_udp(
    addr: SocketAddr,
    default_interface: Option<&LocalInterface>,
) -> io::Result<socket2::Socket> {
    bind_udp_ops(addr, true, default_interface)
}

/// Binds a non-blocking TCP listener, applying the configured interface before
/// the socket is bound. IPv6 addresses are bound dual-stack (`IPV6_V6ONLY`
/// off), so a `[::]` listener serves both families.
pub(crate) fn bind_tcp_listener(
    addr: SocketAddr,
    only_v6: bool,
    default_interface: Option<&LocalInterface>,
) -> io::Result<tokio::net::TcpListener> {
    let is_ipv6 = addr.is_ipv6();
    let domain = if is_ipv6 {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(Protocol::TCP))?;
    if is_ipv6 {
        // Explicit dual-stack: the platform default differs (Windows binds
        // v6-only unless asked otherwise).
        socket.set_only_v6(only_v6)?;
    }
    if let Some(default_interface) = default_interface {
        socket.set_ip_unicast_if(default_interface, is_ipv6)?;
    }
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    let _ = socket.set_reuse_port(true);
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    tokio::net::TcpListener::from_std(socket.into())
}

/// Configures an accepted TCP stream. Listener socket option inheritance
/// varies by platform, so stream options are applied explicitly.
pub(crate) fn configure_accepted_tcp_stream(
    stream: &tokio::net::TcpStream,
    interface: Option<&LocalInterface>,
) -> io::Result<()> {
    stream.set_nodelay(true)?;
    if let Some(interface) = interface {
        let socket = socket2::SockRef::from(stream);
        socket.set_ip_unicast_if(interface, stream.peer_addr()?.is_ipv6())?;
    }
    Ok(())
}

/// Upper bound for a single non-blocking TCP connect attempt. Without this,
/// a peer that silently drops SYNs would leave the connect pending until the
/// OS-level TCP timeout (minutes), blocking callers for that whole time.
const TCP_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

pub(crate) async fn connect_tcp(
    addr: SocketAddr,
    bind_addr: Option<SocketAddr>,
    default_interface: Option<&LocalInterface>,
    ttl: Option<u8>,
) -> io::Result<tokio::net::TcpStream> {
    let socket = create_tcp0(addr, bind_addr, default_interface, ttl)?;
    tokio::time::timeout(TCP_CONNECT_TIMEOUT, socket.writable())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TCP connect timed out"))??;
    // A failed non-blocking connect (e.g. ECONNREFUSED) also makes the socket
    // writable; only SO_ERROR reveals the real outcome. Without this check a
    // dead connection would be reported as successfully established.
    if let Some(err) = socket.take_error()? {
        return Err(err);
    }
    Ok(socket)
}

pub(crate) fn create_tcp0(
    addr: SocketAddr,
    bind_addr: Option<SocketAddr>,
    default_interface: Option<&LocalInterface>,
    ttl: Option<u8>,
) -> io::Result<tokio::net::TcpStream> {
    let v4 = addr.is_ipv4();
    let socket = if v4 {
        socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(Protocol::TCP),
        )?
    } else {
        socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::STREAM,
            Some(Protocol::TCP),
        )?
    };
    if let Some(interface) = default_interface {
        socket.set_ip_unicast_if(interface, !v4)?;
    }
    if let Some(bind_addr) = bind_addr {
        if bind_addr.is_ipv4() != v4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "local TCP bind address family differs from remote address",
            ));
        }
        _ = socket.set_reuse_address(true);
        #[cfg(unix)]
        {
            _ = socket.set_reuse_port(true);
        }
        if !v4 {
            socket.set_only_v6(true)?;
        }
        socket.bind(&bind_addr.into())?;
    }
    if let Some(ttl) = ttl {
        _ = socket.set_ttl_v4(ttl as _);
    }
    socket.set_nonblocking(true)?;
    socket.set_tcp_nodelay(true)?;
    let res = socket.connect(&addr.into());
    match res {
        Ok(()) => {}
        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
        #[cfg(unix)]
        Err(ref e) if e.raw_os_error() == Some(libc::EINPROGRESS) => {}
        Err(e) => Err(e)?,
    }
    tokio::net::TcpStream::from_std(socket.into())
}

fn new_reusable_tcp_socket(
    addr: SocketAddr,
    default_interface: Option<&LocalInterface>,
) -> io::Result<socket2::Socket> {
    let v4 = addr.is_ipv4();
    let domain = if v4 {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(Protocol::TCP))?;
    if let Some(interface) = default_interface {
        socket.set_ip_unicast_if(interface, !v4)?;
    }
    _ = socket.set_reuse_address(true);
    #[cfg(unix)]
    {
        _ = socket.set_reuse_port(true);
    }
    if !v4 {
        socket.set_only_v6(true)?;
    }
    Ok(socket)
}

/// Reports whether an outbound TCP socket can bind to the address of an
/// existing listener, which TCP simultaneous open relies on.
///
/// Linux only permits this through `SO_REUSEPORT` (3.9+); older kernels,
/// such as the 3.4 kernels still shipped by many router firmwares, return
/// `EADDRINUSE`. Errors other than an address conflict are treated as
/// reusable so callers keep the default behaviour.
pub(crate) fn tcp_listener_port_reusable(
    listener_addr: SocketAddr,
    default_interface: Option<&LocalInterface>,
) -> bool {
    let probe = new_reusable_tcp_socket(listener_addr, default_interface)
        .and_then(|socket| socket.bind(&listener_addr.into()));
    !matches!(
        probe,
        Err(ref e) if matches!(
            e.kind(),
            io::ErrorKind::AddrInUse | io::ErrorKind::AddrNotAvailable
        )
    )
}

/// Reserves a dedicated, non-listening TCP port for simultaneous open.
///
/// The returned socket only holds the port. Because it never listens and has
/// `SO_REUSEADDR` set, every punch socket can bind the same port even on
/// kernels without `SO_REUSEPORT`.
pub(crate) fn reserve_tcp_punch_port(
    addr: SocketAddr,
    default_interface: Option<&LocalInterface>,
) -> io::Result<socket2::Socket> {
    let socket = new_reusable_tcp_socket(addr, default_interface)?;
    socket.bind(&addr.into())?;
    Ok(socket)
}
#[cfg(test)]
mod tests {
    use super::{reserve_tcp_punch_port, tcp_listener_port_reusable};
    use super::{bind_tcp_listener, configure_accepted_tcp_stream, create_tcp0};
    #[cfg(any(target_os = "linux", target_os = "android"))]
    use super::{bind_udp, LocalInterface};
    use std::net::SocketAddr;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn missing_interface() -> LocalInterface {
        LocalInterface::new("rp2pnone".to_owned())
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn socket_creation_applies_default_interface() {
        let interface = missing_interface();
        assert!(bind_udp("0.0.0.0:0".parse().unwrap(), Some(&interface)).is_err());
        assert!(bind_tcp_listener("0.0.0.0:0".parse().unwrap(), false, Some(&interface)).is_err());
        assert!(create_tcp0("127.0.0.1:9".parse().unwrap(), None, Some(&interface), None).is_err());
    }

    #[tokio::test]
    async fn tcp_listener_port_can_be_reused_by_outbound_connection() {
        let listener = bind_tcp_listener("0.0.0.0:0".parse().unwrap(), false, None).unwrap();
        let local_port = listener.local_addr().unwrap().port();
        let remote_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let remote_addr = remote_listener.local_addr().unwrap();

        let stream = create_tcp0(
            remote_addr,
            Some(SocketAddr::from(([0, 0, 0, 0], local_port))),
            None,
            None,
        )
        .unwrap();
        stream.writable().await.unwrap();
        assert!(stream.take_error().unwrap().is_none());
        assert!(stream.nodelay().unwrap());
        let (_, peer_addr) = remote_listener.accept().await.unwrap();

        assert_eq!(stream.local_addr().unwrap().port(), local_port);
        assert_eq!(peer_addr.port(), local_port);
    }

    #[tokio::test]
    async fn ipv6_tcp_listener_port_can_be_reused_by_outbound_connection() {
        let Ok(listener) = bind_tcp_listener("[::]:0".parse().unwrap(), true, None) else {
            return;
        };
        let local_port = listener.local_addr().unwrap().port();
        let Ok(remote_listener) = tokio::net::TcpListener::bind("[::1]:0").await else {
            return;
        };
        let remote_addr = remote_listener.local_addr().unwrap();

        // Skip on hosts where IPv6 loopback TCP packets are dropped by firewall.
        let Ok(Ok(_)) = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            tokio::net::TcpStream::connect(remote_addr),
        )
        .await
        else {
            return;
        };
        let _ = remote_listener.accept().await;

        let stream = create_tcp0(
            remote_addr,
            Some(SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, local_port))),
            None,
            None,
        )
        .unwrap();
        stream.writable().await.unwrap();
        assert!(stream.take_error().unwrap().is_none());
        assert!(stream.nodelay().unwrap());
        let (_, peer_addr) = remote_listener.accept().await.unwrap();

        assert_eq!(stream.local_addr().unwrap().port(), local_port);
        assert_eq!(peer_addr.port(), local_port);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn listener_without_reuse_port_is_not_reusable_for_punching() {
        // A listener without SO_REUSEPORT mirrors kernels older than 3.9,
        // where outbound sockets cannot bind the listening port.
        let listener = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .unwrap();
        listener.set_reuse_address(true).unwrap();
        listener
            .bind(&"127.0.0.1:0".parse::<SocketAddr>().unwrap().into())
            .unwrap();
        listener.listen(8).unwrap();
        let addr = listener.local_addr().unwrap().as_socket().unwrap();
        assert!(!tcp_listener_port_reusable(addr, None));

        let reusable = bind_tcp_listener("127.0.0.1:0".parse().unwrap(), false, None).unwrap();
        assert!(tcp_listener_port_reusable(
            reusable.local_addr().unwrap(),
            None
        ));
    }

    #[test]
    fn reserved_punch_port_can_be_bound_repeatedly() {
        let reserved = reserve_tcp_punch_port("127.0.0.1:0".parse().unwrap(), None).unwrap();
        let addr = reserved.local_addr().unwrap().as_socket().unwrap();
        let first = super::new_reusable_tcp_socket(addr, None).unwrap();
        first.bind(&addr.into()).unwrap();
        let second = super::new_reusable_tcp_socket(addr, None).unwrap();
        second.bind(&addr.into()).unwrap();
    }

    #[tokio::test]
    async fn accepted_tcp_stream_disables_nagle() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::spawn(async move { tokio::net::TcpStream::connect(addr).await });
        let (stream, _) = listener.accept().await.unwrap();
        let _client = client.await.unwrap().unwrap();

        configure_accepted_tcp_stream(&stream, None).unwrap();

        assert!(stream.nodelay().unwrap());
    }
}
