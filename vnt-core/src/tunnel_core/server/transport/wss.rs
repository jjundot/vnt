use crate::protocol::transmission::TransmissionBytes;
use crate::tls::verifier::CertValidationMode;
use crate::tunnel_core::server::transport::config::ConnectConfig;
use crate::tunnel_core::server::transport::ws_crypto::{
    DEFAULT_WS_HOST, DEFAULT_WS_PATH, FrameCipher, client_handshake,
};
use anyhow::{Context, bail};
use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_rustls::{TlsConnector, client::TlsStream};
use tokio_tungstenite::{
    WebSocketStream, client_async_with_config,
    tungstenite::{
        Message,
        client::IntoClientRequest,
        http::{HeaderValue, Request},
        protocol::WebSocketConfig as TungsteniteWebSocketConfig,
    },
};

const MAX_WS_MESSAGE_SIZE: usize = 1024 * 1024;
const MAX_WS_FRAME_SIZE: usize = 1024 * 1024;
const MAX_WS_WRITE_BUFFER_SIZE: usize = 2 * 1024 * 1024;
const DISGUISED_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

fn ws_protocol_config() -> TungsteniteWebSocketConfig {
    let mut config = TungsteniteWebSocketConfig::default();
    config.max_message_size = Some(MAX_WS_MESSAGE_SIZE);
    config.max_frame_size = Some(MAX_WS_FRAME_SIZE);
    config.max_write_buffer_size = MAX_WS_WRITE_BUFFER_SIZE;
    config
}

type WssStream = WebSocketStream<TlsStream<TcpStream>>;
type PlainWsStream = WebSocketStream<TcpStream>;

#[derive(Default)]
pub struct WssTransport {
    stream: Option<WssStream>,
}

impl WssTransport {
    pub fn new() -> Self {
        Default::default()
    }
    pub fn disconnect(&mut self) {
        self.stream = None;
    }
    pub async fn graceful_disconnect(&mut self) {
        if let Some(mut stream) = self.stream.take() {
            // Close the WebSocket protocol first, then explicitly shut down
            // rustls so the peer receives TLS close_notify as well.
            let _ = stream.close(None).await;
            let _ = stream.get_mut().shutdown().await;
        }
    }
    pub async fn connect(&mut self, config: &ConnectConfig) -> anyhow::Result<()> {
        if self.stream.is_some() {
            bail!("Already connected");
        }
        let stream = connect_wss(config).await?;
        self.stream = Some(stream);
        Ok(())
    }
    pub async fn send(&mut self, buf: Bytes) -> anyhow::Result<()> {
        let Some(framed) = self.stream.as_mut() else {
            bail!("Not connected");
        };
        framed
            .send(Message::Binary(buf))
            .await
            .context("send to server failed")
    }
    pub async fn send_batch(&mut self, batch: &[Bytes]) -> anyhow::Result<()> {
        let Some(framed) = self.stream.as_mut() else {
            bail!("Not connected");
        };
        for buf in batch {
            framed
                .feed(Message::Binary(buf.clone()))
                .await
                .context("send to server failed")?;
        }
        framed.flush().await.context("flush to server failed")
    }
    pub async fn next(&mut self) -> anyhow::Result<TransmissionBytes> {
        let Some(framed) = self.stream.as_mut() else {
            bail!("Not connected");
        };
        loop {
            let message = framed
                .next()
                .await
                .context("EOF")?
                .context("receive from server failed")?;
            match message {
                Message::Binary(buf) => {
                    return Ok(TransmissionBytes::from(buf));
                }
                Message::Close(_) => {
                    bail!("Disconnected");
                }
                _ => {
                    continue;
                }
            }
        }
    }
}

struct EncryptedWsInner {
    stream: PlainWsStream,
    send_cipher: FrameCipher,
    recv_cipher: FrameCipher,
}

#[derive(Default)]
pub struct WsTransport {
    inner: Option<EncryptedWsInner>,
}

impl WsTransport {
    pub fn new() -> Self {
        Default::default()
    }
    pub fn disconnect(&mut self) {
        self.inner = None;
    }
    pub async fn graceful_disconnect(&mut self) {
        if let Some(mut inner) = self.inner.take() {
            let _ = inner.stream.close(None).await;
            let _ = inner.stream.get_mut().shutdown().await;
        }
    }
    pub async fn connect(&mut self, config: &ConnectConfig) -> anyhow::Result<()> {
        if self.inner.is_some() {
            bail!("Already connected");
        }
        let (stream, send_cipher, recv_cipher) = connect_ws(config).await?;
        self.inner = Some(EncryptedWsInner {
            stream,
            send_cipher,
            recv_cipher,
        });
        Ok(())
    }
    pub async fn send(&mut self, buf: Bytes) -> anyhow::Result<()> {
        let Some(inner) = self.inner.as_mut() else {
            bail!("Not connected");
        };
        let encrypted = inner.send_cipher.encrypt(&buf)?;
        inner
            .stream
            .send(Message::Binary(encrypted))
            .await
            .context("send to server failed")
    }
    pub async fn send_batch(&mut self, batch: &[Bytes]) -> anyhow::Result<()> {
        let Some(inner) = self.inner.as_mut() else {
            bail!("Not connected");
        };
        for buf in batch {
            let encrypted = inner.send_cipher.encrypt(buf)?;
            inner
                .stream
                .feed(Message::Binary(encrypted))
                .await
                .context("send to server failed")?;
        }
        inner.stream.flush().await.context("flush to server failed")
    }
    pub async fn next(&mut self) -> anyhow::Result<TransmissionBytes> {
        let Some(inner) = self.inner.as_mut() else {
            bail!("Not connected");
        };
        loop {
            let message = inner
                .stream
                .next()
                .await
                .context("EOF")?
                .context("receive from server failed")?;
            match message {
                Message::Binary(buf) => {
                    let plain = inner.recv_cipher.decrypt_bytes(buf)?;
                    return Ok(TransmissionBytes::from(plain));
                }
                Message::Close(_) => {
                    bail!("Disconnected");
                }
                _ => {
                    continue;
                }
            }
        }
    }
}

pub async fn connect_wss(config: &ConnectConfig) -> anyhow::Result<WssStream> {
    let server_addr = config.server_addr();
    let server_name = config.server_name().clone();
    if matches!(
        config.cert_mode,
        CertValidationMode::InsecureSkipVerification
    ) {
        log::warn!(
            "SECURITY WARNING: connecting to wss://{server_addr} with cert_mode=skip disables server certificate verification and is vulnerable to active MITM; configure cert_mode=finger:<sha256> or standard"
        );
    }

    let rustls_config = config.cert_mode.create_tls_client_config()?;
    let connector = TlsConnector::from(Arc::new(rustls_config));

    let tcp_stream =
        crate::utils::socket::connect_tcp(server_addr, config.default_interface.as_ref())
            .await
            .context("Failed to establish underlying TCP connection")?;
    if let Err(e) = tcp_stream.set_nodelay(true) {
        log::error!("Failed to set TCP_NODELAY: {}", e);
    }
    let url = wss_url(&server_name, server_addr.port(), config.ws_path());

    let dns_name = server_name
        .try_into()
        .context("Invalid server name for TLS")?;

    let tls_stream = connector
        .connect(dns_name, tcp_stream)
        .await
        .context("Failed to perform TLS handshake")?;

    let (ws_stream, _response) =
        client_async_with_config(url, tls_stream, Some(ws_protocol_config()))
            .await
            .context("Failed to perform WebSocket handshake")?;

    Ok(ws_stream)
}

pub async fn connect_ws(
    config: &ConnectConfig,
) -> anyhow::Result<(PlainWsStream, FrameCipher, FrameCipher)> {
    let server_addr = config.server_addr();
    let server_name = config.server_name().clone();
    if matches!(
        config.cert_mode,
        CertValidationMode::InsecureSkipVerification
    ) {
        log::warn!(
            "SECURITY WARNING: connecting to ws://{server_addr} with cert_mode=skip disables server certificate verification and is vulnerable to active MITM; configure cert_mode=finger:<sha256> or standard"
        );
    }

    let tcp_stream =
        crate::utils::socket::connect_tcp(server_addr, config.default_interface.as_ref())
            .await
            .context("Failed to establish underlying TCP connection")?;
    if let Err(e) = tcp_stream.set_nodelay(true) {
        log::error!("Failed to set TCP_NODELAY: {}", e);
    }
    set_ws_tcp_notsent_lowat(&tcp_stream);
    let request = build_plain_ws_request(config.ws_host(), config.ws_path())?;

    let (mut ws_stream, _response) =
        client_async_with_config(request, tcp_stream, Some(ws_protocol_config()))
            .await
            .context("Failed to perform plain WebSocket handshake")?;

    let (send_cipher, recv_cipher) =
        client_handshake(&mut ws_stream, &config.cert_mode, &server_name)
            .await
            .context("Failed to perform encrypted WebSocket handshake")?;

    Ok((ws_stream, send_cipher, recv_cipher))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn set_ws_tcp_notsent_lowat(stream: &TcpStream) {
    use std::os::fd::AsRawFd;
    const LOWAT_BYTES: libc::c_int = 64 * 1024;
    // SAFETY: valid TCP socket fd and properly sized c_int option value.
    let rc = unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_NOTSENT_LOWAT,
            (&LOWAT_BYTES as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        log::debug!(
            "TCP_NOTSENT_LOWAT unavailable on ws socket: {}",
            std::io::Error::last_os_error()
        );
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn set_ws_tcp_notsent_lowat(_stream: &TcpStream) {}

/// Build the WebSocket URL authority from the configured server name.
///
/// `ConnectConfig::server_name` intentionally stores IPv6 literals without
/// brackets so it can be used as a TLS `ServerName`. URLs, however, require
/// brackets around an IPv6 host and must include the configured port.
fn format_ws_authority(server_name: &str, port: u16) -> String {
    let host = if server_name.contains(':') {
        format!("[{server_name}]")
    } else {
        server_name.to_owned()
    };
    format!("{host}:{port}")
}

fn wss_url(server_name: &str, port: u16, path: Option<&str>) -> String {
    let authority = format_ws_authority(server_name, port);
    match path {
        Some(path) if !path.is_empty() => format!("wss://{authority}{path}"),
        _ => format!("wss://{authority}"),
    }
}

fn ws_url(host: Option<&str>, path: Option<&str>) -> String {
    let effective_host = match host.map(str::trim) {
        Some(host) if !host.is_empty() => host,
        _ => DEFAULT_WS_HOST,
    };
    let effective_path = match path {
        Some(path) if !path.is_empty() => path,
        _ => DEFAULT_WS_PATH,
    };
    format!("ws://{effective_host}{effective_path}")
}

fn build_plain_ws_request(host: Option<&str>, path: Option<&str>) -> anyhow::Result<Request<()>> {
    let effective_host = match host.map(str::trim) {
        Some(host) if !host.is_empty() => host,
        _ => DEFAULT_WS_HOST,
    };
    let url = ws_url(Some(effective_host), path);
    let mut request = url
        .into_client_request()
        .context("Invalid plain WebSocket upgrade URL")?;
    let headers = request.headers_mut();
    headers.insert(
        "user-agent",
        HeaderValue::from_static(DISGUISED_USER_AGENT),
    );
    if let Ok(origin) = HeaderValue::from_str(&format!("http://{effective_host}")) {
        headers.insert("origin", origin);
    }
    headers.insert("cache-control", HeaderValue::from_static("no-cache"));
    headers.insert("pragma", HeaderValue::from_static("no-cache"));
    headers.insert(
        "accept-language",
        HeaderValue::from_static("zh-CN,zh;q=0.9,en;q=0.8"),
    );
    Ok(request)
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_WS_FRAME_SIZE, MAX_WS_MESSAGE_SIZE, MAX_WS_WRITE_BUFFER_SIZE, build_plain_ws_request,
        ws_protocol_config, ws_url, wss_url,
    };
    use tokio::net::{TcpListener, TcpStream};
    use tokio_tungstenite::{
        accept_hdr_async, client_async_with_config,
        tungstenite::handshake::server::{Request, Response},
    };

    #[test]
    fn url_preserves_port_and_brackets_ipv6_literal() {
        assert_eq!(wss_url("example.com", 8443, None), "wss://example.com:8443");
        assert_eq!(wss_url("192.0.2.1", 8443, None), "wss://192.0.2.1:8443");
        assert_eq!(
            wss_url("2001:db8::1", 8443, None),
            "wss://[2001:db8::1]:8443"
        );
        assert_eq!(
            wss_url("example.com", 8443, Some("/custom")),
            "wss://example.com:8443/custom"
        );
    }

    #[test]
    fn plain_ws_url_uses_default_disguise_host_and_path_or_overrides() {
        assert_eq!(
            ws_url(None, None),
            "ws://speedtest.cn/speed/doAnalsLoad.do"
        );
        assert_eq!(
            ws_url(None, Some("/custom/ws")),
            "ws://speedtest.cn/custom/ws"
        );
        assert_eq!(
            ws_url(Some("alt.example.com"), None),
            "ws://alt.example.com/speed/doAnalsLoad.do"
        );
        assert_eq!(
            ws_url(Some("alt.example.com"), Some("/custom/ws")),
            "ws://alt.example.com/custom/ws"
        );
    }

    #[tokio::test]
    async fn plain_ws_upgrade_sends_speedtest_cn_host_and_default_path() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut seen_host = String::new();
            let mut seen_path = String::new();
            let mut seen_ua = String::new();
            let mut seen_origin = String::new();
            let _ws = accept_hdr_async(tcp, |req: &Request, resp: Response| {
                seen_host = req
                    .headers()
                    .get("host")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_owned();
                seen_path = req.uri().path().to_owned();
                seen_ua = req
                    .headers()
                    .get("user-agent")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_owned();
                seen_origin = req
                    .headers()
                    .get("origin")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_owned();
                Ok(resp)
            })
            .await
            .unwrap();
            (seen_host, seen_path, seen_ua, seen_origin)
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let request = build_plain_ws_request(None, None).unwrap();
        let (_ws, _) = client_async_with_config(request, tcp, Some(ws_protocol_config()))
            .await
            .unwrap();
        let (seen_host, seen_path, seen_ua, seen_origin) = server.await.unwrap();
        assert_eq!(seen_host, "speedtest.cn");
        assert_eq!(seen_path, "/speed/doAnalsLoad.do");
        assert!(seen_ua.contains("Chrome/"));
        assert_eq!(seen_origin, "http://speedtest.cn");
    }

    #[test]
    fn ws_protocol_config_caps_message_and_frame_sizes() {
        let cfg = ws_protocol_config();
        assert_eq!(cfg.max_message_size, Some(MAX_WS_MESSAGE_SIZE));
        assert_eq!(cfg.max_frame_size, Some(MAX_WS_FRAME_SIZE));
        assert_eq!(cfg.max_write_buffer_size, MAX_WS_WRITE_BUFFER_SIZE);
    }
}
