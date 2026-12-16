use anyhow::{Context, bail, ensure};
use base64::Engine;
use http_body_util::{BodyExt, Empty};
use hyper::body::Incoming;
use hyper::header::{AUTHORIZATION, HOST, LOCATION, USER_AGENT};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use reqwest::Url;
use rustls_platform_verifier::BuilderVerifierExt;
use rustp2p_core::socket::LocalInterface;
use std::net::SocketAddr;
use tokio::io::{AsyncRead, AsyncWrite};

pub(super) async fn fetch_with_limit(
    input_url: &str,
    interface: &LocalInterface,
    max_body: usize,
) -> anyhow::Result<String> {
    let mut url = Url::parse(input_url)?;
    for _ in 0..=10 {
        let response = request(&url, interface).await?;
        let status = response.status();
        if matches!(
            status,
            StatusCode::MOVED_PERMANENTLY
                | StatusCode::FOUND
                | StatusCode::SEE_OTHER
                | StatusCode::TEMPORARY_REDIRECT
                | StatusCode::PERMANENT_REDIRECT
        ) && let Some(location) = response.headers().get(LOCATION)
        {
            url = url.join(location.to_str()?)?;
            continue;
        }
        ensure!(
            !status.is_client_error() && !status.is_server_error(),
            "HTTP {status} for {url}"
        );

        let body = http_body_util::Limited::new(response.into_body(), max_body)
            .collect()
            .await
            .map_err(|error| anyhow::anyhow!("read response from {url}: {error}"))?;
        return String::from_utf8(body.to_bytes().into())
            .context("dynamic server list is not valid utf-8");
    }
    bail!("too many redirects fetching dynamic server list")
}

async fn request(url: &Url, interface: &LocalInterface) -> anyhow::Result<Response<Incoming>> {
    ensure!(
        matches!(url.scheme(), "http" | "https"),
        "unsupported URL scheme"
    );
    let host = url
        .host_str()
        .context("missing host")?
        .trim_matches(['[', ']']);
    let port = url.port_or_known_default().context("missing port")?;
    let host_field = url.host_str().context("missing host")?;
    let authority = url.port().map_or_else(
        || host_field.to_owned(),
        |port| format!("{host_field}:{port}"),
    );
    let path = match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_owned(),
    };
    let mut request = Request::builder()
        .uri(path)
        .header(HOST, authority)
        .header(USER_AGENT, concat!("vnt/", env!("CARGO_PKG_VERSION")));
    if !url.username().is_empty() || url.password().is_some() {
        let username = percent_encoding::percent_decode_str(url.username()).decode_utf8()?;
        let password = percent_encoding::percent_decode_str(url.password().unwrap_or_default())
            .decode_utf8()?;
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));
        request = request.header(AUTHORIZATION, format!("Basic {encoded}"));
    }
    let request = request.body(Empty::<bytes::Bytes>::new())?;
    let ips =
        crate::utils::dns_query::dns_query_all(host, &vec![], &Some(interface.clone())).await?;
    let mut last_error = None;
    for ip in ips {
        let stream =
            match crate::utils::socket::connect_tcp(SocketAddr::new(ip, port), Some(interface))
                .await
            {
                Ok(stream) => stream,
                Err(error) => {
                    last_error = Some(error);
                    continue;
                }
            };
        if url.scheme() == "https" {
            let tls_config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()?
            .with_platform_verifier()?
            .with_no_client_auth();
            let server_name = rustls::pki_types::ServerName::try_from(host.to_owned())?;
            let stream = tokio_rustls::TlsConnector::from(std::sync::Arc::new(tls_config))
                .connect(server_name, stream)
                .await?;
            return send(stream, request).await;
        }
        return send(stream, request).await;
    }
    Err(last_error.map_or_else(
        || anyhow::anyhow!("no address resolved for {host}"),
        Into::into,
    ))
}

async fn send(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    request: Request<Empty<bytes::Bytes>>,
) -> anyhow::Result<Response<Incoming>> {
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(connection);
    Ok(sender.send_request(request).await?)
}
