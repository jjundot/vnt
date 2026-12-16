pub(crate) fn is_http_url(source: &str) -> bool {
    ["http://", "https://"].iter().any(|prefix| {
        source
            .get(..prefix.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
    })
}

pub(crate) async fn http_get_text_on_interface(
    url: &str,
    interface: Option<&rustp2p_core::socket::LocalInterface>,
) -> anyhow::Result<String> {
    http_get_text_with_limit(url, interface, 1024 * 1024).await
}

pub(crate) async fn http_get_text_with_limit(
    url: &str,
    interface: Option<&rustp2p_core::socket::LocalInterface>,
    max_body: usize,
) -> anyhow::Result<String> {
    #[cfg(all(feature = "dynamic-http", any(target_os = "linux", windows)))]
    if let Some(interface) = interface
        && interface.default_route_active.is_some()
    {
        return tokio::time::timeout(
            std::time::Duration::from_secs(20),
            protected::fetch_with_limit(url, interface, max_body),
        )
        .await?;
    }
    #[cfg(not(all(feature = "dynamic-http", any(target_os = "linux", windows))))]
    let _ = interface;
    http_get_text_limited(url, max_body).await
}

#[cfg(all(feature = "dynamic-http", any(target_os = "linux", windows)))]
mod protected;
/// 请求 dynamic://http(s)://xxx 接口，返回文本响应体（换行分隔的服务器地址列表）。
/// HTTPS 使用系统根证书做标准校验。
#[cfg(feature = "dynamic-http")]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn http_get_text(url: &str) -> anyhow::Result<String> {
    http_get_text_limited(url, 1024 * 1024).await
}

#[cfg(feature = "dynamic-http")]
async fn http_get_text_limited(url: &str, max_body: usize) -> anyhow::Result<String> {
    use anyhow::{Context, bail};
    use futures::StreamExt;
    use std::time::Duration;

    // reqwest 以 rustls-no-provider 模式集成：本 crate 的 rustls 启用 ring 特性，
    // 构建 client 前确保进程内已安装默认 CryptoProvider（已安装则忽略冲突）
    let _ = rustls::crypto::ring::default_provider().install_default();

    let client_builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .user_agent(format!("vnt/{}", env!("CARGO_PKG_VERSION")));

    // reqwest defaults to rustls-platform-verifier. On Android that verifier
    // must be initialized with a JVM Context and requires companion Kotlin
    // classes, neither of which a reusable native library can assume its host
    // application has supplied. A preconfigured rustls client keeps HTTPS
    // certificate and hostname verification enabled while making vnt-jni's
    // dynamic server-list fetch self-contained.
    #[cfg(target_os = "android")]
    let client_builder = {
        let root_store =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_config = rustls::ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        client_builder.tls_backend_preconfigured(tls_config)
    };

    let client = client_builder.build().context("build http client failed")?;
    let response = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("request {url} failed"))?
        .error_for_status()
        .with_context(|| format!("request {url} failed"))?;

    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.with_context(|| format!("read response body of {url} failed"))?;
        if body.len() + chunk.len() > max_body {
            bail!("response body of {url} too large");
        }
        body.extend_from_slice(&chunk);
    }
    String::from_utf8(body).context("dynamic server list is not valid utf-8")
}

#[cfg(not(feature = "dynamic-http"))]
pub(crate) const DISABLED: &str =
    "dynamic HTTP(S) discovery is disabled in this build; use dynamic://<domain> with DNS TXT";

#[cfg(not(feature = "dynamic-http"))]
#[allow(dead_code)]
pub(crate) async fn http_get_text(_url: &str) -> anyhow::Result<String> {
    anyhow::bail!(DISABLED)
}

#[cfg(not(feature = "dynamic-http"))]
async fn http_get_text_limited(_url: &str, _max_body: usize) -> anyhow::Result<String> {
    anyhow::bail!(DISABLED)
}

#[cfg(all(test, feature = "dynamic-http"))]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// 启动一个本地服务：读取请求后返回固定的 HTTP 响应
    async fn spawn_http_server(response: Vec<u8>) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf).await.unwrap(); // 读完请求头即可
            stream.write_all(&response).await.unwrap();
        });
        addr
    }

    /// Content-Length 定长响应的地址列表
    #[tokio::test]
    async fn http_get_content_length() {
        let body = "tcp://127.0.0.1:29872\nquic://127.0.0.1:29873\n";
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let addr = spawn_http_server(response.into_bytes()).await;
        let text = http_get_text(&format!("http://{addr}/servers"))
            .await
            .unwrap();
        assert_eq!(text, body);
    }

    #[cfg(any(target_os = "linux", windows))]
    #[tokio::test]
    async fn protected_http_follows_redirects_and_reads_the_server_list() {
        let body = "tcp://127.0.0.1:29872\n";
        let second = spawn_http_server(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .into_bytes(),
        )
        .await;
        let first = spawn_http_server(
            format!("HTTP/1.1 302 Found\r\nLocation: http://{second}/servers\r\nContent-Length: 0\r\n\r\n").into_bytes(),
        ).await;
        #[cfg(target_os = "linux")]
        let mut interface = rustp2p_core::socket::LocalInterface::new(String::new());
        #[cfg(windows)]
        let mut interface = rustp2p_core::socket::LocalInterface::new(0);
        interface.default_route_active = Some(Default::default());
        let result =
            http_get_text_on_interface(&format!("http://{first}/initial"), Some(&interface))
                .await
                .unwrap();
        assert_eq!(result, body);
    }

    /// chunked 编码响应的地址列表
    #[tokio::test]
    async fn http_get_chunked() {
        let chunk1 = "tcp://127.0.0.1:29872\r\n";
        let chunk2 = "wss://127.0.0.1:80\r\n";
        let mut response = String::from(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        );
        response.push_str(&format!("{:x}\r\n{}\r\n", chunk1.len(), chunk1));
        response.push_str(&format!("{:x}\r\n{}\r\n", chunk2.len(), chunk2));
        response.push_str("0\r\n\r\n");

        let addr = spawn_http_server(response.into_bytes()).await;
        let text = http_get_text(&format!("http://{addr}/servers"))
            .await
            .unwrap();
        assert_eq!(text, "tcp://127.0.0.1:29872\r\nwss://127.0.0.1:80\r\n");
    }

    /// 非 2xx 状态码必须报错
    #[tokio::test]
    async fn http_get_rejects_non_2xx() {
        let response = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let addr = spawn_http_server(response.to_vec()).await;
        assert!(
            http_get_text(&format!("http://{addr}/missing"))
                .await
                .is_err()
        );
    }
}
