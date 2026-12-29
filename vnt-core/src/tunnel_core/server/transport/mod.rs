use crate::protocol::ip_packet_protocol::NetPacket;
use crate::protocol::transmission::TransmissionBytes;
use crate::tunnel_core::server::transport::config::{ConnectConfig, ProtocolType};
#[cfg(feature = "quic")]
use crate::tunnel_core::server::transport::quic::QuicTransport;
use crate::tunnel_core::server::transport::tcp::TlsTcpTransport;
#[cfg(feature = "wss")]
use crate::tunnel_core::server::transport::wss::{WsTransport, WssTransport};
use anyhow::{Context, bail};
use bytes::Bytes;
use std::time::Duration;

pub mod config;
#[cfg(feature = "quic")]
pub(crate) mod quic;
pub(crate) mod tcp;
#[cfg(feature = "wss")]
pub(crate) mod ws_crypto;
#[cfg(feature = "wss")]
pub(crate) mod wss;

#[derive(Default)]
pub(crate) enum TransportClient {
    #[cfg(feature = "quic")]
    Quic(QuicTransport),
    TlsTcp(TlsTcpTransport),
    #[cfg(feature = "wss")]
    Ws(WsTransport),
    #[cfg(feature = "wss")]
    Wss(WssTransport),
    #[default]
    Pending,
}

impl TransportClient {
    pub fn new() -> Self {
        TransportClient::default()
    }
    pub fn disconnect(&mut self) {
        match self {
            #[cfg(feature = "quic")]
            TransportClient::Quic(c) => c.disconnect(),
            TransportClient::TlsTcp(c) => c.disconnect(),
            #[cfg(feature = "wss")]
            TransportClient::Ws(c) => c.disconnect(),
            #[cfg(feature = "wss")]
            TransportClient::Wss(c) => c.disconnect(),
            TransportClient::Pending => {}
        };
        *self = TransportClient::Pending;
    }
    pub async fn graceful_disconnect(&mut self) {
        match self {
            #[cfg(feature = "quic")]
            TransportClient::Quic(client) => client.disconnect(),
            TransportClient::TlsTcp(client) => client.graceful_disconnect().await,
            #[cfg(feature = "wss")]
            TransportClient::Ws(client) => client.graceful_disconnect().await,
            #[cfg(feature = "wss")]
            TransportClient::Wss(client) => client.graceful_disconnect().await,
            TransportClient::Pending => {}
        }
        *self = TransportClient::Pending;
    }
    pub async fn connect_timeout(
        &mut self,
        config: &ConnectConfig,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        tokio::time::timeout(timeout, self.connect(config))
            .await
            .context("timeout")?
    }
    pub async fn connect(&mut self, config: &ConnectConfig) -> anyhow::Result<()> {
        match self {
            #[cfg(feature = "quic")]
            TransportClient::Quic(c) => c.connect(config).await?,
            TransportClient::TlsTcp(c) => c.connect(config).await?,
            #[cfg(feature = "wss")]
            TransportClient::Ws(c) => c.connect(config).await?,
            #[cfg(feature = "wss")]
            TransportClient::Wss(c) => c.connect(config).await?,
            TransportClient::Pending => match config.protocol_type {
                #[cfg(feature = "quic")]
                ProtocolType::Quic => {
                    let mut transport = QuicTransport::new();
                    transport.connect(config).await?;
                    *self = TransportClient::Quic(transport);
                }
                #[cfg(not(feature = "quic"))]
                ProtocolType::Quic => bail!("QUIC is disabled in this build"),
                ProtocolType::TlsTcp => {
                    let mut transport = TlsTcpTransport::new();
                    transport.connect(config).await?;
                    *self = TransportClient::TlsTcp(transport);
                }
                #[cfg(feature = "wss")]
                ProtocolType::Ws => {
                    let mut transport = WsTransport::new();
                    transport.connect(config).await?;
                    *self = TransportClient::Ws(transport);
                }
                #[cfg(not(feature = "wss"))]
                ProtocolType::Ws => bail!("WS is disabled in this build"),
                #[cfg(feature = "wss")]
                ProtocolType::Wss => {
                    let mut transport = WssTransport::new();
                    transport.connect(config).await?;
                    *self = TransportClient::Wss(transport);
                }
                #[cfg(not(feature = "wss"))]
                ProtocolType::Wss => bail!("WSS is disabled in this build"),
                ProtocolType::Dynamic => {
                    bail!("unreachable connect")
                }
            },
        };
        Ok(())
    }

    pub async fn send(&mut self, buf: Bytes) -> anyhow::Result<()> {
        match self {
            #[cfg(feature = "quic")]
            TransportClient::Quic(c) => c.send(buf).await,
            TransportClient::TlsTcp(c) => c.send(buf).await,
            #[cfg(feature = "wss")]
            TransportClient::Ws(c) => c.send(buf).await,
            #[cfg(feature = "wss")]
            TransportClient::Wss(c) => c.send(buf).await,
            TransportClient::Pending => {
                bail!("Not connected");
            }
        }
    }
    pub async fn send_batch(&mut self, batch: &[Bytes]) -> anyhow::Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        if batch.len() == 1 {
            return self.send(batch[0].clone()).await;
        }
        match self {
            #[cfg(feature = "wss")]
            TransportClient::Ws(c) => c.send_batch(batch).await,
            #[cfg(feature = "wss")]
            TransportClient::Wss(c) => c.send_batch(batch).await,
            _ => {
                for buf in batch {
                    self.send(buf.clone()).await?;
                }
                Ok(())
            }
        }
    }
    pub async fn next(&mut self) -> anyhow::Result<TransmissionBytes> {
        match self {
            #[cfg(feature = "quic")]
            TransportClient::Quic(c) => c.next().await,
            TransportClient::TlsTcp(c) => c.next().await,
            #[cfg(feature = "wss")]
            TransportClient::Ws(c) => c.next().await,
            #[cfg(feature = "wss")]
            TransportClient::Wss(c) => c.next().await,

            TransportClient::Pending => {
                bail!("Not connected");
            }
        }
    }
    pub async fn next_timeout(&mut self, timeout: Duration) -> anyhow::Result<TransmissionBytes> {
        tokio::time::timeout(timeout, self.next())
            .await
            .context("timeout")?
    }
    pub async fn send_turn(&mut self, buf: NetPacket<TransmissionBytes>) -> anyhow::Result<()> {
        self.send(buf.into_buffer().into_bytes().freeze()).await
    }
}
