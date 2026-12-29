use crate::tls::verifier::CertValidationMode;
use anyhow::{Context, bail, ensure};
use bytes::{BufMut, Bytes, BytesMut};
use futures::{SinkExt, StreamExt};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
use ring::digest::{Context as DigestContext, SHA256};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature;
use rustls::SignatureScheme;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_tungstenite::{WebSocketStream, tungstenite::Message};

pub use crate::tunnel_core::server::transport::config::DEFAULT_WS_HOST;
pub const DEFAULT_WS_PATH: &str = "/speed/doAnalsLoad.do";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

const PROTOCOL_VERSION: u8 = 0x01;
const TRANSCRIPT_LABEL: &[u8] = b"vnt-ws-aead-v1";
const SERVER_VERIFY_LABEL: &[u8] = b"vnt-ws-server-verify-v1";
const INFO_C2S_KEY: &[u8] = b"vnt-ws-c2s-key";
const INFO_S2C_KEY: &[u8] = b"vnt-ws-s2c-key";
const INFO_C2S_IV: &[u8] = b"vnt-ws-c2s-iv";
const INFO_S2C_IV: &[u8] = b"vnt-ws-s2c-iv";
const MAX_HANDSHAKE_FRAME_LEN: usize = 64 * 1024;
const AEAD_TAG_LEN: usize = 16;

const SUPPORTED_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::ED25519,
    SignatureScheme::ECDSA_NISTP256_SHA256,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PKCS1_SHA256,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA512,
];

struct HkdfLen(usize);

impl KeyType for HkdfLen {
    fn len(&self) -> usize {
        self.0
    }
}

const SEND_SCRATCH_SLAB_CAP: usize = 32 * 1024;

pub struct FrameCipher {
    key: LessSafeKey,
    iv: [u8; 12],
    seq: u64,
    scratch: BytesMut,
}

impl FrameCipher {
    fn new(raw_key: &[u8; 32], iv: [u8; 12], initial_seq: u64) -> anyhow::Result<Self> {
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, raw_key)
            .map_err(|_| anyhow::anyhow!("failed to initialize ChaCha20-Poly1305 key"))?;
        Ok(Self {
            key: LessSafeKey::new(unbound),
            iv,
            seq: initial_seq,
            scratch: BytesMut::new(),
        })
    }

    #[cfg(test)]
    fn seal_with_aad(&self, seq: u64, aad: &[u8], plaintext: &[u8]) -> anyhow::Result<Bytes> {
        let mut out = BytesMut::with_capacity(plaintext.len() + AEAD_TAG_LEN);
        out.extend_from_slice(plaintext);
        let tag = self
            .key
            .seal_in_place_separate_tag(make_nonce(&self.iv, seq), Aad::from(aad), &mut out)
            .map_err(|_| anyhow::anyhow!("ws frame encryption failed"))?;
        out.extend_from_slice(tag.as_ref());
        Ok(out.freeze())
    }

    fn open_with_aad(&self, seq: u64, aad: &[u8], ciphertext: &[u8]) -> anyhow::Result<Bytes> {
        ensure!(
            ciphertext.len() >= AEAD_TAG_LEN,
            "encrypted ws frame too short"
        );
        let mut buf = BytesMut::from(ciphertext);
        let plain_len = self
            .key
            .open_in_place(make_nonce(&self.iv, seq), Aad::from(aad), &mut buf)
            .map_err(|_| anyhow::anyhow!("ws frame decryption failed"))?
            .len();
        buf.truncate(plain_len);
        Ok(buf.freeze())
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> anyhow::Result<Bytes> {
        ensure!(self.seq < u64::MAX, "ws cipher sequence exhausted");
        let seq = self.seq;
        let aad = seq.to_be_bytes();
        let needed = plaintext.len() + AEAD_TAG_LEN;
        self.scratch.clear();
        if self.scratch.capacity() < needed {
            self.scratch.reserve(needed.max(SEND_SCRATCH_SLAB_CAP));
        }
        self.scratch.extend_from_slice(plaintext);
        let tag = self
            .key
            .seal_in_place_separate_tag(
                make_nonce(&self.iv, seq),
                Aad::from(&aad),
                &mut self.scratch,
            )
            .map_err(|_| anyhow::anyhow!("ws frame encryption failed"))?;
        self.scratch.extend_from_slice(tag.as_ref());
        self.seq += 1;
        Ok(self.scratch.split().freeze())
    }

    #[cfg(test)]
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> anyhow::Result<Bytes> {
        ensure!(self.seq < u64::MAX, "ws cipher sequence exhausted");
        let seq = self.seq;
        let aad = seq.to_be_bytes();
        let plain = self.open_with_aad(seq, &aad, ciphertext)?;
        self.seq += 1;
        Ok(plain)
    }

    pub fn decrypt_bytes(&mut self, ciphertext: Bytes) -> anyhow::Result<Bytes> {
        ensure!(self.seq < u64::MAX, "ws cipher sequence exhausted");
        ensure!(
            ciphertext.len() >= AEAD_TAG_LEN,
            "encrypted ws frame too short"
        );
        let seq = self.seq;
        let aad = seq.to_be_bytes();
        let mut buf = match ciphertext.try_into_mut() {
            Ok(mut_buf) => mut_buf,
            Err(shared) => BytesMut::from(shared.as_ref()),
        };
        let plain_len = self
            .key
            .open_in_place(make_nonce(&self.iv, seq), Aad::from(&aad), &mut buf)
            .map_err(|_| anyhow::anyhow!("ws frame decryption failed"))?
            .len();
        buf.truncate(plain_len);
        self.seq += 1;
        Ok(buf.freeze())
    }
}

fn make_nonce(iv: &[u8; 12], seq: u64) -> Nonce {
    let mut nonce = *iv;
    let seq_bytes = seq.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= seq_bytes[i];
    }
    Nonce::assume_unique_for_key(nonce)
}

fn compute_transcript_hash(
    client_pub: &[u8; 32],
    client_nonce: &[u8; 32],
    server_pub: &[u8; 32],
    server_nonce: &[u8; 32],
) -> [u8; 32] {
    let mut ctx = DigestContext::new(&SHA256);
    ctx.update(TRANSCRIPT_LABEL);
    ctx.update(&[PROTOCOL_VERSION]);
    ctx.update(client_pub);
    ctx.update(client_nonce);
    ctx.update(server_pub);
    ctx.update(server_nonce);
    let digest = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

fn derive_session_keys(
    shared_secret: &[u8],
    transcript_hash: &[u8; 32],
) -> anyhow::Result<([u8; 32], [u8; 32], [u8; 12], [u8; 12])> {
    let salt = Salt::new(HKDF_SHA256, transcript_hash);
    let prk = salt.extract(shared_secret);

    let mut c2s_key = [0u8; 32];
    prk.expand(&[INFO_C2S_KEY], HkdfLen(32))
        .map_err(|_| anyhow::anyhow!("hkdf expand c2s_key failed"))?
        .fill(&mut c2s_key)
        .map_err(|_| anyhow::anyhow!("hkdf fill c2s_key failed"))?;

    let mut s2c_key = [0u8; 32];
    prk.expand(&[INFO_S2C_KEY], HkdfLen(32))
        .map_err(|_| anyhow::anyhow!("hkdf expand s2c_key failed"))?
        .fill(&mut s2c_key)
        .map_err(|_| anyhow::anyhow!("hkdf fill s2c_key failed"))?;

    let mut c2s_iv = [0u8; 12];
    prk.expand(&[INFO_C2S_IV], HkdfLen(12))
        .map_err(|_| anyhow::anyhow!("hkdf expand c2s_iv failed"))?
        .fill(&mut c2s_iv)
        .map_err(|_| anyhow::anyhow!("hkdf fill c2s_iv failed"))?;

    let mut s2c_iv = [0u8; 12];
    prk.expand(&[INFO_S2C_IV], HkdfLen(12))
        .map_err(|_| anyhow::anyhow!("hkdf expand s2c_iv failed"))?
        .fill(&mut s2c_iv)
        .map_err(|_| anyhow::anyhow!("hkdf fill s2c_iv failed"))?;

    Ok((c2s_key, s2c_key, c2s_iv, s2c_iv))
}

fn build_server_verify_input(transcript_hash: &[u8; 32]) -> Vec<u8> {
    let mut input = Vec::with_capacity(SERVER_VERIFY_LABEL.len() + transcript_hash.len());
    input.extend_from_slice(SERVER_VERIFY_LABEL);
    input.extend_from_slice(transcript_hash);
    input
}

fn read_der_tlv(input: &[u8]) -> anyhow::Result<(u8, &[u8], &[u8])> {
    ensure!(input.len() >= 2, "truncated DER TLV");
    let tag = input[0];
    let len_byte = input[1];
    let (len, header_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2)
    } else {
        let count = (len_byte & 0x7F) as usize;
        ensure!((1..=4).contains(&count), "invalid DER length octets");
        ensure!(input.len() >= 2 + count, "truncated DER length");
        let mut len = 0usize;
        for &b in &input[2..2 + count] {
            len = (len << 8) | (b as usize);
        }
        (len, 2 + count)
    };
    ensure!(
        input.len() >= header_len + len,
        "truncated DER value: need {}, got {}",
        header_len + len,
        input.len()
    );
    Ok((
        tag,
        &input[header_len..header_len + len],
        &input[header_len + len..],
    ))
}

fn extract_spki_public_key(cert_der: &[u8]) -> anyhow::Result<&[u8]> {
    let (cert_tag, cert_body, _) = read_der_tlv(cert_der)?;
    ensure!(cert_tag == 0x30, "certificate must be SEQUENCE");
    let (tbs_tag, mut tbs, _) = read_der_tlv(cert_body)?;
    ensure!(tbs_tag == 0x30, "tbsCertificate must be SEQUENCE");
    // Optional explicit [0] version tag
    if tbs.first() == Some(&0xA0) {
        let (_, _, rest) = read_der_tlv(tbs)?;
        tbs = rest;
    }
    // Skip serialNumber, signature, issuer, validity, subject
    for _ in 0..5 {
        let (_, _, rest) = read_der_tlv(tbs)?;
        tbs = rest;
    }
    let (spki_tag, spki, _) = read_der_tlv(tbs)?;
    ensure!(spki_tag == 0x30, "subjectPublicKeyInfo must be SEQUENCE");
    let (alg_tag, _, rest) = read_der_tlv(spki)?;
    ensure!(alg_tag == 0x30, "spki algorithm must be SEQUENCE");
    let (bit_tag, bits, _) = read_der_tlv(rest)?;
    ensure!(
        bit_tag == 0x03 && bits.first() == Some(&0x00),
        "subjectPublicKey must be BIT STRING with 0 unused bits"
    );
    Ok(&bits[1..])
}

fn verify_cert_signature(
    scheme: SignatureScheme,
    cert_der: &[u8],
    message: &[u8],
    sig: &[u8],
) -> anyhow::Result<()> {
    let alg: &'static dyn signature::VerificationAlgorithm = match scheme {
        SignatureScheme::ECDSA_NISTP256_SHA256 => &signature::ECDSA_P256_SHA256_ASN1,
        SignatureScheme::ECDSA_NISTP384_SHA384 => &signature::ECDSA_P384_SHA384_ASN1,
        SignatureScheme::ED25519 => &signature::ED25519,
        SignatureScheme::RSA_PSS_SHA256 => &signature::RSA_PSS_2048_8192_SHA256,
        SignatureScheme::RSA_PSS_SHA384 => &signature::RSA_PSS_2048_8192_SHA384,
        SignatureScheme::RSA_PSS_SHA512 => &signature::RSA_PSS_2048_8192_SHA512,
        SignatureScheme::RSA_PKCS1_SHA256 => &signature::RSA_PKCS1_2048_8192_SHA256,
        SignatureScheme::RSA_PKCS1_SHA384 => &signature::RSA_PKCS1_2048_8192_SHA384,
        SignatureScheme::RSA_PKCS1_SHA512 => &signature::RSA_PKCS1_2048_8192_SHA512,
        other => bail!("unsupported ws signature scheme: {other:?}"),
    };
    let pub_key = extract_spki_public_key(cert_der)?;
    signature::UnparsedPublicKey::new(alg, pub_key)
        .verify(message, sig)
        .map_err(|_| anyhow::anyhow!("ws server handshake signature verification failed"))
}

/// 完成 ws:// 握手后的 1-RTT X25519 + ChaCha20-Poly1305 内层会话加密握手。
/// 返回 `(send_cipher, recv_cipher)`：
/// - `send_cipher` 使用 `c2s` 密钥，初始 `seq = 0`
/// - `recv_cipher` 使用 `s2c` 密钥，初始 `seq = 1`（`seq = 0` 用于解密 ServerHello 证书与签名）
pub async fn client_handshake<S>(
    ws_stream: &mut WebSocketStream<S>,
    cert_mode: &CertValidationMode,
    server_name: &str,
) -> anyhow::Result<(FrameCipher, FrameCipher)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let verifier = cert_mode.build_verifier()?;
    let verifier_schemes = verifier.supported_verify_schemes();
    let offered_schemes: Vec<SignatureScheme> = SUPPORTED_SCHEMES
        .iter()
        .copied()
        .filter(|scheme| verifier_schemes.contains(scheme))
        .collect();
    ensure!(
        !offered_schemes.is_empty(),
        "no supported signature schemes available for ws handshake"
    );

    let rng = SystemRandom::new();
    let client_priv = EphemeralPrivateKey::generate(&X25519, &rng)
        .map_err(|_| anyhow::anyhow!("failed to generate X25519 key"))?;
    let client_pub_bytes = client_priv
        .compute_public_key()
        .map_err(|_| anyhow::anyhow!("failed to compute X25519 public key"))?;
    let client_pub: [u8; 32] = client_pub_bytes
        .as_ref()
        .try_into()
        .map_err(|_| anyhow::anyhow!("unexpected X25519 public key length"))?;

    let mut client_nonce = [0u8; 32];
    rng.fill(&mut client_nonce)
        .map_err(|_| anyhow::anyhow!("failed to generate client nonce"))?;

    let mut client_hello = BytesMut::with_capacity(67 + offered_schemes.len() * 2);
    client_hello.put_u8(PROTOCOL_VERSION);
    client_hello.put_slice(&client_pub);
    client_hello.put_slice(&client_nonce);
    client_hello.put_u16(offered_schemes.len() as u16);
    for scheme in &offered_schemes {
        client_hello.put_u16(u16::from(*scheme));
    }

    tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        ws_stream.send(Message::Binary(client_hello.freeze())),
    )
    .await
    .context("ws ClientHello send timed out")?
    .context("ws ClientHello send failed")?;

    let server_hello = recv_binary_frame(ws_stream).await?;
    ensure!(
        server_hello.len() > 65 + AEAD_TAG_LEN && server_hello.len() <= MAX_HANDSHAKE_FRAME_LEN,
        "invalid ws ServerHello length: {}",
        server_hello.len()
    );
    ensure!(
        server_hello[0] == PROTOCOL_VERSION,
        "unsupported ws crypto version: {}",
        server_hello[0]
    );

    let server_pub: [u8; 32] = server_hello[1..33].try_into()?;
    let server_nonce: [u8; 32] = server_hello[33..65].try_into()?;

    let shared_secret = agree_ephemeral(
        client_priv,
        &UnparsedPublicKey::new(&X25519, &server_pub),
        |secret| secret.to_vec(),
    )
    .map_err(|_| anyhow::anyhow!("X25519 key agreement failed"))?;

    let transcript_hash =
        compute_transcript_hash(&client_pub, &client_nonce, &server_pub, &server_nonce);
    let (c2s_key, s2c_key, c2s_iv, s2c_iv) = derive_session_keys(&shared_secret, &transcript_hash)?;

    let send_cipher = FrameCipher::new(&c2s_key, c2s_iv, 0)?;
    let recv_cipher = FrameCipher::new(&s2c_key, s2c_iv, 1)?;
    let body = recv_cipher
        .open_with_aad(0, &transcript_hash, &server_hello[65..])
        .context("failed to decrypt ws ServerHello")?;

    ensure!(body.len() >= 6, "truncated ws ServerHello body");
    let scheme = SignatureScheme::from(u16::from_be_bytes([body[0], body[1]]));
    ensure!(
        offered_schemes.contains(&scheme),
        "server chose unoffered ws signature scheme: {scheme:?}"
    );
    let sig_len = u16::from_be_bytes([body[2], body[3]]) as usize;
    let mut pos = 4;
    ensure!(
        body.len() >= pos + sig_len + 2,
        "truncated ws ServerHello signature"
    );
    let sig = &body[pos..pos + sig_len];
    pos += sig_len;

    let cert_count = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    ensure!(
        (1..=16).contains(&cert_count),
        "invalid ws ServerHello cert count: {cert_count}"
    );

    let mut certs = Vec::with_capacity(cert_count);
    for _ in 0..cert_count {
        ensure!(body.len() >= pos + 4, "truncated ws ServerHello cert length");
        let cert_len = u32::from_be_bytes(body[pos..pos + 4].try_into()?) as usize;
        pos += 4;
        ensure!(
            cert_len > 0 && body.len() >= pos + cert_len,
            "truncated ws ServerHello cert data"
        );
        certs.push(CertificateDer::from(body[pos..pos + cert_len].to_vec()));
        pos += cert_len;
    }
    ensure!(pos == body.len(), "trailing bytes in ws ServerHello body");

    let dns_name = ServerName::try_from(server_name.to_owned())
        .context("invalid server name for ws certificate verification")?;
    verifier
        .verify_server_cert(&certs[0], &certs[1..], &dns_name, &[], UnixTime::now())
        .map_err(|error| anyhow::anyhow!("ws server certificate verification failed: {error}"))?;

    let sign_input = build_server_verify_input(&transcript_hash);
    verify_cert_signature(scheme, certs[0].as_ref(), &sign_input, sig)?;

    Ok((send_cipher, recv_cipher))
}

async fn recv_binary_frame<S>(ws_stream: &mut WebSocketStream<S>) -> anyhow::Result<Bytes>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        while let Some(item) = ws_stream.next().await {
            match item.context("ws handshake read error")? {
                Message::Binary(data) => return Ok(data),
                Message::Close(_) => bail!("ws peer closed during encrypted handshake"),
                Message::Ping(_) | Message::Pong(_) => continue,
                _ => bail!("unexpected non-binary ws message during encrypted handshake"),
            }
        }
        bail!("ws connection closed before encrypted handshake completed")
    })
    .await
    .context("ws encrypted handshake timed out")?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::cert::generate_deterministic_cert;
    use rustls::pki_types::PrivateKeyDer;
    use sha2::{Digest, Sha256};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_tungstenite::{accept_async, client_async};

    async fn mock_server_handshake(
        ws: &mut WebSocketStream<TcpStream>,
        certs: &[CertificateDer<'static>],
        key: &PrivateKeyDer<'static>,
        tamper_sig: bool,
    ) -> anyhow::Result<(FrameCipher, FrameCipher)> {
        let client_hello = recv_binary_frame(ws).await?;
        assert_eq!(client_hello[0], PROTOCOL_VERSION);
        let client_pub: [u8; 32] = client_hello[1..33].try_into()?;
        let client_nonce: [u8; 32] = client_hello[33..65].try_into()?;
        let count = u16::from_be_bytes([client_hello[65], client_hello[66]]) as usize;
        let schemes: Vec<_> = client_hello[67..67 + count * 2]
            .chunks_exact(2)
            .map(|c| SignatureScheme::from(u16::from_be_bytes([c[0], c[1]])))
            .collect();

        let rng = SystemRandom::new();
        let server_priv = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
        let server_pub: [u8; 32] = server_priv
            .compute_public_key()
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap();
        let mut server_nonce = [0u8; 32];
        rng.fill(&mut server_nonce).unwrap();

        let shared = agree_ephemeral(
            server_priv,
            &UnparsedPublicKey::new(&X25519, &client_pub),
            |s| s.to_vec(),
        )
        .unwrap();
        let transcript =
            compute_transcript_hash(&client_pub, &client_nonce, &server_pub, &server_nonce);
        let (c2s_key, s2c_key, c2s_iv, s2c_iv) = derive_session_keys(&shared, &transcript)?;

        let signing_key = rustls::crypto::ring::sign::any_supported_type(key).unwrap();
        let signer = signing_key.choose_scheme(&schemes).unwrap();
        let mut sig = signer.sign(&build_server_verify_input(&transcript)).unwrap();
        if tamper_sig {
            sig[0] ^= 0xFF;
        }

        let mut body = BytesMut::new();
        body.put_u16(u16::from(signer.scheme()));
        body.put_u16(sig.len() as u16);
        body.put_slice(&sig);
        body.put_u16(certs.len() as u16);
        for cert in certs {
            body.put_u32(cert.as_ref().len() as u32);
            body.put_slice(cert.as_ref());
        }

        let send_cipher = FrameCipher::new(&s2c_key, s2c_iv, 1)?;
        let recv_cipher = FrameCipher::new(&c2s_key, c2s_iv, 0)?;
        let sealed = send_cipher.seal_with_aad(0, &transcript, &body)?;
        let mut hello = BytesMut::with_capacity(65 + sealed.len());
        hello.put_u8(PROTOCOL_VERSION);
        hello.put_slice(&server_pub);
        hello.put_slice(&server_nonce);
        hello.put_slice(&sealed);
        ws.send(Message::Binary(hello.freeze())).await?;
        Ok((send_cipher, recv_cipher))
    }

    #[tokio::test]
    async fn client_handshake_verifies_fingerprint_and_rejects_bad_cert_or_sig() {
        let (cert, key) = generate_deterministic_cert("ws-crypto-test").unwrap();
        let fingerprint: [u8; 32] = Sha256::digest(cert.as_ref()).into();

        // 1. Valid fingerprint + valid signature succeeds and exchanges encrypted frames
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cert_clone = cert.clone();
        let key_clone = key.clone_key();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            let (mut send_c, mut recv_c) =
                mock_server_handshake(&mut ws, &[cert_clone], &key_clone, false)
                    .await
                    .unwrap();
            let msg = match ws.next().await.unwrap().unwrap() {
                Message::Binary(d) => recv_c.decrypt(&d).unwrap(),
                other => panic!("unexpected {other:?}"),
            };
            assert_eq!(msg.as_ref(), b"client-msg");
            ws.send(Message::Binary(send_c.encrypt(b"server-msg").unwrap()))
                .await
                .unwrap();
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let url = format!("ws://127.0.0.1:{}{}", addr.port(), DEFAULT_WS_PATH);
        let (mut ws, _) = client_async(url, tcp).await.unwrap();
        let (mut send_c, mut recv_c) = client_handshake(
            &mut ws,
            &CertValidationMode::VerifyFingerprint(fingerprint),
            "127.0.0.1",
        )
        .await
        .unwrap();
        ws.send(Message::Binary(send_c.encrypt(b"client-msg").unwrap()))
            .await
            .unwrap();
        let reply = match ws.next().await.unwrap().unwrap() {
            Message::Binary(d) => recv_c.decrypt(&d).unwrap(),
            other => panic!("unexpected {other:?}"),
        };
        assert_eq!(reply.as_ref(), b"server-msg");
        server.await.unwrap();

        // 2. Wrong fingerprint is rejected
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cert_clone = cert.clone();
        let key_clone = key.clone_key();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            let _ = mock_server_handshake(&mut ws, &[cert_clone], &key_clone, false).await;
        });
        let tcp = TcpStream::connect(addr).await.unwrap();
        let url = format!("ws://127.0.0.1:{}{}", addr.port(), DEFAULT_WS_PATH);
        let (mut ws, _) = client_async(url, tcp).await.unwrap();
        assert!(
            client_handshake(
                &mut ws,
                &CertValidationMode::VerifyFingerprint([0xAA; 32]),
                "127.0.0.1",
            )
            .await
            .is_err()
        );
        let _ = server.await;

        // 3. Tampered signature is rejected even with matching fingerprint
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            let _ = mock_server_handshake(&mut ws, &[cert], &key, true).await;
        });
        let tcp = TcpStream::connect(addr).await.unwrap();
        let url = format!("ws://127.0.0.1:{}{}", addr.port(), DEFAULT_WS_PATH);
        let (mut ws, _) = client_async(url, tcp).await.unwrap();
        assert!(
            client_handshake(
                &mut ws,
                &CertValidationMode::VerifyFingerprint(fingerprint),
                "127.0.0.1",
            )
            .await
            .is_err()
        );
        let _ = server.await;
    }

    #[test]
    fn frame_cipher_slab_reuse_and_in_place_decrypt_bytes() {
        let key = [0x5Au8; 32];
        let iv = [0x22u8; 12];
        let mut enc = FrameCipher::new(&key, iv, 0).unwrap();
        let mut dec = FrameCipher::new(&key, iv, 0).unwrap();

        for i in 0u32..80 {
            let payload = vec![(i & 0xFF) as u8; 1400];
            let ct = enc.encrypt(&payload).unwrap();
            if i % 2 == 0 {
                // Unique Bytes exercises zero-alloc in-place decrypt_bytes
                let unique = Bytes::from(ct.to_vec());
                let plain = dec.decrypt_bytes(unique).unwrap();
                assert_eq!(plain.as_ref(), payload.as_slice());
            } else {
                // Cloned Bytes exercises shared fallback path without mutating sibling
                let keep = ct.clone();
                let plain = dec.decrypt_bytes(ct).unwrap();
                assert_eq!(plain.as_ref(), payload.as_slice());
                assert_eq!(keep.len(), payload.len() + AEAD_TAG_LEN);
            }
        }
    }
}
