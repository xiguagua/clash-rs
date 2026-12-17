use async_trait::async_trait;
use std::{io, sync::Arc};
use tokio::io::{AsyncRead, AsyncWrite};

use super::{
    Transport, VisionOptions,
    splice_tls::{SplicableTlsStream, record_reads},
};
use crate::{
    common::{
        errors::map_io_error,
        tls::{DefaultTlsVerifier, build_tls_client_config},
        tls_fingerprint::ClientFingerprint,
    },
    proxy::AnyStream,
};

#[derive(Default)]
pub struct TLSOptions {
    pub skip_cert_verify: bool,
    pub sni: String,
    pub alpn: Vec<String>,
    /// File path or inline PEM client certificate for mTLS.
    /// Must be set together with `tls_key`.
    pub tls_cert: Option<String>,
    /// File path or inline PEM client private key for mTLS.
    /// Must be set together with `tls_cert`.
    pub tls_key: Option<String>,
    /// The browser whose ClientHello to imitate.
    pub client_fingerprint: Option<ClientFingerprint>,
    /// SHA-256 of the server's certificate. Replaces the other checks.
    pub fingerprint: Option<String>,
}

pub struct Client {
    pub sni: String,
    /// Cached connector built once at construction time.
    /// Sharing this across connections enables TLS session resumption
    /// (both TLS 1.2 session IDs/tickets and TLS 1.3 PSK resumption),
    /// which saves a full round-trip on every subsequent connection to the
    /// same proxy server.
    connector: tokio_rustls::TlsConnector,
}

impl Client {
    pub fn new(opts: TLSOptions) -> io::Result<Self> {
        let verifier = Arc::new(DefaultTlsVerifier::new(
            opts.fingerprint,
            opts.skip_cert_verify,
        ));
        let mut tls_config = build_tls_client_config(
            verifier,
            opts.tls_cert.as_deref(),
            opts.tls_key.as_deref(),
            opts.client_fingerprint,
        )?;

        if !opts.alpn.is_empty() {
            tls_config.alpn_protocols =
                opts.alpn.into_iter().map(String::into_bytes).collect();
        }

        if std::env::var("SSLKEYLOGFILE").is_ok() {
            tls_config.key_log = Arc::new(rustls::KeyLogFile::new());
        }

        let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_config));

        Ok(Self {
            sni: opts.sni,
            connector,
        })
    }
}

#[async_trait]
impl Transport for Client {
    async fn proxy_stream(&self, stream: AnyStream) -> io::Result<AnyStream> {
        Ok(Box::new(self.connect(stream).await?))
    }

    /// Same handshake, but splice-capable for `xtls-rprx-vision`: an Xray
    /// server leaves the outer TLS layer for its downlink exactly as it does
    /// behind Reality, so the stream is handed out with a `VisionOptions`
    /// read flag (see `reality::Client::proxy_stream_spliced`).
    async fn proxy_stream_spliced(
        &self,
        stream: AnyStream,
    ) -> io::Result<(AnyStream, Option<VisionOptions>)> {
        let tls_stream = self.connect(record_reads(stream)).await?;
        let (splicable, opts) = SplicableTlsStream::new(tls_stream);
        Ok((Box::new(splicable), Some(opts)))
    }
}

impl Client {
    async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
    ) -> io::Result<tokio_rustls::client::TlsStream<S>> {
        let dns_name =
            rustls::pki_types::ServerName::try_from(self.sni.as_str().to_owned())
                .map_err(map_io_error)?;

        self.connector.connect(dns_name, stream).await
    }
}

impl<S: crate::proxy::ProxyStream> crate::proxy::ProxyStream
    for tokio_rustls::client::TlsStream<S>
{
}
impl<S: crate::proxy::ProxyStream> crate::proxy::ProxyStream
    for tokio_rustls::server::TlsStream<S>
{
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        common::{
            tls::resolve_server_cert_and_key,
            utils::{encode_hex, sha256},
        },
        proxy::transport::Transport,
    };

    #[tokio::test]
    async fn fingerprint_pins_the_certificate() -> anyhow::Result<()> {
        crate::setup_default_crypto_provider();
        let (certs, key) = resolve_server_cert_and_key(None, None, "test")?;
        let pin = encode_hex(&sha256(&certs[0]));
        let server = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)?;
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));

        for (fingerprint, trusted) in [
            (Some(pin), true),
            (Some("00".repeat(32)), false),
            (None, false),
        ] {
            let client = Client::new(TLSOptions {
                sni: "localhost".to_owned(),
                fingerprint,
                ..Default::default()
            })?;
            let (near, far) = tokio::io::duplex(1 << 16);
            let (result, _) = tokio::join!(
                client.proxy_stream(Box::new(near)),
                acceptor.accept(far)
            );
            assert_eq!(result.is_ok(), trusted);
        }
        Ok(())
    }
}
