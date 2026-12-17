//! Makes our ClientHello look like a browser's, for `client-fingerprint`.

use std::{io, sync::Arc};

use rustls::{
    ClientConfig, NamedGroup, RawExtension, SignatureScheme,
    client::ClientHelloProfile, crypto::CryptoProvider,
};
use tracing::warn;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientFingerprint {
    /// Chrome 160.
    Chrome,
}

/// In Chrome's order. rustls does not support the last six, so the handshake
/// fails if a server picks one of them.
const CHROME_CIPHER_SUITES: [u16; 15] = [
    0x1301, // TLS_AES_128_GCM_SHA256
    0x1302, // TLS_AES_256_GCM_SHA384
    0x1303, // TLS_CHACHA20_POLY1305_SHA256
    0xc02b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    0xc02f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    0xc02c, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
    0xc030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    0xcca9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305
    0xcca8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305
    0xc013, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
    0xc014, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
    0x009c, // TLS_RSA_WITH_AES_128_GCM_SHA256
    0x009d, // TLS_RSA_WITH_AES_256_GCM_SHA384
    0x002f, // TLS_RSA_WITH_AES_128_CBC_SHA
    0x0035, // TLS_RSA_WITH_AES_256_CBC_SHA
];

const CHROME_NAMED_GROUPS: [NamedGroup; 4] = [
    NamedGroup::X25519MLKEM768,
    NamedGroup::X25519,
    NamedGroup::secp256r1,
    NamedGroup::secp384r1,
];

const CHROME_SIGNATURE_SCHEMES: [SignatureScheme; 11] = [
    SignatureScheme::ML_DSA_44,
    SignatureScheme::ML_DSA_65,
    SignatureScheme::ML_DSA_87,
    SignatureScheme::ECDSA_NISTP256_SHA256,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PKCS1_SHA256,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PKCS1_SHA512,
];

impl ClientFingerprint {
    /// Reads the `client-fingerprint` of `proxy`.
    pub fn from_config(value: Option<&str>, proxy: &str) -> Option<Self> {
        match value?.trim().to_ascii_lowercase().as_str() {
            "" | "none" => None,
            "chrome" | "edge" | "android" | "360" | "qq" | "random"
            | "randomized" => Some(Self::Chrome),
            other => {
                warn!("client-fingerprint {other} of {proxy} is not supported");
                None
            }
        }
    }

    /// The default provider with the browser's key exchange groups.
    pub fn crypto_provider(self) -> io::Result<Arc<CryptoProvider>> {
        let base = CryptoProvider::get_default()
            .ok_or_else(|| io::Error::other("no default crypto provider"))?;
        let kx_groups = CHROME_NAMED_GROUPS
            .iter()
            .filter_map(|name| {
                base.kx_groups.iter().find(|group| group.name() == *name)
            })
            .copied()
            .collect();
        Ok(Arc::new(CryptoProvider {
            kx_groups,
            ..CryptoProvider::clone(base)
        }))
    }

    /// Sets the rest of the ClientHello, and the browser's ALPN.
    pub fn apply(self, config: &mut ClientConfig) {
        config.client_hello_profile = Arc::new(ClientHelloProfile {
            grease: true,
            grease_ech: true,
            cipher_suites: Some(CHROME_CIPHER_SUITES.to_vec()),
            signature_schemes: Some(CHROME_SIGNATURE_SCHEMES.to_vec()),
            extensions: vec![
                // signed_certificate_timestamp
                RawExtension::empty(0x0012),
                // application_settings, for h2
                RawExtension {
                    typ: 0x44cd,
                    payload: b"\x00\x03\x02h2".to_vec(),
                },
                // renegotiation_info
                RawExtension {
                    typ: 0xff01,
                    payload: vec![0],
                },
            ],
        });
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Context;
    use rustls::{ClientConnection, pki_types::ServerName};

    use super::*;
    use crate::{
        common::tls::{DefaultTlsVerifier, build_tls_client_config},
        proxy::transport::RealityClient,
        setup_default_crypto_provider,
    };

    const GREASE: u16 = 0x0a0a;

    /// What can be compared between two ClientHellos. All GREASE values are
    /// replaced by the same one.
    #[derive(Debug, PartialEq)]
    struct Hello {
        /// Record version, message version, session id length.
        header: (u16, u16, usize),
        cipher_suites: Vec<u16>,
        compression: Vec<u8>,
        /// In the order sent.
        extensions: Vec<(u16, Vec<u8>)>,
    }

    fn take<'a>(input: &mut &'a [u8], len: usize) -> anyhow::Result<&'a [u8]> {
        let (taken, rest) = input.split_at_checked(len).context("too short")?;
        *input = rest;
        Ok(taken)
    }

    fn number(input: &mut &[u8], len: usize) -> anyhow::Result<usize> {
        Ok(take(input, len)?
            .iter()
            .fold(0, |n, byte| n << 8 | usize::from(*byte)))
    }

    /// A value with its length in front, in `len` bytes.
    fn vector<'a>(input: &mut &'a [u8], len: usize) -> anyhow::Result<&'a [u8]> {
        let len = number(input, len)?;
        take(input, len)
    }

    fn value(input: &mut &[u8]) -> anyhow::Result<u16> {
        let value = number(input, 2)? as u16;
        let [high, low] = value.to_be_bytes();
        Ok(if high == low && low & 0xf == 0xa {
            GREASE
        } else {
            value
        })
    }

    fn values(mut input: &[u8]) -> anyhow::Result<Vec<u16>> {
        let mut values = vec![];
        while !input.is_empty() {
            values.push(value(&mut input)?);
        }
        Ok(values)
    }

    fn parse(mut record: &[u8]) -> anyhow::Result<Hello> {
        let input = &mut record;
        number(input, 1)?;
        let record_version = value(input)?;
        // Record length, message type and message length.
        take(input, 6)?;
        let version = value(input)?;
        take(input, 32)?;
        let header = (record_version, version, vector(input, 1)?.len());
        let cipher_suites = values(vector(input, 2)?)?;
        let compression = vector(input, 1)?.to_vec();

        let mut list = vector(input, 2)?;
        let mut extensions = vec![];
        while !list.is_empty() {
            let typ = value(&mut list)?;
            let mut body = vector(&mut list, 2)?;
            // Keep what does not depend on the connection.
            let body = match typ {
                // supported_groups and signature_algorithms
                0x000a | 0x000d => {
                    format!("{:x?}", values(vector(&mut body, 2)?)?).into()
                }
                // supported_versions
                0x002b => format!("{:x?}", values(vector(&mut body, 1)?)?).into(),
                // key_share
                0x0033 => {
                    let mut list = vector(&mut body, 2)?;
                    let mut shares = vec![];
                    while !list.is_empty() {
                        shares
                            .push((value(&mut list)?, vector(&mut list, 2)?.len()));
                    }
                    format!("{shares:x?}").into()
                }
                // encrypted_client_hello: type and suite, then the key length.
                0xfe0d => {
                    let mut kept = take(&mut body, 5)?.to_vec();
                    take(&mut body, 1)?;
                    kept.push(vector(&mut body, 2)?.len() as u8);
                    let payload = vector(&mut body, 2)?.len();
                    assert!([144, 176, 208, 240].contains(&payload), "{payload}");
                    kept
                }
                _ => body.to_vec(),
            };
            extensions.push((typ, body));
        }
        Ok(Hello {
            header,
            cipher_suites,
            compression,
            extensions,
        })
    }

    fn tls_config(
        fingerprint: Option<ClientFingerprint>,
    ) -> io::Result<ClientConfig> {
        setup_default_crypto_provider();
        let verifier = Arc::new(DefaultTlsVerifier::new(None, true));
        build_tls_client_config(verifier, None, None, fingerprint)
    }

    fn capture(config: ClientConfig) -> anyhow::Result<Hello> {
        let mut conn = ClientConnection::new(
            Arc::new(config),
            ServerName::try_from("www.example.com")?,
        )?;
        let mut record = vec![];
        conn.write_tls(&mut record)?;
        parse(&record)
    }

    #[test]
    fn chrome_hello_matches_a_captured_one() -> anyhow::Result<()> {
        // Chromium 160.0.8195.19 opening https://www.example.com:18443/.
        let mut chrome = parse(include_bytes!(
            "../../tests/data/chrome_160_client_hello.bin"
        ))?;
        let fingerprint = Some(ClientFingerprint::Chrome);
        let mut tls = capture(tls_config(fingerprint)?)?;
        let reality =
            RealityClient::new(String::new(), [9; 32], vec![1], fingerprint);
        let mut reality = capture(reality.tls_config()?)?;

        for hello in [&mut chrome, &mut tls, &mut reality] {
            // Only the GREASE extensions have a fixed place.
            assert_eq!(hello.extensions.first(), Some(&(GREASE, vec![])));
            assert_eq!(hello.extensions.last(), Some(&(GREASE, vec![0])));
            hello.extensions.sort();
        }
        assert_eq!(tls, chrome);
        assert_eq!(reality, chrome);
        Ok(())
    }

    #[test]
    fn no_fingerprint_adds_nothing() -> anyhow::Result<()> {
        let hello = capture(tls_config(None)?)?;
        assert!(!hello.cipher_suites.contains(&GREASE));
        for typ in [GREASE, 0x0012, 0x44cd, 0xfe0d, 0xff01] {
            assert!(hello.extensions.iter().all(|(sent, _)| *sent != typ));
        }
        Ok(())
    }

    #[test]
    fn reads_the_config_value() {
        let read = |value| ClientFingerprint::from_config(Some(value), "test");
        for value in ["chrome", "Chrome", "edge", "random"] {
            assert_eq!(read(value), Some(ClientFingerprint::Chrome));
        }
        for value in ["", "none", "firefox"] {
            assert_eq!(read(value), None);
        }
    }
}
