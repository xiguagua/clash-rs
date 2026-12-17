use crate::{
    common::tls_fingerprint::ClientFingerprint,
    config::internal::proxy::OutboundVless,
    proxy::{
        HandlerCommonOptions,
        converters::utils::{Network, build_transport},
        transport::{RealityClient, TLSOptions, TlsClient, TransportLayer},
        vless::{Handler, HandlerOptions},
    },
};
use tracing::warn;

impl TryFrom<OutboundVless> for Handler {
    type Error = crate::Error;

    fn try_from(value: OutboundVless) -> Result<Self, Self::Error> {
        (&value).try_into()
    }
}

impl TryFrom<&OutboundVless> for Handler {
    type Error = crate::Error;

    fn try_from(s: &OutboundVless) -> Result<Self, Self::Error> {
        let skip_cert_verify = s.skip_cert_verify.unwrap_or_default();
        if skip_cert_verify {
            warn!(
                "skipping TLS cert verification for {}",
                s.common_opts.server
            );
        }

        let client_fingerprint = ClientFingerprint::from_config(
            s.client_fingerprint.as_deref(),
            &s.common_opts.name,
        );

        let network = Network {
            kind: s.network.as_deref(),
            sni: s.server_name.as_ref(),
            ws: s.ws_opts.as_ref(),
            h2: s.h2_opts.as_ref(),
            grpc: s.grpc_opts.as_ref(),
            xhttp: s.xhttp_opts.as_ref(),
        };
        let tls: Option<TransportLayer> = if let Some(ref reality_opts) =
            s.reality_opts
        {
            // vless with reality

            // reality public-key bytes
            let pk_bytes =
                super::utils::decode_base64_public_key(&reality_opts.public_key)?;

            // reality short id bytes
            let short_id = super::utils::decode_short_id(
                reality_opts.short_id.as_deref().unwrap_or_default(),
            )?;

            // SNI
            let sni = s
                .server_name
                .clone()
                .unwrap_or_else(|| s.common_opts.server.clone());

            Some(TransportLayer::Reality(RealityClient::new(
                sni,
                pk_bytes,
                short_id,
                client_fingerprint,
            )))
        } else if s.tls.unwrap_or_default() {
            Some(TransportLayer::Tls(TlsClient::new(TLSOptions {
                skip_cert_verify,
                tls_cert: s.tls_cert.clone(),
                tls_key: s.tls_key.clone(),
                client_fingerprint,
                ..network.tls_options(&s.common_opts)
            })?))
        } else {
            None
        };

        Ok(Handler::new(HandlerOptions {
            name: s.common_opts.name.to_owned(),
            common_opts: HandlerCommonOptions {
                connector: s.common_opts.connect_via.clone(),
            },
            server: s.common_opts.server.to_owned(),
            port: s.common_opts.port,
            uuid: s.uuid.clone(),
            udp: s.udp.unwrap_or(true),
            transport: build_transport(&network, &s.common_opts)?,
            tls,
            flow: s.flow.clone(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::internal::proxy::CommonConfigOptions;

    #[test]
    fn test_vless_network_tcp() {
        crate::setup_default_crypto_provider();
        // Test that network: tcp is accepted and results in successful parsing
        let config = OutboundVless {
            common_opts: CommonConfigOptions {
                name: "test-tcp".to_string(),
                server: "example.com".to_string(),
                port: 443,
                ..Default::default()
            },
            uuid: "test-uuid".to_string(),
            udp: Some(true),
            tls: Some(true),
            skip_cert_verify: Some(true),
            server_name: Some("example.com".to_string()),
            network: Some("tcp".to_string()),
            ws_opts: None,
            h2_opts: None,
            grpc_opts: None,
            ..Default::default()
        };

        let handler = Handler::try_from(&config);
        assert!(
            handler.is_ok(),
            "VLess handler with network: tcp should parse successfully"
        );
    }

    #[test]
    fn test_vless_network_none() {
        crate::setup_default_crypto_provider();
        // Test that omitting network field also results in successful parsing
        let config = OutboundVless {
            common_opts: CommonConfigOptions {
                name: "test-none".to_string(),
                server: "example.com".to_string(),
                port: 443,
                ..Default::default()
            },
            uuid: "test-uuid".to_string(),
            udp: Some(true),
            tls: Some(true),
            skip_cert_verify: Some(true),
            server_name: Some("example.com".to_string()),
            network: None,
            ws_opts: None,
            h2_opts: None,
            grpc_opts: None,
            ..Default::default()
        };

        let handler = Handler::try_from(&config);
        assert!(
            handler.is_ok(),
            "VLess handler without network field should parse successfully"
        );
    }

    #[test]
    fn test_vless_network_invalid() {
        // Test that invalid network types are rejected
        let config = OutboundVless {
            common_opts: CommonConfigOptions {
                name: "test-invalid".to_string(),
                server: "example.com".to_string(),
                port: 443,
                ..Default::default()
            },
            uuid: "test-uuid".to_string(),
            udp: Some(true),
            tls: Some(true),
            skip_cert_verify: Some(true),
            server_name: Some("example.com".to_string()),
            network: Some("invalid-network".to_string()),
            ws_opts: None,
            h2_opts: None,
            grpc_opts: None,
            ..Default::default()
        };

        let handler = Handler::try_from(&config);
        assert!(
            handler.is_err(),
            "VLess handler with invalid network should fail"
        );
        let err = handler.unwrap_err();
        assert!(
            err.to_string().contains("unsupported network"),
            "Error should mention unsupported network"
        );
    }

    #[test]
    fn test_vless_network_xhttp() {
        crate::setup_default_crypto_provider();
        use crate::config::internal::proxy::XhttpOpt;
        let config = OutboundVless {
            common_opts: CommonConfigOptions {
                name: "test-xhttp".to_string(),
                server: "example.com".to_string(),
                port: 443,
                ..Default::default()
            },
            uuid: "test-uuid".to_string(),
            udp: Some(true),
            tls: Some(true),
            skip_cert_verify: Some(true),
            server_name: Some("example.com".to_string()),
            network: Some("xhttp".to_string()),
            xhttp_opts: Some(XhttpOpt {
                path: Some("/xhttp-path".to_string()),
                host: Some("example.com".to_string()),
                mode: Some("auto".to_string()),
                headers: None,
                x_padding_bytes: Some("100-200".to_string()),
            }),
            ..Default::default()
        };

        let handler = Handler::try_from(&config);
        assert!(
            handler.is_ok(),
            "VLess handler with xhttp network should parse successfully"
        );
    }

    #[test]
    fn reality_short_id_is_optional() {
        for short_id in ["", "short-id:", "short-id: abcd"] {
            let config: OutboundVless = serde_yaml::from_str(&format!(
                "name: test\nserver: example.com\nport: 443\nuuid: \
                 test-uuid\nreality-opts:\n  public-key: {}\n  {short_id}\n",
                "A".repeat(43)
            ))
            .unwrap();
            Handler::try_from(&config).unwrap();
        }
    }
}
