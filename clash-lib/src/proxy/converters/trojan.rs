use tracing::warn;

const DEFAULT_ALPN: [&str; 2] = ["h2", "http/1.1"];
const DEFAULT_WS_ALPN: [&str; 1] = ["http/1.1"];

use crate::{
    Error,
    config::internal::proxy::OutboundTrojan,
    proxy::{
        HandlerCommonOptions,
        converters::utils::{Network, build_transport},
        transport::{TLSOptions, TlsClient, TransportLayer},
        trojan::{Handler, HandlerOptions},
    },
};

impl TryFrom<OutboundTrojan> for Handler {
    type Error = crate::Error;

    fn try_from(value: OutboundTrojan) -> Result<Self, Self::Error> {
        (&value).try_into()
    }
}

impl TryFrom<&OutboundTrojan> for Handler {
    type Error = crate::Error;

    fn try_from(s: &OutboundTrojan) -> Result<Self, Self::Error> {
        let skip_cert_verify = s.skip_cert_verify.unwrap_or_default();
        if skip_cert_verify {
            warn!(
                "skipping TLS cert verification for {}",
                s.common_opts.server
            );
        }

        let h = Handler::new(HandlerOptions {
            name: s.common_opts.name.to_owned(),
            common_opts: HandlerCommonOptions {
                connector: s.common_opts.connect_via.clone(),
            },
            server: s.common_opts.server.to_owned(),
            port: s.common_opts.port,
            password: s.password.clone(),
            udp: s.udp.unwrap_or_default(),
            tls: {
                let client = TlsClient::new(TLSOptions {
                    skip_cert_verify,
                    sni: s.sni.as_ref().unwrap_or(&s.common_opts.server).clone(),
                    alpn: s.alpn.clone().unwrap_or_else(|| {
                        let alpn: &[&str] = match s.network.as_deref() {
                            Some("ws") => &DEFAULT_WS_ALPN,
                            _ => &DEFAULT_ALPN,
                        };
                        alpn.iter().map(|x| x.to_string()).collect()
                    }),
                    tls_cert: s.tls_cert.clone(),
                    tls_key: s.tls_key.clone(),
                    ..Default::default()
                })?;
                Some(TransportLayer::Tls(client))
            },
            transport: match s.network.as_deref() {
                Some(x) if !matches!(x, "tcp" | "ws" | "grpc") => {
                    return Err(Error::InvalidConfig(format!(
                        "unsupported trojan network: {x}"
                    )));
                }
                kind => build_transport(
                    &Network {
                        kind,
                        sni: s.sni.as_ref(),
                        ws: s.ws_opts.as_ref(),
                        grpc: s.grpc_opts.as_ref(),
                        ..Default::default()
                    },
                    &s.common_opts,
                )?,
            },
        });
        Ok(h)
    }
}
