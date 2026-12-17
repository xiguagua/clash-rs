use std::{collections::HashMap, net::Ipv6Addr};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use http::uri::{Authority, InvalidUri};

use crate::{
    Error,
    config::proxy::{CommonConfigOptions, GrpcOpt, H2Opt, WsOpt, XhttpOpt},
    proxy::transport::{
        self, GrpcClient, H2Client, TLSOptions, TransportLayer, WsClient,
        XhttpClient,
    },
};

/// The `network` of a proxy, with the options of each kind.
#[derive(Default)]
pub struct Network<'a> {
    pub kind: Option<&'a str>,
    pub sni: Option<&'a String>,
    pub ws: Option<&'a WsOpt>,
    pub h2: Option<&'a H2Opt>,
    pub grpc: Option<&'a GrpcOpt>,
    pub xhttp: Option<&'a XhttpOpt>,
}

impl Network<'_> {
    /// The server name and ALPN that TLS below this network needs.
    pub fn tls_options(&self, common: &CommonConfigOptions) -> TLSOptions {
        let (host, alpn) = match self.kind {
            Some("ws") => (
                self.ws.and_then(|opts| host_header(&opts.headers)),
                vec!["http/1.1".to_owned()],
            ),
            Some("xhttp" | "splithttp") => (
                self.xhttp.and_then(|opts| {
                    opts.host.as_ref().or_else(|| host_header(&opts.headers))
                }),
                vec!["h2".to_owned()],
            ),
            Some("h2" | "grpc") => (None, vec!["h2".to_owned()]),
            _ => (None, vec![]),
        };
        TLSOptions {
            sni: self
                .sni
                .cloned()
                .or_else(|| host.map(|host| without_port(host)))
                .unwrap_or_else(|| common.server.clone()),
            alpn,
            ..Default::default()
        }
    }
}

/// The name or address in a `Host` value. TLS takes no port or brackets.
fn without_port(host: &str) -> String {
    match host.parse::<Authority>() {
        Ok(authority) => authority.host().trim_matches(['[', ']']).to_owned(),
        Err(_) => host.to_owned(),
    }
}

/// `host` as URIs and `Host` headers write it: an IPv6 address in brackets.
fn uri_host(host: &str) -> String {
    match host.parse::<Ipv6Addr>() {
        Ok(ip) => format!("[{ip}]"),
        Err(_) => host.to_owned(),
    }
}

fn host_header(headers: &Option<HashMap<String, String>>) -> Option<&String> {
    headers
        .as_ref()?
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v)
}

/// Builds the layer that carries the proxy protocol. Plain TCP has none.
pub fn build_transport(
    network: &Network<'_>,
    common: &CommonConfigOptions,
) -> Result<Option<TransportLayer>, Error> {
    fn required<T>(opts: Option<T>, kind: &str) -> Result<T, Error> {
        opts.ok_or_else(|| {
            Error::InvalidConfig(format!("{kind}-opts is required for {kind}"))
        })
    }
    let Some(kind) = network.kind else {
        return Ok(None);
    };
    let invalid =
        |e: InvalidUri| Error::InvalidConfig(format!("invalid {kind} options: {e}"));

    Ok(Some(match kind {
        "tcp" => return Ok(None),
        "ws" => TransportLayer::Ws(
            (network.sni, required(network.ws, kind)?, common).into(),
        ),
        "h2" => TransportLayer::H2(
            (required(network.h2, kind)?, common)
                .try_into()
                .map_err(invalid)?,
        ),
        "grpc" => TransportLayer::Grpc(
            (network.sni.cloned(), required(network.grpc, kind)?, common)
                .try_into()
                .map_err(invalid)?,
        ),
        "xhttp" | "splithttp" => TransportLayer::Xhttp(
            (network.xhttp.unwrap_or(&Default::default()), common)
                .try_into()
                .map_err(invalid)?,
        ),
        _ => {
            return Err(Error::InvalidConfig(format!(
                "unsupported network: {kind}"
            )));
        }
    }))
}

impl From<(Option<&String>, &WsOpt, &CommonConfigOptions)> for WsClient {
    fn from(opt: (Option<&String>, &WsOpt, &CommonConfigOptions)) -> Self {
        let (sni, x, common) = opt;
        let path = x.path.as_ref().map(|x| x.to_owned()).unwrap_or_default();
        let mut headers = x.headers.clone().unwrap_or_default();
        if host_header(&x.headers).is_none() {
            let host = sni.unwrap_or(&common.server);
            headers.insert("Host".to_owned(), uri_host(host));
        }
        let max_early_data = x.max_early_data.unwrap_or_default() as usize;
        let early_data_header_name = x
            .early_data_header_name
            .as_ref()
            .map(|x| x.to_owned())
            .unwrap_or_default();

        transport::WsClient::new(
            uri_host(&common.server),
            common.port,
            path,
            headers,
            None,
            max_early_data,
            early_data_header_name,
        )
    }
}

impl TryFrom<(Option<String>, &GrpcOpt, &CommonConfigOptions)> for GrpcClient {
    type Error = InvalidUri;

    fn try_from(
        opt: (Option<String>, &GrpcOpt, &CommonConfigOptions),
    ) -> Result<Self, Self::Error> {
        let (sni, x, common) = opt;
        let client = transport::GrpcClient::new(
            sni.as_ref().unwrap_or(&common.server).to_owned(),
            format!("/{}", x.grpc_service_name.as_deref().unwrap_or_default())
                .try_into()?,
        );
        Ok(client)
    }
}

impl TryFrom<(&H2Opt, &CommonConfigOptions)> for H2Client {
    type Error = InvalidUri;

    fn try_from(pair: (&H2Opt, &CommonConfigOptions)) -> Result<Self, Self::Error> {
        let (x, common) = pair;
        let host = x
            .host
            .as_ref()
            .map(|x| x.to_owned())
            .unwrap_or(vec![common.server.to_owned()]);
        let path = x.path.as_ref().map(|x| x.to_owned()).unwrap_or_default();

        Ok(H2Client::new(
            host,
            HashMap::new(),
            http::Method::GET,
            path.try_into()?,
        ))
    }
}

impl TryFrom<(&XhttpOpt, &CommonConfigOptions)> for XhttpClient {
    type Error = InvalidUri;

    fn try_from(
        pair: (&XhttpOpt, &CommonConfigOptions),
    ) -> Result<Self, Self::Error> {
        let (x, common) = pair;
        let host = x
            .host
            .as_ref()
            .or_else(|| host_header(&x.headers))
            .unwrap_or(&common.server)
            .clone();
        let path_str = x.path.as_deref().unwrap_or("/");
        let (path_part, query_part) = match path_str.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (path_str, None),
        };
        let mut normalized = if path_part.starts_with('/') {
            path_part.to_string()
        } else {
            format!("/{path_part}")
        };
        if !normalized.ends_with('/') {
            normalized.push('/');
        }
        let path = if let Some(q) = query_part {
            format!("{normalized}?{q}")
        } else {
            normalized
        };
        let mode = x.mode.clone().unwrap_or_else(|| "auto".to_owned());
        let headers = x.headers.clone().unwrap_or_default();
        let x_padding_bytes = x.x_padding_bytes.clone();

        Ok(transport::XhttpClient::new(
            host,
            path.try_into()?,
            mode,
            headers,
            x_padding_bytes,
        ))
    }
}

pub fn decode_base64_public_key(base64_public_key: &str) -> Result<[u8; 32], Error> {
    URL_SAFE_NO_PAD
        .decode(base64_public_key)
        .map_err(|e| {
            Error::InvalidConfig(format!("reality public-key base64: {e}"))
        })?
        .try_into()
        .map_err(|_| {
            Error::InvalidConfig("reality public-key must decode to 32 bytes".into())
        })
}

pub fn decode_short_id(hex_short_id: &str) -> Result<Vec<u8>, Error> {
    hex::decode(hex_short_id)
        .map_err(|e| Error::InvalidConfig(format!("reality short-id hex: {e}")))
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt;

    use super::*;
    use crate::proxy::transport::Transport;

    #[test]
    fn tls_server_name_falls_back_to_the_host_header() {
        let host = |name: &str| Some([("Host".into(), name.into())].into());
        let common = CommonConfigOptions {
            server: "server".into(),
            ..Default::default()
        };
        let (sni, ws, xhttp) = (
            "sni".to_owned(),
            WsOpt {
                headers: host("ws"),
                ..Default::default()
            },
            XhttpOpt {
                headers: host("xhttp"),
                ..Default::default()
            },
        );
        // The options of a network that is not in use do not count.
        for (kind, sni, expected) in [
            (None, None, "server"),
            (Some("tcp"), None, "server"),
            (Some("ws"), None, "ws"),
            (Some("xhttp"), None, "xhttp"),
            (Some("ws"), Some(&sni), "sni"),
        ] {
            let network = Network {
                kind,
                sni,
                ws: Some(&ws),
                xhttp: Some(&xhttp),
                ..Default::default()
            };
            assert_eq!(network.tls_options(&common).sni, expected);
        }
    }

    #[tokio::test]
    async fn websocket_requests_always_have_one_host() -> anyhow::Result<()> {
        let sni = "sni".to_owned();
        let host = |name: &str| Some([(name.into(), "header".into())].into());
        for (server, sni, headers, expected) in [
            ("server", None, None, "server"),
            ("server", Some(&sni), None, "sni"),
            ("server", Some(&sni), host("Host"), "header"),
            ("server", Some(&sni), host("host"), "header"),
            ("2001:db8::1", None, None, "[2001:db8::1]"),
        ] {
            let common = CommonConfigOptions {
                server: server.into(),
                port: 443,
                ..Default::default()
            };
            let ws = WsOpt {
                headers,
                ..Default::default()
            };
            let client = WsClient::from((sni, &ws, &common));
            let (stream, mut server) = tokio::io::duplex(4096);
            let client = tokio::spawn(async move {
                client.proxy_stream(Box::new(stream)).await.map(drop)
            });
            let mut request = vec![0; 4096];
            let n = server.read(&mut request).await?;
            let request = String::from_utf8(request[..n].to_vec())?;
            let hosts: Vec<_> = request
                .lines()
                .filter_map(|line| line.split_once(": "))
                .filter(|(name, _)| name.eq_ignore_ascii_case("host"))
                .map(|(_, value)| value)
                .collect();
            assert_eq!(hosts, [expected]);
            client.abort();
        }
        Ok(())
    }

    #[test]
    fn the_server_name_has_no_port() {
        for (host, expected) in [
            ("edge.test", "edge.test"),
            ("edge.test:8443", "edge.test"),
            ("192.0.2.1:8443", "192.0.2.1"),
            ("[2001:db8::1]:8443", "2001:db8::1"),
            ("[2001:db8::1]", "2001:db8::1"),
        ] {
            assert_eq!(without_port(host), expected);
        }
    }

    #[test]
    fn bad_transport_options_are_errors() -> Result<(), Error> {
        let common = CommonConfigOptions::default();
        let h2 = H2Opt {
            path: Some("a b".into()),
            ..Default::default()
        };
        let grpc = GrpcOpt {
            grpc_service_name: Some("a b".into()),
        };
        for kind in ["ws", "h2", "grpc", "quic"] {
            let network = Network {
                kind: Some(kind),
                h2: Some(&h2),
                grpc: Some(&grpc),
                ..Default::default()
            };
            assert!(build_transport(&network, &common).is_err(), "{kind}");
        }
        assert!(build_transport(&Network::default(), &common)?.is_none());
        Ok(())
    }

    #[test]
    fn test_xhttp_client_path_normalization() {
        let opt = XhttpOpt {
            path: Some("/xhttp".into()),
            host: Some("example.org".into()),
            mode: Some("auto".into()),
            headers: None,
            x_padding_bytes: None,
        };
        let common = CommonConfigOptions {
            server: "fallback.org".into(),
            ..Default::default()
        };

        let client =
            XhttpClient::try_from((&opt, &common)).expect("valid xhttp client");
        assert_eq!(client.path.as_str(), "/xhttp/");

        let opt_with_query = XhttpOpt {
            path: Some("xhttp?k=v".into()),
            ..opt
        };
        let client_query = XhttpClient::try_from((&opt_with_query, &common))
            .expect("valid xhttp client");
        assert_eq!(client_query.path.as_str(), "/xhttp/?k=v");
    }
}
