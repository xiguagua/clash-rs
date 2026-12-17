use erased_serde::Serialize as ErasedSerialize;
use std::{collections::HashMap, io, sync::Arc};

use async_trait::async_trait;
use bytes::{BufMut, BytesMut};
use tokio::io::AsyncWriteExt;
use tracing::{debug, warn};

use crate::{
    app::dns::ThreadSafeDNSResolver,
    impl_default_connector,
    proxy::{
        Connected, ConnectedDatagram, ConnectedStream, transport::TransportLayer,
    },
    session::{Session, SocksAddr},
};

use super::{
    AnyStream, ConnectorType, DialWithConnector, HandlerCommonOptions,
    OutboundHandler, OutboundType, PlainProxyAPIResponse,
    utils::{GLOBAL_DIRECT_CONNECTOR, RemoteConnector},
};
pub use pool::PoolOptions;
use pool::{Route, SessionPool};
use session::{CurrentPadding, Session as AnytlsSession};

mod framing;
pub mod inbound;
mod padding;
mod pool;
mod session;

/// UoT v2 connect mode: `u16 BE len | payload`; empty packets are valid.
pub(crate) fn new_datagram(
    stream: AnyStream,
    peer: crate::session::SocksAddr,
) -> super::datagram::FramedDatagram<super::datagram::LengthPacketCodec> {
    use super::datagram::{EmptyPacket, FramedDatagram, LengthPacketCodec};
    FramedDatagram::new(
        stream,
        LengthPacketCodec::new(peer, EmptyPacket::Deliver),
        "anytls",
    )
}

/// Default duplex buffer size (256KB). Can be overridden via
/// `experimental.anytls-duplex-buffer-size` in config.
pub(crate) const DEFAULT_DUPLEX_BUFFER_SIZE: usize = 256 * 1024;
/// Default relay buffer size (32KB). Can be overridden via
/// `experimental.anytls-relay-buffer-size` in config.
pub(crate) const DEFAULT_RELAY_BUFFER_SIZE: usize = 32 * 1024;

/// Global buffer size configuration. Uses AtomicUsize so it can be
/// updated on config reload (unlike OnceLock which is set-once).
static DUPLEX_BUFFER_SIZE: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(DEFAULT_DUPLEX_BUFFER_SIZE);
static RELAY_BUFFER_SIZE_CONFIG: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(DEFAULT_RELAY_BUFFER_SIZE);

/// Set the global AnyTLS buffer sizes. Called during config loading.
/// Validates sizes: `duplex` must be > 0, and `relay` must be in
/// `1..=u16::MAX`.
pub fn set_buffer_config(duplex: usize, relay: usize) {
    let duplex = if duplex > 0 {
        duplex
    } else {
        warn!(
            "invalid AnyTLS duplex buffer size: {}, using default {}",
            duplex, DEFAULT_DUPLEX_BUFFER_SIZE
        );
        DEFAULT_DUPLEX_BUFFER_SIZE
    };
    let relay = if (1..=u16::MAX as usize).contains(&relay) {
        relay
    } else {
        warn!(
            "invalid AnyTLS relay buffer size: {}, using default {}",
            relay, DEFAULT_RELAY_BUFFER_SIZE
        );
        DEFAULT_RELAY_BUFFER_SIZE
    };
    DUPLEX_BUFFER_SIZE.store(duplex, std::sync::atomic::Ordering::Release);
    RELAY_BUFFER_SIZE_CONFIG.store(relay, std::sync::atomic::Ordering::Release);
}

pub(crate) fn duplex_buffer_size() -> usize {
    DUPLEX_BUFFER_SIZE.load(std::sync::atomic::Ordering::Acquire)
}

pub(crate) fn relay_buffer_size() -> usize {
    RELAY_BUFFER_SIZE_CONFIG.load(std::sync::atomic::Ordering::Acquire)
}

pub struct HandlerOptions {
    pub name: String,
    pub common_opts: HandlerCommonOptions,
    pub server: String,
    pub port: u16,
    pub password: String,
    pub udp: bool,
    pub tls: Option<TransportLayer>,
    pub transport: Option<TransportLayer>,
    pub pool: PoolOptions,
}

pub struct Handler {
    opts: HandlerOptions,
    pool: Arc<SessionPool>,
    padding: Arc<CurrentPadding>,

    connector: std::sync::OnceLock<Arc<dyn RemoteConnector>>,
}

impl_default_connector!(Handler);

impl std::fmt::Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnyTLS")
            .field("name", &self.opts.name)
            .finish()
    }
}

impl Handler {
    const UDP_OVER_TCP_V2_MAGIC_ADDR: &str = "sp.v2.udp-over-tcp.arpa";

    pub fn new(mut opts: HandlerOptions) -> Self {
        Self {
            pool: Arc::new(SessionPool::new(std::mem::take(&mut opts.pool))),
            padding: Default::default(),
            opts,
            connector: Default::default(),
        }
    }

    async fn connect_session(&self, s: AnyStream) -> io::Result<Arc<AnytlsSession>> {
        let s = if let Some(tls_client) = self.opts.tls.as_ref() {
            tls_client.wrap(s).await?
        } else {
            s
        };

        let s = if let Some(transport) = self.opts.transport.as_ref() {
            transport.wrap(s).await?
        } else {
            s
        };

        AnytlsSession::connect(
            &self.opts.name,
            s,
            &self.opts.password,
            self.padding.clone(),
        )
        .await
    }

    /// Opens a stream to `destination` on an idle session, or on a new one.
    async fn open_pooled(
        &self,
        sess: &Session,
        destination: &SocksAddr,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<ConnectedStream> {
        let route = Route::from(sess);
        let put_back = || {
            let (pool, route) = (self.pool.clone(), route.clone());
            move |session| pool.put(session, route)
        };
        while let Some(session) = self.pool.take(&route) {
            match session.open_stream(destination, put_back()).await {
                Ok(stream) => return Ok(Connected::new(stream, self.name())),
                Err(err) => {
                    debug!("anytls {} idle session failed: {err}", self.name())
                }
            }
        }
        let Connected { io, chain, .. } = self
            .dial(sess, resolver, GLOBAL_DIRECT_CONNECTOR.as_ref())
            .await?;
        let session = self.connect_session(io).await?;
        let stream = session.open_stream(destination, put_back()).await?;
        Ok(Connected::via(stream, self.name(), chain))
    }

    /// Opens a stream to `destination` on a session of its own, because the
    /// proxy behind `connector` may change between requests.
    async fn open_with_connector(
        &self,
        sess: &Session,
        destination: &SocksAddr,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<ConnectedStream> {
        let Connected { io, chain, .. } =
            self.dial(sess, resolver, connector).await?;
        let session = self.connect_session(io).await?;
        let stream = session.open_stream(destination, drop).await?;
        Ok(Connected::via(stream, self.name(), chain))
    }

    async fn dial(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<ConnectedStream> {
        connector
            .connect_stream(
                resolver,
                self.opts.server.as_str(),
                self.opts.port,
                sess.iface.as_ref(),
                sess.so_mark,
            )
            .await
    }

    /// The dialer of this proxy, if it has a `dialer-proxy`.
    fn dialer(&self) -> Option<&dyn RemoteConnector> {
        let dialer = self.connector.get()?;
        debug!("{:?} is connecting via {:?}", self, dialer);
        Some(dialer.as_ref())
    }

    /// AnyTLS UDP follows udp-over-tcp v2:
    /// 1) open stream to sp.v2.udp-over-tcp.arpa
    /// 2) send connect request (isConnect + real udp destination)
    /// 3) exchange length-prefixed udp payloads.
    async fn start_uot(
        stream: ConnectedStream,
        destination: &SocksAddr,
    ) -> io::Result<ConnectedDatagram> {
        let Connected {
            io: mut stream,
            chain,
            carrier_len,
            rate_limit_buckets,
        } = stream;
        let request = Self::encode_uot_connect_request(destination);
        stream.write_all(&request).await?;
        stream.flush().await?;
        Ok(Connected {
            io: Box::new(new_datagram(stream, destination.clone())),
            chain,
            carrier_len,
            rate_limit_buckets,
        })
    }

    fn uot_destination() -> io::Result<SocksAddr> {
        SocksAddr::try_from((Self::UDP_OVER_TCP_V2_MAGIC_ADDR.to_owned(), 0))
    }

    fn encode_uot_connect_request(dst_addr: &crate::session::SocksAddr) -> BytesMut {
        let mut request = BytesMut::new();
        request.put_u8(1); // isConnect = true (UoT v2 connect mode)
        dst_addr.write_buf(&mut request);
        request
    }
}

#[async_trait]
impl OutboundHandler for Handler {
    fn name(&self) -> &str {
        &self.opts.name
    }

    fn server_name(&self) -> Option<&str> {
        Some(&self.opts.server)
    }

    fn proto(&self) -> OutboundType {
        OutboundType::Anytls
    }

    async fn support_udp(&self) -> bool {
        self.opts.udp
    }

    fn single_udp_destination(&self) -> bool {
        true
    }

    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<ConnectedStream> {
        match self.dialer() {
            Some(dialer) => {
                self.connect_stream_with_connector(sess, resolver, dialer)
                    .await
            }
            None => self.open_pooled(sess, &sess.destination, resolver).await,
        }
    }

    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<ConnectedDatagram> {
        if let Some(dialer) = self.dialer() {
            return self
                .connect_datagram_with_connector(sess, resolver, dialer)
                .await;
        }
        let stream = self
            .open_pooled(sess, &Self::uot_destination()?, resolver)
            .await?;
        Self::start_uot(stream, &sess.destination).await
    }

    async fn support_connector(&self) -> ConnectorType {
        ConnectorType::All
    }

    async fn connect_stream_with_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<ConnectedStream> {
        self.open_with_connector(sess, &sess.destination, resolver, connector)
            .await
    }

    async fn connect_datagram_with_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<ConnectedDatagram> {
        let stream = self
            .open_with_connector(
                sess,
                &Self::uot_destination()?,
                resolver,
                connector,
            )
            .await?;
        Self::start_uot(stream, &sess.destination).await
    }

    fn try_as_plain_handler(&self) -> Option<&dyn PlainProxyAPIResponse> {
        Some(self as _)
    }
}

#[async_trait]
impl PlainProxyAPIResponse for Handler {
    async fn as_map(&self) -> HashMap<String, Box<dyn ErasedSerialize + Send>> {
        let mut m = HashMap::new();
        m.insert("server".to_owned(), Box::new(self.opts.server.clone()) as _);
        m.insert("port".to_owned(), Box::new(self.opts.port) as _);
        if self.opts.tls.is_some() {
            m.insert("tls".to_owned(), Box::new(true) as _);
        }
        m
    }
}

#[cfg(test)]
mod tests {
    use futures::{SinkExt, StreamExt};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::{
        framing::{CMD_PSH, CMD_SYN, read_frame, write_frame},
        *,
    };
    use crate::{
        proxy::datagram::UdpPacket,
        session::{Session, SocksAddr},
    };

    #[cfg(docker_test)]
    use std::io::Write;

    #[cfg(docker_test)]
    use crate::{
        proxy::{
            transport::{self, TransportLayer},
            utils::test_utils::{
                Suite,
                config_helper::test_config_base_dir,
                consts::{IMAGE_SINGBOX, LOCAL_ADDR},
                docker_runner::{
                    DockerTestRunner, DockerTestRunnerBuilder, alloc_docker_port,
                },
                run_test_suites_and_cleanup,
            },
        },
        tests::initialize,
    };

    #[cfg(docker_test)]
    const ANYTLS_SERVER_CONFIG: &str = r#"{
    "log": {
        "level": "info"
    },
    "inbounds": [
        {
            "type": "anytls",
            "tag": "anytls-in",
            "listen": "0.0.0.0",
            "listen_port": 10002,
            "users": [
                {
                    "name": "user",
                    "password": "example"
                }
            ],
            "padding_scheme": ["stop=3", "0=40-50", "1=100-200", "2=300-400,c,500-600"],
            "tls": {
                "enabled": true,
                "certificate_path": "/etc/ssl/v2ray/fullchain.pem",
                "key_path": "/etc/ssl/v2ray/privkey.pem"
            }
        }
    ],
    "outbounds": [
        {
            "type": "direct",
            "tag": "direct"
        }
    ]
}"#;

    fn make_handler(udp: bool, with_tls: bool) -> Handler {
        use crate::proxy::transport::{TLSOptions, TlsClient, TransportLayer};
        Handler::new(HandlerOptions {
            name: "test".to_owned(),
            common_opts: Default::default(),
            server: "127.0.0.1".to_owned(),
            port: 10002,
            password: "secret".to_owned(),
            udp,
            tls: if with_tls {
                Some(TransportLayer::Tls(
                    TlsClient::new(TLSOptions {
                        skip_cert_verify: true,
                        sni: "example.org".to_owned(),

                        ..Default::default()
                    })
                    .expect("failed to create TLS client"),
                ))
            } else {
                None
            },
            transport: None,
            pool: Default::default(),
        })
    }

    #[test]
    fn test_encode_uot_connect_request() {
        let dst = SocksAddr::try_from(("1.1.1.1".to_owned(), 53)).unwrap();
        let req = Handler::encode_uot_connect_request(&dst);

        assert_eq!(req[0], 1);
        let parsed = SocksAddr::try_from(&req[1..]).unwrap();
        assert_eq!(parsed, dst);
    }

    #[test]
    fn test_encode_uot_connect_request_domain() {
        let dst = SocksAddr::try_from(("example.com".to_owned(), 80)).unwrap();
        let req = Handler::encode_uot_connect_request(&dst);

        assert_eq!(req[0], 1);
        let parsed = SocksAddr::try_from(&req[1..]).unwrap();
        assert_eq!(parsed, dst);
    }

    #[tokio::test]
    async fn test_handler_proto() {
        let h = make_handler(false, false);
        assert!(matches!(h.proto(), OutboundType::Anytls));
        assert_eq!(h.name(), "test");
    }

    #[tokio::test]
    async fn test_handler_support_udp_true() {
        let h = make_handler(true, false);
        assert!(h.support_udp().await);
    }

    #[tokio::test]
    async fn test_handler_support_udp_false() {
        let h = make_handler(false, false);
        assert!(!h.support_udp().await);
    }

    #[tokio::test]
    async fn test_as_map_required_fields() {
        let h = make_handler(false, false);
        let map = h.as_map().await;
        assert!(map.contains_key("server"));
        assert!(map.contains_key("port"));
        assert!(!map.contains_key("password"));
        assert!(!map.contains_key("tls"), "tls absent when None");
    }

    #[tokio::test]
    async fn test_as_map_optional_flags() {
        let h = make_handler(true, true);
        let map = h.as_map().await;
        assert!(map.contains_key("tls"), "tls present when Some");
    }

    // ---- write_frame / read_frame tests ----

    #[tokio::test]
    async fn test_write_read_frame_roundtrip() {
        let (mut a, mut b) = duplex(4096);
        write_frame(&mut a, CMD_PSH, 1, b"hello").await.unwrap();
        let (cmd, sid, data) = read_frame(&mut b).await.unwrap();
        assert_eq!(cmd, CMD_PSH);
        assert_eq!(sid, 1);
        assert_eq!(data, b"hello");
    }

    #[tokio::test]
    async fn test_write_frame_empty_payload() {
        let (mut a, mut b) = duplex(4096);
        write_frame(&mut a, CMD_SYN, 1, &[]).await.unwrap();
        let (cmd, sid, data) = read_frame(&mut b).await.unwrap();
        assert_eq!(cmd, CMD_SYN);
        assert_eq!(sid, 1);
        assert!(data.is_empty());
    }

    #[tokio::test]
    async fn test_write_frame_rejects_oversized_payload() {
        let (mut a, _b) = duplex(4096);
        let oversized = vec![0u8; u16::MAX as usize + 1];
        let err = write_frame(&mut a, CMD_PSH, 1, &oversized)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    // ---- session reuse tests ----

    /// Echoes every stream, and reports the stream ids by connection. 0 is the
    /// end of the connection.
    async fn echo_server(
        version: u8,
    ) -> io::Result<(
        std::net::SocketAddr,
        tokio::sync::mpsc::UnboundedReceiver<(usize, u32)>,
    )> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (opened, streams) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            for connection in 0.. {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let opened = opened.clone();
                tokio::spawn(async move {
                    let _ = serve(tcp, version, connection, opened.clone()).await;
                    let _ = opened.send((connection, 0));
                });
            }
        });
        Ok((addr, streams))
    }

    async fn serve(
        mut tcp: tokio::net::TcpStream,
        version: u8,
        connection: usize,
        opened: tokio::sync::mpsc::UnboundedSender<(usize, u32)>,
    ) -> io::Result<()> {
        use framing::{CMD_SERVER_SETTINGS, CMD_SETTINGS, CMD_SYNACK};

        tcp.read_exact(&mut [0; 32]).await?;
        let padding = tcp.read_u16().await?;
        tcp.read_exact(&mut vec![0; padding as usize]).await?;
        let mut addressed = 0;
        loop {
            match read_frame(&mut tcp).await? {
                (CMD_SETTINGS, ..) if version >= 2 => {
                    write_frame(&mut tcp, CMD_SERVER_SETTINGS, 0, b"v=2").await?;
                }
                (CMD_SYN, id, _) => {
                    let _ = opened.send((connection, id));
                    if version >= 2 {
                        write_frame(&mut tcp, CMD_SYNACK, id, &[]).await?;
                    }
                }
                // The first one is the destination.
                (CMD_PSH, id, _) if id != addressed => addressed = id,
                (CMD_PSH, id, data) => {
                    write_frame(&mut tcp, CMD_PSH, id, &data).await?;
                }
                _ => {}
            }
        }
    }

    fn handler_for(addr: std::net::SocketAddr) -> Handler {
        let mut handler = make_handler(false, false);
        handler.opts.port = addr.port();
        handler
    }

    async fn open(handler: &Handler) -> anyhow::Result<AnyStream> {
        let sess = Session {
            destination: SocksAddr::try_from(("1.2.3.4".to_owned(), 80))?,
            ..Default::default()
        };
        let resolver = Arc::new(crate::app::dns::SystemResolver::new(false)?);
        Ok(handler.connect_stream(&sess, resolver).await?.io)
    }

    async fn echo(stream: &mut AnyStream) -> io::Result<()> {
        stream.write_all(b"ping").await?;
        let mut reply = [0; 4];
        stream.read_exact(&mut reply).await?;
        assert_eq!(&reply, b"ping");
        Ok(())
    }

    async fn idle_sessions(handler: &Handler, count: usize) -> anyhow::Result<()> {
        let reached = async {
            while handler.pool.len() != count {
                tokio::task::yield_now().await;
            }
        };
        Ok(tokio::time::timeout(std::time::Duration::from_secs(5), reached).await?)
    }

    #[tokio::test]
    async fn reuses_idle_sessions_one_stream_at_a_time() -> anyhow::Result<()> {
        let (addr, mut opened) = echo_server(2).await?;
        let handler = handler_for(addr);

        let mut first = open(&handler).await?;
        echo(&mut first).await?;
        let mut second = open(&handler).await?;
        echo(&mut second).await?;
        drop(first);
        idle_sessions(&handler, 1).await?;
        let mut third = open(&handler).await?;
        echo(&mut third).await?;

        assert_eq!(opened.recv().await, Some((0, 1)));
        assert_eq!(opened.recv().await, Some((1, 1)));
        assert_eq!(opened.recv().await, Some((0, 2)));
        Ok(())
    }

    #[tokio::test]
    async fn udp_reuses_idle_sessions() -> anyhow::Result<()> {
        let (addr, mut opened) = echo_server(2).await?;
        let handler = handler_for(addr);
        let sess = Session {
            destination: SocksAddr::try_from(("1.1.1.1".to_owned(), 53))?,
            ..Default::default()
        };
        for id in 1..=2 {
            let resolver = Arc::new(crate::app::dns::SystemResolver::new(false)?);
            let mut datagram = handler.connect_datagram(&sess, resolver).await?.io;
            datagram
                .send(UdpPacket {
                    data: vec![0; 300],
                    ..Default::default()
                })
                .await?;
            // The server echoes the connect request too. Its first two bytes
            // read as a length of 257, which this packet fills.
            assert!(datagram.next().await.is_some());
            assert_eq!(opened.recv().await, Some((0, id)));
            drop(datagram);
            idle_sessions(&handler, 1).await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn does_not_reuse_sessions_of_version_1_servers() -> anyhow::Result<()> {
        let (addr, mut opened) = echo_server(1).await?;
        let handler = handler_for(addr);
        for connection in 0..2 {
            let mut stream = open(&handler).await?;
            echo(&mut stream).await?;
            stream.shutdown().await?;
            assert_eq!(stream.read(&mut [0; 1]).await?, 0);
            assert_eq!(opened.recv().await, Some((connection, 1)));
            assert_eq!(opened.recv().await, Some((connection, 0)));
        }
        Ok(())
    }

    #[tokio::test]
    async fn does_not_reuse_sessions_behind_a_connector() -> anyhow::Result<()> {
        let (addr, mut opened) = echo_server(2).await?;
        let handler = handler_for(addr);
        let sess = Session {
            destination: SocksAddr::try_from(("1.2.3.4".to_owned(), 80))?,
            ..Default::default()
        };
        for connection in 0..2 {
            let resolver = Arc::new(crate::app::dns::SystemResolver::new(false)?);
            let mut stream = handler
                .connect_stream_with_connector(
                    &sess,
                    resolver,
                    GLOBAL_DIRECT_CONNECTOR.as_ref(),
                )
                .await?
                .io;
            echo(&mut stream).await?;
            drop(stream);
            assert_eq!(opened.recv().await, Some((connection, 1)));
            assert_eq!(opened.recv().await, Some((connection, 0)));
        }
        assert_eq!(handler.pool.len(), 0);
        Ok(())
    }

    // ---- datagram framing tests ----

    #[tokio::test]
    async fn test_datagram_write_length_prefix() {
        let target = SocksAddr::try_from(("1.1.1.1".to_owned(), 53)).unwrap();
        let (client, mut server) = duplex(4096);
        let mut dg = new_datagram(Box::new(client), target);

        let payload = b"hello world";
        dg.send(UdpPacket {
            data: payload.to_vec(),
            src_addr: SocksAddr::any_ipv4(),
            dst_addr: SocksAddr::any_ipv4(),
            inbound_user: None,
        })
        .await
        .unwrap();

        // The wire format is: 2-byte big-endian length followed by payload.
        let mut raw = vec![0u8; 2 + payload.len()];
        server.read_exact(&mut raw).await.unwrap();
        assert_eq!(u16::from_be_bytes([raw[0], raw[1]]) as usize, payload.len());
        assert_eq!(&raw[2..], payload);
    }

    #[tokio::test]
    async fn test_datagram_roundtrip() {
        let target = SocksAddr::try_from(("1.1.1.1".to_owned(), 53)).unwrap();
        let payload = b"roundtrip payload";

        // Build a raw response (length-prefixed) that the server "sends back".
        let mut wire = Vec::new();
        wire.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        wire.extend_from_slice(payload);

        let (client, mut server) = duplex(4096);
        let mut dg = new_datagram(Box::new(client), target.clone());

        server.write_all(&wire).await.unwrap();

        let pkt = dg.next().await.expect("should receive a packet");
        assert_eq!(pkt.data, payload);
        assert_eq!(pkt.src_addr, target);
    }

    #[tokio::test]
    async fn test_datagram_oversized_packet_dropped() {
        let target = SocksAddr::try_from(("1.1.1.1".to_owned(), 53)).unwrap();
        let (client, mut server) = duplex(1 << 17);
        let mut dg = new_datagram(Box::new(client), target);

        dg.send(UdpPacket {
            data: vec![0u8; u16::MAX as usize + 1],
            ..Default::default()
        })
        .await
        .expect("oversized packet is dropped, not an error");
        dg.send(UdpPacket::default()).await.unwrap();
        dg.close().await.unwrap();

        let mut raw = Vec::new();
        server.read_to_end(&mut raw).await.unwrap();
        assert_eq!(raw, [0, 0], "only the empty packet is on the wire");
    }

    #[tokio::test]
    async fn test_datagram_reads_empty_packet() {
        let target = SocksAddr::try_from(("1.1.1.1".to_owned(), 53)).unwrap();
        let (client, mut server) = duplex(4096);
        let mut dg = new_datagram(Box::new(client), target);
        server.write_all(&[0, 0, 0, 1, b'x']).await.unwrap();
        assert!(dg.next().await.unwrap().data.is_empty());
        assert_eq!(dg.next().await.unwrap().data, b"x");
    }

    // ---- docker integration tests ----

    #[cfg(docker_test)]
    async fn get_runner(host_port: u16) -> anyhow::Result<DockerTestRunner> {
        let test_config_dir = test_config_base_dir();
        let cert = test_config_dir.join("certs/example.org.pem");
        let key = test_config_dir.join("certs/example.org-key.pem");

        let mut tmp = tempfile::NamedTempFile::new()?;
        tmp.write_all(ANYTLS_SERVER_CONFIG.as_bytes())?;

        let result = DockerTestRunnerBuilder::new()
            .image(IMAGE_SINGBOX)
            .cmd(&["run", "-c", "/etc/sing-box/config.json"])
            .mounts(&[
                (tmp.path().to_str().unwrap(), "/etc/sing-box/config.json"),
                (cert.to_str().unwrap(), "/etc/ssl/v2ray/fullchain.pem"),
                (key.to_str().unwrap(), "/etc/ssl/v2ray/privkey.pem"),
            ])
            .host_port(host_port, 10002)
            .build()
            .await;
        drop(tmp);
        result
    }

    #[cfg(docker_test)]
    #[tokio::test]
    async fn test_anytls() -> anyhow::Result<()> {
        initialize();
        let host_port = alloc_docker_port();

        let tls = transport::TlsClient::new(transport::TLSOptions {
            skip_cert_verify: true,
            sni: "example.org".to_owned(),
            alpn: vec!["http/1.1".to_owned(), "h2".to_owned()],
            ..Default::default()
        })
        .expect("failed to create TLS client");

        let runner = get_runner(host_port).await?;

        let opts = HandlerOptions {
            name: "test-anytls".to_owned(),
            common_opts: Default::default(),
            server: runner.container_ip().unwrap_or(LOCAL_ADDR.to_owned()),
            port: 10002,
            password: "example".to_owned(),
            udp: true,
            tls: Some(TransportLayer::Tls(tls)),
            transport: None,
            pool: Default::default(),
        };
        let handler = Arc::new(Handler::new(opts));
        run_test_suites_and_cleanup(handler, runner, Suite::all()).await
    }
}
