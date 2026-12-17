use super::Tracker;
use crate::{
    app::{
        dispatcher::relay::copy_bidirectional,
        dns::ClashResolver,
        net::{SharedOutboundInterface, get_interface_by_name},
        outbound::manager::ThreadSafeOutboundManager,
        router::{ArcRouter, RuleEntry},
    },
    config::{
        def::RunMode,
        internal::proxy::{PROXY_DIRECT, PROXY_GLOBAL},
    },
    proxy::{
        AnyDatagram, AnyOutboundHandler, AnyStream, OutboundHandler, OutboundType,
        datagram::{UdpPacket, is_sink_closed},
        utils::ToCanonical,
    },
    session::{Session, SocksAddr},
};
use futures::{FutureExt, SinkExt, StreamExt, stream::FuturesUnordered};
// 32-bit MIPS has no native 64-bit atomics; use portable_atomic like the rest
// of the crate.
use portable_atomic::AtomicU64;
use std::{
    collections::{HashMap, HashSet},
    fmt::{Debug, Formatter},
    net::SocketAddr,
    sync::{
        Arc, Weak,
        atomic::{AtomicU8, Ordering},
    },
    time::Duration,
};
use tokio::{io::AsyncWriteExt, sync::RwLock, task::JoinHandle, time::Instant};
use tracing::{Instrument, debug, error, info, info_span, instrument, trace, warn};

use crate::{
    app::dns::ThreadSafeDNSResolver, common::domain_name::normalize_domain,
};

use super::{
    dial_failures::{DialFailure, DialFailures},
    statistics_manager::Manager,
};

// SS2022 (AEAD-2022) MAX_PACKET_SIZE is 0xFFFF (65535 bytes). Using a relay
// buffer smaller than that forces the cipher to split every full packet into
// multiple smaller encrypted chunks, multiplying encrypt/decrypt overhead.
// Classic AEAD ciphers cap at 0x3FFF (16383 bytes) so they are unaffected.
const DEFAULT_BUFFER_SIZE: usize = 64 * 1024;

pub struct Dispatcher {
    outbound_manager: ThreadSafeOutboundManager,
    router: ArcRouter,
    resolver: ThreadSafeDNSResolver,
    /// Holds a [`RunMode`].
    mode: Arc<AtomicU8>,
    manager: Arc<Manager>,
    dial_failures: DialFailures,
    tcp_buffer_size: usize,
    /// For sessions that no rule binds to another interface. The dispatcher
    /// after a reload shares it.
    default_interface: SharedOutboundInterface,
}

impl Debug for Dispatcher {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dispatcher").finish()
    }
}

impl Dispatcher {
    pub fn new(
        outbound_manager: ThreadSafeOutboundManager,
        router: ArcRouter,
        resolver: ThreadSafeDNSResolver,
        mode: RunMode,
        statistics_manager: Arc<Manager>,
        tcp_buffer_size: Option<usize>,
        default_interface: SharedOutboundInterface,
    ) -> Self {
        Self {
            default_interface,
            outbound_manager,
            router,
            resolver,
            mode: Arc::new(AtomicU8::new(mode as u8)),
            manager: statistics_manager,
            dial_failures: DialFailures::default(),
            tcp_buffer_size: tcp_buffer_size.unwrap_or(DEFAULT_BUFFER_SIZE),
        }
    }

    /// Recent failed outbound connects, oldest first.
    pub fn dial_failures(&self) -> Vec<DialFailure> {
        self.dial_failures.list()
    }

    pub fn set_mode(&self, mode: RunMode) {
        info!("run mode switched to {}", mode);

        mode.store(&self.mode);
    }

    pub fn get_mode(&self) -> RunMode {
        RunMode::load(&self.mode)
    }

    pub(crate) fn default_interface(&self) -> &SharedOutboundInterface {
        &self.default_interface
    }

    /// A session to dial `destination` through a chosen outbound.
    #[cfg(feature = "mcp")]
    pub(crate) async fn internal_session(&self, destination: SocksAddr) -> Session {
        Session {
            typ: crate::session::Type::Http,
            destination,
            iface: self.default_interface.read().await.clone(),
            ..Default::default()
        }
    }

    /// Dial a connection originating in the core using the active routing
    /// policy.
    pub(crate) async fn connect_internal(
        &self,
        mut sess: Session,
    ) -> std::io::Result<crate::proxy::ConnectedStream> {
        let (_, handler, _) = select_outbound(
            &mut sess,
            self.get_mode(),
            &self.router,
            &self.outbound_manager,
            &self.default_interface,
            None,
        )
        .await
        .ok_or_else(|| {
            std::io::Error::other("no outbound for internal connection")
        })?;
        handler.connect_stream(&sess, self.resolver.clone()).await
    }

    #[instrument(skip(self, sess, lhs))]
    pub async fn dispatch_stream(&self, sess: Session, lhs: AnyStream) {
        self.dispatch_stream_to(sess, lhs, None).await;
    }

    pub(crate) async fn dispatch_stream_to(
        &self,
        mut sess: Session,
        mut lhs: AnyStream,
        proxy: Option<&str>,
    ) {
        let dest: SocksAddr =
            match reverse_lookup(&self.resolver, &sess.destination).await {
                Some(dest) => dest,
                None => {
                    debug!("failed to resolve destination {}", sess);
                    return;
                }
            };

        sess.destination = dest.clone();

        let mode = self.get_mode();
        let Some((outbound_name, handler, rule)) = select_outbound(
            &mut sess,
            mode,
            &self.router,
            &self.outbound_manager,
            &self.default_interface,
            proxy,
        )
        .await
        else {
            return;
        };

        match handler
            .connect_stream(&sess, self.resolver.clone())
            .instrument(info_span!("connect_stream", outbound_name = outbound_name,))
            .await
        {
            Ok(rhs) => {
                debug!("remote connection established {}", sess);
                let (tracker, closed) = Tracker::new(
                    rhs.chain,
                    self.manager.clone(),
                    sess.clone(),
                    rule.map(|r| r.matcher()),
                );
                match copy_bidirectional(
                    lhs,
                    rhs.io,
                    tracker,
                    closed,
                    self.tcp_buffer_size,
                    Duration::from_secs(10),
                    Duration::from_secs(10),
                )
                .instrument(info_span!(
                    "copy_bidirectional",
                    outbound_name = outbound_name,
                ))
                .await
                {
                    Ok((up, down)) => {
                        debug!(
                            "connection {} closed with {} bytes up, {} bytes down",
                            sess, up, down
                        );
                    }
                    Err(err) => match err {
                        crate::app::dispatcher::relay::CopyBidirectionalError::LeftClosed(
                            err,
                        ) => match err.kind() {
                            std::io::ErrorKind::UnexpectedEof
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::BrokenPipe => {
                                debug!(
                                    "connection {} closed with error {} by local",
                                    sess, err
                                );
                            }
                            _ => {
                                warn!(
                                    "connection {} closed with error {} by local",
                                    sess, err
                                );
                            }
                        },
                        crate::app::dispatcher::relay::CopyBidirectionalError::RightClosed(
                            err,
                        ) => match err.kind() {
                            std::io::ErrorKind::UnexpectedEof
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::BrokenPipe => {
                                debug!(
                                    "connection {} closed with error {} by remote",
                                    sess, err
                                );
                            }
                            _ => {
                                warn!(
                                    "connection {} closed with error {} by remote",
                                    sess, err
                                );
                            }
                        },
                        crate::app::dispatcher::relay::CopyBidirectionalError::Other(err) => {
                            match err.kind() {
                                std::io::ErrorKind::UnexpectedEof
                                | std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::BrokenPipe => {
                                    debug!(
                                        "connection {} closed with error {}",
                                        sess, err
                                    );
                                }
                                _ => {
                                    warn!(
                                        "connection {} closed with error {}",
                                        sess, err
                                    );
                                }
                            }
                        }
                    },
                }
            }
            Err(err) => {
                warn!(
                    "failed to establish remote connection {}, error: {}",
                    sess, err
                );
                self.dial_failures.record(
                    &sess,
                    &outbound_name,
                    rule.map(|r| r.matcher()),
                    &err,
                );
                if let Err(e) = lhs.shutdown().await {
                    warn!("error closing local connection {}: {}", sess, e)
                }
            }
        }
    }

    /// Dispatch a UDP packet to outbound handler
    /// returns the close sender
    #[instrument(skip(udp_inbound))]
    #[must_use]
    pub async fn dispatch_datagram(
        &self,
        sess: Session,
        udp_inbound: AnyDatagram,
    ) -> tokio::sync::oneshot::Sender<u8> {
        let forwarding = self.datagram_session(sess, udp_inbound, None);
        let (close_sender, close_receiver) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            tokio::pin!(forwarding);
            tokio::select! {
                () = &mut forwarding => {},
                signal = close_receiver => {
                    if signal.is_err() { forwarding.await; }
                }
            }
        });
        close_sender
    }

    pub(crate) fn datagram_session(
        &self,
        sess: Session,
        udp_inbound: AnyDatagram,
        proxy: Option<String>,
    ) -> impl Future<Output = ()> + Send + use<> {
        let outbound_handle_guard = TimeoutUdpSessionManager::new();

        let router = self.router.clone();
        let outbound_manager = self.outbound_manager.clone();
        let resolver = self.resolver.clone();
        let mode = self.mode.clone();
        let manager = self.manager.clone();
        let dial_failures = self.dial_failures.clone();
        let default_interface = self.default_interface.clone();

        #[rustfmt::skip]
        /*
         *  implement details
         *
         *  data structure:
         *    local_r, local_w: stream/sink pair
         *    remote_r, remote_w: stream/sink pair
         *    remote_receiver_r, remote_receiver_w: channel pair
         *    remote_sender, remote_forwarder: channel pair
         *
         *  data flow:
         *    => local_r => init packet => connect_datagram => remote_sender     => remote_forwarder         => remote_w
         *    => local_w                                    <= remote_receiver_r <= NAT + remote_receiver_w  <= remote_r
         *
         *  notice:
         *    the NAT is binded to the session in the dispatch_datagram function arg and the closure
         *    so we need not to add a global NAT table and do the translation
         */
        let (mut local_w, mut local_r) = udp_inbound.split();
        let (remote_receiver_w, mut remote_receiver_r) =
            tokio::sync::mpsc::channel(256);

        let reply_session = sess.clone();
        let forward = async move {
            // Never waits on the outbound: a slow connect or a congested
            // association must not hold up other flows of this session.
            let send = async |route: &CachedRoute, packet: UdpPacket| {
                let Some(handler) = outbound_handler(
                    &outbound_manager,
                    &route.outbound_name,
                    proxy.is_some(),
                )
                .await
                else {
                    return;
                };
                let key = OutboundHandleKey {
                    outbound_name: route.outbound_name.clone(),
                    src_addr: packet.src_addr.clone().must_into_socket_addr(),
                    destination: None,
                };
                let handlers =
                    UdpSessionHandlers::new(&handlers_in_use(&handler).await);
                outbound_handle_guard
                    .dispatch(
                        key,
                        handlers,
                        (packet, route.dest.clone()),
                        single_udp_destination(&handler),
                        |forwarder, activity| {
                            tokio::spawn(connect_udp_association(
                                handler.clone(),
                                route.sess.clone(),
                                resolver.clone(),
                                manager.clone(),
                                dial_failures.clone(),
                                route.rule.map(|index| (router.clone(), index)),
                                forwarder,
                                remote_receiver_w.clone(),
                                activity,
                            ))
                        },
                    )
                    .await;
            };

            // Routing runs once per flow; later packets reuse the decision.
            let mut routes = RouteCache::default();
            // Flows whose rules wait for DNS are routed side by side, while
            // their packets wait here. A new mode or destination (a reassigned
            // fake IP) is routed anew.
            let mut routing = FuturesUnordered::new();
            let mut waiting: HashMap<(RouteKey, SocksAddr, RunMode), Vec<_>> =
                HashMap::new();
            loop {
                let packet = tokio::select! {
                    Some(routed) = routing.next() => {
                        let (key, route): (RouteKey, CachedRoute) = routed;
                        let flow = (key, route.dest.clone(), route.mode);
                        for packet in waiting.remove(&flow).unwrap_or_default() {
                            send(&route, packet).await;
                        }
                        routes.insert(flow.0, route);
                        continue;
                    }
                    packet = local_r.next() => packet,
                };
                let Some(mut packet) = packet else { break };
                // Canonicalize IPv4-mapped IPv6 addresses (e.g. SS2022 on a
                // dual-stack socket produces ::ffff:x.x.x.x); without this
                // new_udp_socket picks AF_INET6 with bind_addr 0.0.0.0 →
                // EINVAL.
                if let crate::session::SocksAddr::Ip(addr) = &mut packet.dst_addr {
                    *addr = addr.to_canonical();
                }

                let mode = RunMode::load(&mode);
                let key = RouteKey {
                    src_addr: packet.src_addr.clone().must_into_socket_addr(),
                    dst_addr: packet.dst_addr.clone(),
                    inbound_user: packet.inbound_user.clone(),
                };
                // Resolved on every packet: a fake IP can be reassigned to
                // another domain while a flow is cached.
                let Some(dest) = reverse_lookup(&resolver, &packet.dst_addr).await
                else {
                    debug!("failed to resolve destination {}", packet.dst_addr);
                    continue;
                };
                let epoch =
                    (outbound_manager.route_epoch(), router.route_epoch());
                if let Some(route) = routes.get(&key, mode, &dest, epoch) {
                    send(route, packet).await;
                    continue;
                }
                let flow = (key, dest, mode);
                if let Some(packets) = waiting.get_mut(&flow) {
                    if packets.len() < ROUTING_QUEUE {
                        packets.push(packet);
                    }
                    continue;
                }
                let (key, dest, _) = flow.clone();
                let mut route = Box::pin(route_udp_flow(
                    &sess,
                    key,
                    dest,
                    mode,
                    epoch,
                    &router,
                    &resolver,
                    &default_interface,
                    proxy.as_deref(),
                ));
                // Most rules need no lookup, so they never take a place here.
                if let Some((key, route)) = route.as_mut().now_or_never() {
                    send(&route, packet).await;
                    routes.insert(key, route);
                } else if waiting.len() < ROUTING_MAX {
                    waiting.insert(flow, vec![packet]);
                    routing.push(route);
                } else {
                    debug!("too many udp flows wait for a route, dropping packet");
                }
            }

            trace!("UDP session local -> remote finished for {}", sess);
        };

        let replies = async move {
            while let Some(packet) = remote_receiver_r.recv().await {
                match local_w.send(packet).await {
                    Ok(_) => {}
                    Err(err) if is_sink_closed(&err) => {
                        warn!(
                            "local udp sink closed for {}: {}",
                            reply_session, err
                        );
                        break;
                    }
                    Err(err) => {
                        error!("failed to send packet to local: {}", err);
                    }
                }
            }
            trace!("UDP session remote -> local finished for {}", reply_session);
        };
        async move {
            tokio::join!(forward, replies);
        }
    }
}

async fn select_outbound<'a>(
    sess: &mut Session,
    mode: RunMode,
    router: &'a ArcRouter,
    mgr: &ThreadSafeOutboundManager,
    default_interface: &SharedOutboundInterface,
    proxy: Option<&str>,
) -> Option<(String, AnyOutboundHandler, Option<&'a RuleEntry>)> {
    let (outbound_name, rule) =
        route_session(sess, mode, router, default_interface, proxy).await;
    let handler = outbound_handler(mgr, &outbound_name, proxy.is_some()).await?;
    Some((outbound_name, handler, rule))
}

/// Picks the outbound name (and matching rule) for `sess`, applying the
/// rule's interface binding.
async fn route_session<'a>(
    sess: &mut Session,
    mode: RunMode,
    router: &'a ArcRouter,
    default_interface: &SharedOutboundInterface,
    proxy: Option<&str>,
) -> (String, Option<&'a RuleEntry>) {
    let (outbound_name, rule) = match (proxy, mode) {
        (Some(name), _) => (name, None),
        (None, RunMode::Global) => (PROXY_GLOBAL, None),
        (None, RunMode::Rule) => router.match_route(sess).await,
        (None, RunMode::Direct) => (PROXY_DIRECT, None),
    };

    if let Some(interface) = rule.and_then(|rule| rule.interface()) {
        match get_interface_by_name(interface) {
            Some(iface) => sess.iface = Some(iface),
            None => warn!(
                "rule-selected interface `{}` was not found; using the default \
                 interface",
                interface
            ),
        }
    }
    // Sessions from the proxy listeners carry no interface: in TUN mode
    // their outbound traffic would otherwise enter the TUN again.
    if sess.iface.is_none() {
        sess.iface = default_interface.read().await.clone();
    }
    let outbound_name = outbound_name.to_string();

    debug!("dispatching {} to {}[{}]", sess, outbound_name, mode);

    (outbound_name, rule)
}

/// Looks up the handler for `outbound_name`; an unknown name falls back to
/// DIRECT unless it is a tunnel's fixed proxy.
async fn outbound_handler(
    mgr: &ThreadSafeOutboundManager,
    outbound_name: &str,
    tunnel: bool,
) -> Option<AnyOutboundHandler> {
    match mgr.get_outbound(outbound_name).await {
        Some(h) => Some(h),
        None if tunnel => {
            warn!("tunnel proxy {outbound_name} is unavailable");
            None
        }
        None => {
            debug!("unknown rule: {}, fallback to direct", outbound_name);
            mgr.get_outbound(PROXY_DIRECT).await
        }
    }
}

/// `handler` and the members selected below it. Ends at a plain outbound or at
/// a group that picks its member on connect.
async fn active_chain(handler: &AnyOutboundHandler) -> Vec<AnyOutboundHandler> {
    let mut chain = vec![];
    let mut next = Some(handler.clone());
    while let Some(handler) = next {
        next = match handler.try_as_group_handler() {
            Some(group) => group.get_active_proxy().await,
            None => None,
        };
        chain.push(handler);
    }
    chain
}

/// Every handler that is fixed before connecting through `handler`: its active
/// chain and those of relay hops.
async fn handlers_in_use(handler: &AnyOutboundHandler) -> Vec<AnyOutboundHandler> {
    let mut used = vec![];
    let mut pending = vec![handler.clone()];
    while let Some(handler) = pending.pop() {
        used.extend(active_chain(&handler).await);
        if let Some(last) = used.last()
            && matches!(last.proto(), OutboundType::Relay)
            && let Some(relay) = last.try_as_group_handler()
        {
            pending.extend(relay.get_proxies().await);
        }
    }
    used
}

/// Whether a UDP association through `handler` may only reach the destination
/// it was opened for. A group that picks its member on connect counts as
/// limited when any member is.
async fn single_udp_destination(handler: &AnyOutboundHandler) -> bool {
    let mut pending = vec![handler.clone()];
    while let Some(handler) = pending.pop() {
        let Some(handler) = active_chain(&handler).await.pop() else {
            continue;
        };
        let Some(group) = handler.try_as_group_handler() else {
            if handler.single_udp_destination() {
                return true;
            }
            continue;
        };
        let members = group.get_proxies().await;
        if !matches!(handler.proto(), OutboundType::Relay) {
            pending.extend(members);
            continue;
        }
        // Only the last hop of a relay sees the destination, but DIRECT passes
        // it on to the hop before.
        for hop in members.into_iter().rev() {
            let Some(hop) = active_chain(&hop).await.pop() else {
                continue;
            };
            let may_be_direct = matches!(hop.proto(), OutboundType::Direct)
                || hop.try_as_group_handler().is_some();
            pending.push(hop);
            if !may_be_direct {
                break;
            }
        }
    }
    false
}

/// Builds the session for a new UDP flow and routes it. `dest` is the
/// flow's logical destination (fake IPs reversed to their domain).
#[allow(clippy::too_many_arguments)]
async fn route_udp_flow(
    base: &Session,
    flow: RouteKey,
    dest: SocksAddr,
    mode: RunMode,
    epoch: (u64, u64),
    router: &ArcRouter,
    resolver: &ThreadSafeDNSResolver,
    default_interface: &SharedOutboundInterface,
    proxy: Option<&str>,
) -> (RouteKey, CachedRoute) {
    let mut sess = base.clone();
    if let crate::session::SocksAddr::Ip(addr) = &flow.dst_addr {
        sess.resolved_ip = Some(addr.ip());
    }

    // IP rules must not match a fake IP: fake IPv6 ranges usually
    // sit inside the fc00::/7 block that LAN rules cover.
    if dest.is_domain() && resolver.fake_ip_enabled() {
        sess.resolved_ip = None;
    }

    // Canonicalize IPv4-mapped IPv6 source addresses (e.g. a
    // client connecting via IPv4 on a dual-stack inbound socket
    // appears as ::ffff:x.x.x.x).  Without canonicalization,
    // direct/mod.rs sees sess.source.is_ipv4() == false and picks
    // bind_addr=:: while family_hint picks AF_INET for the
    // destination — binding an AF_INET socket to [::]:0 fails with
    // EAFNOSUPPORT (os error 97), silently dropping all UDP
    // replies.
    sess.source = flow.src_addr.to_canonical();
    sess.destination = dest.clone();
    sess.inbound_user = flow.inbound_user.clone();

    let (outbound_name, rule) =
        route_session(&mut sess, mode, router, default_interface, proxy).await;
    let rule = rule.and_then(|rule| router.rule_index(rule));
    let route = CachedRoute {
        mode,
        epoch,
        outbound_name,
        dest,
        sess,
        rule,
        created: Instant::now(),
    };
    (flow, route)
}

/// Connects a new UDP association and relays it until it ends. Runs in its
/// own task so the connect never delays other flows.
#[allow(clippy::too_many_arguments)]
async fn connect_udp_association(
    handler: AnyOutboundHandler,
    sess: Session,
    resolver: ThreadSafeDNSResolver,
    manager: Arc<Manager>,
    dial_failures: DialFailures,
    rule: Option<(ArcRouter, usize)>,
    forwarder: PacketReceiver,
    replies: tokio::sync::mpsc::Sender<UdpPacket>,
    activity: Activity,
) {
    debug!("building {} outbound datagram connecting", sess);
    let outbound = match handler.connect_datagram(&sess, resolver).await {
        Ok(v) => v,
        Err(err) => {
            error!("failed to connect outbound: {}", err);
            let rule = rule
                .as_ref()
                .and_then(|(router, index)| router.rule_at(*index));
            dial_failures.record(
                &sess,
                handler.name(),
                rule.map(|r| r.matcher()),
                &err,
            );
            return;
        }
    };
    debug!("{} outbound datagram connected", sess);

    let rule = rule
        .as_ref()
        .and_then(|(router, index)| router.rule_at(*index));
    let (tracker, closed) = Tracker::new(
        outbound.chain,
        manager,
        sess.clone(),
        rule.map(|r| r.matcher()),
    );

    let (remote_w, remote_r) = outbound.io.split();
    tokio::select! {
        biased;
        _ = closed => {}
        _ = relay_udp_session(
            remote_w, remote_r, forwarder, replies, sess, activity, tracker,
        ) => {}
    }
}

// helper function to resolve the destination address
// if the destination is an IP address, check if it's a fake IP
// or look for cached IP
// if the destination is a domain name, don't resolve

/// Bounds the tables that map replies back, for long-lived sessions with many
/// destinations.
const ORIG_MAP_MAX: usize = 256;

/// Per-session relay task: owns orig_map and all dst_addr substitution logic.
/// The local -> remote arm rewrites dst_addr to the logical destination (from
/// reverse_lookup) and saves the original for src_addr restoration. Returns
/// when the outbound stream ends, the session's forwarder is closed, or the
/// outbound sink can never send again.
async fn relay_udp_session<W, R>(
    mut remote_w: W,
    mut remote_r: R,
    mut remote_forwarder: PacketReceiver,
    remote_receiver_w: tokio::sync::mpsc::Sender<UdpPacket>,
    sess: Session,
    activity: Activity,
    tracker: Tracker,
) where
    W: futures::Sink<UdpPacket, Error = std::io::Error> + Unpin + Send + 'static,
    R: futures::Stream<Item = UdpPacket> + Unpin,
{
    let mut orig_map: HashMap<SocksAddr, SocksAddr> = HashMap::new();
    // Best-effort fallback for proxy outbounds that do not echo dst_addr as
    // src_addr in responses (e.g. Shadowsocks returns the real upstream IP).
    // Only kept while the session has had a single destination: with several,
    // an unmatched IP reply cannot be attributed and keeps its real source.
    let mut sole_orig: Option<SocksAddr> = None;
    let mut many_origs = false;
    // A domain source can't reach IP-only inbounds such as TUN, so it still
    // falls back to the latest destination.
    let mut last_orig: Option<SocksAddr> = None;
    // Domains sent to as they are: replies from them need no mapping.
    let mut plain_domains: HashSet<SocksAddr> = HashSet::new();
    loop {
        tokio::select! {
            // local -> remote
            pkt = remote_forwarder.recv() => {
                let Some((mut packet, dest)) = pkt else { break };
                activity.touch();
                let orig = packet.dst_addr.clone();
                packet.dst_addr = dest;
                if orig != packet.dst_addr {
                    if !orig_map.contains_key(&packet.dst_addr)
                        && orig_map.len() >= ORIG_MAP_MAX
                        && let Some(k) =
                            orig_map.keys().next().cloned()
                    {
                        orig_map.remove(&k);
                    }
                    orig_map.insert(packet.dst_addr.clone(), orig.clone());
                } else {
                    // Forget another spelling the client used before.
                    if let Some(known) = orig_map.get_mut(&orig)
                        && known.is_domain()
                    {
                        *known = orig.clone();
                    }
                    if orig.is_domain() && plain_domains.len() < ORIG_MAP_MAX {
                        plain_domains.insert(orig.clone());
                    }
                }
                let len = packet.data.len();
                match remote_w.send(packet).await {
                    // Only a destination we reached counts.
                    Ok(_) => {
                        tracker.upload(len);
                        last_orig = Some(orig.clone());
                        if !many_origs {
                            match &sole_orig {
                                None => sole_orig = Some(orig),
                                Some(o) if *o != orig => {
                                    sole_orig = None;
                                    many_origs = true;
                                }
                                Some(_) => {}
                            }
                        }
                    }
                    // The outbound can never send
                    // again: end the session so the
                    // next packet reconnects instead
                    // of failing here until the NAT
                    // entry times out.
                    Err(err) if is_sink_closed(&err) => {
                        warn!(
                            "outbound udp sink closed, \
                             ending session {sess}: {err}"
                        );
                        break;
                    }
                    Err(err) => {
                        warn!(
                            "failed to send packet to \
                             remote: {err:?}"
                        );
                    }
                }
            }
            // remote -> local
            pkt = remote_r.next() => {
                let Some(mut packet) = pkt else { break };
                tracker.download(packet.data.len());
                // Replies keep the association alive too: a flow that only
                // receives (server push, a download over QUIC) is not idle.
                activity.touch();
                let orig = orig_map.get(&packet.src_addr).or_else(|| {
                    match &packet.src_addr {
                        src if plain_domains.contains(src) => None,
                        SocksAddr::Domain(..) => {
                            sole_orig.as_ref().or(last_orig.as_ref())
                        }
                        SocksAddr::Ip(_) if orig_map.is_empty() => None,
                        // Proxy didn't echo dst_addr as src. A client that
                        // sent to a domain can use the real address.
                        SocksAddr::Ip(_) => {
                            sole_orig.as_ref().filter(|orig| !orig.is_domain())
                        }
                    }
                });
                if let Some(orig) = orig {
                    packet.src_addr = orig.clone();
                }
                packet.dst_addr = sess.source.into();
                trace!(
                    "UDP NAT for packet: {:?}, session: {}",
                    packet, sess
                );
                // The receiver only goes away with the inbound session,
                // so a failed send is final.
                if let Err(err) = remote_receiver_w.send(packet).await {
                    warn!("inbound udp session gone, ending {sess}: {err}");
                    break;
                }
            }
        }
    }
    // Close the sender side first, so the next packet for this flow sees the
    // session as dead and reconnects at once.
    drop(remote_forwarder);
    // Best effort: let stream-based outbounds send FIN / close_notify instead
    // of just dropping the connection. Detached, because the reconnect aborts
    // this task (and would cancel the close with it).
    tokio::spawn(async move {
        let _ = tokio::time::timeout(Duration::from_secs(1), remote_w.close()).await;
    });
}

pub(crate) async fn reverse_lookup(
    resolver: &Arc<dyn ClashResolver>,
    dst: &SocksAddr,
) -> Option<SocksAddr> {
    let (host, port) = match dst {
        SocksAddr::Ip(addr) => {
            let ip = addr.ip();
            let host = if resolver.fake_ip_enabled() {
                if !resolver.is_fake_ip_range(ip).await {
                    return Some(dst.clone());
                }
                trace!("looking up fake ip: {ip}");
                let host = resolver.reverse_lookup(ip).await;
                if host.is_none() {
                    debug!("failed to reverse lookup fake ip: {ip}");
                    return None;
                }
                host
            } else {
                trace!("looking up resolve cache ip: {ip}");
                resolver.cached_for(ip).await
            };
            let Some(host) = host else {
                return Some(dst.clone());
            };
            (normalize_domain(&host), addr.port())
        }
        SocksAddr::Domain(host, port) => (normalize_domain(host), *port),
    };
    (host, port)
        .try_into()
        .inspect_err(|e| error!("invalid destination domain in {dst}: {e}"))
        .ok()
}

/// How long a UDP association may go without a packet in either direction
/// before it is closed. Matches mihomo's UDP NAT timeout; QUIC and other UDP
/// protocols commonly keep alive at 15-30 s, so anything near that range
/// tears down idle-but-live flows.
const UDP_SESSION_TIMEOUT: Duration = Duration::from_secs(60);
/// How often idle associations are swept.
const UDP_SESSION_SWEEP: Duration = Duration::from_secs(10);
/// Packets queued per association, including while it is still connecting.
/// A full queue drops the packet rather than wait for the outbound.
const UDP_SESSION_QUEUE: usize = 256;
/// Associations one client socket may have through an outbound that needs one
/// per destination: each can be a TCP connection of its own.
const UDP_SESSION_MAX_DESTINATIONS: usize = 256;
/// New flows of an inbound session that may wait for DNS at a time.
const ROUTING_MAX: usize = 256;
/// Packets kept per flow while it waits for its route.
const ROUTING_QUEUE: usize = 32;
/// Routing decisions cached per inbound session.
const ROUTE_CACHE_MAX: usize = 1024;
/// How long a routing decision is reused, counted from when it was made.
/// Use does not extend it, so rule-provider updates, recovered DNS lookups and
/// interfaces that come up later take effect within this window.
const ROUTE_CACHE_TTL: Duration = Duration::from_secs(10);

type OutboundPacketSender = tokio::sync::mpsc::Sender<(UdpPacket, SocksAddr)>;
type PacketReceiver = tokio::sync::mpsc::Receiver<(UdpPacket, SocksAddr)>;

/// Last time a packet crossed an association, in either direction. Shared
/// between the relay task, which records it, and the idle sweeper.
#[derive(Clone)]
struct Activity {
    since: Instant,
    last_ms: Arc<AtomicU64>,
}

impl Activity {
    fn new() -> Self {
        Self {
            since: Instant::now(),
            last_ms: Arc::new(AtomicU64::new(0)),
        }
    }

    fn touch(&self) {
        let ms = u64::try_from(self.since.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_ms.store(ms, Ordering::Relaxed);
    }

    fn idle(&self) -> Duration {
        // Read the clock first: a `touch` after it can only shorten the
        // result, never inflate it.
        let now = self.since.elapsed();
        let last = Duration::from_millis(self.last_ms.load(Ordering::Relaxed));
        now.saturating_sub(last)
    }
}

/// Identifies a UDP flow within an inbound session.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RouteKey {
    src_addr: SocketAddr,
    dst_addr: SocksAddr,
    inbound_user: Option<String>,
}

/// Routing decision for a flow. `sess` is only used to connect a new
/// association.
struct CachedRoute {
    mode: RunMode,
    epoch: (u64, u64),
    outbound_name: String,
    /// Logical destination (fake IPs reversed to their domain).
    dest: SocksAddr,
    sess: Session,
    /// Index of the matched rule in the router.
    rule: Option<usize>,
    created: Instant,
}

impl CachedRoute {
    fn expired(&self) -> bool {
        self.created.elapsed() >= ROUTE_CACHE_TTL
    }
}

/// Per-session cache of routing decisions, so the rule pipeline (and its DNS
/// lookups) runs at most once per flow every `ROUTE_CACHE_TTL` rather than
/// once per packet. An entry is dropped when it expires, on a run-mode change,
/// and when the flow's destination now resolves differently (a reassigned
/// fake IP).
#[derive(Default)]
struct RouteCache(HashMap<RouteKey, CachedRoute>);

impl RouteCache {
    fn get(
        &self,
        key: &RouteKey,
        mode: RunMode,
        dest: &SocksAddr,
        epoch: (u64, u64),
    ) -> Option<&CachedRoute> {
        self.0.get(key).filter(|r| {
            r.mode == mode && r.epoch == epoch && r.dest == *dest && !r.expired()
        })
    }

    fn insert(&mut self, key: RouteKey, route: CachedRoute) {
        if self.0.len() >= ROUTE_CACHE_MAX && !self.0.contains_key(&key) {
            self.0.retain(|_, r| !r.expired());
            if self.0.len() >= ROUTE_CACHE_MAX {
                self.0.clear();
            }
        }
        self.0.insert(key, route);
    }
}

struct TimeoutUdpSessionManager {
    map: Arc<RwLock<OutboundHandleMap>>,
    active_notify: Arc<tokio::sync::Notify>,
    cleaner: Option<JoinHandle<()>>,
}

impl Drop for TimeoutUdpSessionManager {
    fn drop(&mut self) {
        trace!("dropping timeout udp session manager");
        if let Some(x) = self.cleaner.take() {
            x.abort()
        }
    }
}

impl TimeoutUdpSessionManager {
    fn new() -> Self {
        let map = Arc::new(RwLock::new(OutboundHandleMap::new()));
        let active_notify = Arc::new(tokio::sync::Notify::new());

        let map_cloned = map.clone();
        let notify_cloned = active_notify.clone();

        let cleaner = tokio::spawn(async move {
            trace!("timeout udp session cleaner scanning");
            let mut interval = tokio::time::interval(UDP_SESSION_SWEEP);
            interval.set_missed_tick_behavior(
                tokio::time::MissedTickBehavior::Delay,
            );

            loop {
                if map_cloned.read().await.0.is_empty() {
                    // Park completely when no UDP sessions exist to avoid periodic
                    // wakeups on idle iOS/mobile devices.
                    notify_cloned.notified().await;
                    interval.reset();
                    continue;
                }
                interval.tick().await;
                trace!("timeout udp session cleaner ticking");

                let mut g = map_cloned.write().await;
                let mut alived = 0;
                let mut expired = 0;
                g.0.retain(|k, val| {
                    let alive = !val.sender.is_closed()
                        && val.activity.idle() < UDP_SESSION_TIMEOUT;
                    if !alive {
                        expired += 1;
                        trace!("udp session expired: {:?}", k);
                        val.rw_handle.abort();
                    } else {
                        alived += 1;
                    }
                    alive
                });
                trace!(
                    "timeout udp session cleaner finished, alived: {}, expired: {}",
                    alived, expired
                );
            }
        });

        Self {
            map,
            active_notify,
            cleaner: Some(cleaner),
        }
    }

    /// Queues `item` on the client's shared association (`shared_key`) or on
    /// its own one for this destination, starting one with `start` when there
    /// is neither. `single_destination` says which kind to start. Never waits
    /// for the outbound: `start` must spawn the connect, packets queue while it
    /// runs, and a full queue drops the packet.
    async fn dispatch(
        &self,
        shared_key: OutboundHandleKey,
        handlers: UdpSessionHandlers,
        item: (UdpPacket, SocksAddr),
        single_destination: impl Future<Output = bool>,
        start: impl FnOnce(PacketReceiver, Activity) -> JoinHandle<()>,
    ) {
        let own_key = || OutboundHandleKey {
            destination: Some(item.1.clone()),
            ..shared_key.clone()
        };
        let live = {
            let map = self.map.read().await;
            map.get_live_sender(&shared_key, &handlers)
                .or_else(|| map.get_live_sender(&own_key(), &handlers))
        };
        let sender = if let Some(sender) = live {
            sender
        } else {
            let own_key = own_key();
            let single_destination = single_destination.await;
            let mut map = self.map.write().await;
            map.evict_stale(&shared_key, &handlers);
            match map
                .get_live_sender(&shared_key, &handlers)
                .or_else(|| map.get_live_sender(&own_key, &handlers))
            {
                Some(sender) => sender,
                None => {
                    let key = if single_destination {
                        map.make_room(&own_key);
                        own_key
                    } else {
                        shared_key
                    };
                    let (sender, forwarder) =
                        tokio::sync::mpsc::channel(UDP_SESSION_QUEUE);
                    let activity = Activity::new();
                    let rw_handle = start(forwarder, activity.clone());
                    trace!("starting outbound udp session {key:?}");
                    let was_empty = map.0.is_empty();
                    map.insert(key, handlers, rw_handle, sender.clone(), activity);
                    if was_empty {
                        self.active_notify.notify_one();
                    }
                    sender
                }
            }
        };
        match sender.try_send(item) {
            Ok(()) => {}
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                debug!("outbound udp session queue full, dropping packet");
            }
            // The association ended after the lookup; the next packet
            // reconnects.
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                debug!("outbound udp session closed, dropping packet");
            }
        }
    }
}

/// Key identifying a unique UDP NAT session.
/// Scoped to (outbound, client source) — one socket per client, full cone NAT.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct OutboundHandleKey {
    outbound_name: String,
    src_addr: SocketAddr,
    /// Set when the outbound's associations reach a single destination, so
    /// each destination gets its own.
    destination: Option<SocksAddr>,
}

impl OutboundHandleKey {
    fn same_client(&self, other: &Self) -> bool {
        self.src_addr == other.src_addr && self.outbound_name == other.outbound_name
    }
}

// A provider refresh can replace an outbound or a group's active member under
// the same name. Weak references identify those instances without keeping them
// alive.
struct UdpSessionHandlers(Vec<Weak<dyn OutboundHandler>>);

impl UdpSessionHandlers {
    fn new(handlers: &[AnyOutboundHandler]) -> Self {
        Self(handlers.iter().map(Arc::downgrade).collect())
    }

    fn matches(&self, other: &Self) -> bool {
        self.0.len() == other.0.len()
            && self.0.iter().zip(&other.0).all(|(a, b)| a.ptr_eq(b))
    }
}

struct OutboundHandleVal {
    handlers: UdpSessionHandlers,
    /// Connects, then handles both local→remote and remote→local; owns
    /// orig_map.
    rw_handle: JoinHandle<()>,
    sender: OutboundPacketSender,
    activity: Activity,
}

struct OutboundHandleMap(HashMap<OutboundHandleKey, OutboundHandleVal>);

impl OutboundHandleMap {
    fn new() -> Self {
        Self(HashMap::new())
    }

    fn insert(
        &mut self,
        key: OutboundHandleKey,
        handlers: UdpSessionHandlers,
        rw_handle: JoinHandle<()>,
        sender: OutboundPacketSender,
        activity: Activity,
    ) {
        self.0.insert(
            key,
            OutboundHandleVal {
                handlers,
                rw_handle,
                sender,
                activity,
            },
        );
    }

    /// The sender of a live association for `key`; never evicts.
    fn get_live_sender(
        &self,
        key: &OutboundHandleKey,
        handlers: &UdpSessionHandlers,
    ) -> Option<OutboundPacketSender> {
        self.0
            .get(key)
            .filter(|val| !val.sender.is_closed() && val.handlers.matches(handlers))
            .map(|val| val.sender.clone())
    }

    /// Ends this client's associations that are closed or were opened through
    /// handlers no longer in use.
    fn evict_stale(
        &mut self,
        client: &OutboundHandleKey,
        handlers: &UdpSessionHandlers,
    ) {
        self.0.retain(|key, val| {
            let keep = !key.same_client(client)
                || (!val.sender.is_closed() && val.handlers.matches(handlers));
            if !keep {
                trace!("evicting stale outbound udp session {key:?}");
                val.rw_handle.abort();
            }
            keep
        });
    }

    /// Ends this client's longest idle association when it has
    /// `UDP_SESSION_MAX_DESTINATIONS` of them.
    fn make_room(&mut self, client: &OutboundHandleKey) {
        let own = || self.0.iter().filter(|(key, _)| key.same_client(client));
        if own().count() < UDP_SESSION_MAX_DESTINATIONS {
            return;
        }
        let idlest = own()
            .max_by_key(|(_, val)| val.activity.idle())
            .map(|(key, _)| key.clone());
        if let Some(val) = idlest.and_then(|key| self.0.remove(&key)) {
            val.rw_handle.abort();
        }
    }
}

impl Drop for OutboundHandleMap {
    fn drop(&mut self) {
        trace!(
            "dropping inner outbound handle map that has {} sessions",
            self.0.len()
        );
        for (_, val) in self.0.drain() {
            val.rw_handle.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn src() -> SocketAddr {
        "127.0.0.1:40000".parse().unwrap()
    }

    fn udp_key() -> OutboundHandleKey {
        OutboundHandleKey {
            outbound_name: "proxy".to_owned(),
            src_addr: src(),
            destination: None,
        }
    }

    fn outbound(name: &str) -> AnyOutboundHandler {
        Arc::new(crate::proxy::direct::Handler::new(name))
    }

    #[tokio::test]
    async fn closed_udp_session_is_evicted_for_reconnect() {
        let mut map = OutboundHandleMap::new();
        let (tx, rx) = tokio::sync::mpsc::channel::<(UdpPacket, SocksAddr)>(4);
        let handle = tokio::spawn(async {});
        let handler = outbound("proxy");
        let route = || UdpSessionHandlers::new(std::slice::from_ref(&handler));
        map.insert(udp_key(), route(), handle, tx, Activity::new());

        // Receiver alive: the cached sender is reused.
        map.evict_stale(&udp_key(), &route());
        assert!(map.get_live_sender(&udp_key(), &route()).is_some());

        // Receiver dropped (its rw_handle ended): the entry is evicted so the
        // caller rebuilds the association instead of writing to a dead channel.
        drop(rx);
        assert!(map.get_live_sender(&udp_key(), &route()).is_none());
        map.evict_stale(&udp_key(), &route());
        assert!(map.0.is_empty());
    }

    #[tokio::test]
    async fn live_udp_session_tracks_the_active_group_member() {
        let mut map = OutboundHandleMap::new();
        let (tx, _rx) = tokio::sync::mpsc::channel::<(UdpPacket, SocksAddr)>(4);
        let handle = tokio::spawn(async {});
        let group = outbound("group");
        let member = outbound("proxy");
        let route = |member: &AnyOutboundHandler| {
            UdpSessionHandlers::new(&[group.clone(), member.clone()])
        };
        map.insert(udp_key(), route(&member), handle, tx, Activity::new());

        // Also ends the associations for single destinations.
        let (tx, _rx) = tokio::sync::mpsc::channel::<(UdpPacket, SocksAddr)>(4);
        let own_key = OutboundHandleKey {
            destination: Some(packet().1),
            ..udp_key()
        };
        let handle = tokio::spawn(async {});
        map.insert(own_key, route(&member), handle, tx, Activity::new());

        map.evict_stale(&udp_key(), &route(&member));
        assert_eq!(map.0.len(), 2);
        let replacement = outbound("proxy");
        map.evict_stale(&udp_key(), &route(&replacement));
        assert!(map.0.is_empty());
    }

    /// Sink that fails every send with `err` and counts close calls.
    struct FailingSink {
        closed_marker: bool,
        sends: usize,
        closes: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl futures::Sink<UdpPacket> for FailingSink {
        type Error = std::io::Error;

        fn poll_ready(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn start_send(
            mut self: std::pin::Pin<&mut Self>,
            _: UdpPacket,
        ) -> std::io::Result<()> {
            self.sends += 1;
            let kind = std::io::ErrorKind::ConnectionReset;
            Err(if self.closed_marker {
                crate::proxy::datagram::sink_closed(kind, "stream reset")
            } else {
                std::io::Error::new(kind, "transient")
            })
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_close(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            self.closes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::task::Poll::Ready(Ok(()))
        }
    }

    fn packet() -> (UdpPacket, SocksAddr) {
        let dst: SocksAddr = "1.1.1.1:53".parse().unwrap();
        (
            UdpPacket::new(b"q".to_vec(), src().into(), dst.clone()),
            dst,
        )
    }

    fn tracker() -> Tracker {
        Tracker::new(Vec::new(), Manager::new(), Session::default(), None).0
    }

    fn spawn_relay(
        closed_marker: bool,
        tracker: Tracker,
    ) -> (
        tokio::task::JoinHandle<()>,
        tokio::sync::mpsc::Sender<(UdpPacket, SocksAddr)>,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let closes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sink = FailingSink {
            closed_marker,
            sends: 0,
            closes: closes.clone(),
        };
        let (fwd_tx, fwd_rx) = tokio::sync::mpsc::channel(4);
        let (local_tx, _local_rx) = tokio::sync::mpsc::channel(4);
        let sess = Session {
            source: src(),
            ..Default::default()
        };
        let handle = tokio::spawn(relay_udp_session(
            sink,
            futures::stream::pending::<UdpPacket>(),
            fwd_rx,
            local_tx,
            sess,
            Activity::new(),
            tracker,
        ));
        (handle, fwd_tx, closes)
    }

    /// A sink that can never send again ends the session, so the next packet
    /// for the flow reconnects instead of failing until the NAT entry times
    /// out.
    #[tokio::test]
    async fn dead_outbound_sink_ends_udp_session() {
        let (handle, fwd_tx, closes) = spawn_relay(true, tracker());
        fwd_tx.send(packet()).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(1), handle)
            .await
            .expect("session must end once the outbound sink is dead")
            .unwrap();
        assert!(
            fwd_tx.is_closed(),
            "dispatcher must see the session as dead"
        );
        // The close runs detached; give it a moment.
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while closes.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("outbound sink closed after the session ended");
        assert_eq!(closes.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// Closing through the manager ends the session at once, idle or with a
    /// send that never finishes. Only packets the outbound took are counted.
    #[tokio::test]
    async fn manager_close_ends_udp_session() -> anyhow::Result<()> {
        for stuck in [false, true] {
            let (outgoing, mut sent) = tokio::sync::mpsc::channel(1);
            let (reply, incoming) = tokio::sync::mpsc::channel(1);
            let io =
                crate::proxy::datagram::ChannelDatagram::new(outgoing, incoming);
            let mut handler = crate::proxy::mocks::MockDummyOutboundHandler::new();
            handler.expect_connect_datagram().return_once(|_, _| {
                Ok(crate::proxy::Connected::new(Box::new(io), "test"))
            });

            let manager = Manager::new();
            let (forwarder, packets) = tokio::sync::mpsc::channel(4);
            let (local, mut replies) = tokio::sync::mpsc::channel(4);
            let session = tokio::spawn(connect_udp_association(
                Arc::new(handler),
                Session::default(),
                Arc::new(crate::app::dns::MockClashResolver::new()),
                manager.clone(),
                DialFailures::default(),
                None,
                packets,
                local,
                Activity::new(),
            ));
            reply
                .send(UdpPacket::new(b"reply".to_vec(), packet().1, packet().1))
                .await?;
            assert!(replies.recv().await.is_some());
            let info = manager.active_connections_snapshot().remove(0);
            let total = |n: &AtomicU64| n.load(Ordering::Relaxed);
            forwarder.send(packet()).await?;
            if stuck {
                // The relay takes it, but the outbound has no room.
                forwarder.send(packet()).await?;
            } else {
                assert!(sent.recv().await.is_some());
            }
            tokio::time::timeout(Duration::from_secs(5), async {
                while total(&info.upload_total) == 0
                    || forwarder.capacity() != forwarder.max_capacity()
                {
                    tokio::task::yield_now().await;
                }
                manager.close(info.uuid);
                session.await?;
                while !manager.active_connections_snapshot().is_empty() {
                    tokio::task::yield_now().await;
                }
                anyhow::Ok(())
            })
            .await??;
            assert!(forwarder.is_closed());
            assert_eq!(total(&info.upload_total), 1);
            assert_eq!(total(&info.download_total), 5);
        }
        Ok(())
    }

    /// Other send errors may be transient (one unreachable destination on a
    /// UDP socket); they must not tear the session down.
    #[tokio::test]
    async fn transient_send_error_keeps_udp_session() {
        let tracker = tracker();
        let info = tracker.info().clone();
        let (handle, fwd_tx, _closes) = spawn_relay(false, tracker);
        fwd_tx.send(packet()).await.unwrap();
        fwd_tx.send(packet()).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(!handle.is_finished(), "transient error ended the session");
        assert_eq!(info.upload_total.load(Ordering::Relaxed), 0);
        assert!(!fwd_tx.is_closed());
        handle.abort();
    }

    /// Replies count as activity: a flow where only the server talks (push,
    /// a download over QUIC) must outlive the idle timeout.
    #[tokio::test(start_paused = true)]
    async fn reply_only_udp_session_stays_alive() {
        let mgr = TimeoutUdpSessionManager::new();
        let handler = outbound("proxy");
        let route = || UdpSessionHandlers::new(std::slice::from_ref(&handler));
        let (mut reply_tx, reply_rx) = futures::channel::mpsc::channel(8);
        let (local_tx, mut local_rx) = tokio::sync::mpsc::channel(8);
        let sess = Session {
            source: src(),
            ..Default::default()
        };
        mgr.dispatch(
            udp_key(),
            route(),
            packet(),
            std::future::ready(false),
            |forwarder, activity| {
                let sink = futures::sink::drain().sink_map_err(
                    |e: std::convert::Infallible| -> std::io::Error { match e {} },
                );
                tokio::spawn(relay_udp_session(
                    sink,
                    reply_rx,
                    forwarder,
                    local_tx,
                    sess,
                    activity,
                    tracker(),
                ))
            },
        )
        .await;

        for _ in 0..10 {
            tokio::time::sleep(UDP_SESSION_TIMEOUT / 3).await;
            reply_tx.send(packet().0).await.unwrap();
            local_rx.recv().await.expect("reply relayed");
        }

        let map = mgr.map.read().await;
        let val = map.0.get(&udp_key()).expect("reply-only session expired");
        assert!(!val.rw_handle.is_finished());
    }

    /// Replies the proxy does not attribute (real upstream IP as source) are
    /// mapped back to the fake IP only when the session has a single target.
    #[tokio::test]
    async fn unmatched_reply_falls_back_only_for_single_target() {
        async fn reply_src(targets: &[(&str, &str)], real: SocksAddr) -> SocksAddr {
            let (fwd_tx, fwd_rx) = tokio::sync::mpsc::channel(8);
            let (mut reply_tx, reply_rx) = futures::channel::mpsc::channel(8);
            let (local_tx, mut local_rx) = tokio::sync::mpsc::channel(8);
            let sink = futures::sink::drain().sink_map_err(
                |e: std::convert::Infallible| -> std::io::Error { match e {} },
            );
            let sess = Session {
                source: src(),
                ..Default::default()
            };
            let handle = tokio::spawn(relay_udp_session(
                sink,
                reply_rx,
                fwd_rx,
                local_tx,
                sess,
                Activity::new(),
                tracker(),
            ));
            for (fake, domain) in targets {
                let fake: SocksAddr = fake.parse().unwrap();
                let dest = if domain.is_empty() {
                    fake.clone()
                } else {
                    SocksAddr::Domain(domain.to_string(), 443)
                };
                fwd_tx
                    .send((UdpPacket::new(b"q".to_vec(), src().into(), fake), dest))
                    .await
                    .unwrap();
            }
            tokio::task::yield_now().await;
            reply_tx
                .send(UdpPacket::new(b"r".to_vec(), real, src().into()))
                .await
                .unwrap();
            let reply = local_rx.recv().await.unwrap();
            handle.abort();
            reply.src_addr
        }

        let real: SocksAddr = "9.9.9.9:443".parse().unwrap();
        let two = [
            ("198.18.0.1:443", "a.example"),
            ("198.18.0.2:443", "b.example"),
        ];
        assert_eq!(
            reply_src(&[("198.18.0.1:443", "a.example")], real.clone()).await,
            "198.18.0.1:443".parse().unwrap()
        );
        assert_eq!(reply_src(&two, real.clone()).await, real);
        // A plain target may have sent it too.
        let mixed = [("198.18.0.1:443", "a.example"), ("8.8.8.8:443", "")];
        assert_eq!(reply_src(&mixed, real.clone()).await, real);
        let plain = [("b.example:443", ""), ("198.18.0.1:443", "a.example")];
        let domain: SocksAddr = "b.example:443".parse().unwrap();
        assert_eq!(reply_src(&plain, domain.clone()).await, domain);
        // A domain in another form is mapped back, but not a real address.
        let mixed_case = [("B.Example:443", "b.example")];
        assert_eq!(reply_src(&mixed_case, real.clone()).await, real);
        assert_eq!(
            reply_src(&mixed_case, domain).await,
            "B.Example:443".parse().unwrap()
        );
        let respelled = [mixed_case[0], ("b.example:443", "")];
        let domain = SocksAddr::Domain("b.example".into(), 443);
        assert_eq!(reply_src(&respelled, domain.clone()).await, domain);
        // Also without a fake IP.
        assert_eq!(
            reply_src(&mixed[1..], SocksAddr::Domain("dns.example".into(), 443))
                .await,
            "8.8.8.8:443".parse().unwrap()
        );
        // A domain source can't be delivered to TUN: use the latest target.
        assert_eq!(
            reply_src(&two, SocksAddr::Domain("relay.example".into(), 443)).await,
            "198.18.0.2:443".parse().unwrap()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn idle_udp_session_expires() {
        let mgr = TimeoutUdpSessionManager::new();
        let handler = outbound("proxy");
        mgr.dispatch(
            udp_key(),
            UdpSessionHandlers::new(std::slice::from_ref(&handler)),
            packet(),
            std::future::ready(false),
            |forwarder, _| {
                tokio::spawn(async move {
                    let _forwarder = forwarder;
                    std::future::pending::<()>().await
                })
            },
        )
        .await;

        tokio::time::sleep(UDP_SESSION_TIMEOUT + UDP_SESSION_SWEEP * 2).await;
        assert!(mgr.map.read().await.0.is_empty());
    }

    #[tokio::test]
    async fn groups_are_single_destination_when_the_member_used_may_be()
    -> anyhow::Result<()> {
        use crate::{
            app::{
                dns::MockClashResolver,
                remote_content_manager::{ProxyHealth, providers},
            },
            proxy::{
                group::{
                    Group, loadbalance, relay, selector, selector::SelectorControl,
                },
                mocks::MockDummyProxyProvider,
                trojan, vmess,
            },
        };

        let direct = outbound("direct");
        let vmess: AnyOutboundHandler =
            Arc::new(vmess::Handler::new(vmess::HandlerOptions {
                name: "vmess".to_owned(),
                common_opts: Default::default(),
                server: "a.test".to_owned(),
                port: 1,
                uuid: String::new(),
                alter_id: 0,
                security: "auto".to_owned(),
                udp: true,
                transport: None,
                tls: None,
            }));
        let trojan: AnyOutboundHandler =
            Arc::new(trojan::Handler::new(trojan::HandlerOptions {
                name: "trojan".to_owned(),
                common_opts: Default::default(),
                server: "a.test".to_owned(),
                port: 1,
                password: String::new(),
                udp: true,
                tls: None,
                transport: None,
            }));
        assert!(single_udp_destination(&vmess).await);
        assert!(!single_udp_destination(&direct).await);

        // (members, balanced, relayed)
        for (members, balanced, relayed) in [
            ([&direct, &direct], false, false),
            ([&direct, &vmess], true, true),
            // DIRECT passes the destination on to the hop before it.
            ([&vmess, &direct], true, true),
            ([&vmess, &trojan], true, false),
        ] {
            let members: Vec<AnyOutboundHandler> =
                members.into_iter().cloned().collect();
            let mut provider = MockDummyProxyProvider::new();
            provider.expect_proxies().returning(move || members.clone());
            let provider = Arc::new(provider);
            let balance: AnyOutboundHandler = Arc::new(loadbalance::Handler::new(
                Group {
                    name: "balance".to_owned(),
                    providers: vec![provider.clone()],
                    ..Default::default()
                },
                Default::default(),
                ProxyHealth::for_test(Arc::new(MockClashResolver::new())),
            ));
            let relay = relay::Handler::new(Group {
                providers: vec![provider],
                ..Default::default()
            });
            assert_eq!(single_udp_destination(&balance).await, balanced);
            assert_eq!(single_udp_destination(&relay).await, relayed);
        }

        // A relay ending in a selector follows the selected member.
        let provider = |members: Vec<AnyOutboundHandler>| {
            let mut provider = MockDummyProxyProvider::new();
            provider.expect_proxies().returning(move || members.clone());
            Arc::new(provider) as providers::proxy_provider::ArcProxyProvider
        };
        let select = async |name: &str, members, selected: &str| {
            Arc::new(
                selector::Handler::new(
                    Group {
                        name: name.to_owned(),
                        providers: vec![provider(members)],
                        ..Default::default()
                    },
                    false,
                    Some(selected.to_owned()),
                )
                .await,
            )
        };
        let inner =
            select("inner", vec![trojan.clone(), direct.clone()], "trojan").await;
        let members = vec![vmess.clone(), inner.clone() as AnyOutboundHandler];
        let relay = relay::Handler::new(Group {
            providers: vec![provider(members)],
            ..Default::default()
        });
        assert!(!single_udp_destination(&relay).await);

        // A switch in a nested group or relay hop retires the associations made
        // before it.
        let outer: AnyOutboundHandler =
            select("outer", vec![inner.clone() as _], "inner").await;
        let in_use =
            async |handler| UdpSessionHandlers::new(&handlers_in_use(handler).await);
        let before = [in_use(&outer).await, in_use(&relay).await];
        assert!(before[0].matches(&in_use(&outer).await));
        assert!(before[1].matches(&in_use(&relay).await));
        inner.select("direct").await?;
        assert!(!before[0].matches(&in_use(&outer).await));
        assert!(!before[1].matches(&in_use(&relay).await));
        assert!(single_udp_destination(&relay).await);
        Ok(())
    }

    #[tokio::test]
    async fn single_destination_outbounds_get_an_association_per_destination() {
        for (single, expected) in [(true, 2), (false, 1)] {
            let mgr = TimeoutUdpSessionManager::new();
            let handler = outbound("proxy");
            for port in [1, 2, 1, 2] {
                let dst = SocksAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
                mgr.dispatch(
                    udp_key(),
                    UdpSessionHandlers::new(std::slice::from_ref(&handler)),
                    (UdpPacket::new(vec![], src().into(), dst.clone()), dst),
                    std::future::ready(single),
                    |forwarder, _| {
                        tokio::spawn(async move {
                            let _forwarder = forwarder;
                            std::future::pending::<()>().await
                        })
                    },
                )
                .await;
            }
            assert_eq!(mgr.map.read().await.0.len(), expected);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_is_limited_to_a_number_of_single_destination_associations() {
        let mut map = OutboundHandleMap::new();
        let handler = outbound("proxy");
        let key = |port| OutboundHandleKey {
            destination: Some((std::net::Ipv4Addr::LOCALHOST, port).into()),
            ..udp_key()
        };
        let mut receivers = vec![];
        for port in 0..UDP_SESSION_MAX_DESTINATIONS as u16 + 1 {
            tokio::time::advance(Duration::from_millis(1)).await;
            let (tx, rx) = tokio::sync::mpsc::channel(1);
            receivers.push(rx);
            map.make_room(&key(port));
            map.insert(
                key(port),
                UdpSessionHandlers::new(std::slice::from_ref(&handler)),
                tokio::spawn(async {}),
                tx,
                Activity::new(),
            );
        }
        assert_eq!(map.0.len(), UDP_SESSION_MAX_DESTINATIONS);
        assert!(!map.0.contains_key(&key(0)), "the longest idle one ends");
        assert!(map.0.contains_key(&key(1)));
    }

    /// A connect that hangs must not hold up packets for other flows, and
    /// packets for the hanging flow are queued (then dropped), not waited on.
    #[tokio::test]
    async fn pending_udp_connect_does_not_block_other_flows() {
        let mgr = TimeoutUdpSessionManager::new();
        let handler = outbound("proxy");
        let route = || UdpSessionHandlers::new(std::slice::from_ref(&handler));
        let slow_key = || OutboundHandleKey {
            outbound_name: "slow".to_owned(),
            src_addr: src(),
            destination: None,
        };

        for _ in 0..UDP_SESSION_QUEUE * 2 {
            tokio::time::timeout(
                Duration::from_secs(1),
                mgr.dispatch(
                    slow_key(),
                    route(),
                    packet(),
                    std::future::ready(false),
                    |forwarder, _| {
                        tokio::spawn(async move {
                            let _forwarder = forwarder;
                            std::future::pending::<()>().await
                        })
                    },
                ),
            )
            .await
            .expect("dispatch waited on a pending connect");
        }

        let (got_tx, mut got_rx) = tokio::sync::mpsc::channel(1);
        mgr.dispatch(
            udp_key(),
            route(),
            packet(),
            std::future::ready(false),
            |mut forwarder, _| {
                tokio::spawn(async move {
                    if let Some(p) = forwarder.recv().await {
                        let _ = got_tx.send(p).await;
                    }
                })
            },
        )
        .await;
        tokio::time::timeout(Duration::from_secs(1), got_rx.recv())
            .await
            .expect("other flow stalled behind the pending connect")
            .expect("packet delivered");
    }

    /// Rules that wait for DNS hold up the packets of their own flow only.
    #[tokio::test]
    async fn a_slow_dns_lookup_does_not_block_other_flows() -> anyhow::Result<()> {
        use crate::{
            app::{
                dns::{
                    Config, EnhancedResolver,
                    config::{DNSNetMode, NameServer},
                },
                outbound::manager::{OutboundManager, OutboundManagerOptions},
                profile::ThreadSafeCacheFile,
                remote_content_manager::ProxyHealth,
                router::Router,
            },
            config::rule::RuleType,
            proxy::{datagram::ChannelDatagram, direct},
        };
        use tokio::net::UdpSocket;

        let dns = UdpSocket::bind("127.0.0.1:0").await?;
        let nameserver = NameServer {
            net: DNSNetMode::Udp,
            host: url::Host::Ipv4(std::net::Ipv4Addr::LOCALHOST),
            port: dns.local_addr()?.port(),
            interface: None,
            proxy: None,
        };
        let resolver: ThreadSafeDNSResolver = Arc::new(
            EnhancedResolver::new(
                Config {
                    nameserver: vec![nameserver],
                    ..Default::default()
                },
                ThreadSafeCacheFile::new("", false),
                None,
                Default::default(),
                None,
                None,
            )
            .await,
        );
        let outbounds = OutboundManager::new(OutboundManagerOptions {
            plain_outbounds: vec![Arc::new(direct::Handler::new(PROXY_DIRECT))],
            groups: vec![],
            proxy_providers: HashMap::new(),
            proxy_names: vec![],
            dns_resolver: resolver.clone(),
            cache_store: ThreadSafeCacheFile::new("", false),
            cwd: ".".to_owned(),
            proxy_health: ProxyHealth::for_test(resolver.clone()),
            outbound_registry: Default::default(),
            plugins: Default::default(),
            proxy_rate_limits: Default::default(),
        })
        .await?;
        let router = Router::new(
            vec![RuleType::new("IP-CIDR", "127.0.0.0/8", PROXY_DIRECT, None)?],
            HashMap::new(),
            resolver.clone(),
            None,
            None,
            None,
            ".".to_owned(),
        )?;
        let dispatcher = Dispatcher::new(
            Arc::new(outbounds),
            Arc::new(router),
            resolver,
            RunMode::Rule,
            Manager::new(),
            None,
            Default::default(),
        );

        let (replies, _inbound) = tokio::sync::mpsc::channel(8);
        let (client, packets) = tokio::sync::mpsc::channel(8);
        let _close = dispatcher
            .dispatch_datagram(
                Session {
                    network: crate::session::Network::Udp,
                    ..Default::default()
                },
                Box::new(ChannelDatagram::new(replies, packets)),
            )
            .await;

        let target = UdpSocket::bind("127.0.0.1:0").await?;
        let address = target.local_addr()?;
        let slow = SocksAddr::Domain("slow.test".into(), address.port());
        // As many as may wait, and never answered
        let stuck = (1..=ROUTING_MAX as u16)
            .map(|port| ("stuck", SocksAddr::Domain("never.test".into(), port)));
        let packets = [("slow 1", slow.clone()), ("slow 2", slow)]
            .into_iter()
            .chain(stuck)
            .chain([("other", address.into())]);
        for (data, dst) in packets {
            client
                .send(UdpPacket::new(data.into(), src().into(), dst))
                .await?;
        }
        let received = async || {
            let mut buf = [0; 64];
            let n =
                tokio::time::timeout(Duration::from_secs(3), target.recv(&mut buf))
                    .await??;
            anyhow::Ok(String::from_utf8_lossy(&buf[..n]).into_owned())
        };
        assert_eq!(received().await?, "other");

        tokio::spawn(async move {
            let mut buf = [0; 512];
            while let Ok((n, from)) = dns.recv_from(&mut buf).await {
                if !buf[..n].windows(4).any(|label| label == b"slow") {
                    continue;
                }
                // The question ends 4 bytes after the root label.
                let name = buf[12..n].iter().position(|b| *b == 0).unwrap_or(0);
                let mut reply = buf[..12 + name + 5].to_vec();
                reply[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
                reply
                    .extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
                let _ = dns.send_to(&reply, from).await;
            }
        });
        assert_eq!(received().await?, "slow 1");
        assert_eq!(received().await?, "slow 2");
        Ok(())
    }

    #[tokio::test]
    async fn sessions_without_an_interface_get_the_default() -> anyhow::Result<()> {
        use crate::app::{
            dns::MockClashResolver,
            net::{InterfaceInfo, OutboundInterface},
            router::Router,
        };

        let iface = |index: u32| {
            Some(OutboundInterface::Explicit(InterfaceInfo {
                name: index.to_string(),
                addr_v4: None,
                netmask_v4: None,
                broadcast_v4: None,
                addr_v6: None,
                netmask_v6: None,
                broadcast_v6: None,
                index,
                mac_addr: None,
            }))
        };
        let resolver: ThreadSafeDNSResolver = Arc::new(MockClashResolver::new());
        let router: ArcRouter = Arc::new(Router::new(
            vec![],
            HashMap::new(),
            resolver,
            None,
            None,
            None,
            ".".to_owned(),
        )?);
        let default = SharedOutboundInterface::default();
        let route = async |iface| {
            let mut sess = Session {
                iface,
                ..Default::default()
            };
            route_session(&mut sess, RunMode::Direct, &router, &default, None).await;
            sess.iface.map(|iface| iface.index)
        };
        assert_eq!(route(None).await, None);
        *default.write().await = iface(1);
        assert_eq!(route(None).await, Some(1));
        assert_eq!(route(iface(2)).await, Some(2));
        Ok(())
    }

    fn cached_route(mode: RunMode) -> CachedRoute {
        CachedRoute {
            mode,
            epoch: (1, 1),
            outbound_name: "proxy".to_owned(),
            dest: packet().1,
            sess: Session::default(),
            rule: None,
            created: Instant::now(),
        }
    }

    fn route_key(port: u16) -> RouteKey {
        RouteKey {
            src_addr: src(),
            dst_addr: SocketAddr::new([1, 1, 1, 1].into(), port).into(),
            inbound_user: None,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn route_cache_expires_on_ttl_mode_or_destination_change() {
        let dest = packet().1;
        let other: SocksAddr = SocketAddr::new([2, 2, 2, 2].into(), 53).into();
        let epoch = (1, 1);
        let mut cache = RouteCache::default();
        cache.insert(route_key(53), cached_route(RunMode::Rule));
        assert!(
            cache
                .get(&route_key(53), RunMode::Rule, &dest, epoch)
                .is_some()
        );
        assert!(
            cache
                .get(&route_key(53), RunMode::Global, &dest, epoch)
                .is_none()
        );
        assert!(
            cache
                .get(&route_key(53), RunMode::Rule, &dest, (2, 1))
                .is_none()
        );
        assert!(
            cache
                .get(&route_key(53), RunMode::Rule, &dest, (1, 2))
                .is_none()
        );
        assert!(
            cache
                .get(&route_key(54), RunMode::Rule, &dest, epoch)
                .is_none()
        );
        // A fake IP now owned by another domain must be routed again.
        assert!(
            cache
                .get(&route_key(53), RunMode::Rule, &other, epoch)
                .is_none()
        );

        // Use does not extend the entry.
        tokio::time::advance(ROUTE_CACHE_TTL / 2).await;
        assert!(
            cache
                .get(&route_key(53), RunMode::Rule, &dest, epoch)
                .is_some()
        );
        tokio::time::advance(ROUTE_CACHE_TTL / 2).await;
        assert!(
            cache
                .get(&route_key(53), RunMode::Rule, &dest, epoch)
                .is_none()
        );

        for port in 0..(ROUTE_CACHE_MAX as u16 + 10) {
            cache.insert(route_key(port), cached_route(RunMode::Rule));
        }
        assert!(cache.0.len() <= ROUTE_CACHE_MAX);
    }

    #[tokio::test]
    async fn reverse_lookup_drops_stale_fake_ip_instead_of_routing_as_real_ip() {
        use crate::app::dns::MockClashResolver;

        let active_fake: std::net::IpAddr = "198.18.0.10".parse().unwrap();
        let stale_fake: std::net::IpAddr = "198.18.0.11".parse().unwrap();
        let real_ip: std::net::IpAddr = "1.1.1.1".parse().unwrap();

        let mut mock = MockClashResolver::new();
        mock.expect_fake_ip_enabled().return_const(true);
        mock.expect_is_fake_ip_range()
            .returning(move |ip| ip == active_fake || ip == stale_fake);
        mock.expect_reverse_lookup().returning(move |ip| {
            (ip == active_fake).then(|| "example.com".to_owned())
        });

        let resolver: Arc<dyn ClashResolver> = Arc::new(mock);

        // Active fake IP resolves back to its domain.
        let resolved =
            reverse_lookup(&resolver, &SocketAddr::new(active_fake, 443).into())
                .await;
        assert_eq!(
            resolved,
            Some(SocksAddr::try_from(("example.com".to_owned(), 443)).unwrap())
        );

        // Evicted/flushed fake IP inside the lease range must be dropped
        // (None), not returned as a literal destination IP.
        let stale =
            reverse_lookup(&resolver, &SocketAddr::new(stale_fake, 443).into())
                .await;
        assert_eq!(stale, None);

        // Real IP outside the fake-IP pool passes through unchanged.
        let direct =
            reverse_lookup(&resolver, &SocketAddr::new(real_ip, 443).into()).await;
        assert_eq!(direct, Some(SocketAddr::new(real_ip, 443).into()));
    }

    #[tokio::test]
    async fn destination_names_have_one_form() {
        let mut mock = crate::app::dns::MockClashResolver::new();
        mock.expect_fake_ip_enabled().return_const(false);
        mock.expect_cached_for()
            .returning(|_| Some("B\u{fc}cher.test".to_owned()));
        let resolver: ThreadSafeDNSResolver = Arc::new(mock);
        let name = |name: &str| SocksAddr::Domain(name.to_owned(), 443);
        for (dst, expected) in [
            (name("Example.test."), name("example.test")),
            (name("b\u{fc}cher.test"), name("xn--bcher-kva.test")),
            (
                SocketAddr::from(([192, 0, 2, 1], 443)).into(),
                name("xn--bcher-kva.test"),
            ),
            (name("\u{0}"), name("\u{0}")),
        ] {
            assert_eq!(reverse_lookup(&resolver, &dst).await, Some(expected));
        }
    }
}
