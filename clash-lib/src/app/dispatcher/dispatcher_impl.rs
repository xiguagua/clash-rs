use crate::{
    app::{
        dns::ClashResolver, net::get_interface_by_name,
        outbound::manager::ThreadSafeOutboundManager, router::ArcRouter,
    },
    common::io::copy_bidirectional,
    config::{
        def::RunMode,
        internal::proxy::{PROXY_DIRECT, PROXY_GLOBAL},
    },
    proxy::{
        AnyInboundDatagram, AnyOutboundHandler, ProxyStream, datagram::UdpPacket,
        utils::ToCanonical,
    },
    session::{Session, SocksAddr},
};
use futures::{SinkExt, StreamExt};
use std::{
    collections::HashMap,
    fmt::{Debug, Formatter},
    net::SocketAddr,
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicU8, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{io::AsyncWriteExt, task::JoinHandle};
use tracing::{Instrument, debug, error, info, info_span, instrument, trace, warn};

use crate::app::dns::ThreadSafeDNSResolver;

use super::statistics_manager::Manager;

// SS2022 (AEAD-2022) MAX_PACKET_SIZE is 0xFFFF (65535 bytes). Using a relay
// buffer smaller than that forces the cipher to split every full packet into
// multiple smaller encrypted chunks, multiplying encrypt/decrypt overhead.
// Classic AEAD ciphers cap at 0x3FFF (16383 bytes) so they are unaffected.
const DEFAULT_BUFFER_SIZE: usize = 64 * 1024;

/// Maximum cached UDP 5-tuple route entries per `dispatch_datagram` loop.
const UDP_FLOW_CACHE_MAX: usize = 1024;
/// Upper bound on how long a cached UDP route is reused without re-checking
/// wall-clock-dependent state (e.g. passive 30s circuit-breaker cooldown
/// expiry). Explicit control-plane mutations invalidate in 0ms via
/// `ROUTE_EPOCH`.
const UDP_FLOW_MAX_AGE: Duration = Duration::from_secs(15);

struct AtomicRunMode(AtomicU8);

impl AtomicRunMode {
    fn new(mode: RunMode) -> Self {
        Self(AtomicU8::new(Self::encode(mode)))
    }

    #[inline]
    fn encode(mode: RunMode) -> u8 {
        match mode {
            RunMode::Global => 0,
            RunMode::Rule => 1,
            RunMode::Direct => 2,
        }
    }

    #[inline]
    fn load_raw(&self) -> u8 {
        self.0.load(Ordering::Acquire)
    }

    #[inline]
    fn load(&self) -> RunMode {
        let raw = self.load_raw();
        debug_assert!(raw <= 2, "unexpected AtomicRunMode discriminant: {raw}");
        match raw {
            0 => RunMode::Global,
            2 => RunMode::Direct,
            _ => RunMode::Rule,
        }
    }

    #[inline]
    fn store(&self, mode: RunMode) {
        self.0.store(Self::encode(mode), Ordering::Release);
    }
}

#[derive(PartialEq, Eq, Hash)]
enum SocksAddrKeyRef<'a> {
    Ip(SocketAddr),
    Domain(&'a str, u16),
}

impl<'a> From<&'a SocksAddr> for SocksAddrKeyRef<'a> {
    #[inline]
    fn from(addr: &'a SocksAddr) -> Self {
        match addr {
            SocksAddr::Ip(ip) => Self::Ip(*ip),
            SocksAddr::Domain(domain, port) => Self::Domain(domain.as_str(), *port),
        }
    }
}

/// Borrowed view over `(src_addr, dst_addr, inbound_user)` enabling zero-alloc
/// `HashMap::get_mut` lookups without mutating or moving fields out of
/// `UdpPacket`.
trait FlowKeyView {
    fn key_parts(&self) -> (SocketAddr, SocksAddrKeyRef<'_>, Option<&str>);
}

#[derive(Clone)]
struct UdpFlowKey {
    src_addr: SocketAddr,
    dst_addr: SocksAddr,
    inbound_user: Option<String>,
}

struct UdpFlowKeyRef<'a> {
    src_addr: SocketAddr,
    dst_addr: &'a SocksAddr,
    inbound_user: Option<&'a str>,
}

impl FlowKeyView for UdpFlowKey {
    #[inline]
    fn key_parts(&self) -> (SocketAddr, SocksAddrKeyRef<'_>, Option<&str>) {
        (
            self.src_addr,
            (&self.dst_addr).into(),
            self.inbound_user.as_deref(),
        )
    }
}

impl FlowKeyView for UdpFlowKeyRef<'_> {
    #[inline]
    fn key_parts(&self) -> (SocketAddr, SocksAddrKeyRef<'_>, Option<&str>) {
        (self.src_addr, self.dst_addr.into(), self.inbound_user)
    }
}

impl PartialEq for dyn FlowKeyView + '_ {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.key_parts() == other.key_parts()
    }
}

impl Eq for dyn FlowKeyView + '_ {}

impl std::hash::Hash for dyn FlowKeyView + '_ {
    #[inline]
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.key_parts().hash(state);
    }
}

impl PartialEq for UdpFlowKey {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.key_parts() == other.key_parts()
    }
}

impl Eq for UdpFlowKey {}

impl std::hash::Hash for UdpFlowKey {
    #[inline]
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.key_parts().hash(state);
    }
}

impl<'a> std::borrow::Borrow<dyn FlowKeyView + 'a> for UdpFlowKey {
    #[inline]
    fn borrow(&self) -> &(dyn FlowKeyView + 'a) {
        self
    }
}

/// Instance-scoped composite generation snapshot:
/// `(run_mode_raw, outbound_epoch, router_epoch, dns_cache_epoch)`.
type RouteEpochSnapshot = (u8, u64, u64, u64);

struct CachedUdpRoute {
    dest: SocksAddr,
    active_outbound_name: Arc<str>,
    epoch: RouteEpochSnapshot,
    matched_at: Instant,
    last_seen: Instant,
}

async fn resolve_active_outbound_name(handler: &AnyOutboundHandler) -> Arc<str> {
    let route_name = handler.name();
    let Some(group) = handler.try_as_group_handler() else {
        return Arc::from(route_name);
    };
    let mut current = group.get_active_proxy().await;
    // Unwind nested proxy groups (e.g. GLOBAL -> AUTO -> leaf node) with a
    // bounded depth guard against cycles.
    for _ in 0..8 {
        let Some(ref h) = current else { break };
        let Some(inner_group) = h.try_as_group_handler() else {
            // Scope by both route group and active leaf so distinct rule groups
            // (e.g. a rate-limited select vs unlimited) never share a NAT socket.
            return Arc::from(format!("{route_name}\0{}", h.name()));
        };
        match inner_group.get_active_proxy().await {
            Some(next) => current = Some(next),
            None => return Arc::from(format!("{route_name}\0{}", h.name())),
        }
    }
    match current {
        Some(h) => Arc::from(format!("{route_name}\0{}", h.name())),
        None => Arc::from(route_name),
    }
}

pub struct Dispatcher {
    outbound_manager: ThreadSafeOutboundManager,
    router: ArcRouter,
    resolver: ThreadSafeDNSResolver,
    mode: Arc<AtomicRunMode>,
    manager: Arc<Manager>,
    tcp_buffer_size: usize,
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
    ) -> Self {
        Self {
            outbound_manager,
            router,
            resolver,
            mode: Arc::new(AtomicRunMode::new(mode)),
            manager: statistics_manager,
            tcp_buffer_size: tcp_buffer_size.unwrap_or(DEFAULT_BUFFER_SIZE),
        }
    }

    pub async fn set_mode(&self, mode: RunMode) {
        info!("run mode switched to {}", mode);

        self.mode.store(mode);
    }

    pub async fn get_mode(&self) -> RunMode {
        self.mode.load()
    }

    #[instrument(skip(self, sess, lhs))]
    pub async fn dispatch_stream(
        &self,
        mut sess: Session,
        mut lhs: Box<dyn ProxyStream>,
    ) {
        let dest: SocksAddr =
            match reverse_lookup(&self.resolver, &sess.destination).await {
                Some(dest) => dest,
                None => {
                    warn!("failed to resolve destination {}", sess);
                    return;
                }
            };

        sess.destination = dest;

        let mode = self.mode.load();
        let (outbound_name, rule) = match mode {
            RunMode::Global => (PROXY_GLOBAL, None),
            RunMode::Rule => self.router.match_route(&mut sess).await,
            RunMode::Direct => (PROXY_DIRECT, None),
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
        let outbound_name = outbound_name.to_string();

        debug!("dispatching {} to {}[{}]", sess, outbound_name, mode);

        let mgr = self.outbound_manager.clone();
        let handler = match mgr.get_outbound(&outbound_name).await {
            Some(h) => h,
            None => {
                debug!("unknown rule: {}, fallback to direct", outbound_name);
                mgr.get_outbound(PROXY_DIRECT).await.unwrap()
            }
        };

        match handler
            .connect_stream(&sess, self.resolver.clone())
            .instrument(info_span!("connect_stream", outbound_name = outbound_name,))
            .await
        {
            Ok(mut rhs) => {
                debug!("remote connection established {}", sess);
                rhs.install_tracking(
                    self.manager.clone(),
                    sess.clone(),
                    rule.map(|r| r.matcher()),
                )
                .await;
                match copy_bidirectional(
                    lhs,
                    rhs,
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
                        crate::common::io::CopyBidirectionalError::LeftClosed(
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
                        crate::common::io::CopyBidirectionalError::RightClosed(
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
                        crate::common::io::CopyBidirectionalError::Other(err) => {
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
                if let Err(e) = lhs.shutdown().await {
                    warn!("error closing local connection {}: {}", sess, e)
                }
            }
        }
    }

    /// Dispatch a UDP packet to outbound handler
    /// returns the close sender
    #[instrument]
    #[must_use]
    pub async fn dispatch_datagram(
        &self,
        sess: Session,
        udp_inbound: AnyInboundDatagram,
    ) -> tokio::sync::oneshot::Sender<u8> {
        let outbound_handle_guard = TimeoutUdpSessionManager::new();

        let router = self.router.clone();
        let outbound_manager = self.outbound_manager.clone();
        let resolver = self.resolver.clone();
        let mode = self.mode.clone();
        let manager = self.manager.clone();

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

        let s = sess.clone();
        let ss = sess.clone();
        let t1 = tokio::spawn(async move {
            let mut flow_cache: HashMap<UdpFlowKey, CachedUdpRoute> = HashMap::new();
            let current_epoch = || -> RouteEpochSnapshot {
                (
                    mode.load_raw(),
                    outbound_manager.route_epoch(),
                    router.route_epoch(),
                    crate::app::dns::current_dns_cache_epoch(),
                )
            };
            let mut observed_epoch = current_epoch();

            while let Some(mut packet) = local_r.next().await {
                // Canonicalize IPv4-mapped IPv6 addresses (e.g. SS2022 on a
                // dual-stack socket produces ::ffff:x.x.x.x); without this
                // new_udp_socket picks AF_INET6 with bind_addr 0.0.0.0 →
                // EINVAL.
                let packet_resolved_ip =
                    if let crate::session::SocksAddr::Ip(addr) = &mut packet.dst_addr
                    {
                        *addr = addr.to_canonical();
                        Some(addr.ip())
                    } else {
                        None
                    };

                // Canonicalize IPv4-mapped IPv6 source addresses (e.g. a
                // client connecting via IPv4 on a dual-stack inbound socket
                // appears as ::ffff:x.x.x.x).  Without canonicalization,
                // direct/mod.rs sees sess.source.is_ipv4() == false and picks
                // bind_addr=:: while family_hint picks AF_INET for the
                // destination — binding an AF_INET socket to [::]:0 fails with
                // EAFNOSUPPORT (os error 97), silently dropping all UDP
                // replies.
                let raw_src_addr = packet.src_addr.must_as_socket_addr();
                let canonical_src_addr = raw_src_addr.to_canonical();
                // Snapshot epoch BEFORE evaluating any route so concurrent
                // control-plane mutations during a slow-path `.await` are
                // never stored under the newer epoch.
                let snapshot_epoch = current_epoch();
                if observed_epoch != snapshot_epoch {
                    if flow_cache.capacity() > 64 {
                        flow_cache = HashMap::new();
                    } else {
                        flow_cache.clear();
                    }
                    observed_epoch = snapshot_epoch;
                }
                let now = Instant::now();

                let fast_hit = {
                    let lookup_key = UdpFlowKeyRef {
                        src_addr: canonical_src_addr,
                        dst_addr: &packet.dst_addr,
                        inbound_user: packet.inbound_user.as_deref(),
                    };
                    flow_cache
                        .get_mut(&lookup_key as &dyn FlowKeyView)
                        .and_then(|entry| {
                            if entry.epoch == snapshot_epoch
                                && now.duration_since(entry.matched_at)
                                    < UDP_FLOW_MAX_AGE
                            {
                                entry.last_seen = now;
                                outbound_handle_guard
                                    .get_outbound_sender_mut(
                                        &entry.active_outbound_name,
                                        raw_src_addr,
                                    )
                                    .map(|sender| (sender, entry.dest.clone()))
                            } else {
                                None
                            }
                        })
                };

                if let Some((sender, dest)) = fast_hit {
                    match sender.send((packet, dest)).await {
                        Ok(_) => {
                            trace!(
                                "reusing cached UDP flow for {}",
                                canonical_src_addr
                            );
                            continue;
                        }
                        Err(err) => {
                            // Channel closed right after check; fall through
                            // to slow path to reconnect cleanly.
                            let (returned_pkt, _) = err.0;
                            packet = returned_pkt;
                        }
                    }
                }

                // Slow path: first packet of a 5-tuple flow, control-plane
                // epoch bump, max-age refresh, or outbound NAT session setup.
                let current_mode = mode.load();
                let mut pkt_sess = sess.clone();
                pkt_sess.resolved_ip = packet_resolved_ip;

                let dest = match reverse_lookup(&resolver, &packet.dst_addr).await {
                    Some(dest) => dest,
                    None => {
                        warn!("failed to resolve destination {}", pkt_sess);
                        continue;
                    }
                };

                pkt_sess.source = canonical_src_addr;
                pkt_sess.destination = dest.clone();
                pkt_sess.inbound_user = packet.inbound_user.clone();

                let (outbound_name, rule) = match current_mode {
                    RunMode::Global => (PROXY_GLOBAL, None),
                    RunMode::Rule => router.match_route(&mut pkt_sess).await,
                    RunMode::Direct => (PROXY_DIRECT, None),
                };

                if let Some(interface) = rule.and_then(|rule| rule.interface()) {
                    match get_interface_by_name(interface) {
                        Some(iface) => pkt_sess.iface = Some(iface),
                        None => warn!(
                            "rule-selected interface `{}` was not found; using the \
                             default interface",
                            interface
                        ),
                    }
                }

                debug!(
                    "dispatching {} to {}[{}]",
                    pkt_sess, outbound_name, current_mode
                );

                let handler = match outbound_manager.get_outbound(outbound_name).await
                {
                    Some(h) => h,
                    None => {
                        debug!(
                            "unknown rule: {}, fallback to direct",
                            outbound_name
                        );
                        outbound_manager.get_outbound(PROXY_DIRECT).await.unwrap()
                    }
                };

                let active_outbound_name =
                    resolve_active_outbound_name(&handler).await;

                let cache_now = Instant::now();
                if flow_cache.len() >= UDP_FLOW_CACHE_MAX {
                    flow_cache.retain(|_, v| {
                        v.epoch == snapshot_epoch
                            && cache_now.duration_since(v.matched_at)
                                < UDP_FLOW_MAX_AGE
                    });
                    if flow_cache.len() >= UDP_FLOW_CACHE_MAX
                        && let Some(lru_key) = flow_cache
                            .iter()
                            .min_by_key(|(_, v)| v.last_seen)
                            .map(|(k, _)| k.clone())
                    {
                        flow_cache.remove(&lru_key);
                    }
                }
                flow_cache.insert(
                    UdpFlowKey {
                        src_addr: canonical_src_addr,
                        dst_addr: packet.dst_addr.clone(),
                        inbound_user: packet.inbound_user.clone(),
                    },
                    CachedUdpRoute {
                        dest: dest.clone(),
                        active_outbound_name: active_outbound_name.clone(),
                        epoch: snapshot_epoch,
                        matched_at: cache_now,
                        last_seen: cache_now,
                    },
                );

                let existing_sender = outbound_handle_guard
                    .get_outbound_sender_mut(&active_outbound_name, raw_src_addr);

                match existing_sender {
                    None => {
                        debug!("building {} outbound datagram connecting", pkt_sess);
                        let mut outbound_datagram = match handler
                            .connect_datagram(&pkt_sess, resolver.clone())
                            .await
                        {
                            Ok(v) => v,
                            Err(err) => {
                                if err.kind() == std::io::ErrorKind::PermissionDenied
                                {
                                    debug!("rejected outbound datagram: {}", err);
                                } else {
                                    error!("failed to connect outbound: {}", err);
                                }
                                continue;
                            }
                        };

                        debug!("{} outbound datagram connected", pkt_sess);

                        outbound_datagram
                            .install_tracking(
                                manager.clone(),
                                pkt_sess.clone(),
                                rule.map(|r| r.matcher()),
                            )
                            .await;

                        let remote_receiver_w = remote_receiver_w.clone();
                        let (mut remote_w, mut remote_r) = outbound_datagram.split();
                        let (remote_sender, mut remote_forwarder) =
                            tokio::sync::mpsc::channel::<(UdpPacket, SocksAddr)>(
                                256,
                            );

                        // Per-session task: owns orig_map and all dst_addr
                        // substitution logic. Outgoing arm rewrites dst_addr
                        // to the logical destination (from reverse_lookup) and
                        // saves the original for src_addr restoration.
                        let rw_handle = tokio::spawn(async move {
                            // Bound the reverse-mapping table to prevent
                            // unbounded
                            // memory growth on long-lived sessions with many
                            // dests.
                            const ORIG_MAP_MAX: usize = 256;
                            let mut orig_map: HashMap<SocksAddr, SocksAddr> =
                                HashMap::new();
                            // Best-effort fallback for proxy outbounds that do
                            // not echo dst_addr as src_addr in responses (e.g.
                            // Shadowsocks returns the real upstream IP).
                            let mut last_orig_addr: Option<SocksAddr> = None;
                            loop {
                                tokio::select! {
                                    // local -> remote
                                    pkt = remote_forwarder.recv() => {
                                        let Some((mut packet, dest)) = pkt else { break };
                                        let orig = packet.dst_addr.clone();
                                        packet.dst_addr = dest;
                                        if orig != packet.dst_addr {
                                            if orig_map.len() >= ORIG_MAP_MAX
                                                && let Some(k) =
                                                    orig_map.keys().next().cloned()
                                            {
                                                orig_map.remove(&k);
                                            }
                                            orig_map.insert(packet.dst_addr.clone(), orig.clone());
                                        }
                                        last_orig_addr = Some(orig);
                                        match remote_w.send(packet).await {
                                            Ok(_) => {}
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
                                        if let Some(orig) =
                                            orig_map.get(&packet.src_addr).cloned()
                                        {
                                            packet.src_addr = orig;
                                        } else if !orig_map.is_empty() {
                                            // Proxy didn't echo dst_addr as src —
                                            // best-effort for single-dest flows.
                                            if let Some(ref fallback) = last_orig_addr {
                                                packet.src_addr = fallback.clone();
                                            }
                                        }
                                        packet.dst_addr = pkt_sess.source.into();
                                        debug!(
                                            "UDP NAT for packet: {:?}, session: {}",
                                            packet, pkt_sess
                                        );
                                        match remote_receiver_w.send(packet).await {
                                            Ok(_) => {}
                                            Err(err) => {
                                                warn!(
                                                    "failed to send packet to \
                                                     local: {}",
                                                    err
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                        });

                        outbound_handle_guard.insert(
                            active_outbound_name,
                            raw_src_addr,
                            rw_handle,
                            remote_sender.clone(),
                        );

                        match remote_sender.send((packet, dest)).await {
                            Ok(_) => {}
                            Err(err) => {
                                error!("failed to send packet to remote: {}", err);
                            }
                        };
                    }
                    Some(sender) => {
                        match sender.send((packet, dest)).await {
                            Ok(_) => {
                                debug!("reusing {} sent to remote", pkt_sess);
                            }
                            Err(err) => {
                                error!("failed to send packet to remote: {}", err);
                            }
                        }
                    }
                };
            }

            trace!("UDP session local -> remote finished for {}", ss);
        });

        let ss = s.clone();
        let t2 = tokio::spawn(async move {
            while let Some(packet) = remote_receiver_r.recv().await {
                match local_w.send(packet).await {
                    Ok(_) => {}
                    Err(err) => {
                        error!("failed to send packet to local: {}", err);
                    }
                }
            }
            trace!("UDP session remote -> local finished for {}", ss);
        });

        let (close_sender, close_receiver) = tokio::sync::oneshot::channel::<u8>();

        tokio::spawn(async move {
            if close_receiver.await.is_ok() {
                trace!("UDP close signal for {} received", s);
                t1.abort();
                t2.abort();
            } else {
                error!("UDP close signal dropped!");
            }
        });

        close_sender
    }
}

// helper function to resolve the destination address
// if the destination is an IP address, check if it's a fake IP
// or look for cached IP
// if the destination is a domain name, don't resolve
async fn reverse_lookup(
    resolver: &Arc<dyn ClashResolver>,
    dst: &SocksAddr,
) -> Option<SocksAddr> {
    let dst = match dst {
        crate::session::SocksAddr::Ip(socket_addr) => {
            if resolver.fake_ip_enabled() {
                let ip = socket_addr.ip();
                if resolver.is_fake_ip(ip).await {
                    trace!("looking up fake ip: {}", socket_addr.ip());
                    let host = resolver.reverse_lookup(ip).await;
                    match host {
                        Some(host) => match (host, socket_addr.port()).try_into() {
                            Ok(d) => d,
                            Err(e) => {
                                error!("invalid domain from reverse lookup: {e}");
                                return None;
                            }
                        },
                        None => {
                            error!("failed to reverse lookup fake ip: {}", ip);
                            return None;
                        }
                    }
                } else {
                    (*socket_addr).into()
                }
            } else {
                trace!("looking up resolve cache ip: {}", socket_addr.ip());
                match resolver.cached_for(socket_addr.ip()).await {
                    Some(resolved) => {
                        match (resolved, socket_addr.port()).try_into() {
                            Ok(d) => d,
                            Err(e) => {
                                error!("invalid domain from resolver cache: {e}");
                                return None;
                            }
                        }
                    }
                    _ => (*socket_addr).into(),
                }
            }
        }
        crate::session::SocksAddr::Domain(host, port) => {
            match (host.to_owned(), *port).try_into() {
                Ok(d) => d,
                Err(e) => {
                    error!("invalid domain in SocksAddr: {e}");
                    return None;
                }
            }
        }
    };
    Some(dst)
}

type OutboundPacketSender = tokio::sync::mpsc::Sender<(UdpPacket, SocksAddr)>;

struct TimeoutUdpSessionManager {
    map: Arc<StdMutex<OutboundHandleMap>>,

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
        let map = Arc::new(StdMutex::new(OutboundHandleMap::new()));
        let timeout = Duration::from_secs(10);

        let map_cloned = map.clone();

        let cleaner = tokio::spawn(async move {
            trace!("timeout udp session cleaner scanning");
            let mut interval = tokio::time::interval_at(
                tokio::time::Instant::now() + timeout,
                timeout,
            );
            interval.set_missed_tick_behavior(
                tokio::time::MissedTickBehavior::Delay,
            );

            loop {
                interval.tick().await;
                let mut g = map_cloned.lock().unwrap_or_else(|e| e.into_inner());
                if g.0.is_empty() {
                    continue;
                }
                trace!("timeout udp session cleaner ticking");

                let now = Instant::now();
                let mut alived = 0;
                let mut expired = 0;
                g.0.retain(|k, val| {
                    let alive = !val.sender.is_closed()
                        && now.duration_since(val.last_active) < timeout;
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

            cleaner: Some(cleaner),
        }
    }

    fn insert(
        &self,
        outbound_name: Arc<str>,
        src_addr: SocketAddr,
        rw_handle: JoinHandle<()>,
        sender: OutboundPacketSender,
    ) {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        map.insert(outbound_name, src_addr, rw_handle, sender);
    }

    fn get_outbound_sender_mut(
        &self,
        outbound_name: &Arc<str>,
        src_addr: SocketAddr,
    ) -> Option<OutboundPacketSender> {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        map.get_outbound_sender_mut(outbound_name, src_addr)
    }
}

/// Key identifying a unique UDP NAT session.
/// Scoped to (outbound, client source) — one socket per client, full cone NAT.
#[derive(Debug, PartialEq, Eq, Hash)]
struct OutboundHandleKey {
    outbound_name: Arc<str>,
    src_addr: SocketAddr,
}

struct OutboundHandleVal {
    /// Handles both local→remote and remote→local, owns orig_map.
    rw_handle: JoinHandle<()>,
    sender: OutboundPacketSender,
    last_active: Instant,
}

struct OutboundHandleMap(HashMap<OutboundHandleKey, OutboundHandleVal>);

impl OutboundHandleMap {
    fn new() -> Self {
        Self(HashMap::new())
    }

    fn insert(
        &mut self,
        outbound_name: Arc<str>,
        src_addr: SocketAddr,
        rw_handle: JoinHandle<()>,
        sender: OutboundPacketSender,
    ) {
        if let Some(prev) = self.0.insert(
            OutboundHandleKey {
                outbound_name,
                src_addr,
            },
            OutboundHandleVal {
                rw_handle,
                sender,
                last_active: Instant::now(),
            },
        ) {
            prev.rw_handle.abort();
        }
    }

    fn get_outbound_sender_mut(
        &mut self,
        outbound_name: &Arc<str>,
        src_addr: SocketAddr,
    ) -> Option<OutboundPacketSender> {
        let key = OutboundHandleKey {
            outbound_name: outbound_name.clone(),
            src_addr,
        };
        if let Some(val) = self.0.get_mut(&key) {
            if !val.sender.is_closed() {
                trace!(
                    "updating last access time for outbound {:?}",
                    (outbound_name, src_addr)
                );
                val.last_active = Instant::now();
                return Some(val.sender.clone());
            }
            if let Some(dead) = self.0.remove(&key) {
                dead.rw_handle.abort();
            }
        }
        None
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
    use crate::{
        app::{
            dispatcher::{InstrumentedDatagramWrapper, StatisticsManager},
            dns::MockClashResolver,
            outbound::manager::OutboundManager,
            profile::ThreadSafeCacheFile,
            router::Router,
        },
        config::internal::rule::RuleKind,
        proxy::{mocks::MockDummyOutboundHandler, OutboundType},
        session::{Network, Type},
    };
    use futures::{Sink, Stream};
    use std::{
        pin::Pin,
        sync::atomic::{AtomicUsize, Ordering as AtomicOrdering},
        task::{Context, Poll},
    };
    use tokio::sync::mpsc;
    use tokio_util::sync::PollSender;

    #[derive(Debug)]
    struct ChannelDatagram {
        rx: mpsc::Receiver<UdpPacket>,
        tx: PollSender<UdpPacket>,
    }

    impl ChannelDatagram {
        fn pair() -> (
            Self,
            mpsc::Sender<UdpPacket>,
            mpsc::Receiver<UdpPacket>,
        ) {
            let (in_tx, in_rx) = mpsc::channel(64);
            let (out_tx, out_rx) = mpsc::channel(64);
            (
                Self {
                    rx: in_rx,
                    tx: PollSender::new(out_tx),
                },
                in_tx,
                out_rx,
            )
        }
    }

    impl Stream for ChannelDatagram {
        type Item = UdpPacket;

        fn poll_next(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Self::Item>> {
            self.rx.poll_recv(cx)
        }
    }

    impl Sink<UdpPacket> for ChannelDatagram {
        type Error = std::io::Error;

        fn poll_ready(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            Pin::new(&mut self.tx)
                .poll_ready(cx)
                .map_err(|_| std::io::Error::other("channel closed"))
        }

        fn start_send(
            mut self: Pin<&mut Self>,
            item: UdpPacket,
        ) -> Result<(), Self::Error> {
            Pin::new(&mut self.tx)
                .start_send(item)
                .map_err(|_| std::io::Error::other("channel closed"))
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            Pin::new(&mut self.tx)
                .poll_flush(cx)
                .map_err(|_| std::io::Error::other("channel closed"))
        }

        fn poll_close(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            Pin::new(&mut self.tx)
                .poll_close(cx)
                .map_err(|_| std::io::Error::other("channel closed"))
        }
    }

    fn make_echo_outbound(
        name: &'static str,
        tag: u8,
        connects: Arc<AtomicUsize>,
    ) -> AnyOutboundHandler {
        let mut h = MockDummyOutboundHandler::new();
        h.expect_name().return_const(name.to_owned());
        h.expect_proto().return_const(OutboundType::Direct);
        h.expect_support_udp().returning(|| true);
        h.expect_connect_datagram().returning(move |_, _| {
            connects.fetch_add(1, AtomicOrdering::SeqCst);
            let (dgram, echo_tx, mut echo_rx) = ChannelDatagram::pair();
            tokio::spawn(async move {
                while let Some(mut pkt) = echo_rx.recv().await {
                    pkt.data.push(tag);
                    let reply = UdpPacket {
                        data: pkt.data,
                        src_addr: pkt.dst_addr,
                        dst_addr: pkt.src_addr,
                        inbound_user: None,
                    };
                    if echo_tx.send(reply).await.is_err() {
                        break;
                    }
                }
            });
            Ok(Box::new(InstrumentedDatagramWrapper::new(dgram)))
        });
        Arc::new(h)
    }

    #[tokio::test]
    #[serial_test::serial(dns_cache_epoch)]
    async fn test_dispatch_datagram_caches_route_and_honors_multi_dest_and_mode_switch()
    {
        let mut resolver = MockClashResolver::new();
        resolver.expect_fake_ip_enabled().returning(|| false);
        // Each distinct IP destination should only query reverse-lookup cache
        // ONCE on its initial slow-path route evaluation (3 route evaluations
        // total: dst_proxy_1, dst_proxy_2, dst_direct; plus 1 after mode switch
        // to Direct on dst_proxy_1 = 4 total across 14 packets).
        let cached_for_calls = Arc::new(AtomicUsize::new(0));
        let cached_for_counter = cached_for_calls.clone();
        resolver.expect_cached_for().returning(move |_| {
            cached_for_counter.fetch_add(1, AtomicOrdering::SeqCst);
            None
        });
        let resolver: ThreadSafeDNSResolver = Arc::new(resolver);

        let proxy_connects = Arc::new(AtomicUsize::new(0));
        let direct_connects = Arc::new(AtomicUsize::new(0));
        let proxy_handler =
            make_echo_outbound("PROXY_A", b'P', proxy_connects.clone());
        let direct_handler =
            make_echo_outbound(PROXY_DIRECT, b'D', direct_connects.clone());

        let temp_dir = tempfile::tempdir().unwrap();
        let cache_store = ThreadSafeCacheFile::new(
            temp_dir.path().join("cache.db").to_str().unwrap(),
            false,
        );
        let registry = Arc::new(tokio::sync::RwLock::new(HashMap::new()));
        let outbound_manager = Arc::new(
            OutboundManager::new(
                vec![proxy_handler, direct_handler],
                vec![],
                HashMap::new(),
                vec!["PROXY_A".to_owned(), PROXY_DIRECT.to_owned()],
                resolver.clone(),
                cache_store,
                temp_dir.path().to_str().unwrap().to_owned(),
                None,
                registry,
            )
            .await
            .unwrap(),
        );

        let router = Arc::new(
            Router::new(
                vec![
                    RuleKind::IpCidr {
                        ipnet: "10.10.0.0/16".parse().unwrap(),
                        target: PROXY_DIRECT.to_owned(),
                    }
                    .into(),
                    RuleKind::Match {
                        target: "PROXY_A".to_owned(),
                    }
                    .into(),
                ],
                HashMap::new(),
                resolver.clone(),
                None,
                None,
                None,
                temp_dir.path().to_str().unwrap().to_owned(),
            )
            .await,
        );

        let stats = StatisticsManager::new();
        let dispatcher = Dispatcher::new(
            outbound_manager,
            router,
            resolver,
            RunMode::Rule,
            stats,
            None,
        );

        let (inbound_dgram, client_tx, mut client_rx) = ChannelDatagram::pair();
        let closer = dispatcher
            .dispatch_datagram(
                Session {
                    network: Network::Udp,
                    typ: Type::Socks5,
                    ..Default::default()
                },
                Box::new(inbound_dgram),
            )
            .await;

        let client_src: SocksAddr =
            "127.0.0.1:50000".parse::<SocketAddr>().unwrap().into();
        let dst_proxy_1: SocksAddr =
            "1.1.1.1:53".parse::<SocketAddr>().unwrap().into();
        let dst_proxy_2: SocksAddr =
            "8.8.8.8:53".parse::<SocketAddr>().unwrap().into();
        let dst_direct: SocksAddr =
            "10.10.0.1:53".parse::<SocketAddr>().unwrap().into();

        // 1) Burst 10 packets to dst_proxy_1: route & reverse-lookup must run
        // only once.
        for i in 0..10u8 {
            client_tx
                .send(UdpPacket::new(
                    vec![i],
                    client_src.clone(),
                    dst_proxy_1.clone(),
                ))
                .await
                .unwrap();
            let reply =
                tokio::time::timeout(Duration::from_secs(2), client_rx.recv())
                    .await
                    .expect("reply timeout")
                    .expect("channel closed");
            assert_eq!(reply.data, vec![i, b'P']);
            assert_eq!(reply.src_addr, dst_proxy_1);
        }
        assert_eq!(
            cached_for_calls.load(AtomicOrdering::SeqCst),
            1,
            "10 packets on the same UDP flow must evaluate reverse_lookup/route once"
        );
        assert_eq!(proxy_connects.load(AtomicOrdering::SeqCst), 1);

        // 2) Packet from same client_src to dst_proxy_2 (also routes to PROXY_A)
        // must reuse the existing PROXY_A NAT socket (Full-Cone NAT).
        client_tx
            .send(UdpPacket::new(
                vec![99],
                client_src.clone(),
                dst_proxy_2.clone(),
            ))
            .await
            .unwrap();
        let reply2 = tokio::time::timeout(Duration::from_secs(2), client_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply2.data, vec![99, b'P']);
        assert_eq!(
            proxy_connects.load(AtomicOrdering::SeqCst),
            1,
            "second destination on same outbound must reuse Full-Cone NAT socket"
        );

        // 3) Packet from same client_src to dst_direct (10.10.0.1) must match
        // DIRECT rule instead of being misrouted to PROXY_A.
        client_tx
            .send(UdpPacket::new(
                vec![77],
                client_src.clone(),
                dst_direct.clone(),
            ))
            .await
            .unwrap();
        let reply3 = tokio::time::timeout(Duration::from_secs(2), client_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply3.data, vec![77, b'D']);
        assert_eq!(direct_connects.load(AtomicOrdering::SeqCst), 1);

        // 4) Switching mode to Direct must immediately invalidate cached
        // dst_proxy_1 route on the very next packet.
        dispatcher.set_mode(RunMode::Direct).await;
        client_tx
            .send(UdpPacket::new(
                vec![55],
                client_src.clone(),
                dst_proxy_1.clone(),
            ))
            .await
            .unwrap();
        let reply4 = tokio::time::timeout(Duration::from_secs(2), client_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            reply4.data,
            vec![55, b'D'],
            "mode switch must invalidate cached route immediately"
        );

        let _ = closer.send(0);
    }

    #[tokio::test]
    #[serial_test::serial(dns_cache_epoch)]
    async fn test_dispatch_datagram_selector_switch_invalidates_in_zero_ms() {
        use crate::config::internal::proxy::{
            OutboundGroupProtocol, OutboundGroupSelect,
        };

        let mut resolver = MockClashResolver::new();
        resolver.expect_fake_ip_enabled().returning(|| false);
        resolver.expect_cached_for().returning(|_| None);
        let resolver: ThreadSafeDNSResolver = Arc::new(resolver);

        let a_connects = Arc::new(AtomicUsize::new(0));
        let b_connects = Arc::new(AtomicUsize::new(0));
        let proxy_a = make_echo_outbound("PROXY_A", b'A', a_connects.clone());
        let proxy_b = make_echo_outbound("PROXY_B", b'B', b_connects.clone());
        let direct =
            make_echo_outbound(PROXY_DIRECT, b'D', Arc::new(AtomicUsize::new(0)));

        let temp_dir = tempfile::tempdir().unwrap();
        let cache_store = ThreadSafeCacheFile::new(
            temp_dir.path().join("cache.db").to_str().unwrap(),
            false,
        );
        let registry = Arc::new(tokio::sync::RwLock::new(HashMap::new()));
        let outbound_manager = Arc::new(
            OutboundManager::new(
                vec![proxy_a, proxy_b, direct],
                vec![OutboundGroupProtocol::Select(OutboundGroupSelect {
                    name: "SELECT_GRP".to_owned(),
                    proxies: Some(vec![
                        "PROXY_A".to_owned(),
                        "PROXY_B".to_owned(),
                    ]),
                    udp: Some(true),
                    ..Default::default()
                })],
                HashMap::new(),
                vec![
                    "PROXY_A".to_owned(),
                    "PROXY_B".to_owned(),
                    "SELECT_GRP".to_owned(),
                    PROXY_DIRECT.to_owned(),
                ],
                resolver.clone(),
                cache_store,
                temp_dir.path().to_str().unwrap().to_owned(),
                None,
                registry,
            )
            .await
            .unwrap(),
        );

        let selector_ctrl = outbound_manager
            .get_selector_control("SELECT_GRP")
            .expect("selector control present");

        let router = Arc::new(
            Router::new(
                vec![
                    RuleKind::Match {
                        target: "SELECT_GRP".to_owned(),
                    }
                    .into(),
                ],
                HashMap::new(),
                resolver.clone(),
                None,
                None,
                None,
                temp_dir.path().to_str().unwrap().to_owned(),
            )
            .await,
        );

        let stats = StatisticsManager::new();
        let dispatcher = Dispatcher::new(
            outbound_manager,
            router,
            resolver,
            RunMode::Rule,
            stats,
            None,
        );

        let (inbound_dgram, client_tx, mut client_rx) = ChannelDatagram::pair();
        let closer = dispatcher
            .dispatch_datagram(
                Session {
                    network: Network::Udp,
                    typ: Type::Socks5,
                    ..Default::default()
                },
                Box::new(inbound_dgram),
            )
            .await;

        let client_src: SocksAddr =
            "127.0.0.1:51234".parse::<SocketAddr>().unwrap().into();
        // Exercise borrowed FlowKeyView with Domain SocksAddr + Some(inbound_user)
        let domain_dst = SocksAddr::Domain("quic.example.com".to_owned(), 443);

        for i in 0..5u8 {
            let mut pkt =
                UdpPacket::new(vec![i], client_src.clone(), domain_dst.clone());
            pkt.inbound_user = Some("alice".to_owned());
            client_tx.send(pkt).await.unwrap();
            let reply =
                tokio::time::timeout(Duration::from_secs(2), client_rx.recv())
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(reply.data, vec![i, b'A']);
        }
        assert_eq!(a_connects.load(AtomicOrdering::SeqCst), 1);
        assert_eq!(b_connects.load(AtomicOrdering::SeqCst), 0);

        // Switch selector to PROXY_B and immediately send the next packet with
        // ZERO sleep — ROUTE_EPOCH must invalidate the cached flow in 0ms.
        selector_ctrl.select("PROXY_B").await.unwrap();

        let mut pkt =
            UdpPacket::new(vec![42], client_src.clone(), domain_dst.clone());
        pkt.inbound_user = Some("alice".to_owned());
        client_tx.send(pkt).await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(2), client_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            reply.data,
            vec![42, b'B'],
            "Selector switch must take effect on the very next UDP packet (0ms)"
        );
        assert_eq!(b_connects.load(AtomicOrdering::SeqCst), 1);

        let _ = closer.send(0);
    }
}
