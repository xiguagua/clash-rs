use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;

use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    socket::{tcp, udp},
    time::Instant,
    wire::IpCidr,
};
use tokio::sync::{
    Mutex, Notify,
    mpsc::{Receiver, Sender},
};
use tracing::{debug, error, trace, trace_span, warn};

use crate::{
    app::dns::ThreadSafeDNSResolver,
    proxy::datagram::{ChannelDatagram, UdpPacket},
    session::SocksAddr,
};

use super::{
    ports::PortPool,
    stack::tcp::{SocketPair, socket_pair},
};

mod tcp_pipe;
mod udp_dns;
mod virtual_ip;

use tcp_pipe::TcpPipe;
use udp_dns::UdpDns;
pub use virtual_ip::VirtualIpDevice;

const MAX_PACKET: usize = 65536;

#[allow(clippy::large_enum_variant)]
enum Socket {
    Tcp(
        tcp::Socket<'static>,
        SocketAddr,
        Sender<Bytes>,
        Receiver<Bytes>,
    ),
    /// The resolver looks up domain destinations; `None` takes only IPs.
    Udp(
        udp::Socket<'static>,
        Sender<UdpPacket>,
        Receiver<UdpPacket>,
        Option<ThreadSafeDNSResolver>,
    ),
}

enum Transfer {
    /// Handle, generation, packet, still open.
    Udp(SocketHandle, u64, UdpPacket, bool),
}

/// Device-side state of a UDP socket. smoltcp reuses handles, so transfers
/// carry the generation of the socket they were sent for.
struct UdpLocal {
    generation: u64,
    queue: VecDeque<(UdpPacket, bool)>,
    forwarder: tokio::task::AbortHandle,
    closed_by_local: bool,
}

enum SenderType {
    Tcp(TcpPipe),
    Udp(Sender<UdpPacket>),
}

#[derive(Clone, Copy)]
enum NextPoll {
    Now,
    At(tokio::time::Instant),
    Idle,
}

async fn new_udp_socket(
    socket_notifier: &Sender<Socket>,
    resolver: Option<ThreadSafeDNSResolver>,
) -> ChannelDatagram {
    let socket = DeviceManager::new_client_datagram();
    let read_pair = tokio::sync::mpsc::channel(1024);
    let write_pair = tokio::sync::mpsc::channel(1024);

    // Refused once the tunnel is closed: the pair is then closed too.
    let _ = socket_notifier
        .send(Socket::Udp(socket, read_pair.0, write_pair.1, resolver))
        .await;
    ChannelDatagram::new(write_pair.0, read_pair.1)
}

/// Hands a received datagram to the reader. Drops it if the reader is behind;
/// returns false once the reader is gone.
fn deliver_udp(sender: &Sender<UdpPacket>, pkt: UdpPacket) -> bool {
    match sender.try_send(pkt) {
        Ok(()) => true,
        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
            debug!("wireguard: udp reader is behind, dropping packet");
            true
        }
        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => false,
    }
}

pub struct DeviceManager {
    addr: Ipv4Addr,
    addr_v6: Option<Ipv6Addr>,
    dns_servers: Vec<SocketAddr>,

    socket_pairs: Mutex<HashMap<SocketHandle, SenderType>>,

    socket_notifier: Sender<Socket>,
    socket_notifier_receiver: Mutex<Receiver<Socket>>,

    /// Woken by TCP sockets with new data, a shutdown, or room to read.
    kick: Arc<Notify>,

    #[cfg(test)]
    polls: std::sync::atomic::AtomicUsize,
}

impl DeviceManager {
    pub fn new(
        addr: Ipv4Addr,
        addr_v6: Option<Ipv6Addr>,
        dns_servers: Vec<SocketAddr>,
    ) -> Self {
        let (socket_notifier, socket_notifier_receiver) =
            tokio::sync::mpsc::channel(1024);

        Self {
            addr,
            addr_v6,
            dns_servers,

            socket_pairs: Default::default(),

            socket_notifier,
            socket_notifier_receiver: Mutex::new(socket_notifier_receiver),

            kick: Arc::new(Notify::new()),

            #[cfg(test)]
            polls: Default::default(),
        }
    }

    pub async fn new_tcp_socket(&self, remote: SocketAddr) -> SocketPair {
        let socket = Self::new_client_socket();
        let read_pair = tokio::sync::mpsc::channel(1024);
        let write_pair = tokio::sync::mpsc::channel(1024);

        // Refused once the tunnel is closed: the pair is then closed too.
        let _ = self
            .socket_notifier
            .send(Socket::Tcp(socket, remote, read_pair.0, write_pair.1))
            .await;
        socket_pair(read_pair.1, write_pair.0, self.kick.clone())
    }

    /// `resolver` looks up the domain destinations of this socket.
    pub async fn new_udp_socket(
        &self,
        resolver: ThreadSafeDNSResolver,
    ) -> ChannelDatagram {
        new_udp_socket(&self.socket_notifier, Some(resolver)).await
    }

    /// Ends every socket and refuses new ones. For a tunnel that was replaced
    /// and whose poller was stopped.
    pub async fn close(&self) {
        let mut pending = self.socket_notifier_receiver.lock().await;
        pending.close();
        // Also takes registrations that were mid-send when it closed.
        while pending.recv().await.is_some() {}
        // `poll_sockets` takes these two locks in the other order.
        drop(pending);
        self.socket_pairs.lock().await.clear();
    }

    pub async fn look_up_dns(
        &self,
        host: &str,
        server: SocketAddr,
    ) -> Option<IpAddr> {
        self.udp_dns().look_up_dns(host, server).await
    }

    fn udp_dns(&self) -> UdpDns {
        UdpDns {
            addr_v6: self.addr_v6,
            dns_servers: self.dns_servers.clone(),
            socket_notifier: self.socket_notifier.clone(),
        }
    }

    /// `packet_notifier` signals that `device` received packets.
    pub async fn poll_sockets(
        &self,
        mut device: VirtualIpDevice,
        mut packet_notifier: Receiver<()>,
    ) {
        let mut config = Config::new(smoltcp::wire::HardwareAddress::Ip);
        config.random_seed = rand::random();

        let mut iface = Interface::new(config, &mut device, Instant::now());
        iface.update_ip_addrs(|addrs| {
            addrs.push(IpCidr::new(self.addr.into(), 32)).unwrap();

            if let Some(addr_v6) = self.addr_v6 {
                addrs.push(IpCidr::new(addr_v6.into(), 128)).unwrap();
            }
        });

        let (device_sender, mut device_receiver) = tokio::sync::mpsc::channel(1024);

        let mut sockets = SocketSet::new(Vec::new());
        let mut tcp_port_pool = PortPool::new();
        let mut udp_port_pool = PortPool::new();
        let mut udp_queue: HashMap<SocketHandle, UdpLocal> = HashMap::new();
        let mut next_generation: u64 = 0;
        // Ports we allocated, by socket. smoltcp clears a socket's endpoint
        // when it closes, so the port must be remembered here to be released.
        let mut bound_ports: HashMap<SocketHandle, u16> = HashMap::new();
        let mut next_poll = NextPoll::Now;

        loop {
            let mut socket_pairs = self.socket_pairs.lock().await;
            let mut socket_notifier_receiver =
                self.socket_notifier_receiver.lock().await;

            tokio::select! {
                Some(socket) = socket_notifier_receiver.recv() => {
                    trace!("got new socket, notifying to poll sockets");
                    // Rejected connections `continue` past the `next_poll`
                    // reset below: they add no socket, and resetting the
                    // timer for each one would let a flood of them keep
                    // pre-empting the poll that existing sockets are due.

                    match socket {
                        Socket::Tcp(mut socket, remote, sender, receiver) => {
                            // Dropping `sender`/`receiver` on failure closes the
                            // pair, so the caller sees a reset instead of the
                            // whole process aborting.
                            let local_ip = match remote {
                                SocketAddr::V4(_) => Some(IpAddr::V4(self.addr)),
                                SocketAddr::V6(_) => self.addr_v6.map(IpAddr::V6),
                            };
                            let Some(local_ip) = local_ip else {
                                warn!("wireguard: no ipv6 address configured, dropping tcp connection to {}", remote);
                                continue;
                            };
                            let local_port = match tcp_port_pool.next() {
                                Ok(port) => port,
                                Err(e) => {
                                    warn!("wireguard: dropping tcp connection to {}: {}", remote, e);
                                    continue;
                                }
                            };
                            if let Err(e) = socket.connect(iface.context(), remote, (local_ip, local_port)) {
                                warn!("wireguard: failed to connect to {}: {}", remote, e);
                                tcp_port_pool.release(local_port);
                                continue;
                            }

                            let handle = sockets.add(socket);
                            bound_ports.insert(handle, local_port);

                            socket_pairs.insert(handle, SenderType::Tcp(TcpPipe::new(sender, receiver, self.kick.clone())));

                        }
                        Socket::Udp(socket, sender, mut receiver, resolver) => {
                            let handle = sockets.add(socket);

                            let device_sender = device_sender.clone();
                            let dns = self.udp_dns();
                            let generation = next_generation;
                            next_generation += 1;
                            let forwarder = tokio::spawn(async move {
                                loop {
                                    let mut data = match receiver.recv().await {
                                        Some(data) => data,
                                        None => {
                                            break;
                                        }
                                    };
                                    if let SocksAddr::Domain(domain, port) = &data.dst_addr {
                                        // Ends with the poller, e.g. when the tunnel is replaced.
                                        let resolved = tokio::select! {
                                            ip = dns.resolve(domain, resolver.as_ref()) => ip,
                                            _ = device_sender.closed() => return,
                                        };
                                        let Some(ip) = resolved else {
                                            warn!("failed to resolve domain on wireguard: {}", domain);
                                            continue;
                                        };
                                        data.dst_addr = SocksAddr::Ip(SocketAddr::new(ip, *port));
                                    }

                                    // Fails once the tunnel stopped.
                                    if device_sender
                                        .send(Transfer::Udp(handle, generation, data, true))
                                        .await
                                        .is_err()
                                    {
                                        return;
                                    }
                                }

                                trace!("socket {} closed, sending close signal", handle);
                                let _ = device_sender
                                    .send(Transfer::Udp(handle, generation, UdpPacket::default(), false))
                                    .await;
                            });

                            socket_pairs.insert(handle, SenderType::Udp(sender));
                            udp_queue.insert(handle, UdpLocal {
                                generation,
                                queue: VecDeque::new(),
                                forwarder: forwarder.abort_handle(),
                                closed_by_local: false,
                            });
                        }
                    };


                    next_poll = NextPoll::Now;
                }

                _ = self.kick.notified() => {
                    next_poll = NextPoll::Now;
                }

                notified = packet_notifier.recv() => {
                    // Closed once the tunnel stopped delivering packets:
                    // recv would return at once forever.
                    if notified.is_none() {
                        trace!("wireguard transport ended, stopping the device");
                        return;
                    }
                    trace!("lower layer packet received, polling sockets");
                    next_poll = NextPoll::Now;
                }

                Some(transfer) = device_receiver.recv() => {
                    match transfer {
                        Transfer::Udp(handle, generation, data, active) => {
                            if let Some(local) = udp_queue.get_mut(&handle)
                                && local.generation == generation
                            {
                                local.queue.push_back((data, active));
                                next_poll = NextPoll::Now;
                            }
                        }
                    }
                }

                _ = match (next_poll, socket_pairs.len()) {
                    (NextPoll::Now, 1..) => {
                        tokio::time::sleep(Duration::ZERO)
                    },
                    // An absolute deadline: rebuilding a relative sleep on
                    // every loop pass let a stream of incoming events keep
                    // pushing back retransmit timers.
                    (NextPoll::At(deadline), _) => {
                        tokio::time::sleep_until(deadline)
                    }
                    // Every source of work wakes one of the other branches.
                    _ => {
                        tokio::time::sleep(Duration::MAX)
                    },
                } => {
                    let _ = trace_span!("poll_sockets").enter();
                    #[cfg(test)]
                    self.polls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

                    let timestamp = Instant::now();
                    iface.poll(timestamp, &mut device, &mut sockets);

                    let mut pipe_deadline: Option<Instant> = None;
                    for (handle, sender) in socket_pairs.iter_mut() {
                        match sender {
                            SenderType::Tcp(pipe) => {
                                let deadline = pipe.pump(sockets.get_mut::<tcp::Socket>(*handle), timestamp);
                                if let Some(d) = deadline {
                                    pipe_deadline = Some(pipe_deadline.map_or(d, |p| p.min(d)));
                                }
                            }
                            SenderType::Udp(sender) => {
                                let socket = sockets.get_mut::<udp::Socket>(*handle);
                                // Drain it all: nothing re-polls an idle device.
                                while socket.can_recv() {
                                    match socket.recv() {
                                        Ok((data, md)) if !data.is_empty() => {
                                            let pkt = UdpPacket::new(data.into(), crate::session::SocksAddr::Ip(SocketAddr::new(md.endpoint.addr.into(), md.endpoint.port)), SocksAddr::any_ipv4());
                                            if !deliver_udp(sender, pkt) {
                                                trace!("socket {} closed from remote(?), aboring connection", handle);
                                                socket.close();
                                                break;
                                            }
                                        }
                                        Ok(_) => {}
                                        Err(udp::RecvError::Exhausted) => {
                                            trace!("no more data");
                                            break;
                                        }
                                        Err(udp::RecvError::Truncated) => {
                                            warn!("wireguard: dropping truncated udp packet on socket {}", handle);
                                        }
                                    }
                                }
                                if !socket.is_open() && bound_ports.contains_key(handle) {
                                    continue;
                                }

                                if let Some(local) = udp_queue.get_mut(handle) {
                                    while socket.can_send() {
                                        let data = local.queue.pop_front();
                                        if let Some((pkt, active)) = data {
                                            if !active {
                                                trace!("socket {} closed from local(?), aboring socket", handle);
                                                // close() is a no-op on an unbound socket.
                                                local.closed_by_local = true;
                                                socket.close();
                                                break;
                                            } else {
                                                let ip = match &pkt.dst_addr {
                                                    SocksAddr::Ip(addr) => addr.ip(),
                                                    // Resolved by the socket's forwarding task.
                                                    SocksAddr::Domain(domain, _) => {
                                                        warn!("wireguard: dropping udp packet to unresolved {}", domain);
                                                        continue;
                                                    }
                                                };

                                                // Without an IPv6 address we can't send this packet, but
                                                // the association must stay alive for later IPv4 packets.
                                                let unroutable_v6 = ip.is_ipv6() && self.addr_v6.is_none();
                                                if !socket.is_open() {
                                                    let local_addr: IpAddr = match (ip, self.addr_v6) {
                                                        (IpAddr::V6(_), Some(v6)) => v6.into(),
                                                        _ => self.addr.into(),
                                                    };
                                                    let local_port = match udp_port_pool.next() {
                                                        Ok(port) => port,
                                                        Err(e) => {
                                                            warn!("wireguard: dropping udp packet to {}: {}", ip, e);
                                                            continue;
                                                        }
                                                    };
                                                    if let Err(e) = socket.bind((local_addr, local_port)) {
                                                        // The next packet retries the bind.
                                                        warn!("wireguard: failed to bind udp socket: {}", e);
                                                        udp_port_pool.release(local_port);
                                                        continue;
                                                    }
                                                    bound_ports.insert(*handle, local_port);
                                                }
                                                if unroutable_v6 {
                                                    warn!("wireguard: no ipv6 address configured, dropping udp packet to {}", ip);
                                                    continue;
                                                }

                                                match socket.send_slice(&pkt.data, (ip, pkt.dst_addr.port())) {
                                                    Ok(_) => {}
                                                    Err(e) => {
                                                        error!(
                                                            "Failed to send slice via virtual client socket: {:?}",
                                                            e
                                                        );
                                                    }
                                                }
                                            }
                                        } else {
                                            break;
                                        }
                                    }
                                }

                            }
                        };
                    }

                    socket_pairs.retain(|handle, sender_type| {
                        match sender_type {
                            SenderType::Tcp(pipe) => {
                                let socket = sockets.get::<tcp::Socket>(*handle);
                                if !pipe.finished(socket) {
                                    true
                                } else {
                                    if let Some(port) = bound_ports.remove(handle) {
                                        tcp_port_pool.release(port);
                                    }

                                    trace!("socket {} closed, shutting down connection and releasing resources", handle);
                                    sockets.remove(*handle);
                                    false

                                }
                            }
                            SenderType::Udp(sender) => {
                                let socket = sockets.get::<udp::Socket>(*handle);
                                // A new socket is bound by its first packet.
                                let unbound = !bound_ports.contains_key(handle);
                                let closed_by_local =
                                    udp_queue.get(handle).is_some_and(|l| l.closed_by_local);
                                if socket.is_open()
                                    || (unbound && !sender.is_closed() && !closed_by_local)
                                {
                                    true
                                } else {
                                    if let Some(port) = bound_ports.remove(handle) {
                                        udp_port_pool.release(port);
                                    }

                                    trace!("socket {} closed, shutting down connection and releasing resources", handle);
                                    sockets.remove(*handle);

                                    if let Some(local) = udp_queue.remove(handle) {
                                        local.forwarder.abort();
                                    }
                                    false
                                }
                            }
                        }
                    });

                    let pipe_delay = pipe_deadline.map(|d| d - timestamp);
                    let delay = match (iface.poll_delay(timestamp, &sockets), pipe_delay) {
                        (Some(a), Some(b)) => Some(a.min(b)),
                        (a, b) => a.or(b),
                    };
                    // `None`: smoltcp waits for ingress, which the packet
                    // notifier signals.
                    next_poll = match delay {
                        Some(smoltcp::time::Duration::ZERO) => NextPoll::Now,
                        Some(delay) => {
                            trace!("device poll delay: {:?}", delay);
                            NextPoll::At(tokio::time::Instant::now() + Duration::from(delay))
                        }
                        None => NextPoll::Idle,
                    };
                }
            }
        }
    }

    fn new_client_socket() -> tcp::Socket<'static> {
        tcp::Socket::new(
            smoltcp::socket::tcp::SocketBuffer::new(vec![0; 65535]),
            smoltcp::socket::tcp::SocketBuffer::new(vec![0; 65535]),
        )
    }

    fn new_client_datagram() -> udp::Socket<'static> {
        let rx_meta = vec![udp::PacketMetadata::EMPTY; 10];
        let tx_meta = vec![udp::PacketMetadata::EMPTY; 10];
        let rx_data = vec![0u8; MAX_PACKET];
        let tx_data = vec![0u8; MAX_PACKET];
        let udp_rx_buffer = udp::PacketBuffer::new(rx_meta, rx_data);
        let udp_tx_buffer = udp::PacketBuffer::new(tx_meta, tx_data);

        udp::Socket::new(udp_rx_buffer, udp_tx_buffer)
    }
}

#[cfg(test)]
mod tests;
