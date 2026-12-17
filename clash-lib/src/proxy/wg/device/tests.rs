use std::sync::Arc;

use futures::{SinkExt, StreamExt};
use smoltcp::phy::Device;
use tokio::io::AsyncReadExt;

use super::{tcp_pipe::CLOSE_TIMEOUT, *};
use crate::{app::dns::MockClashResolver, proxy::wg::events::PortProtocol};

fn no_lookups() -> ThreadSafeDNSResolver {
    Arc::new(MockClashResolver::new())
}

#[tokio::test]
async fn a_closed_tunnel_ends_its_sockets() {
    let manager = DeviceManager::new(Ipv4Addr::new(10, 0, 0, 2), None, vec![]);
    let remote = "192.0.2.1:80".parse().unwrap();
    let mut before = manager.new_tcp_socket(remote).await;
    manager.close().await;
    let mut after = manager.new_tcp_socket(remote).await;
    let mut buf = [0; 1];
    for socket in [&mut before, &mut after] {
        let read = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            socket.read(&mut buf),
        );
        assert_eq!(read.await.expect("EOF, not a hang").unwrap(), 0);
    }
}

#[tokio::test]
async fn a_closed_tunnel_ends_its_udp_sockets() {
    let manager = DeviceManager::new(Ipv4Addr::new(10, 0, 0, 2), None, vec![]);
    let mut before = manager.new_udp_socket(no_lookups()).await;
    manager.close().await;
    let mut after = manager.new_udp_socket(no_lookups()).await;
    for socket in [&mut before, &mut after] {
        let next =
            tokio::time::timeout(std::time::Duration::from_secs(1), socket.next());
        assert!(next.await.expect("end, not a hang").is_none());
        let err = socket.send(UdpPacket::default()).await.unwrap_err();
        assert!(crate::proxy::datagram::is_sink_closed(&err));
    }
}

use smoltcp::{
    phy::{Loopback, Medium},
    wire::{HardwareAddress, IpAddress},
};
use tcp::State;

/// A client `TcpPipe` and a server socket on one loopback interface.
struct Net {
    iface: Interface,
    device: Loopback,
    sockets: SocketSet<'static>,
    client: SocketHandle,
    server: SocketHandle,
    pipe: TcpPipe,
    reader: Option<Receiver<Bytes>>,
    writer: Option<Sender<Bytes>>,
    kick: Arc<Notify>,
}

impl Net {
    fn new() -> Self {
        let mut device = Loopback::new(Medium::Ip);
        let mut iface = Interface::new(
            Config::new(HardwareAddress::Ip),
            &mut device,
            Instant::now(),
        );
        iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::new(IpAddress::v4(10, 0, 0, 1), 24))
                .unwrap();
        });
        let mut sockets = SocketSet::new(Vec::new());
        let mut server = DeviceManager::new_client_socket();
        server.listen(80).unwrap();
        let server = sockets.add(server);
        let mut client = DeviceManager::new_client_socket();
        client
            .connect(
                iface.context(),
                (IpAddress::v4(10, 0, 0, 1), 80),
                (IpAddress::v4(10, 0, 0, 1), 4000),
            )
            .unwrap();
        let client = sockets.add(client);
        let (to_local, reader) = tokio::sync::mpsc::channel(1);
        let (writer, from_local) = tokio::sync::mpsc::channel(1);
        let kick = Arc::new(Notify::new());
        Self {
            iface,
            device,
            sockets,
            client,
            server,
            pipe: TcpPipe::new(to_local, from_local, kick.clone()),
            reader: Some(reader),
            writer: Some(writer),
            kick,
        }
    }

    fn step(&mut self) {
        self.step_at(Instant::now());
    }

    fn step_at(&mut self, now: Instant) {
        for _ in 0..10 {
            self.iface.poll(now, &mut self.device, &mut self.sockets);
            self.pump(now);
        }
    }

    fn pump(&mut self, now: Instant) -> Option<Instant> {
        self.pipe
            .pump(self.sockets.get_mut::<tcp::Socket>(self.client), now)
    }

    fn client(&self) -> &tcp::Socket<'static> {
        self.sockets.get::<tcp::Socket>(self.client)
    }

    fn server(&mut self) -> &mut tcp::Socket<'static> {
        self.sockets.get_mut::<tcp::Socket>(self.server)
    }

    fn finished(&self) -> bool {
        self.pipe.finished(self.client())
    }

    fn established() -> Self {
        let mut net = Self::new();
        net.step();
        assert_eq!(net.client().state(), State::Established);
        net
    }
}

#[test]
fn data_left_in_time_wait_still_reaches_the_reader() {
    let mut net = Net::established();
    drop(net.writer.take());
    net.server().send_slice(b"hello").unwrap();
    net.step();
    // The channel is full: the rest stays in the socket.
    net.server().send_slice(b"world").unwrap();
    net.server().close();
    net.step();
    assert_eq!(net.client().state(), State::TimeWait);
    assert!(!net.finished(), "unread data is kept for the reader");

    // TIME-WAIT expires and smoltcp clears the socket.
    let later = Instant::now() + smoltcp::time::Duration::from_secs(60);
    net.iface.poll(later, &mut net.device, &mut net.sockets);
    assert_eq!(net.client().state(), State::Closed);
    assert!(!net.finished(), "unread data outlives TIME-WAIT");

    let mut reader = net.reader.take().unwrap();
    assert_eq!(reader.try_recv().unwrap(), &b"hello"[..]);
    net.pump(Instant::now());
    assert_eq!(reader.try_recv().unwrap(), &b"world"[..]);
    assert!(net.finished());
}

#[test]
fn dropped_while_connecting_aborts() {
    let mut net = Net::new();
    drop(net.reader.take());
    drop(net.writer.take());
    assert_eq!(net.client().state(), State::SynSent);
    net.pump(Instant::now());
    assert_eq!(net.client().state(), State::Closed);
}

#[test]
fn dropped_after_fin_times_out() {
    let mut net = Net::established();
    drop(net.reader.take());
    drop(net.writer.take());
    let now = Instant::now();
    assert_eq!(net.pump(now), Some(now + CLOSE_TIMEOUT));
    assert_eq!(net.client().state(), State::FinWait1);
}

#[test]
fn abort_in_fin_wait_2_resets_the_peer() {
    let mut net = Net::established();
    drop(net.writer.take());
    net.step();
    assert_eq!(net.client().state(), State::FinWait2);
    drop(net.reader.take());
    net.pump(Instant::now());
    assert_eq!(net.client().state(), State::Closed);
    assert!(!net.finished(), "the RST is not sent yet");

    net.iface
        .poll(Instant::now(), &mut net.device, &mut net.sockets);
    assert!(net.finished());
    net.iface
        .poll(Instant::now(), &mut net.device, &mut net.sockets);
    assert_eq!(net.server().state(), State::Closed, "the peer saw the RST");
}

#[test]
fn orphan_facing_a_closed_window_is_aborted() {
    let mut net = Net::established();
    let big = Bytes::from(vec![0u8; 200_000]);
    net.writer.as_ref().unwrap().try_send(big).unwrap();
    let start = Instant::now();
    net.step_at(start);
    drop(net.writer.take());
    drop(net.reader.take());
    net.step_at(start);
    assert_eq!(net.client().state(), State::Established, "FIN is queued");
    assert_eq!(net.pump(start), Some(start + CLOSE_TIMEOUT));

    // The peer never reads but answers every zero-window probe.
    let mut secs = 0;
    while net.client().is_active() {
        secs += 1;
        assert!(secs < 120, "orphaned socket never ended");
        net.step_at(start + smoltcp::time::Duration::from_secs(secs));
    }
    assert!(secs >= 60, "aborted only after {secs}s without progress");
    assert_eq!(net.server().state(), State::Closed, "the peer saw the RST");
}

#[test]
fn slow_orphan_is_not_aborted() {
    let mut net = Net::established();
    let big = Bytes::from(vec![0u8; 200_000]);
    net.writer.as_ref().unwrap().try_send(big).unwrap();
    let start = Instant::now();
    net.step_at(start);
    drop(net.writer.take());
    drop(net.reader.take());
    for secs in 1..90 {
        let mut buf = [0u8; 1000];
        net.server().recv_slice(&mut buf).unwrap();
        net.step_at(start + smoltcp::time::Duration::from_secs(secs));
        assert!(net.client().is_active(), "aborted after {secs}s");
    }
}

#[test]
fn closing_after_a_long_idle_sends_a_fin() {
    let mut net = Net::established();
    let later = Instant::now() + smoltcp::time::Duration::from_secs(120);
    net.step_at(later);
    drop(net.reader.take());
    drop(net.writer.take());
    net.pump(later);
    assert_eq!(net.client().state(), State::FinWait1);
    net.iface.poll(later, &mut net.device, &mut net.sockets);
    net.iface.poll(later, &mut net.device, &mut net.sockets);
    assert_eq!(net.server().state(), State::CloseWait, "FIN, not RST");
}

#[test]
fn writes_fail_after_a_reset_with_unread_data() {
    let mut net = Net::established();
    net.server().set_nagle_enabled(false);
    net.server().send_slice(b"hello").unwrap();
    net.step();
    net.server().send_slice(b"world").unwrap();
    net.step();
    net.server().abort();
    net.step();
    assert_eq!(net.client().state(), State::Closed);
    assert!(!net.finished(), "unread data is kept for the reader");
    let writer = net.writer.take().unwrap();
    assert!(writer.try_send(Bytes::from_static(b"x")).is_err());

    let mut reader = net.reader.take().unwrap();
    assert_eq!(reader.try_recv().unwrap(), &b"hello"[..]);
    net.pump(Instant::now());
    assert_eq!(reader.try_recv().unwrap(), &b"world"[..]);
}

#[test]
fn a_write_kicks_the_device_through_the_pipe() {
    use futures::FutureExt;

    let mut net = Net::established();
    while net.kick.notified().now_or_never().is_some() {}
    net.pump(Instant::now());
    let writer = net.writer.as_ref().unwrap();
    writer.try_send(Bytes::from_static(b"x")).unwrap();
    assert!(net.kick.notified().now_or_never().is_some());
}

/// The far end of a `VirtualIpDevice`, for a peer stack in the test.
struct PeerDevice {
    rx: VecDeque<Bytes>,
    tx: Sender<(PortProtocol, Bytes)>,
}

struct PeerRx(Bytes);

impl smoltcp::phy::RxToken for PeerRx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

struct PeerTx(Sender<(PortProtocol, Bytes)>);

impl smoltcp::phy::TxToken for PeerTx {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buf = vec![0; len];
        let r = f(&mut buf);
        let _ = self.0.try_send((PortProtocol::Tcp, buf.into()));
        r
    }
}

impl Device for PeerDevice {
    type RxToken<'a> = PeerRx;
    type TxToken<'a> = PeerTx;

    fn receive(&mut self, _: Instant) -> Option<(PeerRx, PeerTx)> {
        let packet = self.rx.pop_front()?;
        Some((PeerRx(packet), PeerTx(self.tx.clone())))
    }

    fn transmit(&mut self, _: Instant) -> Option<PeerTx> {
        Some(PeerTx(self.tx.clone()))
    }

    fn capabilities(&self) -> smoltcp::phy::DeviceCapabilities {
        let mut caps = smoltcp::phy::DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1420;
        caps
    }
}

enum DnsReply {
    NotDns,
    Silent,
    Answer(Vec<u8>),
    /// A reply with the wrong transaction ID first, then the real one.
    Spoofed(Vec<u8>, Vec<u8>),
}

/// Answers an A query with 10.0.0.1, `fail.*` with no records, and never
/// answers `slow.*`. `spoof.*` first gets a reply with another ID pointing
/// at 10.0.0.9.
fn dns_reply(data: &[u8]) -> DnsReply {
    use hickory_proto::{
        op::{Message, MessageType},
        rr::{RData, Record, RecordType, rdata::A},
    };
    let Ok(mut msg) = Message::from_vec(data) else {
        return DnsReply::NotDns;
    };
    let Some(q) = msg.queries.first().cloned() else {
        return DnsReply::NotDns;
    };
    if msg.metadata.message_type != MessageType::Query {
        return DnsReply::NotDns;
    }
    let name = q.name().to_ascii();
    if name.starts_with("slow.") {
        return DnsReply::Silent;
    }
    msg.metadata.message_type = MessageType::Response;
    if q.query_type() == RecordType::A && !name.starts_with("fail.") {
        msg.add_answer(Record::from_rdata(
            q.name().clone(),
            60,
            RData::A(A::new(10, 0, 0, 1)),
        ));
    }
    let Ok(answer) = msg.to_vec() else {
        return DnsReply::NotDns;
    };
    if !name.starts_with("spoof.") {
        return DnsReply::Answer(answer);
    }
    msg.metadata.id = msg.metadata.id.wrapping_add(1);
    msg.answers.clear();
    msg.add_answer(Record::from_rdata(
        q.name().clone(),
        60,
        RData::A(A::new(10, 0, 0, 9)),
    ));
    DnsReply::Spoofed(msg.to_vec().unwrap(), answer)
}

/// Echoes TCP on port 80 and UDP on port 53 at 10.0.0.1, and answers DNS
/// queries on port 53 as [`dns_reply`] says.
async fn echo_peer(
    mut from_device: Receiver<Bytes>,
    to_device: Sender<(PortProtocol, Bytes)>,
) {
    let mut device = PeerDevice {
        rx: VecDeque::new(),
        tx: to_device,
    };
    let mut iface = Interface::new(
        Config::new(HardwareAddress::Ip),
        &mut device,
        Instant::now(),
    );
    iface.update_ip_addrs(|addrs| {
        addrs
            .push(IpCidr::new(IpAddress::v4(10, 0, 0, 1), 24))
            .unwrap();
    });
    let mut sockets = SocketSet::new(Vec::new());
    let mut tcp = DeviceManager::new_client_socket();
    tcp.listen(80).unwrap();
    let tcp = sockets.add(tcp);
    let mut udp = DeviceManager::new_client_datagram();
    udp.bind(53).unwrap();
    let udp = sockets.add(udp);
    loop {
        tokio::select! {
            packet = from_device.recv() => match packet {
                Some(packet) => device.rx.push_back(packet),
                None => return,
            },
            _ = tokio::time::sleep(Duration::from_millis(5)) => {}
        }
        while let Ok(packet) = from_device.try_recv() {
            device.rx.push_back(packet);
        }
        iface.poll(Instant::now(), &mut device, &mut sockets);
        let socket = sockets.get_mut::<tcp::Socket>(tcp);
        if socket.can_recv() {
            let data = socket.recv(|d| (d.len(), d.to_vec())).unwrap();
            socket.send_slice(&data).unwrap();
        }
        let socket = sockets.get_mut::<udp::Socket>(udp);
        while let Ok((data, meta)) = socket.recv() {
            let data = match dns_reply(data) {
                DnsReply::NotDns => data.to_vec(),
                DnsReply::Silent => continue,
                DnsReply::Answer(answer) => answer,
                DnsReply::Spoofed(forged, answer) => {
                    socket.send_slice(&forged, meta.endpoint).unwrap();
                    answer
                }
            };
            socket.send_slice(&data, meta.endpoint).unwrap();
        }
        iface.poll(Instant::now(), &mut device, &mut sockets);
    }
}

#[tokio::test]
async fn an_idle_device_parks_and_wakes_for_new_data() {
    use futures::{SinkExt, StreamExt};
    use std::sync::atomic::Ordering;
    use tokio::io::AsyncWriteExt;

    let (to_peer, from_device) = tokio::sync::mpsc::channel(1024);
    let (to_device, from_peer) = tokio::sync::mpsc::channel(1024);
    let (notifier, notified) = tokio::sync::mpsc::channel(1);
    let device = VirtualIpDevice::new(to_peer, from_peer, notifier, 1420);
    let manager =
        Arc::new(DeviceManager::new(Ipv4Addr::new(10, 0, 0, 2), None, vec![]));
    let poller = tokio::spawn({
        let manager = manager.clone();
        async move { manager.poll_sockets(device, notified).await }
    });
    let peer = tokio::spawn(echo_peer(from_device, to_device));

    let mut tcp = manager.new_tcp_socket("10.0.0.1:80".parse().unwrap()).await;
    let mut udp = manager.new_udp_socket(no_lookups()).await;
    let peer_udp: SocketAddr = "10.0.0.1:53".parse().unwrap();
    let wait = Duration::from_secs(2);
    let echo =
        async |tcp: &mut SocketPair, udp: &mut ChannelDatagram, msg: &[u8]| {
            tcp.write_all(msg).await.unwrap();
            let mut buf = vec![0; msg.len()];
            tokio::time::timeout(wait, tcp.read_exact(&mut buf))
                .await
                .expect("tcp echo")
                .unwrap();
            assert_eq!(buf, msg);
            let packet =
                UdpPacket::new(msg.to_vec(), SocksAddr::any_ipv4(), peer_udp.into());
            udp.send(packet).await.unwrap();
            let reply = tokio::time::timeout(wait, udp.next())
                .await
                .expect("udp echo")
                .unwrap();
            assert_eq!(reply.data, msg);
        };
    echo(&mut tcp, &mut udp, b"ping").await;

    // Let delayed ACKs settle, then count passes while nothing happens.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let before = manager.polls.load(Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let idle = manager.polls.load(Ordering::Relaxed) - before;
    assert!(idle < 10, "{idle} poll passes while idle");

    echo(&mut tcp, &mut udp, b"after idle").await;
    poller.abort();
    peer.abort();
}

#[tokio::test]
async fn device_stops_when_the_transport_ends() {
    let (to_peer, _from_device) = tokio::sync::mpsc::channel(1024);
    let (to_device, from_peer) = tokio::sync::mpsc::channel(1024);
    let (notifier, notified) = tokio::sync::mpsc::channel(1);
    let device = VirtualIpDevice::new(to_peer, from_peer, notifier, 1420);
    let manager =
        Arc::new(DeviceManager::new(Ipv4Addr::new(10, 0, 0, 2), None, vec![]));
    let poller =
        tokio::spawn(async move { manager.poll_sockets(device, notified).await });

    drop(to_device);
    tokio::time::timeout(Duration::from_secs(5), poller)
        .await
        .expect("device poller should stop")
        .unwrap();
}

#[test]
fn a_full_udp_reader_drops_the_packet_and_keeps_the_socket() {
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let pkt = |b: u8| {
        UdpPacket::new(vec![b], SocksAddr::any_ipv4(), SocksAddr::any_ipv4())
    };
    assert!(deliver_udp(&tx, pkt(1)));
    assert!(deliver_udp(&tx, pkt(2)), "full reader keeps the socket");
    assert_eq!(rx.try_recv().unwrap().data, [1]);
    assert!(rx.try_recv().is_err(), "second packet was dropped");
    assert!(deliver_udp(&tx, pkt(3)), "delivers again once drained");
    assert_eq!(rx.try_recv().unwrap().data, [3]);
    drop(rx);
    assert!(!deliver_udp(&tx, pkt(4)), "gone reader ends the socket");
}

#[tokio::test]
async fn udp_to_a_domain_resolves_through_the_tunnel_without_stalling() {
    use futures::{SinkExt, StreamExt};

    let (to_peer, from_device) = tokio::sync::mpsc::channel(1024);
    let (to_device, from_peer) = tokio::sync::mpsc::channel(1024);
    let (notifier, notified) = tokio::sync::mpsc::channel(1);
    let device = VirtualIpDevice::new(to_peer, from_peer, notifier, 1420);
    let manager = Arc::new(DeviceManager::new(
        Ipv4Addr::new(10, 0, 0, 2),
        None,
        vec!["10.0.0.1:53".parse().unwrap()],
    ));
    let poller = tokio::spawn({
        let manager = manager.clone();
        async move { manager.poll_sockets(device, notified).await }
    });
    let peer = tokio::spawn(echo_peer(from_device, to_device));

    let mut udp = manager.new_udp_socket(no_lookups()).await;
    let packet = UdpPacket::new(
        b"hello".to_vec(),
        SocksAddr::any_ipv4(),
        SocksAddr::Domain("echo.test".into(), 53),
    );
    udp.send(packet).await.unwrap();
    // The lookup over the tunnel used to wait out its 5s timeout.
    let reply = tokio::time::timeout(Duration::from_secs(2), udp.next())
        .await
        .expect("udp echo via a resolved domain")
        .unwrap();
    assert_eq!(reply.data, b"hello");
    assert_eq!(
        reply.src_addr,
        SocksAddr::Ip("10.0.0.1:53".parse().unwrap())
    );
    poller.abort();
    peer.abort();
}

async fn tunnel_with_dns() -> (
    Arc<DeviceManager>,
    tokio::task::JoinHandle<()>,
    tokio::task::JoinHandle<()>,
) {
    tunnel(vec!["10.0.0.1:53".parse().unwrap()]).await
}

async fn tunnel(
    dns_servers: Vec<SocketAddr>,
) -> (
    Arc<DeviceManager>,
    tokio::task::JoinHandle<()>,
    tokio::task::JoinHandle<()>,
) {
    let (to_peer, from_device) = tokio::sync::mpsc::channel(1024);
    let (to_device, from_peer) = tokio::sync::mpsc::channel(1024);
    let (notifier, notified) = tokio::sync::mpsc::channel(1);
    let device = VirtualIpDevice::new(to_peer, from_peer, notifier, 1420);
    let manager = Arc::new(DeviceManager::new(
        Ipv4Addr::new(10, 0, 0, 2),
        None,
        dns_servers,
    ));
    let poller = tokio::spawn({
        let manager = manager.clone();
        async move { manager.poll_sockets(device, notified).await }
    });
    let peer = tokio::spawn(echo_peer(from_device, to_device));
    (manager, poller, peer)
}

#[tokio::test(start_paused = true)]
async fn a_socket_dropped_mid_lookup_leaves_its_handle_successor_alone() {
    use futures::{SinkExt, StreamExt};

    let (manager, poller, peer) = tunnel_with_dns().await;
    let echo = SocksAddr::Ip("10.0.0.1:53".parse().unwrap());
    let ping =
        |b: &[u8]| UdpPacket::new(b.to_vec(), SocksAddr::any_ipv4(), echo.clone());

    let mut stale = manager.new_udp_socket(no_lookups()).await;
    let slow = UdpPacket::new(
        b"stale".to_vec(),
        SocksAddr::any_ipv4(),
        SocksAddr::Domain("slow.test".into(), 53),
    );
    stale.send(slow).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    drop(stale);
    // Registering a socket runs a poll pass, which removes the dropped
    // one; the next socket then reuses its handle.
    let _spacer = manager.new_udp_socket(no_lookups()).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut fresh = manager.new_udp_socket(no_lookups()).await;
    fresh.send(ping(b"one")).await.unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(2), fresh.next())
        .await
        .expect("first echo")
        .unwrap();
    assert_eq!(reply.data, b"one");

    // Past the stale lookup's 5s timeout and its close signal.
    tokio::time::sleep(Duration::from_secs(6)).await;
    fresh.send(ping(b"two")).await.unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(2), fresh.next())
        .await
        .expect("socket still open after the stale lookup ended")
        .unwrap();
    assert_eq!(reply.data, b"two");
    poller.abort();
    peer.abort();
}

#[tokio::test]
async fn closing_an_unbound_socket_ends_its_reader() {
    use futures::{SinkExt, StreamExt};

    let (manager, poller, peer) = tunnel_with_dns().await;
    let mut udp = manager.new_udp_socket(no_lookups()).await;
    let unresolvable = UdpPacket::new(
        b"x".to_vec(),
        SocksAddr::any_ipv4(),
        SocksAddr::Domain("fail.test".into(), 53),
    );
    udp.send(unresolvable).await.unwrap();
    udp.close().await.unwrap();
    let end = tokio::time::timeout(Duration::from_secs(2), udp.next())
        .await
        .expect("reader ended");
    assert!(end.is_none());
    poller.abort();
    peer.abort();
}

#[tokio::test]
async fn a_dns_reply_with_another_id_is_ignored() {
    use futures::{SinkExt, StreamExt};

    let (manager, poller, peer) = tunnel_with_dns().await;
    let mut udp = manager.new_udp_socket(no_lookups()).await;
    let packet = UdpPacket::new(
        b"hello".to_vec(),
        SocksAddr::any_ipv4(),
        SocksAddr::Domain("spoof.test".into(), 53),
    );
    udp.send(packet).await.unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(2), udp.next())
        .await
        .expect("echo from the real answer, not the forged 10.0.0.9")
        .unwrap();
    assert_eq!(
        reply.src_addr,
        SocksAddr::Ip("10.0.0.1:53".parse().unwrap())
    );
    poller.abort();
    peer.abort();
}

#[tokio::test]
async fn udp_to_a_domain_uses_the_local_resolver_without_tunnel_dns() {
    use futures::{SinkExt, StreamExt};

    let mut resolver = MockClashResolver::new();
    resolver
        .expect_resolve()
        .withf(|host, _| host == "echo.test")
        .returning(|_, _| Ok(Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))));
    let (manager, poller, peer) = tunnel(vec![]).await;
    let mut udp = manager.new_udp_socket(Arc::new(resolver)).await;
    let packet = UdpPacket::new(
        b"local".to_vec(),
        SocksAddr::any_ipv4(),
        SocksAddr::Domain("echo.test".into(), 53),
    );
    udp.send(packet).await.unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(2), udp.next())
        .await
        .expect("echo via the local resolver")
        .unwrap();
    assert_eq!(reply.data, b"local");
    poller.abort();
    peer.abort();
}
