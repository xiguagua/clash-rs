use std::{
    collections::VecDeque,
    sync::Arc,
    task::{Context, Poll, Wake, Waker},
};

use bytes::Bytes;
use smoltcp::{socket::tcp, time::Instant};
use tokio::sync::{
    Notify,
    mpsc::{Receiver, Sender},
};
use tracing::{error, trace, warn};

pub(super) const CLOSE_TIMEOUT: smoltcp::time::Duration =
    smoltcp::time::Duration::from_secs(60);

/// The device end of a TCP `SocketPair`.
pub(super) struct TcpPipe {
    /// Taken once the remote's FIN is delivered, which reads as EOF.
    to_local: Option<Sender<Bytes>>,
    from_local: Receiver<Bytes>,
    /// Received but not yet accepted by the smoltcp send buffer.
    pending: Option<Bytes>,
    /// Taken out of a TIME-WAIT socket, which drops its buffer on expiry.
    unread: VecDeque<Bytes>,
    fin_sent: bool,
    /// Send queue length after the last pump, and since when it has not
    /// shrunk while nobody waits on the connection.
    last_queue: usize,
    stalled_since: Option<Instant>,
    /// Kicks the device when `from_local` has news.
    waker: Waker,
}

struct Kick(Arc<Notify>);

impl Wake for Kick {
    fn wake(self: Arc<Self>) {
        self.0.notify_one();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.notify_one();
    }
}

impl TcpPipe {
    pub(super) fn new(
        to_local: Sender<Bytes>,
        from_local: Receiver<Bytes>,
        kick: Arc<Notify>,
    ) -> Self {
        Self {
            to_local: Some(to_local),
            from_local,
            pending: None,
            unread: VecDeque::new(),
            fin_sent: false,
            last_queue: 0,
            stalled_since: None,
            waker: Arc::new(Kick(kick)).into(),
        }
    }

    fn recv(socket: &mut tcp::Socket<'static>) -> Option<Bytes> {
        match socket.recv(|data| (data.len(), Bytes::copy_from_slice(data))) {
            Ok(data) => Some(data),
            Err(e) => {
                warn!("failed to receive tcp packet: {:?}", e);
                None
            }
        }
    }

    fn has_unread(&self, socket: &tcp::Socket<'static>) -> bool {
        socket.can_recv() || !self.unread.is_empty()
    }

    /// Move data between `socket` and the channels as far as both allow.
    /// Returns when the socket must be pumped again at the latest.
    pub(super) fn pump(
        &mut self,
        socket: &mut tcp::Socket<'static>,
        now: Instant,
    ) -> Option<Instant> {
        use tcp::State;

        let acked = socket.send_queue() < self.last_queue;

        let mut reader_gone = false;
        if let Some(tx) = &self.to_local {
            if socket.state() == State::TimeWait {
                while socket.can_recv() {
                    let Some(data) = Self::recv(socket) else {
                        break;
                    };
                    self.unread.push_back(data);
                }
            }
            while self.has_unread(socket) {
                // A full channel leaves data in the socket, closing the TCP
                // window; the reader kicks the device once it makes room.
                let permit = match tx.try_reserve() {
                    Ok(permit) => permit,
                    Err(tokio::sync::mpsc::error::TrySendError::Full(())) => break,
                    Err(tokio::sync::mpsc::error::TrySendError::Closed(())) => {
                        reader_gone = true;
                        break;
                    }
                };
                let data = match self.unread.pop_front() {
                    Some(data) => data,
                    None => match Self::recv(socket) {
                        Some(data) => data,
                        None => break,
                    },
                };
                permit.send(data);
            }
            reader_gone |= tx.is_closed();
            let remote_fin = matches!(
                socket.state(),
                State::CloseWait | State::LastAck | State::Closing | State::TimeWait
            );
            if remote_fin && !self.has_unread(socket) {
                self.to_local = None;
            }
        }

        // A reset socket sends nothing more: fail later writes.
        if socket.state() == State::Closed {
            self.from_local.close();
        }

        loop {
            if self.pending.is_none() {
                // `try_recv` would park the thread on a send in progress.
                let mut cx = Context::from_waker(&self.waker);
                match self.from_local.poll_recv(&mut cx) {
                    Poll::Ready(Some(data)) => self.pending = Some(data),
                    Poll::Pending => break,
                    Poll::Ready(None) => {
                        // Closing before the handshake ends would drop the
                        // connection instead of half-closing it.
                        let connecting = matches!(
                            socket.state(),
                            State::SynSent | State::SynReceived
                        );
                        if !self.fin_sent && !connecting {
                            trace!("local side shut down, sending FIN");
                            socket.close();
                            self.fin_sent = true;
                        }
                        break;
                    }
                }
            }
            if !socket.can_send() {
                break;
            }
            let Some(data) = self.pending.take() else {
                break;
            };
            match socket.send_slice(&data) {
                Ok(sent) if sent < data.len() => {
                    self.pending = Some(data.slice(sent..));
                    break;
                }
                Ok(_) => {}
                Err(e) => {
                    error!(
                        "Failed to send slice via virtual client socket: {:?}",
                        e
                    );
                    break;
                }
            }
        }

        match socket.state() {
            // Nobody will use a connection still being set up.
            State::SynSent | State::SynReceived
                if reader_gone && self.from_local.is_closed() =>
            {
                trace!("tcp socket dropped while connecting, aborting");
                socket.abort();
            }
            // Nobody will read the rest and everything we sent was
            // acknowledged.
            State::FinWait2 if reader_gone && self.fin_sent => {
                trace!("tcp reader gone after FIN, aborting");
                socket.abort();
            }
            _ => {}
        }
        // Nobody waits on this connection: give up on a peer that stops
        // taking data. Not a smoltcp timeout, which counts idle time from
        // before the FIN and also misses a peer answering zero-window probes.
        let orphaned =
            self.from_local.is_closed() && (reader_gone || self.to_local.is_none());
        let mut deadline = None;
        if orphaned && socket.is_active() {
            let since = match self.stalled_since {
                Some(since) if !acked => since,
                _ => *self.stalled_since.insert(now),
            };
            if now >= since + CLOSE_TIMEOUT {
                trace!("orphaned tcp socket made no progress, aborting");
                socket.abort();
            } else {
                deadline = Some(since + CLOSE_TIMEOUT);
            }
        }
        self.last_queue = socket.send_queue();
        deadline
    }

    /// Whether the socket can be removed.
    pub(super) fn finished(&self, socket: &tcp::Socket<'static>) -> bool {
        if socket.is_active() {
            return false;
        }
        // An aborted socket sends its RST on the next poll.
        if socket.state() == tcp::State::Closed && socket.remote_endpoint().is_some()
        {
            return false;
        }
        let reader_waits = self.to_local.as_ref().is_some_and(|tx| !tx.is_closed());
        !(self.has_unread(socket) && reader_waits)
    }
}
