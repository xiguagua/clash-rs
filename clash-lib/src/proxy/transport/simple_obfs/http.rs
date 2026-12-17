use async_trait::async_trait;
use base64::Engine;
use bytes::{BufMut, BytesMut};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::io::poll_write_buf;

use crate::proxy::{AnyStream, transport::Transport};

const MAX_RESPONSE_HEADER: usize = 64 * 1024;

pub struct Client {
    host: String,
    port: u16,
}

impl Client {
    pub fn new(host: String, port: u16) -> Self {
        Self { host, port }
    }
}

#[async_trait]
impl Transport for Client {
    async fn proxy_stream(&self, stream: AnyStream) -> std::io::Result<AnyStream> {
        Ok(HTTPObfs::new(stream, self.host.clone(), self.port).into())
    }
}

enum WriteState {
    /// The first write goes out as the body of the HTTP request.
    Idle,
    /// The rest of the request, whose body was already reported as written.
    Sending {
        request: BytesMut,
        /// A write, flush or shutdown returned Pending and drives it.
        parked: bool,
        /// Kept for the next write, flush or shutdown.
        err: Option<io::Error>,
    },
    Open,
}

enum ReadState {
    /// Response bytes up to the end of the header.
    Header(BytesMut),
    /// Body bytes that came with the header.
    Body(BytesMut),
    Open,
}

pub struct HTTPObfs {
    inner: AnyStream,
    host: String,
    port: u16,
    write_state: WriteState,
    read_state: ReadState,
}

impl HTTPObfs {
    pub fn new(inner: AnyStream, host: String, port: u16) -> Self {
        Self {
            inner,
            host,
            port,
            write_state: WriteState::Idle,
            read_state: ReadState::Header(BytesMut::new()),
        }
    }

    fn build_request(&self, body: &[u8]) -> BytesMut {
        let host = if self.port != 80 {
            format!("{}:{}", self.host, self.port)
        } else {
            self.host.clone()
        };
        let header = format!(
            concat!(
                "GET / HTTP/1.1\r\n",
                "Host: {}\r\n",
                "User-Agent: curl/7.{}.{}\r\n",
                "Upgrade: websocket\r\n",
                "Connection: Upgrade\r\n",
                "Sec-WebSocket-Key: {}\r\n",
                "Content-Length: {}\r\n",
                "\r\n",
            ),
            host,
            rand::random_range(0..54),
            rand::random_range(0..2),
            base64::engine::general_purpose::STANDARD
                .encode(rand::random::<[u8; 16]>()),
            body.len(),
        );
        let mut request = BytesMut::with_capacity(header.len() + body.len());
        request.put_slice(header.as_bytes());
        request.put_slice(body);
        request
    }

    /// `Sending` → `Open`; does nothing in the other states.
    fn poll_send_request(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let WriteState::Sending { request, .. } = &mut self.write_state else {
            return Poll::Ready(Ok(()));
        };
        while !request.is_empty() {
            let n = ready!(poll_write_buf(Pin::new(&mut self.inner), cx, request))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
        }
        self.write_state = WriteState::Open;
        Poll::Ready(Ok(()))
    }

    /// `poll_send_request` for a caller that can't report its error.
    fn try_send_request(&mut self, cx: &mut Context<'_>) {
        if let Poll::Ready(Err(e)) = self.poll_send_request(cx)
            && let WriteState::Sending { err, .. } = &mut self.write_state
        {
            *err = Some(e);
        }
    }

    /// `poll_send_request` for the write side, which waits for it.
    fn poll_finish_request(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let WriteState::Sending { err, .. } = &mut self.write_state
            && let Some(e) = err.take()
        {
            return Poll::Ready(Err(e));
        }
        let res = self.poll_send_request(cx);
        if let WriteState::Sending { parked, .. } = &mut self.write_state {
            *parked = res.is_pending();
        }
        res
    }
}

impl AsyncWrite for HTTPObfs {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, io::Error>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if matches!(this.write_state, WriteState::Idle) {
            this.write_state = WriteState::Sending {
                request: this.build_request(buf),
                parked: false,
                err: None,
            };
            // The request owns the bytes now, so they count as written even
            // if it is not out yet: the caller may never retry with `buf`.
            this.try_send_request(cx);
            return Poll::Ready(Ok(buf.len()));
        }
        ready!(this.poll_finish_request(cx))?;
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), io::Error>> {
        let this = self.get_mut();
        ready!(this.poll_finish_request(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), io::Error>> {
        let this = self.get_mut();
        ready!(this.poll_finish_request(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl AsyncRead for HTTPObfs {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // The caller may wait for the reply without a flush. A parked writer
        // sends the request on its own waker.
        if matches!(
            this.write_state,
            WriteState::Sending {
                parked: false,
                err: None,
                ..
            }
        ) {
            this.try_send_request(cx);
        }
        loop {
            match &mut this.read_state {
                ReadState::Header(header) => {
                    let mut tmp = [0u8; 4096];
                    let mut tmp_buf = ReadBuf::new(&mut tmp);
                    ready!(Pin::new(&mut this.inner).poll_read(cx, &mut tmp_buf))?;
                    let filled = tmp_buf.filled();
                    if filled.is_empty() {
                        // peer closed before sending the header
                        return Poll::Ready(
                            Err(io::ErrorKind::UnexpectedEof.into()),
                        );
                    }
                    // rescan only the tail that can complete a new match
                    let from = header.len().saturating_sub(3);
                    header.put_slice(filled);
                    if let Some(idx) =
                        header[from..].windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        let body = header.split_off(from + idx + 4);
                        this.read_state = ReadState::Body(body);
                    } else if header.len() > MAX_RESPONSE_HEADER {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "obfs http response header too large",
                        )));
                    }
                }
                // With no body, read on: an empty read would look like EOF.
                ReadState::Body(body) if body.is_empty() => {
                    this.read_state = ReadState::Open;
                }
                ReadState::Body(body) => {
                    let n = buf.remaining().min(body.len());
                    buf.put_slice(&body.split_to(n));
                    return Poll::Ready(Ok(()));
                }
                ReadState::Open => {
                    return Pin::new(&mut this.inner).poll_read(cx, buf);
                }
            }
        }
    }
}

impl From<HTTPObfs> for AnyStream {
    fn from(obfs: HTTPObfs) -> Self {
        Box::new(obfs)
    }
}

impl crate::proxy::ProxyStream for HTTPObfs {}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn header_without_body_is_not_eof() {
        let (a, mut b) = tokio::io::duplex(4096);
        let mut obfs = HTTPObfs::new(Box::new(a), "example.com".into(), 80);
        b.write_all(b"HTTP/1.1 101 Switching Protocols\r\n\r\n")
            .await
            .unwrap();
        let writer = tokio::spawn(async move {
            tokio::task::yield_now().await;
            b.write_all(b"body").await.unwrap();
            b
        });
        let mut mem = [0u8; 16];
        let n = obfs.read(&mut mem).await.unwrap();
        assert_eq!(&mem[..n], b"body");
        drop(writer.await.unwrap());
        assert_eq!(obfs.read(&mut mem).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn header_split_across_reads() {
        use crate::common::io::chunked::tests::{Scripted, Step};

        let wire = b"HTTP/1.1 101 OK\r\nA: b\r\n\r\ndata";
        for cut in 1..wire.len() {
            let inner = Scripted::new(vec![
                Step::Data(wire[..cut].to_vec()),
                Step::Pending,
                Step::Data(wire[cut..].to_vec()),
            ]);
            let mut obfs = HTTPObfs::new(Box::new(inner), "example.com".into(), 80);
            let mut out = Vec::new();
            obfs.read_to_end(&mut out).await.unwrap();
            assert_eq!(out, b"data", "cut at {cut}");
        }
    }

    /// An obfs stream over a pipe of `pipe` bytes, and the peer.
    fn pair(pipe: usize) -> (HTTPObfs, tokio::io::DuplexStream) {
        let (a, b) = tokio::io::duplex(pipe);
        (HTTPObfs::new(Box::new(a), "example.com".into(), 80), b)
    }

    async fn sent_body(mut peer: tokio::io::DuplexStream) -> io::Result<Vec<u8>> {
        let mut sent = Vec::new();
        peer.read_to_end(&mut sent).await?;
        let end = sent
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or(io::ErrorKind::InvalidData)?;
        Ok(sent.split_off(end + 4))
    }

    #[tokio::test]
    async fn flush_after_a_blocked_first_write_sends_it_once() -> io::Result<()> {
        let (mut obfs, peer) = pair(16);
        let peer = tokio::spawn(sent_body(peer));
        let mut accepted = 0;
        // A write that returns Pending took nothing, so it is sent again.
        if let Poll::Ready(n) = futures::poll!(std::pin::pin!(obfs.write(b"hello")))
        {
            accepted = n?;
        }
        obfs.flush().await?;
        obfs.write_all(&b"hello"[accepted..]).await?;
        obfs.shutdown().await?;
        drop(obfs);
        assert_eq!(peer.await??, b"hello");
        Ok(())
    }

    #[tokio::test]
    async fn another_buffer_after_a_blocked_first_write() -> io::Result<()> {
        let (mut obfs, peer) = pair(16);
        let peer = tokio::spawn(sent_body(peer));
        let mut expected = Vec::new();
        if let Poll::Ready(n) = futures::poll!(std::pin::pin!(obfs.write(b"hello")))
        {
            expected.extend_from_slice(&b"hello"[..n?]);
        }
        let n = obfs.write(b"x").await?;
        assert_eq!(n, 1);
        expected.extend_from_slice(&b"x"[..n]);
        obfs.shutdown().await?;
        drop(obfs);
        assert_eq!(peer.await??, expected);
        Ok(())
    }

    #[tokio::test]
    async fn reading_sends_the_rest_of_the_first_write() -> anyhow::Result<()> {
        let (mut obfs, mut peer) = pair(16);
        let server = async {
            let mut request = Vec::new();
            while !request.ends_with(b"hello") {
                request.push(peer.read_u8().await?);
            }
            peer.write_all(b"HTTP/1.1 101 OK\r\n\r\nreply").await
        };
        let client = async {
            obfs.write_all(b"hello").await?;
            let mut reply = [0; 5];
            obfs.read_exact(&mut reply).await?;
            io::Result::Ok(reply)
        };
        let (_, reply) =
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                tokio::try_join!(server, client)
            })
            .await??;
        assert_eq!(&reply, b"reply");
        Ok(())
    }

    /// The pipe only wakes the last task that wrote to it.
    #[tokio::test]
    async fn reading_leaves_the_request_to_a_waiting_flush() -> anyhow::Result<()> {
        let (mut obfs, mut peer) = pair(16);
        obfs.write_all(b"hello").await?;
        let (mut read, mut write) = tokio::io::split(obfs);
        let flush = tokio::spawn(async move { write.flush().await });
        tokio::task::yield_now().await;
        let reader = tokio::spawn(async move { read.read_u8().await });
        tokio::task::yield_now().await;

        let mut request = Vec::new();
        while !request.ends_with(b"hello") {
            request.push(peer.read_u8().await?);
        }
        tokio::time::timeout(std::time::Duration::from_secs(5), flush).await???;
        reader.abort();
        Ok(())
    }

    #[tokio::test]
    async fn a_failed_request_does_not_hide_the_response() -> io::Result<()> {
        let (mut obfs, mut peer) = pair(32);
        assert_eq!(obfs.write(b"hello").await?, 5);
        peer.write_all(b"HTTP/1.1 101 OK\r\n\r\nreply").await?;
        drop(peer);

        let mut reply = [0; 5];
        obfs.read_exact(&mut reply).await?;
        assert_eq!(&reply, b"reply");
        let err = obfs.flush().await.err().map(|e| e.kind());
        assert_eq!(err, Some(io::ErrorKind::BrokenPipe));
        Ok(())
    }

    /// An error would claim that the request did not take the bytes.
    #[tokio::test]
    async fn the_next_operation_reports_a_failed_first_write() -> io::Result<()> {
        let (mut obfs, peer) = pair(16);
        drop(peer);
        assert_eq!(obfs.write(b"hello").await?, 5);
        let err = obfs.write(b"x").await.err().map(|e| e.kind());
        assert_eq!(err, Some(io::ErrorKind::BrokenPipe));
        Ok(())
    }

    #[test]
    fn request_header() -> anyhow::Result<()> {
        for (port, host) in [(80, "example.com"), (8080, "example.com:8080")] {
            let (io, _) = tokio::io::duplex(1);
            let obfs = HTTPObfs::new(Box::new(io), "example.com".into(), port);
            let request = String::from_utf8(obfs.build_request(b"hello").to_vec())?;
            let start =
                format!("GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: curl/7.");
            assert!(request.starts_with(&start), "{request}");
            assert!(
                request.ends_with("\r\nContent-Length: 5\r\n\r\nhello"),
                "{request}"
            );
        }
        Ok(())
    }
}
