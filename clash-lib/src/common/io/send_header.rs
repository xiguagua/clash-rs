use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::{Sleep, sleep},
};

/// How long a reader waits for the first payload before the header goes out
/// without it.
const FIRST_PAYLOAD_WAIT: Duration = Duration::from_millis(100);

enum State {
    /// Nothing was written. The timer starts with the first read.
    Waiting(Option<Pin<Box<Sleep>>>),
    /// The header is being written without payload.
    Sending {
        by_writer: bool,
    },
    Flushing,
    Sent,
}

/// For a stream that sends its request header along with the first write, and
/// on its own if that write is empty. Where the server speaks first (SSH,
/// SMTP), the client waits for it, so there is no first write: send the header
/// once the reader has waited for a moment.
pub struct SendHeader<T> {
    inner: T,
    state: State,
}

impl<T> SendHeader<T> {
    pub fn new(inner: T) -> Self {
        Self {
            inner,
            state: State::Waiting(None),
        }
    }
}

impl<T: AsyncWrite + Unpin> SendHeader<T> {
    /// Completes a header that the reader started. The reader then leaves it
    /// alone, because `inner` only wakes the last task that polled it.
    fn poll_finish_header(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let State::Sending { by_writer } = &mut self.state {
            *by_writer = true;
            ready!(Pin::new(&mut self.inner).poll_write(cx, &[]))?;
        }
        self.state = State::Sent;
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncRead for SendHeader<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match &mut this.state {
                State::Waiting(timer) => {
                    let timer = timer
                        .get_or_insert_with(|| Box::pin(sleep(FIRST_PAYLOAD_WAIT)));
                    if timer.as_mut().poll(cx).is_pending() {
                        break;
                    }
                    this.state = State::Sending { by_writer: false };
                }
                State::Sending { by_writer: false } => {
                    if Pin::new(&mut this.inner).poll_write(cx, &[])?.is_pending() {
                        break;
                    }
                    this.state = State::Flushing;
                }
                State::Flushing => {
                    if Pin::new(&mut this.inner).poll_flush(cx)?.is_pending() {
                        break;
                    }
                    this.state = State::Sent;
                }
                State::Sending { by_writer: true } | State::Sent => break,
            }
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for SendHeader<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_finish_header(cx))?;
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !matches!(this.state, State::Waiting(_)) {
            ready!(this.poll_finish_header(cx))?;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_finish_header(cx))?;
        ready!(Pin::new(&mut this.inner).poll_flush(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<T> crate::proxy::ProxyStream for SendHeader<T> where
    T: AsyncRead + AsyncWrite + Send + Sync + Unpin
{
}

#[cfg(test)]
mod tests {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex, split},
        time::timeout,
    };

    use super::*;

    const HEADER: &[u8] = b"header";

    /// Sends `HEADER` in front of the first write.
    struct HeaderFirst {
        inner: DuplexStream,
        sent: usize,
    }

    impl AsyncRead for HeaderFirst {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for HeaderFirst {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            while self.sent < HEADER.len() {
                let rest = &HEADER[self.sent..];
                self.sent += ready!(Pin::new(&mut self.inner).poll_write(cx, rest))?;
            }
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    fn pair(pipe: usize) -> (SendHeader<HeaderFirst>, DuplexStream) {
        let (inner, server) = duplex(pipe);
        (SendHeader::new(HeaderFirst { inner, sent: 0 }), server)
    }

    #[tokio::test(start_paused = true)]
    async fn a_waiting_reader_sends_the_header() -> anyhow::Result<()> {
        let (mut client, mut server) = pair(64);
        let reply = async {
            let mut header = [0; HEADER.len()];
            server.read_exact(&mut header).await?;
            server.write_all(b"banner").await?;
            anyhow::Ok(header)
        };
        let mut banner = [0; 6];
        let (read, header) = tokio::join!(client.read_exact(&mut banner), reply);
        read?;
        assert_eq!(header?, HEADER);
        assert_eq!(&banner, b"banner");

        client.write_all(b"hello").await?;
        drop(client);
        let mut rest = Vec::new();
        server.read_to_end(&mut rest).await?;
        assert_eq!(rest, b"hello");
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_is_sent_before_the_wait_is_over() -> anyhow::Result<()> {
        let (mut client, mut server) = pair(64);
        let wait = FIRST_PAYLOAD_WAIT / 2;
        assert!(timeout(wait, client.read_u8()).await.is_err());
        client.shutdown().await?;
        // A reader that stays must not send it after the shutdown either.
        assert!(timeout(wait * 4, client.read_u8()).await.is_err());
        let mut sent = Vec::new();
        server.read_to_end(&mut sent).await?;
        assert!(sent.is_empty());
        Ok(())
    }

    /// The pipe takes two bytes of the header, so the write comes while the
    /// reader is still sending it.
    #[tokio::test(start_paused = true)]
    async fn a_write_finishes_the_header_of_the_reader() -> anyhow::Result<()> {
        let (client, mut server) = pair(2);
        let (mut reader, mut writer) = split(client);
        let reader = tokio::spawn(async move { reader.read_u8().await });
        tokio::time::sleep(FIRST_PAYLOAD_WAIT * 2).await;
        let writer = tokio::spawn(async move {
            writer.write_all(b"hello").await?;
            writer.flush().await
        });
        tokio::task::yield_now().await;

        let mut sent = [0; HEADER.len() + 5];
        timeout(Duration::from_secs(5), server.read_exact(&mut sent)).await??;
        assert_eq!(&sent, b"headerhello");
        server.write_all(b"x").await?;
        assert_eq!(reader.await??, b'x');
        writer.await??;
        Ok(())
    }

    /// Flushing early must neither send the header nor give up on it, and a
    /// shutdown must not cut off a header on its way.
    #[tokio::test(start_paused = true)]
    async fn flush_and_shutdown_keep_the_header_whole() -> anyhow::Result<()> {
        let (mut client, mut server) = pair(2);
        client.flush().await?;
        assert!(
            timeout(FIRST_PAYLOAD_WAIT * 2, client.read_u8())
                .await
                .is_err()
        );
        let mut sent = Vec::new();
        let (closed, read) =
            tokio::join!(client.shutdown(), server.read_to_end(&mut sent));
        closed?;
        read?;
        assert_eq!(sent, HEADER);
        Ok(())
    }
}
