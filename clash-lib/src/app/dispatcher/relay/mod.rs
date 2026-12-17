//! Relays a connection between the client and its outbound.
// copy of https://github.com/eycorsican/leaf/blob/a77a1e497ae034f3a2a89c8628d5e7ebb2af47f0/leaf/src/common/io.rs
use super::Tracker;
use crate::proxy::AnyStream;
use std::time::Duration;
use tokio::sync::oneshot::Receiver;

mod copy;
#[cfg(all(target_os = "linux", feature = "zero_copy"))]
mod splice;
pub use copy::copy_buf_bidirectional_with_timeout;
#[cfg(all(target_os = "linux", feature = "zero_copy"))]
use splice::zero_copy_bidirectional;

#[derive(Debug)]
pub enum CopyBidirectionalError {
    LeftClosed(std::io::Error),
    RightClosed(std::io::Error),
    Other(std::io::Error),
}

impl std::fmt::Display for CopyBidirectionalError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            CopyBidirectionalError::LeftClosed(e) => {
                write!(f, "left side closed with error: {e}")
            }
            CopyBidirectionalError::RightClosed(e) => {
                write!(f, "right side closed with error: {e}")
            }
            CopyBidirectionalError::Other(e) => {
                write!(f, "error: {e}")
            }
        }
    }
}

impl std::error::Error for CopyBidirectionalError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            CopyBidirectionalError::LeftClosed(e) => Some(e),
            CopyBidirectionalError::RightClosed(e) => Some(e),
            CopyBidirectionalError::Other(e) => Some(e),
        }
    }
}

impl From<std::io::Error> for CopyBidirectionalError {
    fn from(e: std::io::Error) -> Self {
        CopyBidirectionalError::Other(e)
    }
}

/// Relays between the client `a` and the outbound `b`, counting into `tracker`,
/// until both end or `closed` resolves.
pub async fn copy_bidirectional(
    mut a: AnyStream,
    mut b: AnyStream,
    tracker: Tracker,
    closed: Receiver<()>,
    size: usize,
    a_to_b_timeout_duration: Duration,
    b_to_a_timeout_duration: Duration,
) -> Result<(u64, u64), CopyBidirectionalError> {
    let copy = async {
        // splice when both ends are raw TcpStreams: a socks5 listener on one
        // side, a direct outbound on the other
        #[cfg(all(target_os = "linux", feature = "zero_copy"))]
        if let Some(a) = a.underlying_socket()
            && let Some(b) = b.underlying_socket()
        {
            tracing::trace!("using zero copy for bidirectional copy");
            return zero_copy_bidirectional(
                a,
                b,
                a_to_b_timeout_duration,
                b_to_a_timeout_duration,
                &tracker,
            )
            .await;
        }
        copy_buf_bidirectional_with_timeout(
            &mut a,
            &mut b,
            size,
            a_to_b_timeout_duration,
            b_to_a_timeout_duration,
            Some(&tracker),
        )
        .await
    };
    tokio::select! {
        biased;
        _ = closed => Err(CopyBidirectionalError::Other(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "connection closed",
        ))),
        res = copy => res,
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::atomic::Ordering, time::Duration};

    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;
    use crate::{
        app::dispatcher::StatisticsManager, proxy::ProxyStream, session::Session,
    };

    /// Sends 10 bytes up, of which `b` has room for `accepted`, and 3 down,
    /// then closes the connection through the manager.
    async fn count_then_close(
        (mut client, a): (impl ProxyStream, impl ProxyStream + 'static),
        (b, mut server): (impl ProxyStream + 'static, impl ProxyStream),
        accepted: u64,
    ) -> anyhow::Result<()> {
        let manager = StatisticsManager::new();
        let (tracker, closed) =
            Tracker::new(Vec::new(), manager.clone(), Session::default(), None);
        let info = tracker.info().clone();
        let copy = tokio::spawn(copy_bidirectional(
            Box::new(a),
            Box::new(b),
            tracker,
            closed,
            4096,
            Duration::from_secs(10),
            Duration::from_secs(10),
        ));

        client.write_all(b"0123456789").await?;
        server.write_all(b"abc").await?;
        client.read_exact(&mut [0; 3]).await?;
        let up = || info.upload_total.load(Ordering::Relaxed);
        tokio::time::timeout(Duration::from_secs(5), async {
            while up() < accepted {
                tokio::task::yield_now().await;
            }
        })
        .await?;

        manager.close(info.uuid);
        let res = tokio::time::timeout(Duration::from_secs(5), copy).await??;
        assert!(
            matches!(&res, Err(CopyBidirectionalError::Other(e)) if e.kind() == std::io::ErrorKind::BrokenPipe),
            "{res:?}"
        );
        assert_eq!(up(), accepted);
        assert_eq!(info.download_total.load(Ordering::Relaxed), 3);
        tokio::time::timeout(Duration::from_secs(5), async {
            while !manager.active_connections_snapshot().is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        Ok(())
    }

    #[tokio::test]
    async fn buffered_copy_counts_and_ends_on_manager_close() -> anyhow::Result<()> {
        count_then_close(duplex(64), duplex(64), 10).await?;
        // The write to the outbound is stuck when the manager closes.
        count_then_close(duplex(64), duplex(4), 4).await
    }

    #[cfg(all(target_os = "linux", feature = "zero_copy"))]
    #[tokio::test]
    async fn splice_counts_and_ends_on_manager_close() -> anyhow::Result<()> {
        use tokio::net::{TcpListener, TcpStream};

        async fn tcp_pair() -> std::io::Result<(TcpStream, TcpStream)> {
            let l = TcpListener::bind("127.0.0.1:0").await?;
            let c = TcpStream::connect(l.local_addr()?).await?;
            Ok((c, l.accept().await?.0))
        }
        count_then_close(tcp_pair().await?, tcp_pair().await?, 10).await
    }
}
