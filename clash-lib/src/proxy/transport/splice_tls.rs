/// XTLS-splice capable TLS stream.
///
/// Wraps a TLS stream and can switch to raw (bypass-TLS) **reads**
/// when signalled via a shared `Arc<AtomicBool>` flag.
///
/// Why reads must splice: an Xray server decides on its own to leave the outer
/// TLS layer once it has recognised the proxied traffic as TLS 1.3
/// (`VisionWriter.WriteMultiBuffer` in Xray-core `proxy/proxy.go` sets
/// `DownlinkWriterDirectCopy` and sends `CMD_PADDING_DIRECT`).  From then on
/// the inner TLS records travel as raw bytes on the TCP socket.
///
/// Why writes never splice: the server only switches its *uplink reader* to raw
/// when the client sends `CMD_PADDING_DIRECT`, and `VisionStream` never does.
/// Keeping the uplink inside TLS also means the client's `close_notify` is
/// consumed by the server's TLS layer instead of leaking into the proxied
/// connection as application bytes.
use std::{
    io::{self, Read},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
};

use bytes::{Buf, BufMut, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tracing::debug;

use crate::{
    common::io::chunked::{ChunkDecoder, ChunkedReads, ChunkedStream, Frame},
    proxy::AnyStream,
};

type RecordTlsStream = tokio_rustls::client::TlsStream<RecordReads>;

/// Options passed to `VisionStream` when XTLS-splice mode is active.
///
/// `VisionStream` sets the shared flag when it receives `CMD_PADDING_DIRECT`
/// from the server; `SplicableTlsStream` reads it to know when the peer has
/// left the outer TLS layer.
pub struct VisionOptions {
    pub read_flag: Arc<AtomicBool>,
}

/// TLS record header: content type (1) + version (2) + length (2).
const RECORD_HEADER_LEN: usize = 5;

/// Upper bound for one TLS record (RFC 8446 caps TLSCiphertext at 2^14 + 256;
/// the older CBC suites allow 2^14 + 2048, so the larger bound is used).
const MAX_RECORD_LEN: usize = 16384 + 2048;

/// Hands the TLS layer exactly **one ciphertext record per read**.
///
/// rustls reads whatever the socket has available into its deframer and then
/// processes every complete record it buffered.  After the server's
/// `CMD_PADDING_DIRECT` record the socket carries raw inner-TLS records, which
/// are indistinguishable from outer records by header, so a single over-reading
/// `read()` makes rustls try to decrypt them and fail with
/// `cannot decrypt peer's message`.  Feeding one record at a time guarantees
/// that the DIRECT record is the last byte rustls ever buffers; everything
/// after it stays in this layer until `SplicableTlsStream` stops the decoding.
pub struct RecordCodec;

/// The socket as the TLS layer sees it.
pub type RecordReads = ChunkedReads<AnyStream, RecordCodec>;

pub fn record_reads(stream: AnyStream) -> RecordReads {
    ChunkedReads(ChunkedStream::new(stream, RecordCodec))
}

impl ChunkDecoder for RecordCodec {
    fn header_len(&self) -> usize {
        RECORD_HEADER_LEN
    }

    fn body_len(&mut self, header: &[u8]) -> io::Result<usize> {
        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
        if len > MAX_RECORD_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "tls record too large",
            ));
        }
        Ok(len)
    }

    fn decode(&mut self, frame: &mut [u8]) -> io::Result<Frame> {
        Ok(Frame::Data(0..frame.len()))
    }

    fn frame_per_read(&self) -> bool {
        true
    }
}

pub struct SplicableTlsStream {
    tls: RecordTlsStream,

    // Bytes drained from TLS plaintext buffer on the first raw-read.
    leftover: BytesMut,

    // Shared with VisionStream: set when CMD_DIRECT is received from server.
    read_flag: Arc<AtomicBool>,
    read_spliced: bool,
}

impl SplicableTlsStream {
    /// The stream, and the flag that makes its reads raw.
    pub fn new(tls: RecordTlsStream) -> (Self, VisionOptions) {
        let read_flag = Arc::new(AtomicBool::new(false));
        let stream = Self {
            tls,
            leftover: BytesMut::new(),
            read_flag: read_flag.clone(),
            read_spliced: false,
        };
        (stream, VisionOptions { read_flag })
    }

    /// Drain the TLS plaintext buffer into `self.leftover` and flip
    /// `read_spliced`.  After this, reads go directly to the raw IO.
    fn activate_read_splice(&mut self) {
        debug!("SplicableTlsStream: activating read splice (bypassing outer TLS)");
        let (io, conn) = self.tls.get_mut();
        io.0.set_passthrough();
        let mut tmp = [0u8; 4096];
        loop {
            match conn.reader().read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => self.leftover.put_slice(&tmp[..n]),
                Err(_) => break,
            }
        }
        self.read_spliced = true;
    }
}

impl AsyncRead for SplicableTlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();

        // Check if we need to switch to raw read.
        if !this.read_spliced && this.read_flag.load(Ordering::Acquire) {
            this.activate_read_splice();
        }

        // Return leftover plaintext drained from TLS first.
        if !this.leftover.is_empty() {
            let amt = this.leftover.len().min(buf.remaining());
            buf.put_slice(&this.leftover[..amt]);
            this.leftover.advance(amt);
            return Poll::Ready(Ok(()));
        }

        if this.read_spliced {
            // Bypass outer TLS — read raw bytes from the underlying IO.
            let (io, _) = this.tls.get_mut();
            Pin::new(io).poll_read(cx, buf)
        } else {
            Pin::new(&mut this.tls).poll_read(cx, buf)
        }
    }
}

impl AsyncWrite for SplicableTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().tls).poll_write(cx, buf)
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().tls).poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().tls).poll_shutdown(cx)
    }
}

impl crate::proxy::ProxyStream for SplicableTlsStream {}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn tls_record(payload: &[u8]) -> Vec<u8> {
        let mut v = vec![0x17, 0x03, 0x03];
        v.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    fn make_io() -> (RecordReads, tokio::io::DuplexStream) {
        let (client, server) = tokio::io::duplex(65536);
        (record_reads(Box::new(client)), server)
    }

    /// Reads from the TLS side in tiny pieces to prove the chunking is done by
    /// this layer regardless of the caller's buffer size.
    async fn read_exact_small(
        io: &mut (impl AsyncRead + Unpin),
        n: usize,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        while out.len() < n {
            let mut piece = [0u8; 7];
            let want = (n - out.len()).min(7);
            let got = io.read(&mut piece[..want]).await.unwrap();
            assert!(got > 0, "reader stalled after {} bytes", out.len());
            out.extend_from_slice(&piece[..got]);
        }
        out
    }

    #[tokio::test]
    async fn test_record_reads_yields_one_record_per_read() {
        let (mut io, mut server) = make_io();

        // Two records land in the socket at once.
        server
            .write_all(&[tls_record(b"aaaa"), tls_record(b"bb")].concat())
            .await
            .unwrap();

        let mut out = vec![0u8; 65536];
        let n = io.read(&mut out).await.unwrap();
        assert_eq!(
            &out[..n],
            &tls_record(b"aaaa"),
            "first read = record 1 only"
        );

        let n = io.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], &tls_record(b"bb"), "second read = record 2 only");
    }

    #[tokio::test]
    async fn test_record_reads_assembles_split_record() {
        use crate::common::io::chunked::tests::{Scripted, Step};

        let rec = tls_record(&[0x42u8; 100]);
        let steps = [&rec[..3], &rec[3..40], &rec[40..]]
            .into_iter()
            .flat_map(|x| [Step::Data(x.to_vec()), Step::Pending])
            .collect();
        let mut io =
            ChunkedReads(ChunkedStream::new(Scripted::new(steps), RecordCodec));

        assert_eq!(read_exact_small(&mut io, rec.len()).await, rec);
    }

    /// Raw bytes that arrive together with the DIRECT record are read ahead,
    /// and must come out untouched even if they are no TLS records.
    #[tokio::test]
    async fn test_record_reads_raw_passthrough_after_flag() -> io::Result<()> {
        for raw in [&b"\x17\x03\x03\xff\xffraw"[..], b"raw"] {
            let (mut io, mut server) = make_io();
            let record = tls_record(&[7; 9000]);
            server.write_all(&[&record, raw].concat()).await?;
            server.shutdown().await?;

            // in two reads, like rustls with its 4 KiB buffer
            let mut out = vec![0u8; 65536];
            let n = io.read(&mut out[..4096]).await?;
            let m = io.read(&mut out[n..]).await?;
            assert_eq!(out[..n + m], record);

            io.0.set_passthrough();
            let mut got = Vec::new();
            io.read_to_end(&mut got).await?;
            assert_eq!(got, raw);
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_record_reads_truncated_record_is_error() {
        let (mut io, mut server) = make_io();
        server.write_all(&tls_record(b"hello")[..7]).await.unwrap();
        drop(server);

        let mut out = vec![0u8; 64];
        let err = io.read(&mut out).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn test_record_reads_oversized_record_is_error() {
        let (mut io, mut server) = make_io();
        server
            .write_all(&[0x17, 0x03, 0x03, 0xff, 0xff])
            .await
            .unwrap();

        let mut out = vec![0u8; 64];
        let err = io.read(&mut out).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn test_record_reads_write_passthrough() {
        let (mut io, mut server) = make_io();
        io.write_all(b"outbound").await.unwrap();
        io.flush().await.unwrap();

        let mut out = vec![0u8; 64];
        let n = server.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], b"outbound");
    }

    // -----------------------------------------------------------------------
    // End-to-end: server's DIRECT record followed by raw bytes on the socket
    // -----------------------------------------------------------------------

    /// Runs a real rustls client against a TLS server that behaves like an
    /// Xray server switching its downlink to direct copy: two records inside
    /// TLS, then raw bytes on the same socket — all written before the client
    /// reads anything.  Returns what the client reads after the splice flag is
    /// set (what `VisionStream` does on `CMD_PADDING_DIRECT`).
    async fn server_direct_then_raw(
        one_record_per_read: bool,
    ) -> io::Result<Vec<u8>> {
        crate::setup_default_crypto_provider();
        let (certs, key) = crate::common::tls::resolve_server_cert_and_key(
            None,
            None,
            "vision-test",
        )?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certs[0].clone()).unwrap();
        let client_cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let server_cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();

        let (a, b) = tokio::io::duplex(65536);
        let mut client_io = record_reads(Box::new(a));
        if !one_record_per_read {
            client_io.0.set_passthrough();
        }

        // Inner TLS records, as an Xray server writes them after going raw.
        let raw_bytes = [
            tls_record(b"inner-app-data-0001"),
            tls_record(b"inner-app-data-0002"),
        ]
        .concat();

        // The server must be accepting before the client starts its handshake.
        let server = tokio::spawn(async move {
            let mut tls = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg))
                .accept(b)
                .await?;
            tls.write_all(b"continue-frame").await?;
            tls.flush().await?;
            tls.write_all(b"direct-frame").await?;
            tls.flush().await?;
            tls.get_mut().0.write_all(&raw_bytes).await?;
            tls.get_mut().0.flush().await?;
            Ok::<(), io::Error>(())
        });

        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let tls = tokio_rustls::TlsConnector::from(Arc::new(client_cfg))
            .connect(name, client_io)
            .await?;
        let (mut client, opts) = SplicableTlsStream::new(tls);
        server.await.unwrap()?;

        let mut framed = vec![0u8; "continue-frame".len() + "direct-frame".len()];
        client.read_exact(&mut framed).await?;
        assert_eq!(&framed, b"continue-framedirect-frame");

        opts.read_flag.store(true, Ordering::Release);
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await?;
        Ok(rest)
    }

    /// Fixed shape: the socket is fed to rustls one record at a time, so the
    /// DIRECT record is the last thing rustls buffers and the raw bytes that
    /// follow it are handed over untouched.
    #[tokio::test]
    async fn test_server_direct_then_raw_with_record_chunking() {
        let rest = server_direct_then_raw(true)
            .await
            .expect("spliced read must succeed");
        let expected = [
            tls_record(b"inner-app-data-0001"),
            tls_record(b"inner-app-data-0002"),
        ]
        .concat();
        assert_eq!(rest, expected);
    }

    /// Negative arm (the pre-fix shape: the socket goes to rustls directly).
    /// One over-reading `read_tls` buffers the DIRECT record together with the
    /// raw records after it; rustls tries to decrypt those as outer records and
    /// the stream dies with the exact error seen on the device
    /// (`cannot decrypt peer's message`).
    #[tokio::test]
    async fn test_server_direct_then_raw_without_record_chunking_fails() {
        let err = server_direct_then_raw(false)
            .await
            .expect_err("rustls must choke on the raw records");
        let msg = err.to_string();
        assert!(
            msg.contains("cannot decrypt peer's message"),
            "unexpected error ({:?}): {msg}",
            err.kind()
        );
    }
}
