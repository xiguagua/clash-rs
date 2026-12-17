/// ref: https://github.com/Hanaasagi/tokio-splice
use std::{
    io::{self, Error, ErrorKind},
    os::unix::io::{AsRawFd, RawFd},
    pin::Pin,
    task::{Context, Poll, ready},
    time::Duration,
};

use tokio::{io::Interest, net::TcpStream};

use super::{
    CopyBidirectionalError,
    copy::{CopyBidirectional, Transfer},
};
use crate::app::dispatcher::Tracker;

/// the size of PIPE_BUF
const PIPE_SIZE: usize = 65536;

/// splice()  moves  data between two file descriptors without copying between
/// kernel address space and user address space. It transfers up to len bytes of
/// data from the file descriptor fd_in to the file descriptor fd_out, where one
/// of the  file  descriptors must refer to a pipe. The following semantics
/// apply for fd_in and off_in: •  If fd_in refers to a pipe, then off_in must
/// be NULL. •  If  fd_in does not refer to a pipe and off_in is NULL, then
/// bytes are read from fd_in starting from the file offset, and    the file
/// offset is adjusted appropriately. •  If fd_in does not refer to a pipe and
/// off_in is not NULL, then off_in must point to a buffer which specifies the
/// start‐    ing offset from which bytes will be read from fd_in; in this case,
/// the file offset of fd_in is not changed. The flags argument is a bit mask
/// that is composed by ORing together zero or more of the following values:
/// SPLICE_F_MOVE
///        Attempt  to move pages instead of copying.  This is only a hint to
/// the kernel: pages may still be copied if the ker‐        nel cannot move the
/// pages from the pipe, or if the pipe buffers don't refer to full pages.  The
/// initial  implementa‐        tion  of this flag was buggy: therefore starting
/// in Linux 2.6.21 it is a no-op (but is still permitted in a splice()
///        call); in the future, a correct implementation may be restored.
/// SPLICE_F_NONBLOCK
///        Do not block on I/O.  This makes the splice pipe operations
/// nonblocking, but splice() may nevertheless block because        the file
/// descriptors that are spliced to/from may block (unless they have the
/// O_NONBLOCK flag set). SPLICE_F_MORE
///        More  data  will  be  coming in a subsequent splice.  This is a
/// helpful hint when the fd_out refers to a socket (see        also the
/// description of MSG_MORE in send(2), and the description of TCP_CORK in
/// tcp(7)). SPLICE_F_GIFT
///        Unused for splice(); see vmsplice(2).
#[inline]
fn splice(fd_in: RawFd, fd_out: RawFd, size: usize) -> isize {
    unsafe {
        libc::splice(
            fd_in,
            std::ptr::null_mut::<libc::loff_t>(),
            fd_out,
            std::ptr::null_mut::<libc::loff_t>(),
            size,
            // NOTE: https://stackoverflow.com/questions/7463689/most-efficient-way-to-copy-a-file-in-linux/7464280#7464280
            // Both the man page for splice and the comments in the kernel
            // source say that the SPLICE_F_MOVE flag should provide this
            // functionality. Unfortunately, the support for SPLICE_F_MOVE was
            // yanked in 2.6.21 (back in 2007) and never replaced. If you search
            // the kernel sources, you will find SPLICE_F_MOVE is not actually
            // referenced anywhere. The bottom line is that splice from
            // one file to another calls memcpy to move the data; it is not
            // zero-copy. libc::SPLICE_F_MORE | libc::SPLICE_F_NONBLOCK,
            // // | libc::SPLICE_F_MOVE,
            libc::SPLICE_F_NONBLOCK,
        )
    }
}

/// Linux Pipe
#[repr(C)]
struct Pipe(RawFd, RawFd);

impl Pipe {
    /// Create a pipe
    fn new() -> io::Result<Self> {
        let mut pipe = std::mem::MaybeUninit::<[libc::c_int; 2]>::uninit();
        unsafe {
            // pipe() creates a pipe, a unidirectional data channel that can be
            // used for interprocess communication. The array pipefd
            // is used to return two file descriptors referring to
            // the ends of the pipe. pipefd[0] refers to the read
            // end of the pipe. pipefd[1] refers to the write end of
            // the pipe. Data written to the write end of the pipe
            // is buffered by the kernel until it is read from the
            // read end of the pipe.  For further details, see
            // pipe(7).
            //
            // O_DIRECT (since Linux 3.4)
            //    Create a pipe that performs I/O in "packet" mode.  Each
            // write(2) to the pipe is dealt with as a separate
            // packet, and    read(2)s from the pipe will read one
            // packet at a time.  Note the following points:    •
            // Writes  of  greater than PIPE_BUF bytes (see pipe(7))
            // will be split into multiple packets.  The constant
            // PIPE_BUF       is defined in <limits.h>.
            //    •  If a read(2) specifies a buffer size that is smaller than
            // the next packet, then the requested number of bytes
            // are       read,  and the excess bytes in the packet
            // are discarded. Specifying a buffer size of PIPE_BUF
            // will be sufficient       to read the largest possible
            // packets (see the previous point).    •  Zero-length
            // packets are not supported.  (A read(2) that specifies
            // a buffer size of zero is a no-op,  and  returns
            //         0.)
            if libc::pipe2(
                pipe.as_mut_ptr() as *mut libc::c_int,
                // libc::O_DIRECT |libc::O_CLOEXEC | libc::O_NONBLOCK,
                libc::O_CLOEXEC | libc::O_NONBLOCK,
            ) < 0
            {
                return Err(Error::last_os_error());
            }
            let [r_fd, w_fd] = pipe.assume_init();
            libc::fcntl(w_fd, libc::F_SETPIPE_SZ, PIPE_SIZE);
            Ok(Pipe(r_fd, w_fd))
        }
    }

    #[inline]
    fn read_fd(&self) -> RawFd {
        self.0
    }

    #[inline]
    fn write_fd(&self) -> RawFd {
        self.1
    }
}

impl Drop for Pipe {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.0);
            libc::close(self.1);
        }
    }
}

#[inline]
fn splice_io(fd_in: RawFd, fd_out: RawFd, size: usize) -> io::Result<usize> {
    match splice(fd_in, fd_out, size) {
        n if n >= 0 => Ok(n as usize),
        _ => {
            let err = Error::last_os_error();
            match err.raw_os_error() {
                Some(e) if e == libc::EWOULDBLOCK || e == libc::EAGAIN => {
                    Err(ErrorKind::WouldBlock.into())
                }
                _ => Err(err),
            }
        }
    }
}

/// Kernel pipe as the copy buffer.
struct SplicePipe {
    pipe: Pipe,
    len: usize,
}

impl SplicePipe {
    fn new() -> io::Result<Self> {
        Ok(Self {
            pipe: Pipe::new()?,
            len: 0,
        })
    }
}

impl Transfer<TcpStream, TcpStream> for SplicePipe {
    fn poll_fill(
        &mut self,
        cx: &mut Context<'_>,
        r: Pin<&mut TcpStream>,
    ) -> Poll<io::Result<usize>> {
        let r = &*r;
        loop {
            ready!(r.poll_read_ready(cx))?;
            let fd_out = self.pipe.write_fd();
            match r.try_io(Interest::READABLE, || {
                splice_io(r.as_raw_fd(), fd_out, isize::MAX as usize)
            }) {
                Ok(n) => {
                    self.len = n;
                    return Poll::Ready(Ok(n));
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => continue,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }

    fn poll_drain(
        &mut self,
        cx: &mut Context<'_>,
        w: Pin<&mut TcpStream>,
        max: usize,
    ) -> Poll<io::Result<usize>> {
        let w = &*w;
        loop {
            ready!(w.poll_write_ready(cx))?;
            let fd_in = self.pipe.read_fd();
            let len = self.len.min(max);
            match w
                .try_io(Interest::WRITABLE, || splice_io(fd_in, w.as_raw_fd(), len))
            {
                Ok(n) => {
                    self.len -= n;
                    return Poll::Ready(Ok(n));
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => continue,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }

    fn buffered(&self) -> usize {
        self.len
    }
}

/// Copies data in both directions between `a` and `b` through kernel pipes.
pub async fn zero_copy_bidirectional(
    a: &mut TcpStream,
    b: &mut TcpStream,
    a_to_b_timeout_duration: Duration,
    b_to_a_timeout_duration: Duration,
    tracker: &Tracker,
) -> std::result::Result<(u64, u64), CopyBidirectionalError> {
    CopyBidirectional::new(
        a,
        b,
        SplicePipe::new()?,
        SplicePipe::new()?,
        a_to_b_timeout_duration,
        b_to_a_timeout_duration,
        Some(tracker),
    )
    .await
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    use super::{super::copy::DEFAULT_IDLE_TIMEOUT, *};
    use crate::{app::dispatcher::StatisticsManager, session::Session};

    fn tracker() -> Tracker {
        Tracker::new(
            Vec::new(),
            StatisticsManager::new(),
            Session::default(),
            None,
        )
        .0
    }

    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (s, _) = l.accept().await.unwrap();
        (c, s)
    }

    #[tokio::test]
    async fn splice_counts_both_directions_on_error() {
        let (mut client, mut a) = tcp_pair().await;
        let (mut b, server) = tcp_pair().await;
        let tracker = tracker();
        let info = tracker.info().clone();

        let copy = tokio::spawn(async move {
            zero_copy_bidirectional(
                &mut a,
                &mut b,
                Duration::from_secs(10),
                Duration::from_secs(10),
                &tracker,
            )
            .await
        });

        let mut server = server;
        client.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        server.read_exact(&mut buf).await.unwrap();
        server.write_all(b"goodbye").await.unwrap();
        let mut buf = [0u8; 7];
        client.read_exact(&mut buf).await.unwrap();
        // RST from the remote
        server.set_zero_linger().unwrap();
        drop(server);

        let err = copy.await.unwrap().unwrap_err();
        assert!(
            matches!(err, CopyBidirectionalError::RightClosed(_)),
            "{err}"
        );
        assert_eq!(info.upload_total.load(Ordering::Relaxed), 5);
        assert_eq!(info.download_total.load(Ordering::Relaxed), 7);
    }

    #[tokio::test(start_paused = true)]
    async fn splice_closes_after_idle_timeout() {
        let (mut client, mut a) = tcp_pair().await;
        let (mut b, mut server) = tcp_pair().await;
        let start = tokio::time::Instant::now();

        let res = zero_copy_bidirectional(
            &mut a,
            &mut b,
            Duration::from_secs(10),
            Duration::from_secs(10),
            &tracker(),
        )
        .await
        .unwrap();
        assert_eq!(res, (0, 0));
        assert!(start.elapsed() >= DEFAULT_IDLE_TIMEOUT);

        let mut buf = [0u8; 1];
        assert_eq!(client.read(&mut buf).await.unwrap(), 0);
        assert_eq!(server.read(&mut buf).await.unwrap(), 0);
    }
}
