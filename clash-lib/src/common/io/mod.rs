pub mod chunked;
mod guarded;
pub use guarded::Guarded;
mod send_header;
pub use send_header::SendHeader;

use crate::proxy::AnyStream;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};

/// Joins two halves into one stream that first returns `prefix`, the bytes
/// already read from `r`. They are copied to let go of the read buffer.
pub fn join_prefixed<R, W>(prefix: &[u8], r: R, w: W) -> AnyStream
where
    R: AsyncRead + Send + Sync + Unpin + 'static,
    W: AsyncWrite + Send + Sync + Unpin + 'static,
{
    Box::new(tokio::io::join(
        std::io::Cursor::new(prefix.to_vec()).chain(r),
        w,
    ))
}
