use std::io;

use tracing::warn;

use crate::app::net::OutboundInterface;

/// Bind a socket to a specific network interface on Apple platforms.
///
/// On Apple platforms, `IP_BOUND_IF` / `IPV6_BOUND_IF` is used to bind
/// sockets to a specific interface index. This is required when TUN mode
/// is active to prevent routing loops (proxy traffic must exit through
/// the physical interface, not re-enter via TUN).
///
/// Returns `Err(AddrNotAvailable)` when the interface index is stale
/// (e.g. after a network change on macOS/iOS). The caller is responsible
/// for handling this — typically by retrying without interface binding
/// and trusting the OS routing table instead.
pub(crate) fn must_bind_socket_on_interface(
    socket: &socket2::Socket,
    iface: &OutboundInterface,
    family: socket2::Domain,
) -> io::Result<()> {
    let index = iface.index;
    if index == 0 {
        warn!(
            "OutboundInterface index is 0, skipping binding to interface {}",
            iface.name
        );
        return Ok(());
    }
    match family {
        socket2::Domain::IPV4 => {
            socket.bind_device_by_index_v4(std::num::NonZeroU32::new(index))
        }
        socket2::Domain::IPV6 => {
            socket.bind_device_by_index_v6(std::num::NonZeroU32::new(index))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unsupported socket family",
        )),
    }
}
