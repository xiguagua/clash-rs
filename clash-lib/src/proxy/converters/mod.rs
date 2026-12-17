pub mod anytls;
pub mod hysteria2;
#[cfg(feature = "naive")]
pub mod naive;
#[cfg(feature = "shadowquic")]
pub mod shadowquic;
#[cfg(feature = "shadowsocks")]
pub mod shadowsocks;
pub mod socks5;
#[cfg(feature = "ssh")]
pub mod ssh;
#[cfg(feature = "tailscale")]
pub mod tailscale;
#[cfg(feature = "onion")]
pub mod tor;
pub mod trojan;
#[cfg(feature = "tuic")]
pub mod tuic;
mod utils;
pub mod vless;
pub mod vmess;
#[cfg(feature = "wireguard")]
pub mod wireguard;

use std::{path::Path, sync::Arc};

use crate::{
    Error,
    config::internal::proxy::OutboundProxyProtocol,
    proxy::{AnyOutboundHandler, Plugins, direct, reject},
};

impl OutboundProxyProtocol {
    /// Builds the handler. `cwd` is the directory relative paths start from.
    pub fn into_handler(
        self,
        #[cfg_attr(
            not(any(feature = "tailscale", feature = "naive")),
            allow(unused_variables)
        )]
        cwd: Option<&Path>,
        #[cfg_attr(not(feature = "plugin"), allow(unused_variables))]
        plugins: &Plugins,
    ) -> Result<AnyOutboundHandler, Error> {
        Ok(match self {
            Self::Direct(d) => Arc::new(direct::Handler::new(&d.name)),
            Self::Reject(r) => Arc::new(reject::Handler::new(&r.name)),
            #[cfg(feature = "shadowsocks")]
            Self::Ss(c) => {
                Arc::new(super::shadowsocks::outbound::Handler::try_from(c)?)
            }
            Self::Socks5(c) => {
                Arc::new(super::socks::outbound::Handler::try_from(c)?)
            }
            Self::Anytls(c) => Arc::new(super::anytls::Handler::try_from(c)?),
            Self::Trojan(c) => Arc::new(super::trojan::Handler::try_from(c)?),
            Self::Vmess(c) => Arc::new(super::vmess::Handler::try_from(c)?),
            Self::Vless(c) => Arc::new(super::vless::Handler::try_from(c)?),
            Self::Hysteria2(c) => Arc::new(super::hysteria2::Handler::try_from(c)?),
            #[cfg(feature = "wireguard")]
            Self::Wireguard(c) => Arc::new(super::wg::Handler::try_from(c)?),
            #[cfg(feature = "ssh")]
            Self::Ssh(c) => Arc::new(super::ssh::Handler::try_from(c)?),
            #[cfg(feature = "onion")]
            Self::Tor(c) => Arc::new(super::tor::Handler::try_from(c)?),
            #[cfg(feature = "tuic")]
            Self::Tuic(c) => Arc::new(super::tuic::Handler::try_from(c)?),
            #[cfg(feature = "shadowquic")]
            Self::ShadowQuic(c) => {
                Arc::new(super::shadowquic::Handler::try_from(c)?)
            }
            #[cfg(feature = "naive")]
            Self::Naive(mut c) => {
                if let Some(cwd) = cwd {
                    c.resolve_paths(cwd);
                }
                Arc::new(super::naive::Handler::try_from(c)?)
            }
            #[cfg(feature = "tailscale")]
            Self::Tailscale(mut c) => {
                if let Some(cwd) = cwd {
                    c.resolve_state_dir(cwd);
                }
                Arc::new(super::tailscale::Handler::try_from(c)?)
            }
            #[cfg(feature = "plugin")]
            Self::Plugin(c) => Arc::new(super::plugin::Handler::new(c, plugins)?),
        })
    }
}
