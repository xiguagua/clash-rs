//! AnyTLS inbound listener — thin orchestrator.

use crate::common::socket_mark::SocketMark;
mod datagram;
mod handler;
mod tls;
mod user;

pub use user::build_user_map;

use crate::{
    Dispatcher,
    config::internal::listener::InboundUser,
    proxy::{
        inbound::InboundHandlerTrait,
        utils::{AllowLan, TcpAcceptor},
    },
};
use async_trait::async_trait;
use std::{net::SocketAddr, sync::Arc};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;
use tracing::info;

use self::{handler::Inbound, tls::build_tls_acceptor};

pub struct InboundOptions {
    pub addr: SocketAddr,
    /// Single-user fallback password (plaintext). Used when `users_rx` yields
    /// an empty list.
    pub password: String,
    /// File path or inline PEM certificate chain (detected by `-----BEGIN`).
    /// When `None`, an ephemeral self-signed certificate is generated.
    pub certificate: Option<String>,
    /// File path or inline PEM private key (detected by `-----BEGIN`).
    /// When `None`, an ephemeral self-signed certificate is generated.
    pub private_key: Option<String>,
    pub allow_lan: AllowLan,
    pub dispatcher: Arc<Dispatcher>,
    pub fw_mark: Option<SocketMark>,
    /// Optional fallback address (`host:port`) for unauthenticated connections.
    pub fallback: Option<String>,
    /// Watch receiver for the live user list.
    pub users_rx: watch::Receiver<Vec<InboundUser>>,
}

pub struct AnytlsInbound {
    addr: SocketAddr,
    allow_lan: AllowLan,
    dispatcher: Arc<Dispatcher>,
    fw_mark: Option<SocketMark>,
    tls_acceptor: TlsAcceptor,
    password: String,
    fallback: Option<String>,
    users_rx: watch::Receiver<Vec<InboundUser>>,
}

impl Drop for AnytlsInbound {
    fn drop(&mut self) {
        info!("AnyTLS inbound listener on {} stopped", self.addr);
    }
}

impl AnytlsInbound {
    pub fn new(opts: InboundOptions) -> std::io::Result<Self> {
        let tls_acceptor = build_tls_acceptor(
            opts.certificate.as_deref(),
            opts.private_key.as_deref(),
        )?;
        Ok(Self {
            addr: opts.addr,
            allow_lan: opts.allow_lan,
            dispatcher: opts.dispatcher,
            fw_mark: opts.fw_mark,
            tls_acceptor,
            password: opts.password,
            fallback: opts.fallback,
            users_rx: opts.users_rx,
        })
    }
}

#[async_trait]
impl InboundHandlerTrait for AnytlsInbound {
    fn handle_tcp(&self) -> bool {
        true
    }

    fn handle_udp(&self) -> bool {
        false // UDP is tunnelled over TCP; no separate UDP listener needed.
    }

    async fn listen_tcp(&self) -> std::io::Result<()> {
        let acceptor =
            TcpAcceptor::bind(self.addr, self.allow_lan.clone(), "anytls")?;

        let mut users_rx = self.users_rx.clone();
        let (user_map, users) = watch::channel(build_user_map(
            &users_rx.borrow_and_update(),
            &self.password,
        ));
        let inbound = Inbound {
            acceptor: self.tls_acceptor.clone(),
            dispatcher: self.dispatcher.clone(),
            users,
            fw_mark: self.fw_mark,
            fallback: self.fallback.clone(),
        };

        loop {
            tokio::select! {
                (stream, src_addr) = acceptor.accept() => {
                    tokio::spawn(
                        inbound.clone().handle_connection(stream, src_addr),
                    );
                }

                Ok(()) = users_rx.changed() => {
                    let users = users_rx.borrow_and_update().clone();
                    info!(
                        "anytls inbound {}: user list updated ({} users)",
                        self.addr,
                        users.len()
                    );
                    user_map.send_replace(build_user_map(&users, &self.password));
                }
            }
        }
    }

    async fn listen_udp(&self) -> std::io::Result<()> {
        // UDP is handled inside TCP connections via UoT v2; no UDP socket.
        Ok(())
    }
}
