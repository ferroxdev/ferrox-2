//! The `IKEv2` endpoint: `IKE_SA_INIT/IKE_AUTH` control plane and ESP data plane, client and server.

pub(crate) mod client;
pub(crate) use client::{Ikev2ClientOut, refusal};
pub(crate) mod server;
pub(crate) use server::serve_inbound;
mod acme;
mod acme_dns;
mod cert;
pub(crate) mod cert_provider;
mod crypto;
mod eap;
mod eap_tls;
mod policy;
mod rekey;
mod session;
pub(crate) use store::CertificateStore;
mod store;
mod wire;

pub(crate) const QUEUE: usize = 4096;
const SOCKET_BUFFER: usize = 7 << 20;

pub(crate) fn widen_udp(socket: &std::net::UdpSocket) {
    let sock = socket2::SockRef::from(socket);
    let _ = sock.set_recv_buffer_size(SOCKET_BUFFER);
    let _ = sock.set_send_buffer_size(SOCKET_BUFFER);
}
