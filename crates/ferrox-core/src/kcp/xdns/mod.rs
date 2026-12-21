//! The xdns DNS tunnel: KCP datagrams ride as DNS queries and answers under a
//! configured domain, with `A`, `CNAME`, `TXT` or `AAAA` records carrying the
//! bytes. The resolver transport is the caller's, so the core carries no HTTP
//! stack and the resolver traffic can ride the outbound's own routing.
//!
//! The protocol is split the same way the reference splits it: [`Domain`] is
//! the base32 name codec, [`frag`] reassembles a datagram, [`resp`] builds and
//! parses answers, [`client`] polls and frames, and [`server`] answers and
//! batches.

mod client;
mod dns;
mod domain;
mod frag;
mod resp;
mod send;
mod server;

use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

pub use self::client::XdnsClient;
pub use self::domain::{Domain, to_ascii, type_code, type_from_code};
pub use self::server::XdnsServer;

/// The 8-byte client id the synthetic source address carries in its low half.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ClientId(pub [u8; 8]);

impl ClientId {
    /// A fresh id with the two type bits cleared, as the reference draws it.
    pub fn random() -> io::Result<Self> {
        let mut id = [0u8; 8];
        getrandom::fill(&mut id).map_err(|error| io::Error::other(error.to_string()))?;
        id[0] &= 0xFC;
        Ok(Self(id))
    }

    pub(crate) fn from_raw(mut id: [u8; 8]) -> Self {
        id[0] &= 0xFC;
        Self(id)
    }

    /// The `fd00::<id>` address the server's session table keys on.
    pub fn addr(&self) -> SocketAddr {
        let mut ip = [0u8; 16];
        ip[0] = 0xFD;
        ip[8..].copy_from_slice(&self.0);
        SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), 0)
    }

    pub(crate) fn from_addr(addr: SocketAddr) -> Option<Self> {
        let SocketAddr::V6(addr) = addr else {
            return None;
        };
        let octets = addr.ip().octets();
        let mut id = [0u8; 8];
        id.copy_from_slice(&octets[8..]);
        Some(Self(id))
    }
}

/// One domain specification, the `DomainProto` the reference spans.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XdnsDomain {
    pub name: String,
    pub len_limit: i32,
    pub label_limit: i32,
    pub types: Vec<u16>,
    pub edns0: u16,
}

/// The resolver transport a query rides.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolverKind {
    Udp,
    Tcp,
    Https,
}

/// One resolver, the `ResolverProto` after the reference expands `addrs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XdnsResolver {
    pub kind: ResolverKind,
    pub addr: String,
    pub worker: u16,
}

/// The `xdns.Config` the reference carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XdnsConfig {
    pub domains: Vec<XdnsDomain>,
    pub resolvers: Vec<XdnsResolver>,
    pub extra_poll: u8,
}

impl XdnsConfig {
    /// Validate the same surface the reference's `Build` and `NewClient`/`NewServer` do.
    ///
    /// # Errors
    ///
    /// A domain, type or resolver the reference refuses.
    pub fn validate(&self) -> Result<(), String> {
        if self.domains.is_empty() {
            return Err("empty domains".to_owned());
        }
        if self.extra_poll > 3 {
            return Err("c.ExtraPoll < 0 || c.ExtraPoll > 3".to_owned());
        }
        for domain in &self.domains {
            Domain::new(
                &domain.name,
                domain.len_limit,
                domain.label_limit,
                &[1, 5, 16, 28],
                domain.edns0,
            )?;
        }
        Ok(())
    }

    /// The client's domains; an empty type list means `TXT`, as the reference's client fills.
    ///
    /// # Errors
    ///
    /// A domain the reference's `NewClient` refuses.
    pub fn client_domains(&self) -> Result<Vec<Arc<Domain>>, String> {
        self.build_domains(&[16])
    }

    /// The server's domains; an empty type list means all four record kinds.
    ///
    /// # Errors
    ///
    /// A domain the reference's `NewServer` refuses.
    pub fn server_domains(&self) -> Result<Vec<Arc<Domain>>, String> {
        self.build_domains(&[1, 5, 16, 28])
    }

    fn build_domains(&self, default_types: &[u16]) -> Result<Vec<Arc<Domain>>, String> {
        let mut domains = Vec::with_capacity(self.domains.len());
        for domain in &self.domains {
            let types = if domain.types.is_empty() {
                default_types
            } else {
                &domain.types
            };
            domains.push(Arc::new(Domain::new(
                &domain.name,
                domain.len_limit,
                domain.label_limit,
                types,
                domain.edns0,
            )?));
        }
        Ok(domains)
    }
}

/// One resolver's transport, implemented by the app over its DNS stacks.
pub trait Resolver: Send + Sync {
    /// Queue one DNS query.
    fn send(&self, query: &[u8]);
    /// Block for one DNS answer, copied into `buf`.
    fn recv(&self, buf: &mut [u8]) -> io::Result<usize>;
    /// The resolver's remote address, used only for the read half's bookkeeping.
    fn addr(&self) -> SocketAddr;
    /// Release the worker threads and unblock [`Resolver::recv`].
    fn close(&self);
}

#[cfg(test)]
mod tests {
    use super::dns::{TYPE_A, TYPE_AAAA, TYPE_CNAME, TYPE_TXT};
    use super::*;
    use std::net::UdpSocket;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    struct LoopResolver {
        sock: UdpSocket,
        server: SocketAddr,
        closed: AtomicBool,
    }

    impl Resolver for LoopResolver {
        fn send(&self, query: &[u8]) {
            if !self.closed.load(Ordering::Relaxed) {
                let _ = self.sock.send_to(query, self.server);
            }
        }

        fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
            loop {
                if self.closed.load(Ordering::Relaxed) {
                    return Err(io::Error::from(io::ErrorKind::BrokenPipe));
                }
                match self.sock.recv_from(buf) {
                    Ok((n, _)) => return Ok(n),
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) => {}
                    Err(error) => return Err(error),
                }
            }
        }

        fn addr(&self) -> SocketAddr {
            self.sock
                .local_addr()
                .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)))
        }

        fn close(&self) {
            self.closed.store(true, Ordering::Relaxed);
        }
    }

    fn config() -> XdnsConfig {
        XdnsConfig {
            domains: vec![XdnsDomain {
                name: "example.com".to_owned(),
                len_limit: 255,
                label_limit: 63,
                types: vec![TYPE_TXT],
                edns0: 0,
            }],
            resolvers: Vec::new(),
            extra_poll: 0,
        }
    }

    #[test]
    fn an_empty_domain_list_is_refused_by_both_ends() {
        let config = XdnsConfig {
            domains: Vec::new(),
            resolvers: Vec::new(),
            extra_poll: 0,
        };
        let Err(error) = XdnsClient::new(&config, Vec::new()) else {
            panic!("a client without domains is refused");
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        let sock = UdpSocket::bind("127.0.0.1:0").expect("binds");
        let Err(error) = XdnsServer::open(sock, &config) else {
            panic!("a server without domains is refused");
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn a_datagram_rides_as_a_dns_query_and_answer() {
        let config = config();
        assert_eq!(config.validate(), Ok(()));
        let server_sock = UdpSocket::bind("127.0.0.1:0").expect("binds");
        let server_addr = server_sock.local_addr().expect("addr");
        server_sock
            .set_read_timeout(Some(Duration::from_millis(50)))
            .expect("timeout");
        let server = XdnsServer::open(server_sock, &config).expect("server");
        let echoing = {
            let server = Arc::clone(&server);
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    match server.recv_from(&mut buf) {
                        Ok((n, addr)) => {
                            let _ = server.send_to(&buf[..n], addr);
                        }
                        Err(error)
                            if matches!(
                                error.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                            ) => {}
                        Err(_) => return,
                    }
                }
            })
        };
        let resolver_sock = UdpSocket::bind("127.0.0.1:0").expect("binds");
        resolver_sock
            .set_read_timeout(Some(Duration::from_millis(100)))
            .expect("timeout");
        let resolver = LoopResolver {
            sock: resolver_sock,
            server: server_addr,
            closed: AtomicBool::new(false),
        };
        let client = XdnsClient::new(&config, vec![Box::new(resolver)]).expect("client");
        let client_send = Arc::clone(&client);
        client_send.send(b"hello xdns").expect("send");
        let (tx, rx) = mpsc::channel();
        let receiving = {
            let client = Arc::clone(&client);
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let read = client.recv(&mut buf).map(|n| buf[..n].to_vec());
                let _ = tx.send(read);
            })
        };
        let read = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("an answer reaches the client")
            .expect("the answer is a datagram");
        assert_eq!(read, b"hello xdns");
        client.close();
        let _ = receiving.join();
        server.close();
        let _ = echoing.join();
    }

    fn round_trip(types: &[u16], payload: &[u8]) {
        let config = XdnsConfig {
            domains: vec![XdnsDomain {
                name: "example.com".to_owned(),
                len_limit: 255,
                label_limit: 63,
                types: types.to_owned(),
                edns0: 4096,
            }],
            resolvers: Vec::new(),
            extra_poll: 0,
        };
        let server_sock = UdpSocket::bind("127.0.0.1:0").expect("binds");
        let server_addr = server_sock.local_addr().expect("addr");
        server_sock
            .set_read_timeout(Some(Duration::from_millis(50)))
            .expect("timeout");
        let server = XdnsServer::open(server_sock, &config).expect("server");
        let echoing = {
            let server = Arc::clone(&server);
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    match server.recv_from(&mut buf) {
                        Ok((n, addr)) => {
                            let _ = server.send_to(&buf[..n], addr);
                        }
                        Err(error)
                            if matches!(
                                error.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                            ) => {}
                        Err(_) => return,
                    }
                }
            })
        };
        let resolver_sock = UdpSocket::bind("127.0.0.1:0").expect("binds");
        resolver_sock
            .set_read_timeout(Some(Duration::from_millis(100)))
            .expect("timeout");
        let resolver = LoopResolver {
            sock: resolver_sock,
            server: server_addr,
            closed: AtomicBool::new(false),
        };
        let client = XdnsClient::new(&config, vec![Box::new(resolver)]).expect("client");
        let client_send = Arc::clone(&client);
        client_send.send(payload).expect("send");
        let (tx, rx) = mpsc::channel();
        let receiving = {
            let client = Arc::clone(&client);
            let expected = payload.len();
            std::thread::spawn(move || {
                let mut buf = vec![0u8; expected.max(4096)];
                let read = client.recv(&mut buf).map(|n| buf[..n].to_vec());
                let _ = tx.send(read);
            })
        };
        let read = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("an answer reaches the client")
            .expect("the answer is a datagram");
        assert_eq!(read, payload);
        client.close();
        let _ = receiving.join();
        server.close();
        let _ = echoing.join();
    }

    #[test]
    fn fragmented_datagrams_reassemble_for_every_record_type() {
        let payload = (0..600u32)
            .map(|value| (value.wrapping_mul(37) & 0xFF) as u8)
            .collect::<Vec<_>>();
        for types in [[TYPE_A], [TYPE_CNAME], [TYPE_AAAA], [TYPE_TXT]] {
            round_trip(&types, &payload);
        }
    }

    #[test]
    fn an_empty_type_list_defaults_to_txt_for_the_client_and_all_four_for_the_server() {
        let config = XdnsConfig {
            domains: vec![XdnsDomain {
                name: "example.com".to_owned(),
                len_limit: 255,
                label_limit: 63,
                types: Vec::new(),
                edns0: 0,
            }],
            resolvers: Vec::new(),
            extra_poll: 0,
        };
        let client = config.client_domains().expect("client domains");
        assert!(client[0].has_type(TYPE_TXT));
        assert!(!client[0].has_type(TYPE_A));
        let server = config.server_domains().expect("server domains");
        assert!(server[0].has_type(TYPE_A));
        assert!(server[0].has_type(TYPE_TXT));
    }
}
