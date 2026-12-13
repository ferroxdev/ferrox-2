//! A loopback: both roles, the DNS carrier, and a stream end to end.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use ring::signature::KeyPair as _;

use super::SoarDial;
use super::client::SoarClient;
use super::dns::{self, Zone};
use super::server::SoarServer;
use crate::conn::Connection;

#[test]
fn a_stream_crosses_the_tunnel() {
    round_trip(b"hello through the zone");
}

#[test]
fn a_stream_crosses_the_tunnel_past_the_window() {
    let payload: Vec<u8> = (0..1_200_000u32).map(|i| (i % 251) as u8).collect();
    round_trip(&payload);
}

#[test]
fn a_held_poll_carries_spontaneous_downstream_data() {
    let sender = TcpListener::bind("127.0.0.1:0").expect("sender");
    let sender_addr = sender.local_addr().expect("sender addr");
    let payload: Vec<u8> = (0..3000u32).map(|i| (i % 253) as u8).collect();
    let greeting = payload.clone();
    thread::spawn(move || {
        for mut stream in sender.incoming().flatten() {
            let _ = stream.write_all(&greeting);
            let _ = stream.shutdown(std::net::Shutdown::Write);
            let mut sink = [0u8; 256];
            while matches!(stream.read(&mut sink), Ok(n) if n > 0) {}
        }
    });

    let seed = [9u8; 32];
    let pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(&seed).expect("seed");
    let mut server_key = [0u8; 32];
    server_key.copy_from_slice(pair.public_key().as_ref());
    let zone = "h.example.com";
    let dial: SoarDial = Arc::new(|dest: &str| TcpStream::connect(dest).ok().map(Connection::from));
    let mut server = SoarServer::bind(zone, seed, "127.0.0.1:0", dial).expect("server");
    let resolver = server.local_addr().expect("resolver");
    thread::spawn(move || {
        let _ = server.run();
    });

    let mut client =
        SoarClient::connect(zone, server_key, resolver, &sender_addr.to_string()).expect("connect");
    let mut got = vec![0u8; payload.len()];
    let mut filled = 0;
    while filled < payload.len() {
        let n = client.read(&mut got[filled..]).expect("read");
        assert!(n > 0, "the tunnel closed before the greeting arrived");
        filled += n;
    }
    assert_eq!(got, payload);
    assert_eq!(client.read(&mut got).expect("eof"), 0);
    client.close();
}

fn round_trip(payload: &[u8]) {
    let echo = TcpListener::bind("127.0.0.1:0").expect("echo");
    let echo_addr = echo.local_addr().expect("echo addr");
    thread::spawn(move || {
        for stream in echo.incoming().flatten() {
            thread::spawn(move || echo_one(stream));
        }
    });

    let seed = [7u8; 32];
    let pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(&seed).expect("seed");
    let mut server_key = [0u8; 32];
    server_key.copy_from_slice(pair.public_key().as_ref());
    let zone = "t.example.com";

    let dial: SoarDial = Arc::new(|dest: &str| TcpStream::connect(dest).ok().map(Connection::from));
    let mut server = SoarServer::bind(zone, seed, "127.0.0.1:0", dial).expect("server");
    let resolver = server.local_addr().expect("resolver");
    thread::spawn(move || {
        let _ = server.run();
    });

    let mut client =
        SoarClient::connect(zone, server_key, resolver, &echo_addr.to_string()).expect("connect");
    client.flush(payload).expect("write");
    let mut got = vec![0u8; payload.len()];
    let mut filled = 0;
    while filled < payload.len() {
        let n = client.read(&mut got[filled..]).expect("read");
        assert!(n > 0, "the echo closed before the reply");
        filled += n;
    }
    assert_eq!(got, payload);
    client.close();
}

fn echo_one(mut stream: TcpStream) {
    let mut buf = [0u8; 1024];
    loop {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                if stream.write_all(&buf[..n]).is_err() {
                    return;
                }
            }
        }
    }
}

#[test]
fn a_resolver_that_refuses_txt_falls_back_to_aaaa() {
    let echo = TcpListener::bind("127.0.0.1:0").expect("echo");
    let echo_addr = echo.local_addr().expect("echo addr");
    thread::spawn(move || {
        for stream in echo.incoming().flatten() {
            thread::spawn(move || echo_one(stream));
        }
    });

    let seed = [9u8; 32];
    let signer = ring::signature::Ed25519KeyPair::from_seed_unchecked(&seed).expect("seed");
    let mut server_key = [0u8; 32];
    server_key.copy_from_slice(signer.public_key().as_ref());
    let zone = "r.example.com";
    let dial: SoarDial = Arc::new(|dest: &str| TcpStream::connect(dest).ok().map(Connection::from));
    let mut server = SoarServer::bind(zone, seed, "127.0.0.1:0", dial).expect("server");
    let server_addr = server.local_addr().expect("server addr");
    thread::spawn(move || {
        let _ = server.run();
    });

    let front = Arc::new(UdpSocket::bind("127.0.0.1:0").expect("front"));
    let back = Arc::new(UdpSocket::bind("127.0.0.1:0").expect("back"));
    let resolver = front.local_addr().expect("resolver addr");
    let client_addr: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
    let refused = Arc::new(AtomicUsize::new(0));
    let forwarded = Arc::new(AtomicUsize::new(0));
    {
        let front = Arc::clone(&front);
        let back = Arc::clone(&back);
        let client_addr = Arc::clone(&client_addr);
        let refused = Arc::clone(&refused);
        let forwarded = Arc::clone(&forwarded);
        let zone = Zone::parse(zone).expect("zone");
        thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                let Ok((n, from)) = front.recv_from(&mut buf) else {
                    return;
                };
                let Ok(query) = dns::parse_query(&buf[..n], &zone) else {
                    continue;
                };
                if query.qtype == dns::TYPE_TXT {
                    let mut out = Vec::new();
                    dns::append_answer(&mut out, &query, 5, None);
                    let _ = front.send_to(&out, from);
                    refused.fetch_add(1, Ordering::Relaxed);
                } else {
                    *client_addr.lock().expect("client addr") = Some(from);
                    let _ = back.send_to(&buf[..n], server_addr);
                    forwarded.fetch_add(1, Ordering::Relaxed);
                }
            }
        });
    }
    {
        let front = Arc::clone(&front);
        let back = Arc::clone(&back);
        let client_addr = Arc::clone(&client_addr);
        thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                let Ok((n, _)) = back.recv_from(&mut buf) else {
                    return;
                };
                if let Some(to) = *client_addr.lock().expect("client addr") {
                    let _ = front.send_to(&buf[..n], to);
                }
            }
        });
    }

    let mut client =
        SoarClient::connect(zone, server_key, resolver, &echo_addr.to_string()).expect("connect");
    let payload: &[u8] = b"aaaa fallback";
    client.flush(payload).expect("write");
    let mut got = vec![0u8; payload.len()];
    let mut filled = 0;
    while filled < payload.len() {
        let n = client.read(&mut got[filled..]).expect("read");
        assert!(n > 0, "the echo closed before the reply");
        filled += n;
    }
    assert_eq!(got, payload);
    client.close();
    assert!(refused.load(Ordering::Relaxed) >= 1);
    assert!(forwarded.load(Ordering::Relaxed) >= 1);
}
