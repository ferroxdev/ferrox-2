//! A loopback: both roles, the DNS carrier, and a stream end to end.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

use ring::signature::KeyPair as _;

use super::SoarDial;
use super::client::SoarClient;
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
