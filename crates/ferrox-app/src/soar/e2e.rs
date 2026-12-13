//! A loopback: both roles, the DNS carrier, and a stream end to end.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;

use ring::signature::KeyPair as _;

use super::client::SoarClient;
use super::server::SoarServer;

#[test]
fn a_stream_crosses_the_tunnel() {
    let echo = TcpListener::bind("127.0.0.1:0").expect("echo");
    let echo_addr = echo.local_addr().expect("echo addr");
    thread::spawn(move || {
        for stream in echo.incoming() {
            if let Ok(stream) = stream {
                thread::spawn(move || echo_one(stream));
            }
        }
    });

    let seed = [7u8; 32];
    let pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(&seed).expect("seed");
    let mut server_key = [0u8; 32];
    server_key.copy_from_slice(pair.public_key().as_ref());
    let zone = "t.example.com";

    let mut server = SoarServer::bind(zone, seed, "127.0.0.1:0").expect("server");
    let resolver = server.local_addr().expect("resolver");
    thread::spawn(move || {
        let _ = server.run();
    });

    let mut client =
        SoarClient::connect(zone, server_key, resolver, &echo_addr.to_string()).expect("connect");
    client.flush(b"hello through the zone").expect("write");
    let mut reply = [0u8; 64];
    let mut got = 0;
    while got < b"hello through the zone".len() {
        let n = client.read(&mut reply[got..]).expect("read");
        assert!(n > 0, "the echo closed before the reply");
        got += n;
    }
    assert_eq!(&reply[..got], b"hello through the zone");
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
