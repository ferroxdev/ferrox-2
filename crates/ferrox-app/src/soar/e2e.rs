//! A loopback: both roles, the DNS carrier, and a stream end to end.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use ring::signature::KeyPair as _;

use super::SoarDial;
use super::SoarLink;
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
        let n = client
            .read(0, &mut got[filled..])
            .unwrap_or_else(|error| panic!("read after {filled}: {error}"));
        assert!(n > 0, "the tunnel closed before the greeting arrived");
        filled += n;
    }
    assert_eq!(got, payload);
    assert_eq!(client.read(0, &mut got).expect("eof"), 0);
    client.close();
}

#[test]
fn two_streams_share_one_session() {
    let first_echo = TcpListener::bind("127.0.0.1:0").expect("first echo");
    let first_addr = first_echo.local_addr().expect("first addr");
    let second_echo = TcpListener::bind("127.0.0.1:0").expect("second echo");
    let second_addr = second_echo.local_addr().expect("second addr");
    for listener in [first_echo, second_echo] {
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                thread::spawn(move || echo_one(stream));
            }
        });
    }

    let seed = [5u8; 32];
    let pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(&seed).expect("seed");
    let mut server_key = [0u8; 32];
    server_key.copy_from_slice(pair.public_key().as_ref());
    let zone = "m.example.com";
    let dial: SoarDial = Arc::new(|dest: &str| TcpStream::connect(dest).ok().map(Connection::from));
    let mut server = SoarServer::bind(zone, seed, "127.0.0.1:0", dial).expect("server");
    let resolver = server.local_addr().expect("resolver");
    thread::spawn(move || {
        let _ = server.run();
    });

    let mut client =
        SoarClient::connect(zone, server_key, resolver, &first_addr.to_string()).expect("connect");
    let second = client.open(&second_addr.to_string()).expect("open");
    assert_eq!(second, 1, "the second stream takes the session's next id");
    client.flush(0, b"first stream").expect("first write");
    client
        .flush(second, b"second stream")
        .expect("second write");
    let mut first = vec![0u8; 12];
    let mut other = vec![0u8; 13];
    let mut filled = 0;
    while filled < first.len() {
        let n = client.read(0, &mut first[filled..]).expect("first read");
        assert!(n > 0, "the first echo closed before its reply");
        filled += n;
    }
    filled = 0;
    while filled < other.len() {
        let n = client
            .read(second, &mut other[filled..])
            .expect("second read");
        assert!(n > 0, "the second echo closed before its reply");
        filled += n;
    }
    assert_eq!(first, b"first stream".to_vec());
    assert_eq!(other, b"second stream".to_vec());
    client.close();
}

#[test]
fn one_handshake_carries_two_flows_and_skips_a_silent_resolver() {
    let first_echo = TcpListener::bind("127.0.0.1:0").expect("first echo");
    let first_addr = first_echo.local_addr().expect("first addr");
    let second_echo = TcpListener::bind("127.0.0.1:0").expect("second echo");
    let second_addr = second_echo.local_addr().expect("second addr");
    for listener in [first_echo, second_echo] {
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                thread::spawn(move || echo_one(stream));
            }
        });
    }

    let seed = [12u8; 32];
    let pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(&seed).expect("seed");
    let mut server_key = [0u8; 32];
    server_key.copy_from_slice(pair.public_key().as_ref());
    let zone = "k.example.com";
    let dial: SoarDial = Arc::new(|dest: &str| TcpStream::connect(dest).ok().map(Connection::from));
    let mut server = SoarServer::bind(zone, seed, "127.0.0.1:0", dial).expect("server");
    let resolver = server.local_addr().expect("resolver");
    thread::spawn(move || {
        let _ = server.run();
    });

    let silent = UdpSocket::bind("127.0.0.1:0").expect("silent resolver");
    let silent_addr = silent.local_addr().expect("silent addr");
    let link = SoarLink::new(
        zone,
        server_key,
        vec![silent_addr.to_string(), resolver.to_string()],
    );

    let (tunnel, first) = link.open(&first_addr.to_string()).expect("first stream");
    assert_eq!(first, 0, "the first stream takes the first id");
    let mut guard = tunnel.lock().expect("lock");
    guard.flush(first, b"first").expect("first write");
    let mut got = vec![0u8; 5];
    let n = guard.read(first, &mut got).expect("first read");
    assert_eq!(&got[..n], b"first");
    drop(guard);

    let (same, second) = link.open(&second_addr.to_string()).expect("second stream");
    assert!(
        Arc::ptr_eq(&tunnel, &same),
        "the second flow rides the session"
    );
    assert_eq!(second, first + 1, "the second stream takes the next id");
    let mut guard = same.lock().expect("lock");
    guard.flush(second, b"second!").expect("second write");
    let mut other = vec![0u8; 7];
    let n = guard.read(second, &mut other).expect("second read");
    assert_eq!(&other[..n], b"second!");
    drop(guard);

    let gone = TcpListener::bind("127.0.0.1:0").expect("closed port");
    let closed = gone.local_addr().expect("closed addr");
    drop(gone);
    let error = match link.open(&closed.to_string()) {
        Ok(_) => panic!("a destination the server cannot reach is reported"),
        Err(error) => error,
    };
    assert!(
        error.starts_with("soar: destination dial failed"),
        "{error}"
    );

    let mut guard = tunnel.lock().expect("lock");
    guard
        .flush(first, b"again")
        .expect("first write after refusal");
    let mut more = vec![0u8; 5];
    let n = guard
        .read(first, &mut more)
        .expect("first read after refusal");
    assert_eq!(&more[..n], b"again");
    guard.close_write(first).expect("close first");
    drop(guard);
    same.lock()
        .expect("lock")
        .close_write(second)
        .expect("close second");

    assert_eq!(
        link.connects(),
        1,
        "one authenticated handshake carried both flows and outlived a refusal"
    );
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
    client.flush(0, payload).expect("write");
    let mut got = vec![0u8; payload.len()];
    let mut filled = 0;
    while filled < payload.len() {
        let n = client
            .read(0, &mut got[filled..])
            .unwrap_or_else(|error| panic!("read after {filled}: {error}"));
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
    client.flush(0, payload).expect("write");
    let mut got = vec![0u8; payload.len()];
    let mut filled = 0;
    while filled < payload.len() {
        let n = client.read(0, &mut got[filled..]).expect("read");
        assert!(n > 0, "the echo closed before the reply");
        filled += n;
    }
    assert_eq!(got, payload);
    client.close();
    assert!(refused.load(Ordering::Relaxed) >= 1);
    assert!(forwarded.load(Ordering::Relaxed) >= 1);
}

fn dual_port() -> (UdpSocket, TcpListener) {
    // The second bind races every other parallel test's ephemeral binds (and any TIME_WAIT the previous test left on this port): redraw fresh pairs until one lands, and name the last error if the range is truly exhausted instead of panicking bare.
    let mut last = None;
    for _ in 0..512 {
        let udp = UdpSocket::bind("127.0.0.1:0").expect("udp");
        let addr = udp.local_addr().expect("udp addr");
        match TcpListener::bind(addr) {
            Ok(tcp) => return (udp, tcp),
            Err(error) => last = Some(error),
        }
    }
    panic!("a port for both UDP and TCP: {last:?}")
}

fn next_frame(raw: &mut Vec<u8>) -> Option<Vec<u8>> {
    if raw.len() < 2 {
        return None;
    }
    let len = usize::from(u16::from_be_bytes([raw[0], raw[1]]));
    if raw.len() < 2 + len {
        return None;
    }
    let message = raw[2..2 + len].to_vec();
    raw.drain(..2 + len);
    Some(message)
}

fn relay_tcp_queries(
    mut reader: TcpStream,
    back: &UdpSocket,
    server: SocketAddr,
    tunnelled: &AtomicUsize,
    most: &AtomicUsize,
) {
    let _ = reader.set_read_timeout(Some(Duration::from_millis(20)));
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut pending = Vec::new();
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => return,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                while let Some(message) = next_frame(&mut raw) {
                    pending.push(message);
                    tunnelled.fetch_add(1, Ordering::Relaxed);
                }
            }
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::TimedOut =>
            {
                if pending.is_empty() {
                    continue;
                }
                most.fetch_max(pending.len(), Ordering::Relaxed);
                for message in pending.drain(..) {
                    let _ = back.send_to(&message, server);
                }
            }
            Err(_) => return,
        }
    }
}

struct Truncating {
    resolver: SocketAddr,
    tunnelled: Arc<AtomicUsize>,
    most: Arc<AtomicUsize>,
}

fn truncating_resolver(zone: &'static str, server: SocketAddr) -> Truncating {
    let (front, tcp_front) = dual_port();
    let (front, back_hello, back_tcp) = (
        Arc::new(front),
        Arc::new(UdpSocket::bind("127.0.0.1:0").expect("back hello")),
        Arc::new(UdpSocket::bind("127.0.0.1:0").expect("back tcp")),
    );
    let resolver = front.local_addr().expect("resolver");
    let client_addr: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
    let tcp_writer: Arc<Mutex<Option<TcpStream>>> = Arc::new(Mutex::new(None));
    let tunnelled = Arc::new(AtomicUsize::new(0));
    let most = Arc::new(AtomicUsize::new(0));

    {
        let front = Arc::clone(&front);
        let back_hello = Arc::clone(&back_hello);
        let client_addr = Arc::clone(&client_addr);
        let zone = Zone::parse(zone).expect("zone");
        thread::spawn(move || {
            let mut buf = [0u8; 4096];
            let mut first = true;
            loop {
                let Ok((n, from)) = front.recv_from(&mut buf) else {
                    return;
                };
                let Ok(query) = dns::parse_query(&buf[..n], &zone) else {
                    continue;
                };
                if first {
                    first = false;
                    *client_addr.lock().expect("client addr") = Some(from);
                    let _ = back_hello.send_to(&buf[..n], server);
                } else {
                    let mut out = Vec::new();
                    dns::append_answer(&mut out, &query, 0, None);
                    out[2] |= 0x02;
                    let _ = front.send_to(&out, from);
                }
            }
        });
    }
    {
        let front = Arc::clone(&front);
        let back_hello = Arc::clone(&back_hello);
        let client_addr = Arc::clone(&client_addr);
        thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                let Ok((n, _)) = back_hello.recv_from(&mut buf) else {
                    return;
                };
                if let Some(to) = *client_addr.lock().expect("client addr") {
                    let _ = front.send_to(&buf[..n], to);
                }
            }
        });
    }
    {
        let back_tcp = Arc::clone(&back_tcp);
        let tcp_writer = Arc::clone(&tcp_writer);
        let tunnelled = Arc::clone(&tunnelled);
        let most = Arc::clone(&most);
        thread::spawn(move || {
            for stream in tcp_front.incoming().flatten() {
                *tcp_writer.lock().expect("writer") = stream.try_clone().ok();
                let back_tcp = Arc::clone(&back_tcp);
                let tunnelled = Arc::clone(&tunnelled);
                let most = Arc::clone(&most);
                thread::spawn(move || {
                    relay_tcp_queries(stream, &back_tcp, server, &tunnelled, &most);
                });
            }
        });
    }
    {
        let back_tcp = Arc::clone(&back_tcp);
        let tcp_writer = Arc::clone(&tcp_writer);
        thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                let Ok((n, _)) = back_tcp.recv_from(&mut buf) else {
                    return;
                };
                let mut out = Vec::with_capacity(2 + n);
                out.extend_from_slice(&(n as u16).to_be_bytes());
                out.extend_from_slice(&buf[..n]);
                let mut writer = tcp_writer.lock().expect("writer");
                if let Some(writer) = writer.as_mut() {
                    let _ = writer.write_all(&out);
                }
            }
        });
    }

    Truncating {
        resolver,
        tunnelled,
        most,
    }
}

struct Pair {
    server: SoarServer,
    resolver: Truncating,
    key: [u8; 32],
    echo: SocketAddr,
}

fn truncation_pair(zone: &'static str, seed: [u8; 32]) -> Pair {
    let echo = TcpListener::bind("127.0.0.1:0").expect("echo");
    let echo_addr = echo.local_addr().expect("echo addr");
    thread::spawn(move || {
        for stream in echo.incoming().flatten() {
            thread::spawn(move || echo_one(stream));
        }
    });

    let signer = ring::signature::Ed25519KeyPair::from_seed_unchecked(&seed).expect("seed");
    let mut key = [0u8; 32];
    key.copy_from_slice(signer.public_key().as_ref());
    let dial: SoarDial = Arc::new(|dest: &str| TcpStream::connect(dest).ok().map(Connection::from));
    let server = SoarServer::bind(zone, seed, "127.0.0.1:0", dial).expect("server");
    let server_addr = server.local_addr().expect("server addr");
    let resolver = truncating_resolver(zone, server_addr);
    Pair {
        server,
        resolver,
        key,
        echo: echo_addr,
    }
}

#[test]
fn a_truncated_udp_answer_resumes_over_tcp() {
    let zone = "c.example.com";
    let Pair {
        mut server,
        resolver,
        key,
        echo,
    } = truncation_pair(zone, [9u8; 32]);
    let tunnelled = Arc::clone(&resolver.tunnelled);
    thread::spawn(move || {
        let _ = server.run();
    });

    let mut client =
        SoarClient::connect(zone, key, resolver.resolver, &echo.to_string()).expect("connect");
    let payload: &[u8] = b"truncated answers ride tcp";
    client.flush(0, payload).expect("write");
    let mut got = vec![0u8; payload.len()];
    let mut filled = 0;
    while filled < payload.len() {
        let n = client.read(0, &mut got[filled..]).expect("read");
        assert!(n > 0, "the echo closed before the reply");
        filled += n;
    }
    assert_eq!(got, payload);
    client.close();
    assert!(tunnelled.load(Ordering::Relaxed) >= 1);
}

#[test]
fn queries_pipeline_over_the_tcp_leg() {
    let zone = "i.example.com";
    let Pair {
        mut server,
        resolver,
        key,
        echo,
    } = truncation_pair(zone, [7u8; 32]);
    let most = Arc::clone(&resolver.most);
    thread::spawn(move || {
        let _ = server.run();
    });

    let mut client =
        SoarClient::connect(zone, key, resolver.resolver, &echo.to_string()).expect("connect");
    let payload: Vec<u8> = (0..1500u32).map(|i| (i % 251) as u8).collect();
    client.flush(0, &payload).expect("write");
    let mut got = vec![0u8; payload.len()];
    let mut filled = 0;
    while filled < payload.len() {
        let n = client.read(0, &mut got[filled..]).expect("read");
        assert!(n > 0, "the echo closed before the reply");
        filled += n;
    }
    assert_eq!(got, payload);
    client.close();
    assert!(
        most.load(Ordering::Relaxed) >= 2,
        "the client should keep more than one query outstanding over the tcp leg"
    );
}

fn tls_record(body: usize) -> Vec<u8> {
    let mut record = vec![0x16, 0x03, 0x01, 0, 0];
    record.resize(5 + body, 0x42);
    let len = u16::try_from(body).expect("body");
    record[3..5].copy_from_slice(&len.to_be_bytes());
    record
}

fn tls_server(
    zone: &str,
    seed: [u8; 32],
    tls_port: u16,
    record_wait: Duration,
) -> (SoarServer, SocketAddr, [u8; 32]) {
    let signer = ring::signature::Ed25519KeyPair::from_seed_unchecked(&seed).expect("seed");
    let mut server_key = [0u8; 32];
    server_key.copy_from_slice(signer.public_key().as_ref());
    let dial: SoarDial = Arc::new(|dest: &str| TcpStream::connect(dest).ok().map(Connection::from));
    let mut server = SoarServer::bind(zone, seed, "127.0.0.1:0", dial).expect("server");
    server.tls_port = tls_port;
    server.record_wait = record_wait;
    let resolver = server.local_addr().expect("resolver");
    (server, resolver, server_key)
}

#[allow(clippy::type_complexity)]
fn recording_destination(
    listener: TcpListener,
    greeting: Option<&'static [u8]>,
) -> Arc<Mutex<Vec<(usize, Vec<u8>)>>> {
    let firsts: Arc<Mutex<Vec<(usize, Vec<u8>)>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&firsts);
    thread::spawn(move || {
        for (index, stream) in listener.incoming().flatten().enumerate() {
            let recorded = Arc::clone(&recorded);
            let mut stream = stream;
            thread::spawn(move || {
                if let Some(greeting) = greeting
                    && stream.write_all(greeting).is_err()
                {
                    return;
                }
                let mut buf = [0u8; 2048];
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => {}
                    Ok(n) => {
                        recorded
                            .lock()
                            .expect("firsts")
                            .push((index, buf[..n].to_vec()));
                        if stream.write_all(&buf[..n]).is_err() {
                            return;
                        }
                    }
                }
                echo_one(stream);
            });
        }
    });
    firsts
}

#[test]
fn a_prompt_hello_keeps_the_dialed_connection() {
    let destination = TcpListener::bind("127.0.0.1:0").expect("destination");
    let destination_addr = destination.local_addr().expect("destination addr");
    let firsts = recording_destination(destination, None);
    let (mut server, resolver, server_key) = tls_server(
        "p.example.com",
        [9u8; 32],
        destination_addr.port(),
        Duration::from_secs(1),
    );
    thread::spawn(move || {
        let _ = server.run();
    });

    let mut client = SoarClient::connect(
        "p.example.com",
        server_key,
        resolver,
        &destination_addr.to_string(),
    )
    .expect("connect");
    let record = tls_record(64);
    client.flush(0, &record).expect("write");
    let mut got = vec![0u8; record.len()];
    let mut filled = 0;
    while filled < record.len() {
        let n = client.read(0, &mut got[filled..]).expect("read");
        assert!(n > 0, "the destination closed before the echo");
        filled += n;
    }
    assert_eq!(got, record);
    client.close();
    let firsts = firsts.lock().expect("firsts");
    assert_eq!(
        firsts.len(),
        1,
        "the record should ride the first connection"
    );
    assert_eq!(firsts[0].0, 0);
    assert_eq!(firsts[0].1, record);
}

#[test]
fn a_late_hello_gets_a_fresh_connection() {
    let destination = TcpListener::bind("127.0.0.1:0").expect("destination");
    let destination_addr = destination.local_addr().expect("destination addr");
    let firsts = recording_destination(destination, None);
    let (mut server, resolver, server_key) = tls_server(
        "q.example.com",
        [7u8; 32],
        destination_addr.port(),
        Duration::from_secs(5),
    );
    thread::spawn(move || {
        let _ = server.run();
    });

    let mut client = SoarClient::connect(
        "q.example.com",
        server_key,
        resolver,
        &destination_addr.to_string(),
    )
    .expect("connect");
    thread::sleep(Duration::from_millis(1200));
    let record = tls_record(64);
    client.flush(0, &record).expect("write");
    let mut got = vec![0u8; record.len()];
    let mut filled = 0;
    while filled < record.len() {
        let n = client.read(0, &mut got[filled..]).expect("read");
        assert!(n > 0, "the fresh connection closed before the echo");
        filled += n;
    }
    assert_eq!(got, record);
    client.close();
    let firsts = firsts.lock().expect("firsts");
    assert_eq!(firsts.len(), 1, "the first connection carried nothing");
    assert_eq!(firsts[0].0, 1, "the record should ride a fresh connection");
    assert_eq!(firsts[0].1, record);
}

#[test]
fn a_hello_that_never_comes_closes_the_stream() {
    let destination = TcpListener::bind("127.0.0.1:0").expect("destination");
    let destination_addr = destination.local_addr().expect("destination addr");
    let firsts = recording_destination(destination, Some(b"speaking first"));
    let (mut server, resolver, server_key) = tls_server(
        "s.example.com",
        [5u8; 32],
        destination_addr.port(),
        Duration::from_millis(400),
    );
    thread::spawn(move || {
        let _ = server.run();
    });

    let mut client = SoarClient::connect(
        "s.example.com",
        server_key,
        resolver,
        &destination_addr.to_string(),
    )
    .expect("connect");
    let mut buf = [0u8; 64];
    assert_eq!(
        client
            .read_timeout(0, &mut buf, Duration::from_millis(150))
            .expect("held"),
        0,
        "the greeting should be held for the first record"
    );
    assert!(!client.eof(0));
    assert_eq!(
        client
            .read_timeout(0, &mut buf, Duration::from_millis(1500))
            .expect("closed"),
        0,
        "the stream should close without a first record"
    );
    assert!(client.eof(0));
    assert!(firsts.lock().expect("firsts").is_empty());
}
