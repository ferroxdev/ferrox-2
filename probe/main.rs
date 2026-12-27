use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::windows::io::AsRawSocket;
use std::thread;
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(2);

#[repr(C)]
struct Wsapollfd {
    fd: usize,
    events: i16,
    revents: i16,
}

#[link(name = "ws2_32")]
unsafe extern "system" {
    fn WSAPoll(fds: *mut Wsapollfd, nfds: u32, timeout: i32) -> i32;
    fn WSAGetLastError() -> i32;
}

const POLLERR: i16 = 0x0001;
const POLLHUP: i16 = 0x0002;
const POLLNVAL: i16 = 0x0004;
const POLLWRNORM: i16 = 0x0100;

#[derive(Clone, Copy)]
enum Settle {
    None,
    Err,
    Peer,
}

fn code(result: io::Result<()>) -> i32 {
    result.map_or_else(|e| e.raw_os_error().unwrap_or(-1), |()| 0)
}

fn settle_socket(socket: &Socket, kind: Settle) {
    match kind {
        Settle::Err => {
            let _ = socket.take_error();
        }
        Settle::Peer => {
            let _ = socket.peer_addr();
        }
        Settle::None => {}
    }
}

fn settle_stream(stream: &TcpStream, kind: Settle) {
    match kind {
        Settle::Err => {
            let _ = stream.take_error();
        }
        Settle::Peer => {
            let _ = stream.peer_addr();
        }
        Settle::None => {}
    }
}

fn new_socket() -> Socket {
    Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap()
}

fn connect_std(addr: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect_timeout(&addr, TIMEOUT).unwrap();
    let _ = stream.set_nodelay(true);
    stream
}

fn connect_blocking(addr: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect(addr).unwrap();
    let _ = stream.set_nodelay(true);
    stream
}

fn connect_sock(addr: SocketAddr, settle: Settle) -> TcpStream {
    let socket = new_socket();
    socket
        .connect_timeout(&SockAddr::from(addr), TIMEOUT)
        .unwrap();
    settle_socket(&socket, settle);
    let stream: TcpStream = socket.into();
    let _ = stream.set_nodelay(true);
    stream
}

fn connect_cancellable(addr: SocketAddr, take_while_nonblocking: bool) -> TcpStream {
    let socket = new_socket();
    socket.set_nonblocking(true).unwrap();
    let connected = match socket.connect(&SockAddr::from(addr)) {
        Ok(()) => true,
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => false,
        Err(error) => panic!("connect: {error}"),
    };
    if !connected {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                panic!("connect timed out");
            }
            let mut row = Wsapollfd {
                fd: socket.as_raw_socket() as usize,
                events: POLLWRNORM,
                revents: 0,
            };
            let millis = left.min(Duration::from_millis(50)).as_millis();
            let ready = unsafe { WSAPoll(&mut row, 1, i32::try_from(millis).unwrap_or(50)) };
            if ready < 0 {
                let raw = unsafe { WSAGetLastError() };
                if io::Error::from_raw_os_error(raw).kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                panic!("poll: {raw}");
            }
            if ready > 0 {
                if row.revents & (POLLHUP | POLLERR | POLLNVAL) != 0 {
                    let error = socket
                        .take_error()
                        .unwrap()
                        .unwrap_or_else(|| io::Error::other("the connect poll reported a hangup"));
                    panic!("connect poll error: {error}");
                }
                break;
            }
        }
    }
    if take_while_nonblocking {
        if let Some(error) = socket.take_error().unwrap() {
            panic!("connect error: {error}");
        }
        socket.set_nonblocking(false).unwrap();
    } else {
        socket.set_nonblocking(false).unwrap();
        if let Some(error) = socket.take_error().unwrap() {
            panic!("connect error: {error}");
        }
    }
    let stream: TcpStream = socket.into();
    let _ = stream.set_nodelay(true);
    stream
}

fn finish(
    client: TcpStream,
    clone: TcpStream,
    mut peer: TcpStream,
    how: Shutdown,
    counts: &mut BTreeMap<(i32, i32), usize>,
) {
    let first = code(clone.shutdown(how));
    let peer_code = if first == 0 {
        let mut one = [0u8; 1];
        match peer.read(&mut one) {
            Ok(0) => 0,
            Ok(_) => 1,
            Err(error) => error.raw_os_error().unwrap_or(-1),
        }
    } else {
        let _ = client.shutdown(Shutdown::Both);
        let mut one = [0u8; 1];
        let _ = peer.read(&mut one);
        999
    };
    let _ = client.shutdown(Shutdown::Both);
    let _ = clone.shutdown(Shutdown::Both);
    drop((client, clone, peer));
    *counts.entry((first, peer_code)).or_insert(0) += 1;
}

fn round(listener: &TcpListener, mode: &str, counts: &mut BTreeMap<(i32, i32), usize>) {
    let addr = listener.local_addr().unwrap();
    let (mut client, mut peer) = if matches!(mode, "accept" | "multi_accept") {
        let peer = connect_blocking(addr);
        let (client, _) = listener.accept().unwrap();
        let _ = client.set_nodelay(true);
        (client, peer)
    } else {
        let client = match mode {
            "std" | "std_both" | "std_late_err" | "std_late_peer" | "std_clone_err"
            | "std_clone_peer" | "std_err" | "std_peer" | "multi_std" | "multi_std_err"
            | "multi_std_late_err" | "multi_std_peer" | "multi_std_late_peer" => {
                let client = connect_std(addr);
                match mode {
                    "std_err" | "multi_std_err" => settle_stream(&client, Settle::Err),
                    "std_peer" | "multi_std_peer" => settle_stream(&client, Settle::Peer),
                    _ => {}
                }
                client
            }
            "sock_timeout" | "multi_sock_timeout" => connect_sock(addr, Settle::None),
            "sock_timeout_err" | "multi_sock_timeout_err" => connect_sock(addr, Settle::Err),
            "sock_timeout_peer" | "multi_sock_timeout_peer" => connect_sock(addr, Settle::Peer),
            "cancel_while_nb" | "multi_cancel" => connect_cancellable(addr, true),
            "cancel_after_block" => connect_cancellable(addr, false),
            "blocking" => connect_blocking(addr),
            other => panic!("unknown mode {other}"),
        };
        let (peer, _) = listener.accept().unwrap();
        (client, peer)
    };
    peer.set_read_timeout(Some(TIMEOUT)).unwrap();
    peer.set_write_timeout(Some(TIMEOUT)).unwrap();
    let payload = [0x5au8; 200];
    let mut got = [0u8; 200];
    let mut back = [0u8; 8];
    let how = if mode.ends_with("_both") {
        Shutdown::Both
    } else {
        Shutdown::Write
    };

    match mode {
        "std_late_err" | "std_late_peer" | "multi_std_late_err" | "multi_std_late_peer" => {
            client.write_all(&payload).unwrap();
            peer.read_exact(&mut got).unwrap();
            let kind = if mode.contains("_late_peer") {
                Settle::Peer
            } else {
                Settle::Err
            };
            settle_stream(&client, kind);
            let mut clone = client.try_clone().unwrap();
            clone.set_read_timeout(Some(TIMEOUT)).unwrap();
            peer.write_all(&[0x3cu8; 8]).unwrap();
            clone.read_exact(&mut back).unwrap();
            finish(client, clone, peer, how, counts);
        }
        _ => {
            let mut clone = client.try_clone().unwrap();
            clone.set_read_timeout(Some(TIMEOUT)).unwrap();
            client.write_all(&payload).unwrap();
            peer.read_exact(&mut got).unwrap();
            peer.write_all(&[0x3cu8; 8]).unwrap();
            clone.read_exact(&mut back).unwrap();
            match mode {
                "std_clone_err" => settle_stream(&clone, Settle::Err),
                "std_clone_peer" => settle_stream(&clone, Settle::Peer),
                _ => {}
            }
            finish(client, clone, peer, how, counts);
        }
    }
}

fn failed(counts: &BTreeMap<(i32, i32), usize>) -> usize {
    counts
        .iter()
        .filter(|((first, peer), _)| *first != 0 || *peer != 0)
        .map(|(_, n)| *n)
        .sum()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map_or("std", String::as_str);
    let per_thread: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1200);
    let threads: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(1);
    let started = Instant::now();
    let mut handles = Vec::new();
    for _ in 0..threads {
        let mode = mode.to_owned();
        handles.push(thread::spawn(move || {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let mut counts = BTreeMap::new();
            for _ in 0..per_thread {
                round(&listener, &mode, &mut counts);
            }
            counts
        }));
    }
    let mut all = BTreeMap::new();
    for handle in handles {
        for (key, value) in handle.join().unwrap() {
            *all.entry(key).or_insert(0) += value;
        }
    }
    let total = per_thread * threads;
    let failed = failed(&all);
    println!(
        "{mode} threads={threads} total={total} elapsed={:?} failed={failed} counts={all:?}",
        started.elapsed()
    );
}
