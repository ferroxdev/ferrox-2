use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::windows::io::AsRawSocket;
use std::time::{Duration, Instant};

#[link(name = "ws2_32")]
unsafe extern "system" {
    fn WSAPoll(fds: *mut Wsapollfd, nfds: u32, timeout: i32) -> i32;
    fn WSAGetLastError() -> i32;
}

#[repr(C)]
struct Wsapollfd {
    fd: usize,
    events: i16,
    revents: i16,
}

const POLLERR: i16 = 0x0001;
const POLLHUP: i16 = 0x0002;
const POLLNVAL: i16 = 0x0004;
const POLLWRNORM: i16 = 0x0010;

const TIMEOUT: Duration = Duration::from_secs(2);

enum Settle {
    None,
    Error,
    Peer,
}

fn code(result: io::Result<()>) -> i32 {
    result.map_or_else(|error| error.raw_os_error().unwrap_or(-1), |()| 0)
}

fn new_socket(address: SocketAddr) -> io::Result<Socket> {
    let domain = if address.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
}

fn connect_sock_timeout(address: SocketAddr, settle: Settle) -> io::Result<TcpStream> {
    let socket = new_socket(address)?;
    socket.connect_timeout(&SockAddr::from(address), TIMEOUT)?;
    match settle {
        Settle::None => {}
        Settle::Error => {
            let _ = socket.take_error()?;
        }
        Settle::Peer => {
            let _ = socket.peer_addr()?;
        }
    }
    Ok(TcpStream::from(socket))
}

fn connect_cancellable(
    address: SocketAddr,
    settle_after_blocking: bool,
) -> io::Result<TcpStream> {
    let socket = new_socket(address)?;
    socket.set_nonblocking(true)?;
    let result = (|| -> io::Result<()> {
        let connected = match socket.connect(&SockAddr::from(address)) {
            Ok(()) => true,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => false,
            Err(error) => return Err(error),
        };
        if !connected {
            let deadline = Instant::now() + TIMEOUT;
            loop {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "the dial timed out",
                    ));
                }
                let mut row = Wsapollfd {
                    fd: socket.as_raw_socket() as usize,
                    events: POLLWRNORM,
                    revents: 0,
                };
                let millis = left.min(Duration::from_millis(50)).as_millis();
                let ready =
                    unsafe { WSAPoll(&mut row, 1, i32::try_from(millis).unwrap_or(50)) };
                if ready < 0 {
                    let error = io::Error::from_raw_os_error(unsafe { WSAGetLastError() });
                    if error.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(error);
                }
                if ready > 0 {
                    if row.revents & (POLLHUP | POLLERR | POLLNVAL) != 0 {
                        return Err(socket.take_error()?.unwrap_or_else(|| {
                            io::Error::other("the connect poll reported a hangup")
                        }));
                    }
                    break;
                }
                if let Some(error) = socket.take_error()? {
                    return Err(error);
                }
            }
        }
        if !settle_after_blocking
            && let Some(error) = socket.take_error()?
        {
            return Err(error);
        }
        Ok(())
    })();
    match result {
        Ok(()) => {
            socket.set_nonblocking(false)?;
            if settle_after_blocking
                && let Some(error) = socket.take_error()?
            {
                return Err(error);
            }
            Ok(TcpStream::from(socket))
        }
        Err(error) => {
            let _ = socket.set_nonblocking(false);
            Err(error)
        }
    }
}

fn round(
    listener: &TcpListener,
    address: SocketAddr,
    base: &str,
) -> io::Result<(i32, i32)> {
    let how = if base.ends_with("both") {
        Shutdown::Both
    } else {
        Shutdown::Write
    };
    let (mut client, mut peer) = if base == "accept" {
        let peer = TcpStream::connect(address)?;
        let (client, _) = listener.accept()?;
        (client, peer)
    } else {
        let client = match base {
            "blocking" => TcpStream::connect(address)?,
            "sock_timeout" | "sock_timeout_both" => connect_sock_timeout(address, Settle::None)?,
            "sock_timeout_err" => connect_sock_timeout(address, Settle::Error)?,
            "sock_timeout_peer" => connect_sock_timeout(address, Settle::Peer)?,
            "cancel_while_nb" => connect_cancellable(address, false)?,
            "cancel_after_block" => connect_cancellable(address, true)?,
            _ => TcpStream::connect_timeout(&address, TIMEOUT)?,
        };
        let (peer, _) = listener.accept()?;
        (client, peer)
    };
    let _ = client.set_nodelay(true);
    let _ = peer.set_nodelay(true);
    let _ = client.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(2)));
    let _ = peer.set_read_timeout(Some(Duration::from_millis(250)));
    let _ = peer.set_write_timeout(Some(Duration::from_secs(2)));

    if base == "std_err" || base == "std_peer" {
        if base == "std_err" {
            let _ = client.take_error()?;
        } else {
            let _ = client.peer_addr()?;
        }
    }

    let late = base == "std_late_err" || base == "std_late_peer";
    let mut exchange = [0u8; 200];
    if late {
        client.write_all(&[b'x'; 200])?;
        peer.read_exact(&mut exchange)?;
        if base == "std_late_err" {
            let _ = client.take_error()?;
        } else {
            let _ = client.peer_addr()?;
        }
    }

    let mut clone = client.try_clone()?;

    if !late {
        client.write_all(&[b'x'; 200])?;
        peer.read_exact(&mut exchange)?;
    }
    peer.write_all(&[b'y'; 8])?;
    let mut reply = [0u8; 8];
    clone.read_exact(&mut reply)?;

    if base == "std_clone_err" {
        let _ = clone.take_error()?;
    } else if base == "std_clone_peer" {
        let _ = clone.peer_addr()?;
    }

    let first = code(clone.shutdown(how));
    let peer_code = if first == 0 {
        let mut one = [0u8; 1];
        match peer.read(&mut one) {
            Ok(0) => 0,
            Ok(_) => 1,
            Err(error) => error.raw_os_error().unwrap_or(-1),
        }
    } else {
        999
    };
    let _ = client.shutdown(Shutdown::Both);
    Ok((first, peer_code))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args
        .get(1)
        .map(String::as_str)
        .unwrap_or("std")
        .to_owned();
    let total: usize = args
        .get(2)
        .and_then(|text| text.parse().ok())
        .unwrap_or(1200);
    let multi = mode.strip_prefix("multi_");
    let base = multi.unwrap_or(&mode).to_owned();
    let started = Instant::now();
    let (counts, elapsed) = if multi.is_some() {
        run_multi(&base, total)
    } else {
        run_single(&base, total)
    };
    println!("{mode} elapsed={elapsed:?}");
    println!("{mode} n={total} elapsed={:?} counts={counts:?}", started.elapsed());
    let failed: usize = counts
        .iter()
        .filter(|((first, _), _)| *first != 0)
        .map(|(_, count)| *count)
        .sum();
    let peer_bad: usize = counts
        .iter()
        .filter(|((first, peer), _)| *first == 0 && *peer != 0)
        .map(|(_, count)| *count)
        .sum();
    println!("{mode} failed={failed} peer_bad={peer_bad}");
}

fn run_single(base: &str, total: usize) -> (BTreeMap<(i32, i32), usize>, Duration) {
    let started = Instant::now();
    let listener = TcpListener::bind("127.0.0.1:0").expect("binds");
    let address = listener.local_addr().expect("address");
    let mut counts = BTreeMap::new();
    for _ in 0..total {
        let pair = round(&listener, address, base).expect("round");
        *counts.entry(pair).or_insert(0) += 1;
    }
    (counts, started.elapsed())
}

fn run_multi(base: &str, total: usize) -> (BTreeMap<(i32, i32), usize>, Duration) {
    let started = Instant::now();
    let threads = 4usize;
    let per_thread = total / threads;
    let mut combined = BTreeMap::new();
    std::thread::scope(|scope| {
        let mut jobs = Vec::new();
        for _ in 0..threads {
            let base = base.to_owned();
            jobs.push(scope.spawn(move || {
                let listener = TcpListener::bind("127.0.0.1:0").expect("binds");
                let address = listener.local_addr().expect("address");
                let mut counts = BTreeMap::new();
                for _ in 0..per_thread {
                    let pair = round(&listener, address, &base).expect("round");
                    *counts.entry(pair).or_insert(0) += 1;
                }
                counts
            }));
        }
        for job in jobs {
            let counts = job.join().expect("worker");
            for (pair, count) in counts {
                *combined.entry(pair).or_insert(0) += count;
            }
        }
    });
    (combined, started.elapsed())
}
