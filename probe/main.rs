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

fn code(result: io::Result<()>) -> i32 {
    result.map_or_else(|error| error.raw_os_error().unwrap_or(-1), |()| 0)
}

fn settle_code(result: io::Result<Option<io::Error>>) -> i32 {
    match result {
        Ok(None) => 0,
        Ok(Some(error)) => error.raw_os_error().unwrap_or(-2),
        Err(error) => -error.raw_os_error().unwrap_or(-1),
    }
}

fn peer_code<T>(result: io::Result<T>) -> i32 {
    match result {
        Ok(_) => 0,
        Err(error) => error.raw_os_error().unwrap_or(-1),
    }
}

fn new_socket(address: SocketAddr) -> io::Result<Socket> {
    let domain = if address.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
}

fn connect_cancellable(address: SocketAddr, settle_after_blocking: bool) -> io::Result<TcpStream> {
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
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "timed out"));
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
                            io::Error::other("poll reported a hangup")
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

fn finish(
    client: TcpStream,
    clone: TcpStream,
    mut peer: TcpStream,
    how: Shutdown,
    settle: i32,
) -> io::Result<(i32, i32, i32)> {
    peer.set_read_timeout(Some(Duration::from_millis(250)))?;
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
    Ok((first, peer_code, settle))
}

fn round(listener: &TcpListener, address: SocketAddr, base: &str) -> io::Result<(i32, i32, i32)> {
    let how = if base.ends_with("_both") || base == "blocking_both" {
        Shutdown::Both
    } else {
        Shutdown::Write
    };
    let mut settle = 0;

    if base == "std_late_err" {
        let mut client = TcpStream::connect_timeout(&address, TIMEOUT)?;
        let _ = client.set_nodelay(true);
        let (mut peer, _) = listener.accept()?;
        let mut payload = [0u8; 200];
        client.write_all(&[b'x'; 200])?;
        peer.read_exact(&mut payload)?;
        settle = settle_code(client.take_error());
        let clone = client.try_clone()?;
        return finish(client, clone, peer, how, settle);
    }

    if base == "std_after_io" || base == "sock_after_io" {
        let mut client = if base == "std_after_io" {
            TcpStream::connect_timeout(&address, TIMEOUT)?
        } else {
            let socket = new_socket(address)?;
            socket.connect_timeout(&SockAddr::from(address), TIMEOUT)?;
            TcpStream::from(socket)
        };
        let _ = client.set_nodelay(true);
        let (mut peer, _) = listener.accept()?;
        let mut payload = [0u8; 200];
        client.write_all(&[b'x'; 200])?;
        peer.read_exact(&mut payload)?;
        let clone = client.try_clone()?;
        return finish(client, clone, peer, how, settle);
    }

    let client = match base {
        "blocking" | "blocking_both" => TcpStream::connect(address)?,
        "std" | "std_both" => TcpStream::connect_timeout(&address, TIMEOUT)?,
        "std_err" => {
            let stream = TcpStream::connect_timeout(&address, TIMEOUT)?;
            settle = settle_code(stream.take_error());
            stream
        }
        "std_peer" => {
            let stream = TcpStream::connect_timeout(&address, TIMEOUT)?;
            settle = peer_code(stream.peer_addr());
            stream
        }
        "std_clone_shutdown" | "std_clone_err" | "std_clone_peer" => {
            TcpStream::connect_timeout(&address, TIMEOUT)?
        }
        "sock" | "sock_both" => {
            let socket = new_socket(address)?;
            socket.connect_timeout(&SockAddr::from(address), TIMEOUT)?;
            TcpStream::from(socket)
        }
        "sock_err" => {
            let socket = new_socket(address)?;
            socket.connect_timeout(&SockAddr::from(address), TIMEOUT)?;
            let stream = TcpStream::from(socket);
            let _ = stream.set_nodelay(true);
            settle = settle_code(stream.take_error());
            stream
        }
        "sock_peer" => {
            let socket = new_socket(address)?;
            socket.connect_timeout(&SockAddr::from(address), TIMEOUT)?;
            let stream = TcpStream::from(socket);
            let _ = stream.set_nodelay(true);
            settle = peer_code(stream.peer_addr());
            stream
        }
        "cancel_while_nb" => connect_cancellable(address, false)?,
        "cancel_after_block" => connect_cancellable(address, true)?,
        other => panic!("unknown mode {other}"),
    };
    let _ = client.set_nodelay(true);
    let mut clone = client.try_clone()?;
    if base == "std_clone_err" {
        settle = settle_code(clone.take_error());
    } else if base == "std_clone_peer" {
        settle = peer_code(clone.peer_addr());
    }
    if base == "std_clone_shutdown" || base == "std_clone_err" || base == "std_clone_peer" {
        let first = code(clone.shutdown(how));
        let (mut peer, _) = listener.accept()?;
        peer.set_read_timeout(Some(Duration::from_millis(250)))?;
        let _ = &mut clone;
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
        return Ok((first, peer_code, settle));
    }
    let (mut peer, _) = listener.accept()?;
    peer.set_read_timeout(Some(Duration::from_millis(250)))?;
    finish(client, clone, peer, how, settle)
}

fn run_single(base: &str, total: usize) -> BTreeMap<(i32, i32, i32), usize> {
    let listener = TcpListener::bind("127.0.0.1:0").expect("binds");
    let address = listener.local_addr().expect("address");
    let mut counts = BTreeMap::new();
    for _ in 0..total {
        let row = round(&listener, address, base).expect("round");
        *counts.entry(row).or_insert(0) += 1;
    }
    counts
}

fn run_multi(base: &str, total: usize) -> BTreeMap<(i32, i32, i32), usize> {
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
                    let row = round(&listener, address, &base).expect("round");
                    *counts.entry(row).or_insert(0) += 1;
                }
                counts
            }));
        }
        for job in jobs {
            for (row, count) in job.join().expect("worker") {
                *combined.entry(row).or_insert(0) += count;
            }
        }
    });
    combined
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map_or("std", String::as_str).to_owned();
    let total: usize = args
        .get(2)
        .and_then(|text| text.parse().ok())
        .unwrap_or(1200);
    let started = Instant::now();
    let (counts, settles) = match mode.strip_prefix("multi_") {
        Some(base) => (run_multi(base, total), BTreeMap::new()),
        None => {
            let counts = run_single(&mode, total);
            let settlements = counts
                .iter()
                .filter(|((_, _, settle), _)| *settle != 0)
                .map(|((_, _, settle), count)| (*settle, *count))
                .collect();
            (counts, settlements)
        }
    };
    let failures: usize = counts
        .iter()
        .filter(|((first, _, _), _)| *first != 0)
        .map(|(_, count)| *count)
        .sum();
    let peer_bad: usize = counts
        .iter()
        .filter(|((first, peer, _), _)| *first == 0 && *peer != 0)
        .map(|(_, count)| *count)
        .sum();
    println!(
        "{mode} n={total} elapsed={:?} counts={counts:?} settlements={settles:?} failed={failures} peer_bad={peer_bad}",
        started.elapsed()
    );
}
