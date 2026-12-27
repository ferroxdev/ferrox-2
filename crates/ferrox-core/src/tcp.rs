//! A bounded TCP connect that settles its Windows completion before any clone can shut the socket down.

use std::io;
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

/// `TcpStream::connect_timeout`, draining a pending Windows completion so a clone's `shutdown` does not report `WSAENOTCONN`.
pub fn connect_timeout(addr: &SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
    let stream = TcpStream::connect_timeout(addr, timeout)?;
    #[cfg(windows)]
    if let Some(error) = stream.take_error()? {
        return Err(error);
    }
    Ok(stream)
}

#[cfg(all(test, windows))]
mod tests {
    use std::io::Read as _;
    use std::net::{Shutdown, TcpListener};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    #[test]
    fn a_bounded_connect_settles_before_a_clone_shuts_down() {
        let failures = Arc::new(AtomicUsize::new(0));
        let mut workers = Vec::new();
        for _ in 0..4 {
            let failures = Arc::clone(&failures);
            workers.push(std::thread::spawn(move || {
                let listener = TcpListener::bind("127.0.0.1:0").expect("binds");
                let address = listener.local_addr().expect("address");
                for _ in 0..100 {
                    let stream =
                        super::connect_timeout(&address, Duration::from_secs(2)).expect("dials");
                    let clone = stream.try_clone().expect("clones");
                    let shutdown = clone.shutdown(Shutdown::Write);
                    let (mut peer, _) = listener.accept().expect("accepts");
                    if shutdown.is_err() {
                        failures.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    peer.set_read_timeout(Some(Duration::from_secs(2)))
                        .expect("timeout");
                    let mut byte = [0u8; 1];
                    if !matches!(peer.read(&mut byte), Ok(0)) {
                        failures.fetch_add(1, Ordering::Relaxed);
                    }
                    let _ = stream;
                }
            }));
        }
        for worker in workers {
            worker.join().expect("worker finishes");
        }
        assert_eq!(
            failures.load(Ordering::Relaxed),
            0,
            "every bounded connect half-closed its clone to a peer EOF"
        );
    }
}
