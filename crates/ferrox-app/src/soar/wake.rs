use std::io;
use std::net::UdpSocket;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub(crate) enum Ready {
    Wake,
    Tunnel,
    Timeout,
}

pub(crate) struct Wake {
    flag: AtomicBool,
    read: OwnedFd,
    write: OwnedFd,
}

impl Wake {
    pub(crate) fn new() -> io::Result<Self> {
        let mut fds = [0i32; 2];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let write = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        for fd in [read.as_raw_fd(), write.as_raw_fd()] {
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            if flags < 0
                || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
                || unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(Wake {
            flag: AtomicBool::new(false),
            read,
            write,
        })
    }

    pub(crate) fn take(&self) -> bool {
        if self.flag.swap(false, Ordering::SeqCst) {
            self.drain();
            return true;
        }
        false
    }

    pub(crate) fn notify(&self) {
        self.flag.store(true, Ordering::SeqCst);
        let byte = 1u8;
        let _ = unsafe { libc::write(self.write.as_raw_fd(), (&byte as *const u8).cast(), 1) };
    }

    fn drain(&self) {
        let mut buf = [0u8; 64];
        loop {
            let n =
                unsafe { libc::read(self.read.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                break;
            }
        }
    }

    pub(crate) fn wait(&self, socket: &UdpSocket, timeout: Duration) -> io::Result<Ready> {
        let mut rows = [
            libc::pollfd {
                fd: socket.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: self.read.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let millis = timeout.as_millis().min(i32::MAX as u128) as i32;
        let ready = loop {
            let result = unsafe { libc::poll(rows.as_mut_ptr(), 2, millis) };
            if result < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            break result;
        };
        if ready == 0 {
            return Ok(Ready::Timeout);
        }
        if rows[1].revents != 0 {
            self.drain();
            return Ok(Ready::Wake);
        }
        if rows[0].revents != 0 {
            return Ok(Ready::Tunnel);
        }
        Ok(Ready::Timeout)
    }
}
