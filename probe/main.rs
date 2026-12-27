use std::collections::BTreeMap;
use std::ffi::c_void;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::windows::io::{AsRawSocket, FromRawSocket};
use std::ptr;
use std::time::{Duration, Instant};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> *mut c_void;
    fn DuplicateHandle(
        source_process: *mut c_void,
        source_handle: *mut c_void,
        target_process: *mut c_void,
        target_handle: *mut *mut c_void,
        desired_access: u32,
        inherit: i32,
        options: u32,
    ) -> i32;
}

const DUPLICATE_SAME_ACCESS: u32 = 0x0000_0002;

fn dup_handle(stream: &TcpStream) -> io::Result<TcpStream> {
    unsafe {
        let mut out: *mut c_void = ptr::null_mut();
        let ok = DuplicateHandle(
            GetCurrentProcess(),
            stream.as_raw_socket() as *mut c_void,
            GetCurrentProcess(),
            &mut out,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        );
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(TcpStream::from_raw_socket(out as u64))
    }
}

fn code(result: io::Result<()>) -> i32 {
    result.map_or_else(|e| e.raw_os_error().unwrap_or(-1), |()| 0)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("std");
    let total: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(2000);
    let timeout = Duration::from_secs(2);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let mut counts: BTreeMap<(i32, i32, i32, i32), usize> = BTreeMap::new();
    let started = Instant::now();
    for _ in 0..total {
        let mut client = TcpStream::connect_timeout(&address, timeout).unwrap();
        client.set_nodelay(true).unwrap();
        if mode == "sleep1" {
            std::thread::sleep(Duration::from_millis(1));
        } else if mode == "settle_peer" {
            let _ = client.peer_addr().unwrap();
        } else if mode == "settle_err" {
            let _ = client.take_error().unwrap();
        } else if mode == "settle_nb" {
            client.set_nonblocking(false).unwrap();
        }
        let mut clone = match mode {
            "dup" => dup_handle(&client).unwrap(),
            _ => client.try_clone().unwrap(),
        };
        client.set_write_timeout(Some(timeout)).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        peer.set_read_timeout(Some(timeout)).unwrap();
        client.write_all(&[b'x'; 200]).unwrap();
        let mut got = [0u8; 200];
        peer.read_exact(&mut got).unwrap();
        let first = code(clone.shutdown(Shutdown::Both));
        let second = if first != 0 && mode == "reclone" {
            let mut again = client.try_clone().unwrap();
            code(again.shutdown(Shutdown::Both))
        } else if first != 0 && mode == "retry" {
            std::thread::sleep(Duration::from_millis(1));
            code(clone.shutdown(Shutdown::Both))
        } else {
            999
        };
        let orig = if first != 0 {
            code(client.shutdown(Shutdown::Both))
        } else {
            999
        };
        let mut one = [0u8; 1];
        let peer_code = match peer.read(&mut one) {
            Ok(0) => 0,
            Ok(_) => 1,
            Err(e) => e.raw_os_error().unwrap_or(-1),
        };
        *counts.entry((first, second, orig, peer_code)).or_insert(0) += 1;
        let _ = clone;
    }
    println!("{mode} n={total} elapsed={:?} counts={counts:?}", started.elapsed());
    let failed = counts.iter().filter(|((first, ..), _)| *first != 0).map(|(_, n)| *n).sum::<usize>();
    println!("{mode} failed={failed}");
}
