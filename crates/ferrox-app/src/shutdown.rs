//! Route restoration for a process that is asked to stop.
//!
//! A `tun_route::Guard` restores the table when it drops, but a signal or a
//! `TerminateProcess` never runs a destructor. The CLI writes a stop file (its
//! portable form) and signals on Unix; both end here, where the live guards are
//! released explicitly before the process exits.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

#[cfg(unix)]
static SIGNAL: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

#[cfg(unix)]
extern "C" fn on_signal(signal: libc::c_int) {
    SIGNAL.store(signal, std::sync::atomic::Ordering::Relaxed);
}

#[cfg(unix)]
fn install_signals() {
    let handler = on_signal as *const () as libc::sighandler_t;
    // SAFETY: the handler only stores into an atomic, which is async-signal-safe.
    unsafe {
        libc::signal(libc::SIGTERM, handler);
        libc::signal(libc::SIGINT, handler);
        libc::signal(libc::SIGHUP, handler);
    }
}

#[cfg(windows)]
static CONSOLE_CLOSED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(windows)]
extern "system" fn on_console_ctrl(_kind: u32) -> i32 {
    CONSOLE_CLOSED.store(true, std::sync::atomic::Ordering::Relaxed);
    1
}

/// A console close or logoff on Windows carries no signal to catch, so the handler only records it for the watcher thread, which restores the routes before exiting.
#[cfg(windows)]
fn install_signals() {
    // SAFETY: the handler only stores into an atomic, which is safe from a console-control callback.
    unsafe {
        windows_sys::Win32::System::Console::SetConsoleCtrlHandler(Some(on_console_ctrl), 1);
    }
}

#[cfg(not(any(unix, windows)))]
fn install_signals() {}

#[cfg(unix)]
fn signalled() -> bool {
    SIGNAL.load(std::sync::atomic::Ordering::Relaxed) != 0
}

#[cfg(windows)]
fn signalled() -> bool {
    CONSOLE_CLOSED.load(std::sync::atomic::Ordering::Relaxed)
}

#[cfg(not(any(unix, windows)))]
fn signalled() -> bool {
    false
}

pub(crate) struct Watcher {
    handover: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
    stop_file: Option<PathBuf>,
}

impl Watcher {
    pub(crate) fn take_over(mut self) -> Self {
        self.handover.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        self
    }

    pub(crate) fn exit_if_requested(&self) {
        if stop_asked(self.stop_file.as_deref()) {
            exit_now(self.stop_file.as_deref());
        }
    }
}

fn stop_asked(stop_file: Option<&Path>) -> bool {
    stop_file.is_some_and(Path::exists) || signalled()
}

fn exit_now(stop_file: Option<&Path>) -> ! {
    if let Some(path) = stop_file {
        let _ = std::fs::remove_file(path);
    }
    crate::tun_route::release_all();
    crate::accesslog::shutdown();
    std::process::exit(0);
}

/// Start the watcher that restores the table and exits. The launcher removes
/// the stop file before spawn, so a restarted lane never sees the old request.
pub(crate) fn watch() -> Watcher {
    install_signals();
    let stop_file = std::env::var_os("FERROX_STOP_FILE").map(PathBuf::from);
    let handover = Arc::new(AtomicBool::new(false));
    let thread_handover = Arc::clone(&handover);
    let thread_stop = stop_file.clone();
    let thread = std::thread::Builder::new()
        .name("ferrox-shutdown".to_owned())
        .spawn(move || {
            loop {
                if thread_handover.load(Ordering::Relaxed) {
                    return;
                }
                if stop_asked(thread_stop.as_deref()) {
                    exit_now(thread_stop.as_deref());
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        })
        .map_err(|error| {
            eprintln!("ferrox-app: could not start the shutdown watcher: {error}");
            error
        })
        .ok();
    Watcher {
        handover,
        thread,
        stop_file,
    }
}
