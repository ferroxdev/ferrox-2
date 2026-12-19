//! The engine supervisor: one child process, one config file, one log pump.
//!
//! The client does not link the engine. `ferrox-app` is spawned with a generated
//! config and a loopback SOCKS inbound; the metering front dials that inbound.
//! That keeps a crash in the engine from taking the GUI with it and lets the
//! sing-box sidecar replace it for a protocol ferrox does not carry.
//!
//! Shutdown is a process-group signal on Unix and `Child::kill` on Windows. The
//! supervisor waits for the child and reports its exit; a dropped [`Engine`]
//! still stops the child, so a GUI that closes does not leave a relay behind.

use crate::bus::EventSink;
use crate::config::EngineKind;
use crate::model::{LogLevel, Settings};
#[cfg(unix)]
use std::ffi::OsString;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const READY_TIMEOUT: Duration = Duration::from_secs(60);
const STOP_TIMEOUT: Duration = Duration::from_secs(4);

/// Who owns the engine process: a direct child with stdio pipes, or (Windows TUN only) an elevated process whose output lands in a log file tailed by a pump thread. A medium-integrity GUI cannot terminate a high-integrity engine, so the elevated variant stops via the stop file only.
#[cfg(windows)]
#[derive(Debug)]
struct ProcessHandle(windows_sys::Win32::Foundation::HANDLE);

// The elevated handle moves between the connect worker thread and the service thread by design; every use is a Win32 call on an owned kernel handle, which transfers safely between threads (ownership, not shared access).
#[cfg(windows)]
unsafe impl Send for ProcessHandle {}

#[derive(Debug)]
enum EngineChild {
    Direct(Child),
    #[cfg(windows)]
    Elevated {
        handle: ProcessHandle,
    },
}

impl EngineChild {
    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        match self {
            Self::Direct(child) => child.try_wait(),
            #[cfg(windows)]
            Self::Elevated { handle, .. } => elevated_try_wait(handle.0),
        }
    }

    fn wait(&mut self) -> std::io::Result<std::process::ExitStatus> {
        match self {
            Self::Direct(child) => child.wait(),
            #[cfg(windows)]
            Self::Elevated { handle, .. } => {
                let _ = elevated_try_wait(handle.0);
                // The exit code is read by elevated_try_wait's poll; blocking wait here re-polls until signalled.
                loop {
                    if let Ok(Some(status)) = elevated_try_wait(handle.0) {
                        return Ok(status);
                    }
                    thread::sleep(Duration::from_millis(20));
                }
            }
        }
    }

    fn terminate(&mut self) {
        match self {
            Self::Direct(child) => terminate(child),
            #[cfg(windows)]
            Self::Elevated { .. } => {}
        }
    }

    fn kill_group(&mut self) {
        match self {
            Self::Direct(child) => kill_group(child),
            #[cfg(windows)]
            Self::Elevated { .. } => {}
        }
    }
}

#[cfg(windows)]
impl Drop for EngineChild {
    fn drop(&mut self) {
        if let Self::Elevated { handle, .. } = self {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(handle.0);
            }
        }
    }
}

#[cfg(windows)]
fn elevated_try_wait(
    handle: windows_sys::Win32::Foundation::HANDLE,
) -> std::io::Result<Option<std::process::ExitStatus>> {
    use std::os::windows::process::ExitStatusExt as _;
    use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    let waited = unsafe { WaitForSingleObject(handle, 0) };
    if waited != WAIT_OBJECT_0 {
        return Ok(None);
    }
    let mut code: u32 = 0;
    if unsafe { GetExitCodeProcess(handle, std::ptr::addr_of_mut!(code)) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(Some(std::process::ExitStatus::from_raw(code)))
}

#[derive(Debug)]
pub struct Engine {
    child: EngineChild,
    log_path: Option<PathBuf>,
    pid: u32,
    socks_port: u16,
    kind: EngineKind,
    binary_path: PathBuf,
    config_path: PathBuf,
    stop_path: PathBuf,
    stopped: AtomicBool,
    recent: Arc<Mutex<Vec<String>>>,
    pumps: Vec<std::thread::JoinHandle<()>>,
    pump_live: Arc<AtomicBool>,
}

impl Engine {
    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn socks_port(&self) -> u16 {
        self.socks_port
    }

    pub fn kind(&self) -> EngineKind {
        self.kind
    }

    pub fn binary_path(&self) -> &Path {
        &self.binary_path
    }

    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    pub fn is_running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    pub fn recent_log(&self) -> Vec<String> {
        self.recent
            .lock()
            .map_or_else(|_| Vec::new(), |lines| lines.clone())
    }

    /// Stops the child and waits for it. Idempotent.
    pub fn stop(&mut self) {
        if self.stopped.swap(true, Ordering::SeqCst) {
            return;
        }
        let _ = fs::write(&self.stop_path, b"stop");
        let deadline = Instant::now() + STOP_TIMEOUT;
        let mut exited = false;
        while Instant::now() < deadline {
            match self.child.try_wait() {
                Ok(Some(_)) | Err(_) => {
                    exited = true;
                    break;
                }
                Ok(None) => thread::sleep(Duration::from_millis(20)),
            }
        }
        if !exited {
            self.child.terminate();
            let grace = Instant::now() + Duration::from_secs(1);
            while Instant::now() < grace {
                if !matches!(self.child.try_wait(), Ok(None)) {
                    exited = true;
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
        // Signal the group only while the leader is unreaped: after `try_wait` reports the exit the pid may already be recycled, and `-pid` could name a stranger's process group.
        if !exited {
            self.child.kill_group();
        }
        let _ = self.child.wait();
        self.pump_live.store(false, Ordering::SeqCst);
        reap_pumps(std::mem::take(&mut self.pumps), Duration::from_secs(1));
        let _ = fs::remove_file(&self.stop_path);
        let _ = fs::remove_file(&self.config_path);
        if let Some(log) = &self.log_path {
            let _ = fs::remove_file(log);
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(unix)]
fn terminate(child: &mut Child) {
    let pid = child.id();
    if pid == 0 {
        return;
    }
    // The child leads its own process group, so the signal reaches its helpers too.
    unsafe {
        libc::kill(-pid.cast_signed(), libc::SIGTERM);
    }
}

#[cfg(not(unix))]
fn terminate(child: &mut Child) {
    let _ = child.kill();
}

fn kill_group(child: &mut Child) {
    #[cfg(unix)]
    {
        let pid = child.id();
        if pid != 0 {
            unsafe {
                libc::kill(-pid.cast_signed(), libc::SIGKILL);
            }
        }
    }
    let _ = child.kill();
}

/// The engine's tun-ready line: the device is open and its routes are in.
fn tun_ready(recent: &Arc<Mutex<Vec<String>>>) -> bool {
    recent.lock().is_ok_and(|lines| {
        lines
            .iter()
            .any(|line| line.starts_with("tun inbound: interface ") && line.contains(" up (stack "))
    })
}

fn recent_tail(recent: &Arc<Mutex<Vec<String>>>) -> String {
    recent
        .lock()
        .map_or_else(|_| String::new(), |lines| lines.join("\n"))
}

fn cleanup_run_files(stop_path: &Path, config_path: &Path, helper: Option<&PathBuf>) {
    cleanup_run_files_with_log(stop_path, config_path, helper, None);
}

fn cleanup_run_files_with_log(
    stop_path: &Path,
    config_path: &Path,
    helper: Option<&PathBuf>,
    log_path: Option<&Path>,
) {
    let _ = fs::remove_file(stop_path);
    let _ = fs::remove_file(config_path);
    if let Some(helper) = helper {
        let _ = fs::remove_file(helper);
    }
    if let Some(log) = log_path {
        let _ = fs::remove_file(log);
    }
}

/// Whether this start needs the elevated (Windows) or sudo/pkexec (Unix) path: TUN mode without existing privilege, Ferrox engine kind only on Windows (the stop-file contract is ours).
#[cfg(windows)]
fn needs_elevation(settings: &Settings, kind: EngineKind) -> bool {
    settings.tun && matches!(kind, EngineKind::Ferrox) && !already_root()
}

/// Spawns the engine and waits until its loopback inbound answers.
pub fn start(
    kind: EngineKind,
    config_json: &str,
    settings: &Settings,
    socks_port: u16,
    events: &EventSink,
) -> Result<Engine, String> {
    let never = AtomicBool::new(false);
    start_cancellable(kind, config_json, settings, socks_port, events, &never)
}

/// Start with a cancellation flag the ready-wait polls: setting it terminates the half-started child and returns `engine start cancelled` promptly instead of riding out the full ready timeout (a GUI Disconnect during a sudo prompt or a slow TUN open must not queue behind the wait).
#[allow(clippy::too_many_lines)]
pub fn start_cancellable(
    kind: EngineKind,
    config_json: &str,
    settings: &Settings,
    socks_port: u16,
    events: &EventSink,
    cancel: &AtomicBool,
) -> Result<Engine, String> {
    let binary = resolve_binary(kind, settings)?;
    let config_path = crate::storage::runtime_dir().join(crate::config::config_filename());
    write_private(&config_path, config_json.as_bytes())
        .map_err(|error| format!("cannot write {}: {error}", config_path.display()))?;
    let stop_path = crate::storage::runtime_dir()
        .join(format!("engine-{}-{socks_port}.stop", std::process::id()));
    let _ = fs::remove_file(&stop_path);
    #[cfg(windows)]
    if needs_elevation(settings, kind) {
        return start_elevated_windows(
            &binary,
            &config_path,
            &stop_path,
            settings,
            socks_port,
            events,
            cancel,
        );
    }
    let (mut command, helper) = engine_command(&binary, &config_path, &stop_path, settings)
        .inspect_err(|_| {
            let _ = fs::remove_file(&config_path);
        })?;
    command.env("FERROX_STOP_FILE", &stop_path);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        command.process_group(0);
        // Die with the spawning thread: PDEATHSIG tracks the forking thread, so the connect worker stays parked as supervisor for the engine's life (see service.rs) — a GUI crash/abort must not orphan an engine holding the TUN device and fronts (its TERM path releases routes via the shutdown watcher).
        let parent_pid = i32::try_from(std::process::id()).unwrap_or(-1);
        unsafe {
            command.pre_exec(move || {
                #[cfg(any(target_os = "linux", target_os = "android"))]
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() != parent_pid {
                    std::process::exit(127);
                }
                Ok(())
            });
        }
    }
    let mut child = command.spawn().map_err(|error| {
        cleanup_run_files(&stop_path, &config_path, helper.as_ref());
        format!("cannot start {}: {error}", binary.display())
    })?;
    let pid = child.id();
    let recent = Arc::new(Mutex::new(Vec::<String>::new()));
    let tun_ready_flag = Arc::new(AtomicBool::new(false));
    let tun_failed_flag = Arc::new(AtomicBool::new(false));
    // A pump that never starts can never latch the TUN-ready line: fail promptly naming the cause instead of burning the whole ready timeout on a dead pipe.
    let pump_live = Arc::new(AtomicBool::new(true));
    let mut pumps = match spawn_pumps(
        &mut child,
        events,
        &recent,
        &tun_ready_flag,
        &tun_failed_flag,
        &pump_live,
    ) {
        Ok(handles) => handles,
        Err(error) => {
            terminate(&mut child);
            kill_group(&mut child);
            let _ = child.wait();
            cleanup_run_files(&stop_path, &config_path, helper.as_ref());
            return Err(format!("cannot start engine log pumps: {error}"));
        }
    };
    let needs_tun_line = settings.tun && matches!(kind, EngineKind::Ferrox);

    let ready_timeout = if settings.tun {
        Duration::from_secs(120)
    } else {
        READY_TIMEOUT
    };
    let deadline = Instant::now() + ready_timeout;
    let mut tun_seen = false;
    loop {
        if cancel.load(Ordering::Relaxed) {
            terminate(&mut child);
            kill_group(&mut child);
            let _ = child.wait();
            pump_live.store(false, Ordering::SeqCst);
            reap_pumps(std::mem::take(&mut pumps), Duration::from_secs(1));
            cleanup_run_files(&stop_path, &config_path, helper.as_ref());
            return Err("engine start cancelled".to_owned());
        }
        if let Ok(Some(status)) = child.try_wait() {
            let tail = recent_tail(&recent);
            pump_live.store(false, Ordering::SeqCst);
            reap_pumps(std::mem::take(&mut pumps), Duration::from_secs(1));
            cleanup_run_files(&stop_path, &config_path, helper.as_ref());
            return Err(format!(
                "the engine exited before serving ({status}){}{tail}",
                if tail.is_empty() { "" } else { ":\n" }
            ));
        }
        if needs_tun_line && tun_failed_flag.load(Ordering::Relaxed) {
            terminate(&mut child);
            kill_group(&mut child);
            let _ = child.wait();
            pump_live.store(false, Ordering::SeqCst);
            reap_pumps(std::mem::take(&mut pumps), Duration::from_secs(1));
            cleanup_run_files(&stop_path, &config_path, helper.as_ref());
            let tail = recent_tail(&recent);
            return Err(format!(
                "the TUN device failed to start{}",
                if tail.is_empty() {
                    String::new()
                } else {
                    format!(":\n{tail}")
                }
            ));
        }
        // Latch the ready line: the recent-log ring can evict it before the probe lands.
        tun_seen |=
            needs_tun_line && (tun_ready_flag.load(Ordering::Relaxed) || tun_ready(&recent));
        let probe = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, socks_port));
        if std::net::TcpStream::connect_timeout(&probe, Duration::from_millis(120)).is_ok()
            && (!needs_tun_line || tun_seen)
        {
            // A squatter bound to the port ahead of the child satisfies this probe while the child dies on bind: only trust the answer while the child is still alive.
            if let Ok(Some(status)) = child.try_wait() {
                pump_live.store(false, Ordering::SeqCst);
                reap_pumps(std::mem::take(&mut pumps), Duration::from_secs(1));
                cleanup_run_files(&stop_path, &config_path, helper.as_ref());
                return Err(format!("the engine exited before serving ({status})"));
            }
            break;
        }
        if Instant::now() >= deadline {
            terminate(&mut child);
            kill_group(&mut child);
            let _ = child.wait();
            pump_live.store(false, Ordering::SeqCst);
            reap_pumps(std::mem::take(&mut pumps), Duration::from_secs(1));
            cleanup_run_files(&stop_path, &config_path, helper.as_ref());
            let tail = recent_tail(&recent);
            return Err(format!(
                "the engine did not answer on 127.0.0.1:{socks_port} within {} s{}{}",
                ready_timeout.as_secs(),
                if settings.tun {
                    " and the TUN device never came up"
                } else {
                    ""
                },
                if tail.is_empty() {
                    String::new()
                } else {
                    format!(":\n{tail}")
                }
            ));
        }
        thread::sleep(Duration::from_millis(40));
    }

    if let Some(helper) = &helper {
        let _ = fs::remove_file(helper);
    }
    events.log(
        LogLevel::Info,
        "engine",
        format!("{} serving as pid {pid}", binary.display()),
    );
    Ok(Engine {
        child: EngineChild::Direct(child),
        log_path: None,
        pid,
        socks_port,
        kind,
        binary_path: binary,
        config_path,
        stop_path,
        stopped: AtomicBool::new(false),
        recent,
        pumps,
        pump_live,
    })
}

/// Builds the engine command. A TUN lane opens a device and edits the host route table, so a GUI
/// that runs as a normal user asks `sudo` through a graphical askpass instead of failing at `EPERM`.
#[allow(clippy::too_many_lines)]
fn engine_command(
    binary: &Path,
    config_path: &Path,
    stop_path: &Path,
    settings: &Settings,
) -> Result<(Command, Option<PathBuf>), String> {
    if !settings.tun || already_root() {
        let mut command = Command::new(binary);
        command
            .arg("run")
            .arg("-c")
            .arg(config_path)
            .env("FERROX_STOP_FILE", stop_path);
        return Ok((command, None));
    }
    #[cfg(unix)]
    {
        // Without a graphical prompt, sudo falls back to the controlling terminal.
        let use_askpass = graphical_askpass_available();
        let askpass = if use_askpass {
            Some(write_askpass()?)
        } else {
            None
        };
        let sudo = ["/usr/bin/sudo", "/bin/sudo", "/usr/local/bin/sudo"]
            .into_iter()
            .map(PathBuf::from)
            .find(|path| path.is_file())
            .unwrap_or_else(|| PathBuf::from("sudo"));
        let pkexec = ["/usr/bin/pkexec", "/bin/pkexec"]
            .into_iter()
            .map(PathBuf::from)
            .find(|path| path.is_file());
        let sudo_unattended = !use_askpass
            && pkexec.is_none()
            && Command::new(&sudo)
                .args(["-n", "true"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|status| status.success());
        if !use_askpass && pkexec.is_none() && !sudo_unattended {
            // The sudo below could only prompt on a terminal this GUI child does not have (its stdin is null): fail now naming the exact command instead of burning the ready timeout on a silent sudo. A NOPASSWD/cached-credential sudo needs no prompt and falls through.
            let mut pairs: Vec<String> = Vec::new();
            for key in [
                "HOME",
                "XDG_CONFIG_HOME",
                "XDG_CACHE_HOME",
                "XDG_DATA_HOME",
                "XDG_STATE_HOME",
                "FERROX_HOME",
                "FERROX_CLIENT_DIR",
                "FERROX_ASSET_DIR",
                "FERROX_CONF_DIR",
                "AETHER_PSIPHON_SERVER_ENTRIES",
            ] {
                if let Some(value) = std::env::var_os(key) {
                    pairs.push(format!("{}={}", key, value.to_string_lossy()));
                }
            }
            pairs.push(format!("FERROX_STOP_FILE={}", stop_path.display()));
            return Err(format!(
                "TUN mode needs administrator rights and no graphical password prompt is available; start it from a terminal with: sudo env {} {} run -c {}",
                pairs.join(" "),
                binary.display(),
                config_path.display()
            ));
        }
        let mut command = match (use_askpass, &pkexec) {
            (true, _) => {
                let mut command = Command::new(&sudo);
                command.arg("-A");
                command
            }
            (false, Some(pkexec)) if !cfg!(target_os = "macos") => Command::new(pkexec),
            _ => Command::new(&sudo),
        };
        if use_askpass || pkexec.is_none() {
            command.arg("--");
        }
        command.arg("/usr/bin/env");
        for key in [
            "HOME",
            "XDG_CONFIG_HOME",
            "XDG_CACHE_HOME",
            "XDG_DATA_HOME",
            "XDG_STATE_HOME",
            "FERROX_HOME",
            "FERROX_CLIENT_DIR",
            "FERROX_ASSET_DIR",
            "FERROX_CONF_DIR",
            "AETHER_PSIPHON_SERVER_ENTRIES",
        ] {
            if let Some(value) = std::env::var_os(key) {
                push_env(&mut command, key, &value);
            }
        }
        push_env(&mut command, "FERROX_STOP_FILE", stop_path.as_os_str());
        command.arg(binary).arg("run").arg("-c").arg(config_path);
        if let Some(askpass) = &askpass {
            command.env("SUDO_ASKPASS", askpass);
        }
        Ok((command, askpass))
    }
    #[cfg(not(unix))]
    {
        Err(format!(
            "TUN mode needs administrator rights; restart Ferrox as administrator, or run an elevated terminal: {} run -c {}",
            binary.display(),
            config_path.display()
        ))
    }
}

#[cfg(unix)]
fn push_env(command: &mut Command, key: &str, value: &std::ffi::OsStr) {
    let mut pair = OsString::from(key);
    pair.push("=");
    pair.push(value);
    command.arg(pair);
}

#[cfg(unix)]
fn already_root() -> bool {
    // SAFETY: `geteuid` takes no arguments and only reads the process credential.
    unsafe { libc::geteuid() == 0 }
}

#[cfg(windows)]
fn already_root() -> bool {
    Command::new("net")
        .arg("session")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

#[cfg(not(any(unix, windows)))]
fn already_root() -> bool {
    false
}

/// Whether a graphical `sudo -A` prompt exists on this host (osascript on macOS, zenity/kdialog elsewhere).
#[cfg(unix)]
fn graphical_askpass_available() -> bool {
    if cfg!(target_os = "macos") {
        return true;
    }
    let Some(path) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path).any(|dir| {
        [
            "zenity",
            "kdialog",
            "ksshaskpass",
            "gnome-ssh-askpass",
            "lxqt-openssh-askpass",
            "ssh-askpass",
        ]
        .iter()
        .any(|prog| dir.join(prog).is_file())
    })
}

/// The graphical password prompt `sudo -A` runs. A headless Unix host has no askpass, so that
/// case names the terminal command rather than opening a device the engine cannot own.
#[cfg(unix)]
fn write_askpass() -> Result<PathBuf, String> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let path = crate::storage::runtime_dir().join(format!("askpass-{}.sh", std::process::id()));
    let script = askpass_script();
    let _ = fs::remove_file(&path);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    options.mode(0o700);
    let mut file = options
        .open(&path)
        .map_err(|error| format!("cannot write {}: {error}", path.display()))?;
    if let Err(error) = file
        .write_all(script.as_bytes())
        .and_then(|()| file.sync_all())
    {
        let _ = fs::remove_file(&path);
        return Err(format!("cannot write {}: {error}", path.display()));
    }
    Ok(path)
}

#[cfg(target_os = "macos")]
fn askpass_script() -> &'static str {
    "#!/bin/sh
exec /usr/bin/osascript -e 'display dialog \"Ferrox needs administrator access to open the TUN device.\" default answer \"\" with hidden answer buttons {\"Cancel\", \"OK\"} default button \"OK\"' -e 'text returned of result'
"
}

#[cfg(all(unix, not(target_os = "macos")))]
fn askpass_script() -> &'static str {
    "#!/bin/sh
if command -v zenity >/dev/null 2>&1; then exec zenity --password --title=\"Ferrox\"; fi
if command -v kdialog >/dev/null 2>&1; then exec kdialog --password \"Ferrox needs administrator access\"; fi
for prog in ksshaskpass gnome-ssh-askpass lxqt-openssh-askpass ssh-askpass; do
  if command -v \"$prog\" >/dev/null 2>&1; then exec \"$prog\" \"Ferrox needs administrator access to open the TUN device\"; fi
done
printf '%s\n' \"no graphical password prompt is installed; run Ferrox with sudo\" >&2
exit 1
"
}

/// A log-file tail for the elevated engine's output: blocks on the live gate when no new bytes are there, EOFs only once the gate clears, so the shared `pump` loop (and its `Ok(0)` break) works unchanged over a file.
#[cfg(windows)]
struct TailReader {
    file: std::fs::File,
    gate: Arc<AtomicBool>,
}

#[cfg(windows)]
impl std::io::Read for TailReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            match self.file.read(buf) {
                Ok(0) => {
                    if !self.gate.load(Ordering::SeqCst) {
                        return Ok(0);
                    }
                    thread::sleep(Duration::from_millis(50));
                }
                other => return other,
            }
        }
    }
}

#[cfg(windows)]
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Quote one internally-generated path for the cmd wrapper: wrap in double quotes, doubling embedded quotes (our own paths never contain them).
#[cfg(windows)]
fn cmd_quote(path: &Path) -> String {
    format!("\"{}\"", path.display().to_string().replace('"', "\"\""))
}

/// Launch the engine elevated via ShellExecuteExW("runas") with output redirected to a log file the tail pump reads. The elevated child cannot be terminated by this GUI (medium integrity), so stop is stop-file-only here; the caller-visible contract matches the sudo path's.
#[cfg(windows)]
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn start_elevated_windows(
    binary: &Path,
    config_path: &Path,
    stop_path: &Path,
    settings: &Settings,
    socks_port: u16,
    events: &EventSink,
    cancel: &AtomicBool,
) -> Result<Engine, String> {
    use windows_sys::Win32::Foundation::ERROR_CANCELLED;
    use windows_sys::Win32::System::Threading::GetProcessId;
    use windows_sys::Win32::UI::Shell::{
        SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let log_path = crate::storage::runtime_dir()
        .join(format!("engine-{}-{socks_port}.log", std::process::id()));
    let _ = fs::remove_file(&log_path);
    let params = format!(
        "/c set FERROX_STOP_FILE={} && {} run -c {} > {} 2>&1",
        cmd_quote(stop_path),
        cmd_quote(binary),
        cmd_quote(config_path),
        cmd_quote(&log_path),
    );
    let verb = wide("runas");
    let file = wide("cmd.exe");
    let params_w = wide(&params);
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: verb.as_ptr(),
        lpFile: file.as_ptr(),
        lpParameters: params_w.as_ptr(),
        nShow: SW_HIDE,
        ..SHELLEXECUTEINFOW::default()
    };
    if unsafe { ShellExecuteExW(std::ptr::addr_of_mut!(info)) } == 0 {
        let error = std::io::Error::last_os_error();
        cleanup_run_files_with_log(stop_path, config_path, None, Some(&log_path));
        if error.raw_os_error() == Some(ERROR_CANCELLED.cast_signed()) {
            return Err(
                "the administrator prompt was declined; TUN mode was not started".to_owned(),
            );
        }
        return Err(format!(
            "cannot start the elevated engine ({error}); run an elevated terminal: {} run -c {}",
            binary.display(),
            config_path.display()
        ));
    }
    let handle = info.hProcess;
    if handle.is_null() {
        cleanup_run_files_with_log(stop_path, config_path, None, Some(&log_path));
        return Err("the elevated engine returned no process handle".to_owned());
    }
    let pid = unsafe { GetProcessId(handle) };
    let recent = Arc::new(Mutex::new(Vec::<String>::new()));
    let tun_ready_flag = Arc::new(AtomicBool::new(false));
    let tun_failed_flag = Arc::new(AtomicBool::new(false));
    let pump_live = Arc::new(AtomicBool::new(true));
    // The log file appears on the child's first output; wait briefly for it so the tail pump starts on a real file (its reader EOFs only on gate-close, so a late-created file opened empty is also fine — but an open failure must fail the start, not hang it).
    let log_file = {
        let wait_until = Instant::now() + Duration::from_secs(5);
        loop {
            match fs::File::open(&log_path) {
                Ok(file) => break file,
                Err(_) if Instant::now() < wait_until => thread::sleep(Duration::from_millis(50)),
                Err(error) => {
                    let _ = fs::write(stop_path, b"stop");
                    let mut child = EngineChild::Elevated {
                        handle: ProcessHandle(handle),
                    };
                    let _ = child.wait();
                    cleanup_run_files_with_log(stop_path, config_path, None, Some(&log_path));
                    return Err(format!(
                        "cannot open the elevated engine log {}: {error}",
                        log_path.display()
                    ));
                }
            }
        }
    };
    drain_pump_graveyard();
    let mut pumps = match pump(
        TailReader {
            file: log_file,
            gate: Arc::clone(&pump_live),
        },
        events.clone(),
        Arc::clone(&recent),
        false,
        Some(Arc::clone(&tun_ready_flag)),
        Some(Arc::clone(&tun_failed_flag)),
        Arc::clone(&pump_live),
    ) {
        Ok(handle) => vec![handle],
        Err(error) => {
            // Wait for the stop-file shutdown before cleanup deletes the file: deleting it first races the elevated engine's 100 ms watcher and orphans it.
            let _ = fs::write(stop_path, b"stop");
            let mut child = EngineChild::Elevated {
                handle: ProcessHandle(handle),
            };
            let _ = child.wait();
            cleanup_run_files_with_log(stop_path, config_path, None, Some(&log_path));
            return Err(format!("cannot start engine log pump: {error}"));
        }
    };
    let mut child = EngineChild::Elevated {
        handle: ProcessHandle(handle),
    };
    let needs_tun_line = settings.tun;
    let ready_timeout = Duration::from_secs(120);
    let deadline = Instant::now() + ready_timeout;
    let mut tun_seen = false;
    loop {
        if cancel.load(Ordering::Relaxed) {
            let _ = fs::write(stop_path, b"stop");
            let _ = child.wait();
            pump_live.store(false, Ordering::SeqCst);
            reap_pumps(std::mem::take(&mut pumps), Duration::from_secs(1));
            cleanup_run_files_with_log(stop_path, config_path, None, Some(&log_path));
            return Err("engine start cancelled".to_owned());
        }
        if let Ok(Some(status)) = child.try_wait() {
            let tail = recent_tail(&recent);
            pump_live.store(false, Ordering::SeqCst);
            reap_pumps(std::mem::take(&mut pumps), Duration::from_secs(1));
            cleanup_run_files_with_log(stop_path, config_path, None, Some(&log_path));
            return Err(format!(
                "the engine exited before serving ({status}){}{tail}",
                if tail.is_empty() { "" } else { ":\n" }
            ));
        }
        if needs_tun_line && tun_failed_flag.load(Ordering::Relaxed) {
            let _ = fs::write(stop_path, b"stop");
            let _ = child.wait();
            pump_live.store(false, Ordering::SeqCst);
            reap_pumps(std::mem::take(&mut pumps), Duration::from_secs(1));
            cleanup_run_files_with_log(stop_path, config_path, None, Some(&log_path));
            let tail = recent_tail(&recent);
            return Err(format!(
                "the TUN device failed to start{}",
                if tail.is_empty() {
                    String::new()
                } else {
                    format!(":\n{tail}")
                }
            ));
        }
        tun_seen |=
            needs_tun_line && (tun_ready_flag.load(Ordering::Relaxed) || tun_ready(&recent));
        let probe = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, socks_port));
        if std::net::TcpStream::connect_timeout(&probe, Duration::from_millis(120)).is_ok()
            && (!needs_tun_line || tun_seen)
        {
            if let Ok(Some(status)) = child.try_wait() {
                pump_live.store(false, Ordering::SeqCst);
                reap_pumps(std::mem::take(&mut pumps), Duration::from_secs(1));
                cleanup_run_files_with_log(stop_path, config_path, None, Some(&log_path));
                return Err(format!("the engine exited before serving ({status})"));
            }
            break;
        }
        if Instant::now() >= deadline {
            let _ = fs::write(stop_path, b"stop");
            let _ = child.wait();
            pump_live.store(false, Ordering::SeqCst);
            reap_pumps(std::mem::take(&mut pumps), Duration::from_secs(1));
            cleanup_run_files_with_log(stop_path, config_path, None, Some(&log_path));
            let tail = recent_tail(&recent);
            return Err(format!(
                "the engine did not answer on 127.0.0.1:{socks_port} within {} s and the TUN device never came up{}",
                ready_timeout.as_secs(),
                if tail.is_empty() {
                    String::new()
                } else {
                    format!(":\n{tail}")
                }
            ));
        }
        thread::sleep(Duration::from_millis(40));
    }
    events.log(
        LogLevel::Info,
        "engine",
        format!("{} serving as pid {pid}", binary.display()),
    );
    Ok(Engine {
        child: EngineChild::Elevated {
            handle: ProcessHandle(handle),
        },
        log_path: Some(log_path),
        pid,
        socks_port,
        kind: EngineKind::Ferrox,
        binary_path: binary.to_path_buf(),
        config_path: config_path.to_path_buf(),
        stop_path: stop_path.to_path_buf(),
        stopped: AtomicBool::new(false),
        recent,
        pumps,
        pump_live,
    })
}

fn spawn_pumps(
    child: &mut std::process::Child,
    events: &EventSink,
    recent: &Arc<Mutex<Vec<String>>>,
    ready: &Arc<AtomicBool>,
    failed: &Arc<AtomicBool>,
    live: &Arc<AtomicBool>,
) -> std::io::Result<Vec<std::thread::JoinHandle<()>>> {
    drain_pump_graveyard();
    let mut handles = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        handles.push(pump(
            stdout,
            events.clone(),
            Arc::clone(recent),
            false,
            Some(Arc::clone(ready)),
            Some(Arc::clone(failed)),
            Arc::clone(live),
        )?);
    }
    if let Some(stderr) = child.stderr.take() {
        match pump(
            stderr,
            events.clone(),
            Arc::clone(recent),
            true,
            None,
            Some(Arc::clone(failed)),
            Arc::clone(live),
        ) {
            Ok(handle) => handles.push(handle),
            Err(error) => {
                reap_pumps(handles, Duration::from_secs(1));
                return Err(error);
            }
        }
    }
    Ok(handles)
}

/// Join finished pumps within a bounded budget; anything still running after it is detached with its live gate already cleared by the caller, so it emits nothing further.
fn reap_pumps(mut handles: Vec<std::thread::JoinHandle<()>>, budget: Duration) {
    let deadline = Instant::now() + budget;
    loop {
        handles.retain(|handle| !handle.is_finished());
        if handles.is_empty() || Instant::now() >= deadline {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    // A pump wedged on a grandchild-held pipe outlives its budget: retain the handle in a graveyard drained opportunistically at the next spawn instead of dropping it (detach-and-forget repeated per restart).
    if !handles.is_empty()
        && let Ok(mut held) = pump_graveyard().lock()
    {
        held.append(&mut handles);
    }
}

static PUMP_GRAVEYARD: std::sync::OnceLock<std::sync::Mutex<Vec<std::thread::JoinHandle<()>>>> =
    std::sync::OnceLock::new();

fn pump_graveyard() -> &'static std::sync::Mutex<Vec<std::thread::JoinHandle<()>>> {
    PUMP_GRAVEYARD.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

/// Drain finished graveyard pump handles left by earlier reap timeouts; still-running ones stay retained.
fn drain_pump_graveyard() {
    if let Ok(mut held) = pump_graveyard().lock() {
        held.retain(|handle| !handle.is_finished());
    }
}

/// Whether one engine log line is terminal for a TUN start: the device could not open, the routes could not install, the handler ended, the inbound was refused by config, or the generic `tun inbound: failed:` line. Everything else under `tun inbound:` is a warning that precedes a healthy up (a direct lane, an ignored queue count, a stack fallback) and must not fail the start while the device is still opening.
fn tun_line_terminal(text: &str) -> bool {
    text.contains("could not open the device")
        || text.contains("could not install the routes")
        || text.contains("tun handler ended")
        || text.contains("tun inbound: failed:")
        || text.contains("system tun stack is Linux-only")
        || (text.starts_with("bad config") && text.contains("tun inbound"))
}

/// Fold one engine log line into the TUN ready/failed latches: the up line sets ready; a terminal line sets failed (and is never cleared by a later up-line).
fn note_tun_line(text: &str, ready: Option<&Arc<AtomicBool>>, failed: Option<&Arc<AtomicBool>>) {
    if text.starts_with("tun inbound: interface ")
        && text.contains(" up (stack ")
        && let Some(flag) = ready
    {
        flag.store(true, Ordering::Relaxed);
        // Warnings never latch failure (see tun_line_terminal), so there is nothing to clear here: a terminal line that arrived before the up-line stays latched, because some terminal prints (queue-spawn failure) are still followed by the ready line.
    }
    if tun_line_terminal(text)
        && let Some(flag) = failed
    {
        flag.store(true, Ordering::Relaxed);
    }
}

fn pump<R: std::io::Read + Send + 'static>(
    stream: R,
    events: EventSink,
    recent: Arc<Mutex<Vec<String>>>,
    stderr: bool,
    ready: Option<Arc<AtomicBool>>,
    failed: Option<Arc<AtomicBool>>,
    gate: Arc<AtomicBool>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    thread::Builder::new()
        .name("ferrox-engine-log".to_owned())
        .spawn(move || {
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            loop {
                line.clear();
                let mut limited = reader.by_ref().take(8192);
                match limited.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let mut text = line.trim_end().to_owned();
                        if line.len() >= 8192 && !line.ends_with('\n') {
                            text.push_str("…[truncated]");
                        }
                        if text.is_empty() {
                            continue;
                        }
                        note_tun_line(&text, ready.as_ref(), failed.as_ref());
                        if let Ok(mut lines) = recent.lock() {
                            if lines.len() >= 64 {
                                lines.remove(0);
                            }
                            lines.push(text.clone());
                        }
                        // A pump outliving its engine (grandchild holding the pipe) must not emit into a successor's log stream: the live gate closes at stop/reap.
                        if gate.load(Ordering::Relaxed) {
                            events.log(
                                if stderr {
                                    LogLevel::Warn
                                } else {
                                    LogLevel::Info
                                },
                                "engine",
                                text,
                            );
                        }
                    }
                }
            }
        })
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(format!(".tmp-{}", std::process::id()));
    let temporary = PathBuf::from(temporary);
    let result = (|| {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = options.open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

/// A binary worth executing: canonicalized, regular, executable, owned by this
/// user or root, and not writable by group or others.
fn checked_binary(path: &std::path::Path) -> Option<PathBuf> {
    let path = std::fs::canonicalize(path).ok()?;
    let meta = std::fs::metadata(&path).ok()?;
    if !meta.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let mode = meta.permissions().mode();
        if mode & 0o111 == 0 || mode & 0o022 != 0 {
            return None;
        }
        let owner = meta.uid();
        if owner != unsafe { libc::geteuid() } && owner != 0 {
            return None;
        }
    }
    Some(path)
}

/// Resolves the engine binary: an explicit path, then beside this executable,
/// then the app bundle's `Resources` directory, then `PATH`.
pub fn resolve_binary(kind: EngineKind, settings: &Settings) -> Result<PathBuf, String> {
    let names: &[&str] = match kind {
        EngineKind::Ferrox => &["ferrox-app", "ferrox"],
        EngineKind::SingBox => &["sing-box"],
    };
    let explicit = match kind {
        EngineKind::Ferrox => settings.engine_path.as_deref(),
        EngineKind::SingBox => settings.singbox_path.as_deref(),
    };
    if let Some(path) = explicit {
        let path = PathBuf::from(path);
        return checked_binary(&path).ok_or_else(|| {
            format!(
                "configured engine path {} is not a trusted executable",
                path.display()
            )
        });
    }
    let mut roots = Vec::new();
    let exe = std::env::current_exe().ok();
    if let Some(dir) = exe.as_deref().and_then(Path::parent) {
        roots.push(dir.to_path_buf());
        roots.push(dir.join("..").join("Resources"));
        if let Some(profile) = dir
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| matches!(*name, "debug" | "release"))
        {
            let mut ancestor = dir;
            for _ in 0..3 {
                let Some(parent) = ancestor.parent() else {
                    break;
                };
                roots.push(parent.join("target").join(profile));
                ancestor = parent;
            }
        }
    }
    if let Some(path) = std::env::var_os("PATH") {
        roots.extend(std::env::split_paths(&path));
    }
    for name in names {
        for root in &roots {
            let candidate = root.join(name);
            if let Some(path) = checked_binary(&candidate) {
                return Ok(path);
            }
            #[cfg(windows)]
            {
                let exe = root.join(format!("{name}.exe"));
                if let Some(path) = checked_binary(&exe) {
                    return Ok(path);
                }
            }
        }
    }
    Err(format!(
        "cannot find `{}` beside the client; build it with vpn-client/scripts/build.sh or set its path in Settings",
        names.join("` or `")
    ))
}

pub(crate) fn output_bounded(
    command: &mut Command,
    timeout: std::time::Duration,
    cap: usize,
) -> Result<std::process::Output, String> {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn().map_err(|error| error.to_string())?;
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    // Reader results arrive over channels: after a kill, a grandchild holding the inherited pipe can keep a reader blocked past EOF forever, and an unconditional join would hang the caller past its deadline. Detached readers are dropped with their pipes here; the buffered prefix already read is what a timed-out join would have waited for anyway.
    let (out_tx, out_rx) = std::sync::mpsc::channel::<Vec<u8>>();
    let (err_tx, err_rx) = std::sync::mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        use std::io::Read as _;
        let mut buf = Vec::new();
        if let Some(mut pipe) = stdout_pipe.take() {
            let _ = pipe.by_ref().take((cap + 1) as u64).read_to_end(&mut buf);
        }
        let _ = out_tx.send(buf);
    });
    std::thread::spawn(move || {
        use std::io::Read as _;
        let mut buf = Vec::new();
        if let Some(mut pipe) = stderr_pipe.take() {
            let _ = pipe.by_ref().take((cap + 1) as u64).read_to_end(&mut buf);
        }
        let _ = err_tx.send(buf);
    });
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err(format!("timed out after {}s", timeout.as_secs()));
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(error) => break Err(error.to_string()),
        }
    };
    let stdout = out_rx
        .recv_timeout(std::time::Duration::from_secs(1))
        .unwrap_or_default();
    let stderr = err_rx
        .recv_timeout(std::time::Duration::from_secs(1))
        .unwrap_or_default();
    let status = status?;
    if stdout.len() > cap || stderr.len() > cap {
        return Err("output too large".to_owned());
    }
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

/// Runs a ferrox-app utility subcommand (`uuid`, `wg`) and returns its stdout.
pub fn run_tool(args: &[&str], settings: &Settings) -> Result<String, String> {
    let binary = resolve_binary(EngineKind::Ferrox, settings)?;
    let output = output_bounded(
        Command::new(&binary).args(args),
        std::time::Duration::from_secs(20),
        1024 * 1024,
    )
    .map_err(|error| format!("cannot run {}: {error}", binary.display()))?;
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    if output.status.success() {
        Ok(text)
    } else {
        Err(text)
    }
}

/// Runs the engine's own `-test` over a document and returns its verdict.
pub fn validate(
    kind: EngineKind,
    config_json: &str,
    settings: &Settings,
) -> Result<String, String> {
    let binary = resolve_binary(kind, settings)?;
    let path = crate::storage::runtime_dir().join(format!("validate-{}.json", std::process::id()));
    write_private(&path, config_json.as_bytes())
        .map_err(|error| format!("cannot write {}: {error}", path.display()))?;
    let mut command = Command::new(&binary);
    match kind {
        EngineKind::Ferrox => {
            command.arg("-test").arg("-c").arg(&path);
        }
        EngineKind::SingBox => {
            command.arg("check").arg("-c").arg(&path);
        }
    }
    let output = output_bounded(
        &mut command,
        std::time::Duration::from_secs(20),
        1024 * 1024,
    );
    let _ = fs::remove_file(&path);
    let output = output.map_err(|error| format!("cannot run {}: {error}", binary.display()))?;
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    if output.status.success() {
        Ok(text)
    } else {
        Err(text)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::checked_binary;
    use super::note_tun_line;
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("ferrox-engine-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn a_binary_is_trusted_only_when_it_is_executable_and_not_group_writable() {
        let dir = temp_dir("trusted");
        let bin = dir.join("bin");
        std::fs::write(&bin, b"x").expect("write");
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        assert!(checked_binary(&bin).is_some());

        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o775)).expect("chmod");
        assert!(checked_binary(&bin).is_none(), "group-writable was trusted");

        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        assert!(checked_binary(&bin).is_none(), "non-executable was trusted");

        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let link = dir.join("link");
        symlink(&bin, &link).expect("symlink");
        assert!(
            checked_binary(&link).is_some(),
            "a symlink to a trusted file was refused"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A grandchild inheriting stdout must not hang the bounded-output caller past its deadline: readers detach on timeout instead of joining forever.
    #[cfg(unix)]
    #[test]
    fn output_bounded_returns_promptly_when_a_grandchild_holds_stdout() {
        use super::output_bounded;
        use std::time::Duration;
        let mut command = std::process::Command::new("sh");
        command.args(["-c", "sleep 30 & echo done"]);
        let started = std::time::Instant::now();
        let out = output_bounded(&mut command, Duration::from_millis(300), 1024)
            .expect("the bounded call returns");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "returned promptly instead of hanging on the grandchild-held pipe: {:?}",
            started.elapsed()
        );
        assert!(out.status.success(), "the exited shell succeeded");
    }

    /// A pump whose grandchild outlives the leader must not log into a successor's stream after reap: the live gate closes at reap and the bounded join does not hang on the held pipe.
    #[cfg(unix)]
    #[test]
    fn a_reaped_pump_does_not_log_after_its_engine_stops() {
        use std::os::unix::process::CommandExt as _;
        use std::time::Duration;
        let (sink, rx) = crate::bus::event_channel();
        let mut command = std::process::Command::new("sh");
        command
            .args(["-c", "(sleep 1; echo late-stale) & echo ready; exit 0"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .process_group(0);
        let mut child = command.spawn().expect("spawn");
        let recent = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let ready = Arc::new(AtomicBool::new(false));
        let failed = Arc::new(AtomicBool::new(false));
        let live = Arc::new(AtomicBool::new(true));
        let mut handles = super::spawn_pumps(&mut child, &sink, &recent, &ready, &failed, &live)
            .expect("pumps spawn");
        let saw_ready = {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            let mut found = false;
            while std::time::Instant::now() < deadline && !found {
                if let Ok(crate::bus::Event::Log(entry)) =
                    rx.recv_timeout(Duration::from_millis(200))
                {
                    found = entry.message == "ready";
                }
            }
            found
        };
        assert!(saw_ready, "the ready line lands before stop");
        let _ = child.wait();
        live.store(false, Ordering::SeqCst);
        let started = std::time::Instant::now();
        super::reap_pumps(std::mem::take(&mut handles), Duration::from_secs(1));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "reap returns inside its budget instead of joining a pipe held by a grandchild"
        );
        std::thread::sleep(Duration::from_millis(1500));
        let mut stale = false;
        while let Ok(event) = rx.try_recv() {
            if let crate::bus::Event::Log(entry) = event
                && entry.message.contains("late-stale")
            {
                stale = true;
            }
        }
        assert!(!stale, "no log line is emitted after the pump was reaped");
    }

    /// A benign pre-up warning must not latch failure at all: the start polls the flag while the up line is still in flight.
    #[test]
    fn a_warning_before_the_up_line_does_not_fail_the_tun() {
        let ready = Some(Arc::new(AtomicBool::new(false)));
        let failed = Some(Arc::new(AtomicBool::new(false)));
        note_tun_line(
            "tun inbound: the hybrid stack is unavailable (x), using the userspace stack",
            ready.as_ref(),
            failed.as_ref(),
        );
        assert!(
            !failed
                .as_ref()
                .expect("failed flag")
                .load(Ordering::Relaxed),
            "a pre-up warning does not latch failure"
        );
        note_tun_line(
            "tun inbound: interface ferrox0 up (stack loopback)",
            ready.as_ref(),
            failed.as_ref(),
        );
        assert!(
            ready.as_ref().expect("ready flag").load(Ordering::Relaxed),
            "the up line latches ready"
        );
        assert!(
            !failed
                .as_ref()
                .expect("failed flag")
                .load(Ordering::Relaxed),
            "the up line clears the earlier failure latch"
        );
    }

    /// The engine's own terminal lines still fail the start, and a handler end after the up line fails it too.
    #[test]
    fn a_terminal_line_fails_the_tun() {
        for line in [
            "tun inbound: failed: could not open",
            "tun inbound: could not open the device: permission denied",
            "tun inbound: could not install the routes: x",
        ] {
            let ready = Some(Arc::new(AtomicBool::new(false)));
            let failed = Some(Arc::new(AtomicBool::new(false)));
            note_tun_line(line, ready.as_ref(), failed.as_ref());
            assert!(
                failed
                    .as_ref()
                    .expect("failed flag")
                    .load(Ordering::Relaxed),
                "{line} must fail the start"
            );
        }
        let ready = Some(Arc::new(AtomicBool::new(false)));
        let failed = Some(Arc::new(AtomicBool::new(false)));
        note_tun_line(
            "tun inbound: interface ferrox0 up (stack loopback)",
            ready.as_ref(),
            failed.as_ref(),
        );
        note_tun_line("tun handler ended: eof", ready.as_ref(), failed.as_ref());
        assert!(
            failed
                .as_ref()
                .expect("failed flag")
                .load(Ordering::Relaxed),
            "a handler end after the up line fails the start"
        );
    }

    #[test]
    fn a_terminal_tun_line_latches_failure_and_a_direct_lane_warning_does_not() {
        let ready = Some(Arc::new(AtomicBool::new(false)));
        let failed = Some(Arc::new(AtomicBool::new(false)));
        note_tun_line(
            "tun inbound: `auto_route` captured the default route and this outbound dials destinations directly; bind its interface or exclude the servers it reaches",
            ready.as_ref(),
            failed.as_ref(),
        );
        assert!(
            !failed
                .as_ref()
                .expect("failed flag")
                .load(Ordering::Relaxed),
            "the always-on direct-lane warning does not fail a starting tunnel"
        );
        note_tun_line(
            "tun inbound: could not open the device: permission denied",
            ready.as_ref(),
            failed.as_ref(),
        );
        assert!(
            failed
                .as_ref()
                .expect("failed flag")
                .load(Ordering::Relaxed),
            "a terminal line latches failure"
        );
    }
}
