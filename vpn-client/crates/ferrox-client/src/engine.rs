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
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const READY_TIMEOUT: Duration = Duration::from_secs(8);
const STOP_TIMEOUT: Duration = Duration::from_secs(4);

#[derive(Debug)]
pub struct Engine {
    child: Child,
    pid: u32,
    socks_port: u16,
    kind: EngineKind,
    config_path: PathBuf,
    stopped: AtomicBool,
    recent: Arc<Mutex<Vec<String>>>,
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
        terminate(&mut self.child);
        let deadline = Instant::now() + STOP_TIMEOUT;
        while Instant::now() < deadline {
            match self.child.try_wait() {
                Ok(Some(_)) | Err(_) => break,
                Ok(None) => thread::sleep(Duration::from_millis(20)),
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_file(&self.config_path);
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

/// Spawns the engine and waits until its loopback inbound answers.
pub fn start(
    kind: EngineKind,
    config_json: &str,
    settings: &Settings,
    socks_port: u16,
    events: &EventSink,
) -> Result<Engine, String> {
    let binary = resolve_binary(kind, settings)?;
    let config_path = crate::storage::runtime_dir().join(crate::config::config_filename());
    write_private(&config_path, config_json.as_bytes())
        .map_err(|error| format!("cannot write {}: {error}", config_path.display()))?;

    let mut command = Command::new(&binary);
    command.arg("run").arg("-c").arg(&config_path);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        command.process_group(0);
    }
    let mut child = command.spawn().map_err(|error| {
        let _ = fs::remove_file(&config_path);
        format!("cannot start {}: {error}", binary.display())
    })?;
    let pid = child.id();
    let recent = Arc::new(Mutex::new(Vec::<String>::new()));
    if let Some(stdout) = child.stdout.take() {
        pump(stdout, events.clone(), Arc::clone(&recent), false);
    }
    if let Some(stderr) = child.stderr.take() {
        pump(stderr, events.clone(), Arc::clone(&recent), true);
    }

    let deadline = Instant::now() + READY_TIMEOUT;
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            let tail = recent
                .lock()
                .map_or_else(|_| String::new(), |lines| lines.join("\n"));
            let _ = fs::remove_file(&config_path);
            return Err(format!(
                "the engine exited before serving ({status}){}{tail}",
                if tail.is_empty() { "" } else { ":\n" }
            ));
        }
        let probe = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, socks_port));
        if std::net::TcpStream::connect_timeout(&probe, Duration::from_millis(120)).is_ok() {
            break;
        }
        if Instant::now() >= deadline {
            terminate(&mut child);
            let _ = child.wait();
            let _ = fs::remove_file(&config_path);
            return Err(format!(
                "the engine did not answer on 127.0.0.1:{socks_port} within {} s",
                READY_TIMEOUT.as_secs()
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
        child,
        pid,
        socks_port,
        kind,
        config_path,
        stopped: AtomicBool::new(false),
        recent,
    })
}

fn pump<R: std::io::Read + Send + 'static>(
    stream: R,
    events: EventSink,
    recent: Arc<Mutex<Vec<String>>>,
    stderr: bool,
) {
    thread::Builder::new()
        .name("ferrox-engine-log".to_owned())
        .spawn(move || {
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let text = line.trim_end().to_owned();
                        if text.is_empty() {
                            continue;
                        }
                        if let Ok(mut lines) = recent.lock() {
                            if lines.len() >= 64 {
                                lines.remove(0);
                            }
                            lines.push(text.clone());
                        }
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
        })
        .ok();
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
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
        if path.is_file() {
            return Ok(path);
        }
        return Err(format!(
            "configured engine path {} is not a file",
            path.display()
        ));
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
            if candidate.is_file() {
                return Ok(candidate);
            }
            #[cfg(windows)]
            {
                let exe = root.join(format!("{name}.exe"));
                if exe.is_file() {
                    return Ok(exe);
                }
            }
        }
    }
    Err(format!(
        "cannot find `{}`; set its path in Settings",
        names.join("` or `")
    ))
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
    let output = command.output();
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
