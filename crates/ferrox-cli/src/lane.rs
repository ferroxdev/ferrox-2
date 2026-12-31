//! One lane is one child process. The pid file is the truth about whether it is
//! alive; a log beside the config is where the engine says what it is doing.

use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

#[cfg(unix)]
use std::collections::HashSet;
#[cfg(unix)]
use std::sync::{Mutex, OnceLock, PoisonError};

use crate::args::die;
use crate::config::{Ports, front_listeners, fronts, port_of};
use crate::paths::{
    Paths, hand_back, read_line_checked, read_trim, read_trim_checked, secure_dir, write_private,
};

fn bin_name() -> &'static str {
    if cfg!(windows) {
        "ferrox-app.exe"
    } else {
        "ferrox-app"
    }
}

fn project_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map_or_default(Path::to_path_buf)
}

fn candidate_bin() -> PathBuf {
    let root = project_root();
    let cargo_target =
        std::env::var_os("CARGO_TARGET_DIR").map_or_else(|| root.join("target"), PathBuf::from);
    cargo_target.join("release").join(bin_name())
}

fn beside_bin() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(|parent| parent.join(bin_name())))
}

fn env_bin() -> Option<PathBuf> {
    std::env::var_os("FERROX_BIN").map(PathBuf::from)
}

fn resolve_bin() -> Option<PathBuf> {
    if let Some(path) = env_bin() {
        if let Some(checked) = crate::paths::checked_binary(&path) {
            return Some(checked);
        }
        eprintln!(
            "ferrox-cli: warning: FERROX_BIN={} is not a trusted executable; ignoring it",
            path.display()
        );
    }
    if let Some(path) = beside_bin().and_then(|path| crate::paths::checked_binary(&path)) {
        return Some(path);
    }
    crate::paths::checked_binary(&candidate_bin())
}

#[cfg(debug_assertions)]
fn cargo_binary() -> Option<PathBuf> {
    std::env::var_os("CARGO")
        .map(PathBuf::from)
        .and_then(|path| crate::paths::checked_binary(&path))
        .or_else(|| {
            std::env::var_os("HOME")
                .map(|home| PathBuf::from(home).join(".cargo").join("bin").join("cargo"))
                .and_then(|path| crate::paths::checked_binary(&path))
        })
}

pub fn require_bin() -> PathBuf {
    if let Some(path) = resolve_bin() {
        return path;
    }
    let built = candidate_bin();
    #[cfg(debug_assertions)]
    if project_root().join("Cargo.toml").exists() {
        if let Some(cargo) = cargo_binary() {
            eprintln!("building ferrox-app (release, one time)...");
            let status = Command::new(cargo)
                .args(["build", "--locked", "--release", "-p", "ferrox-app"])
                .current_dir(project_root())
                .status();
            if status.is_ok_and(|status| status.success())
                && let Some(checked) = crate::paths::checked_binary(&built)
            {
                return checked;
            }
        } else {
            eprintln!(
                "ferrox-cli: no trusted cargo to build ferrox-app; set CARGO or install it at ~/.cargo/bin/cargo"
            );
        }
    }
    die(&format!(
        "no binary at {}: unpack a release package beside this launcher, or build one: cargo build --release -p ferrox-app",
        built.display()
    ))
}

pub fn pid(paths: &Paths) -> Option<u32> {
    // Pid 0 is the process-group sentinel, not a lane: kill(0, 0) would probe (and a printed suggestion would signal) the caller's own group.
    read_trim(&paths.pid_file)
        .and_then(|text| text.parse().ok())
        .filter(|pid| *pid > 0)
}

pub fn alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        let Ok(pid) = i32::try_from(pid) else {
            return false;
        };
        if unsafe { libc::kill(pid, 0) } == 0 {
            return true;
        }
        // A TUN lane runs as root; an unprivileged `down` sees EPERM, and the pid still exists.
        std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, STILL_ACTIVE};
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return false;
        }
        let mut code = 0_u32;
        let ok = unsafe { GetExitCodeProcess(handle, &mut code) };
        unsafe { CloseHandle(handle) };
        ok != 0 && code == STILL_ACTIVE as u32
    }
}

pub fn running(paths: &Paths) -> bool {
    pid(paths).is_some_and(|pid| {
        if !alive(pid) {
            return false;
        }
        match process_exe(pid) {
            Some(_) => is_ferrox(paths, pid),
            // An unreadable `/proc/<pid>/exe` is another uid: the lane's own pid file still names it.
            None => cfg!(any(target_os = "linux", target_os = "macos")),
        }
    })
}

fn process_exe(pid: u32) -> Option<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_link(format!("/proc/{pid}/exe")).ok()
    }
    #[cfg(target_os = "macos")]
    {
        let output = Command::new("/bin/ps")
            .args(["-p", &pid.to_string(), "-o", "comm="])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let path = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        (!path.is_empty()).then(|| PathBuf::from(path))
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
        };
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return None;
        }
        let mut buffer = vec![0_u16; 32_768];
        let mut length = buffer.len() as u32;
        let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut length) };
        unsafe { CloseHandle(handle) };
        if ok == 0 {
            return None;
        }
        Some(PathBuf::from(String::from_utf16_lossy(
            &buffer[..length as usize],
        )))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = pid;
        None
    }
}

fn recorded_bin(paths: &Paths) -> PathBuf {
    read_trim(&bin_marker(paths))
        .filter(|text| !text.is_empty())
        .map_or_else(
            || resolve_bin().unwrap_or_else(candidate_bin),
            PathBuf::from,
        )
}

fn meta_bin(meta: &Path) -> Option<PathBuf> {
    read_trim(meta).and_then(|text| {
        text.lines()
            .find_map(|line| line.strip_prefix("bin="))
            .map(str::trim)
            .filter(|bin| !bin.is_empty())
            .map(PathBuf::from)
    })
}

fn recorded_bins(paths: &Paths) -> Vec<PathBuf> {
    let mut bins = vec![recorded_bin(paths)];
    let mut push = |bin: PathBuf| {
        if !bins.contains(&bin) {
            bins.push(bin);
        }
    };
    if let Some(overridden) = env_bin() {
        push(overridden);
    }
    let meta = paths.pid_file.with_extension("meta");
    if let Some(bin) = meta_bin(&meta) {
        push(bin);
    }
    bins
}

fn process_command(pid: u32) -> Option<String> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let output = Command::new("ps")
            .args(["-p", &pid.to_string(), "-ww", "-o", "command="])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let command = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        (!command.is_empty()).then_some(command)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = pid;
        None
    }
}

fn command_names_config(command: &str, cfg: &Path) -> bool {
    let raw = cfg.to_string_lossy();
    if !raw.is_empty() && command.contains(raw.as_ref()) {
        return true;
    }
    if let Ok(real) = std::fs::canonicalize(cfg) {
        let real = real.to_string_lossy();
        if real != raw && command.contains(real.as_ref()) {
            return true;
        }
    }
    raw.strip_prefix("/private/")
        .is_some_and(|stripped| command.contains(stripped))
}

fn command_binary_matches(command: &str, bins: &[PathBuf]) -> bool {
    command.split_whitespace().take(3).any(|token| {
        let name = token.rsplit(['/', '\\']).next().unwrap_or(token);
        if name == bin_name() {
            return true;
        }
        bins.iter()
            .any(|bin| token == bin.to_string_lossy() || same_exe(Path::new(token), bin))
    })
}

fn canonical_exe(path: &Path) -> PathBuf {
    if let Ok(canonical) = std::fs::canonicalize(path) {
        return canonical;
    }
    let text = path.to_string_lossy();
    let Some(stripped) = text.strip_suffix(" (deleted)") else {
        return path.to_path_buf();
    };
    let stripped = PathBuf::from(stripped);
    std::fs::canonicalize(&stripped).unwrap_or(stripped)
}

fn same_exe(actual: &Path, expected: &Path) -> bool {
    let actual = canonical_exe(actual);
    let expected = canonical_exe(expected);
    #[cfg(windows)]
    {
        actual
            .to_string_lossy()
            .eq_ignore_ascii_case(&expected.to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        actual == expected
    }
}

#[cfg(test)]
fn recognises(actual: &Path, recorded: &Path, overridden: Option<&Path>) -> bool {
    same_exe(actual, recorded) || overridden.is_some_and(|path| same_exe(actual, path))
}

fn is_ferrox(paths: &Paths, pid: u32) -> bool {
    let bins = recorded_bins(paths);
    let command_matches = || {
        process_command(pid).is_some_and(|command| {
            command_names_config(&command, &paths.cfg) && command_binary_matches(&command, &bins)
        })
    };
    if let Some(actual) = process_exe(pid) {
        if bins.iter().any(|bin| same_exe(&actual, bin)) {
            return true;
        }
        return command_matches();
    }
    !cfg!(any(target_os = "linux", target_os = "macos", windows)) || command_matches()
}

#[cfg(any(unix, windows))]
fn wait_exit(pid: u32, attempts: u32) -> bool {
    for _ in 0..attempts {
        if !alive(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    !alive(pid)
}

fn not_ferrox(paths: &Paths, pid: u32) -> String {
    format!(
        "process {pid} is not ferrox-app; it was not stopped. If the binary was renamed, set FERROX_BIN. Otherwise remove the stale pid file {}.",
        paths.pid_file.display()
    )
}

pub fn kill(paths: &Paths, pid: u32) -> Result<(), String> {
    if !is_ferrox(paths, pid) {
        return Err(not_ferrox(paths, pid));
    }
    #[cfg(unix)]
    {
        let process =
            i32::try_from(pid).map_err(|_| "the pid does not fit a process id".to_owned())?;
        if unsafe { libc::kill(process, libc::SIGTERM) } != 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(format!("cannot stop process {pid}: {error}"));
            }
            return Ok(());
        }
        if wait_exit(pid, 30) {
            return Ok(());
        }
        if !is_ferrox(paths, pid) {
            return Err(not_ferrox(paths, pid));
        }
        if unsafe { libc::kill(process, libc::SIGKILL) } != 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(format!("cannot stop process {pid}: {error}"));
            }
            return Ok(());
        }
        if !wait_exit(pid, 50) {
            return Err(format!(
                "process {pid} did not exit after SIGKILL; its pid file was kept."
            ));
        }
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_TERMINATE, TerminateProcess,
        };
        let handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
        if handle.is_null() {
            let error = std::io::Error::last_os_error();
            // ERROR_INVALID_PARAMETER: the pid left between `alive` and here, so there is nothing to stop.
            if error.raw_os_error() == Some(87) {
                return Ok(());
            }
            return Err(format!("cannot open process {pid} to stop it: {error}"));
        }
        let stopped = unsafe { TerminateProcess(handle, 1) };
        unsafe { CloseHandle(handle) };
        if stopped == 0 {
            let error = std::io::Error::last_os_error();
            if !wait_exit(pid, 5) {
                return Err(format!("cannot stop process {pid}: {error}"));
            }
        }
        if !wait_exit(pid, 50) {
            return Err(format!(
                "process {pid} did not exit after it was terminated; its pid file was kept."
            ));
        }
    }
    Ok(())
}

/// Hold the per-lane lifecycle lock across config writes, the running check, replacement and pid
/// publication, so two `up` calls cannot race to publish the same pid file.
#[cfg(unix)]
fn config_dir_is_private(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(path).is_ok_and(|meta| meta.permissions().mode().trailing_zeros() >= 6)
}

#[cfg(not(unix))]
fn config_dir_is_private(_path: &Path) -> bool {
    true
}

#[cfg(unix)]
pub struct LaneLock {
    file: Option<File>,
    key: PathBuf,
}

#[cfg(not(unix))]
pub type LaneLock = File;

#[cfg(unix)]
fn held_lanes() -> &'static Mutex<HashSet<PathBuf>> {
    static HELD: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    HELD.get_or_init(|| Mutex::new(HashSet::new()))
}

#[cfg(unix)]
fn try_record_lock(file: &File) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd as _;
    let mut lock: libc::flock = unsafe { std::mem::zeroed() };
    lock.l_type = libc::F_WRLCK as _;
    lock.l_whence = libc::SEEK_SET as _;
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETLK, &lock) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(all(unix, not(target_vendor = "apple")))]
fn lock_inherited(file: File) -> Result<File, (File, String)> {
    // A forked child shares this description until it execs, so wait that out while keeping the old flock for an older binary.
    let deadline = std::time::Instant::now() + Duration::from_millis(100);
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(std::fs::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => {
                return Err((
                    file,
                    format!(
                        "another ferrox-cli up is starting this lane ({error}); nothing was started."
                    ),
                ));
            }
        }
    }
}

#[cfg(unix)]
fn acquire_record(path: &Path) -> Result<(File, PathBuf), String> {
    let key = path.to_path_buf();
    let mut held = held_lanes().lock().unwrap_or_else(PoisonError::into_inner);
    if held.contains(&key) {
        return Err("another ferrox-cli up is starting this lane (already held in this process); nothing was started.".to_owned());
    }
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)
        .map_err(|error| format!("cannot open {}: {error}", path.display()))?;
    try_record_lock(&file).map_err(|error| {
        format!("another ferrox-cli up is starting this lane ({error}); nothing was started.")
    })?;
    held.insert(key.clone());
    Ok((file, key))
}

#[cfg(unix)]
impl Drop for LaneLock {
    fn drop(&mut self) {
        let mut held = held_lanes().lock().unwrap_or_else(PoisonError::into_inner);
        held.remove(&self.key);
        // Closing any fd releases this process's fcntl lock, so close only after the key is gone.
        drop(self.file.take());
    }
}

pub fn lock(paths: &Paths) -> Result<LaneLock, String> {
    if paths
        .conf_dir
        .symlink_metadata()
        .is_ok_and(|meta| meta.is_dir() && !config_dir_is_private(&paths.conf_dir))
    {
        return Err(format!(
            "{} is readable by other accounts; point FERROX_CONF_DIR at a private directory instead; nothing was started.",
            paths.conf_dir.display()
        ));
    }
    secure_dir(&paths.conf_dir)
        .map_err(|error| format!("cannot create the config dir: {error}"))?;
    secure_dir(&paths.state_dir)
        .map_err(|error| format!("cannot create the state dir: {error}"))?;
    if !config_dir_is_private(&paths.conf_dir) {
        return Err(format!(
            "{} is readable by other accounts; point FERROX_CONF_DIR at a private directory instead; nothing was started.",
            paths.conf_dir.display()
        ));
    }
    let path = paths.pid_file.with_extension("lock");
    #[cfg(all(unix, target_vendor = "apple"))]
    {
        acquire_record(&path).map(|(file, key)| LaneLock {
            file: Some(file),
            key,
        })
    }
    #[cfg(all(unix, not(target_vendor = "apple")))]
    {
        let (file, key) = acquire_record(&path)?;
        match lock_inherited(file) {
            Ok(file) => Ok(LaneLock {
                file: Some(file),
                key,
            }),
            Err((file, error)) => {
                let mut held = held_lanes().lock().unwrap_or_else(PoisonError::into_inner);
                held.remove(&key);
                drop(file);
                Err(error)
            }
        }
    }
    #[cfg(not(unix))]
    {
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|error| format!("cannot open {}: {error}", path.display()))?;
        file.try_lock().map_err(|error| {
            format!("another ferrox-cli up is starting this lane ({error}); nothing was started.")
        })?;
        Ok(file)
    }
}

fn port_lock_path(paths: &Paths) -> PathBuf {
    paths.state_dir.join("ports.lock")
}

/// Serialize the free-port scan and engine start across every lane sharing this state directory: a
/// lane that releases its probe before the next one scans can hand the same port to both.
pub fn port_lock(paths: &Paths) -> Result<File, String> {
    secure_dir(&paths.state_dir)
        .map_err(|error| format!("cannot create the state dir: {error}"))?;
    let path = port_lock_path(paths);
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&path)
        .map_err(|error| format!("cannot open {}: {error}", path.display()))?;
    file.lock()
        .map_err(|error| format!("cannot lock {}: {error}", path.display()))?;
    Ok(file)
}

fn register(paths: &Paths) -> Result<(), String> {
    secure_dir(&paths.state_dir)
        .map_err(|error| format!("cannot create the state dir: {error}"))?;
    let text = match read_trim_checked(&paths.lanes_file) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => {
            return Err(format!(
                "cannot read {}: {error}",
                paths.lanes_file.display()
            ));
        }
    };
    let conf = paths.conf_dir.to_string_lossy();
    if text.lines().any(|line| line == conf) {
        return Ok(());
    }
    let current = std::fs::metadata(&paths.lanes_file).map_or(0, |meta| meta.len());
    let addition = conf.len() as u64 + 1;
    if current.saturating_add(addition) > crate::paths::MAX_PRIVATE_BYTES {
        return Err(format!(
            "the lane registry {} would exceed {} bytes; nothing was started.",
            paths.lanes_file.display(),
            crate::paths::MAX_PRIVATE_BYTES
        ));
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&paths.lanes_file)
        .map_err(|error| format!("cannot append to {}: {error}", paths.lanes_file.display()))?;
    writeln!(file, "{conf}")
        .map_err(|error| format!("cannot append to {}: {error}", paths.lanes_file.display()))?;
    if file.metadata().map_or(current, |meta| meta.len()) > crate::paths::MAX_PRIVATE_BYTES {
        let _ = file.set_len(current);
        return Err(format!(
            "the lane registry {} exceeded {} bytes; the entry was rolled back.",
            paths.lanes_file.display(),
            crate::paths::MAX_PRIVATE_BYTES
        ));
    }
    Ok(())
}

fn config_marker(paths: &Paths) -> PathBuf {
    let name = paths.pid_file.file_stem().map_or_else(
        || String::from("lane"),
        |stem| stem.to_string_lossy().into_owned(),
    );
    paths.conf_dir.join(format!(".{name}.provenance"))
}

fn bin_marker(paths: &Paths) -> PathBuf {
    let name = paths.pid_file.file_stem().map_or_else(
        || String::from("lane"),
        |stem| stem.to_string_lossy().into_owned(),
    );
    paths.conf_dir.join(format!(".{name}.bin"))
}

pub fn remember_user_config(paths: &Paths) -> Result<(), String> {
    write_private(
        &config_marker(paths),
        &format!("{}\n", paths.cfg.to_string_lossy()),
    )
    .map_err(|error| {
        format!(
            "cannot record the lane config {}: {error}",
            paths.cfg.display()
        )
    })
}

pub fn forget_user_config(paths: &Paths) {
    let _ = std::fs::remove_file(config_marker(paths));
}

pub fn user_config(paths: &Paths) -> Option<PathBuf> {
    read_line_checked(&config_marker(paths))
        .ok()
        .filter(|text| !text.is_empty())
        .map(PathBuf::from)
}

pub fn adopt_config(paths: &mut Paths) {
    if let Some(cfg) = user_config(paths) {
        paths.cfg = cfg;
    }
}

pub fn start(bin: &Path, paths: &Paths, debug: bool, vpn: bool) -> Result<u32, String> {
    secure_dir(&paths.conf_dir)
        .map_err(|error| format!("cannot create the config dir: {error}"))?;
    secure_dir(&paths.state_dir)
        .map_err(|error| format!("cannot create the state dir: {error}"))?;
    let bin = canonical_exe(bin);
    let recorded = bin
        .to_str()
        .filter(|path| !path.contains('\n') && !path.contains('\r'));
    let Some(recorded) = recorded else {
        return Err(format!(
            "cannot record the lane binary {}: its path is not a single valid UTF-8 line",
            bin.display()
        ));
    };
    write_private(&bin_marker(paths), &format!("{recorded}\n"))
        .map_err(|error| format!("cannot record the lane binary {}: {error}", bin.display()))?;
    register(paths)?;
    let out = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&paths.log)
        .map_err(|error| format!("cannot open {}: {error}", paths.log.display()))?;
    hand_back(&paths.log);
    let err = out
        .try_clone()
        .map_err(|error| format!("cannot open {}: {error}", paths.log.display()))?;
    let _ = std::fs::remove_file(&paths.stop_file);
    #[cfg(unix)]
    let sudo = vpn && unsafe { libc::geteuid() } != 0;
    #[cfg(not(unix))]
    let sudo = {
        let _ = vpn;
        false
    };
    if sudo {
        authenticate_sudo()?;
        let _ = std::fs::remove_file(&paths.pid_file);
    }
    let mut command = if sudo {
        sudo_command(&bin, paths, debug)
    } else {
        direct_command(&bin, paths, debug)
    };
    command.stdin(Stdio::null()).stdout(out).stderr(err);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        command.creation_flags(0x0800_0000);
    }
    let mut child = command
        .spawn()
        .map_err(|error| format!("cannot start {}: {error}", bin.display()))?;
    let pid = if sudo {
        match wait_pid_file(paths, &mut child) {
            Ok(pid) => pid,
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = std::fs::remove_file(&paths.pid_file);
                return Err(format!("{error}; see {}", paths.log.display()));
            }
        }
    } else {
        let pid = child.id();
        if let Err(error) = write_private(&paths.pid_file, &format!("{pid}\n")) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("cannot write the pid file: {error}"));
        }
        pid
    };
    // Reap the engine when it exits, so `serve` sees it leave instead of looping on a zombie.
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(pid)
}

#[cfg(unix)]
fn authenticate_sudo() -> Result<(), String> {
    let status = Command::new(crate::paths::sudo_binary())
        .arg("-v")
        .status()
        .map_err(|error| {
            format!("--vpn needs root and sudo could not run: {error}; nothing was started.")
        })?;
    if status.success() {
        Ok(())
    } else {
        Err(
            "--vpn needs root; sudo could not authenticate, so the lane was not started."
                .to_owned(),
        )
    }
}

#[cfg(not(unix))]
fn authenticate_sudo() -> Result<(), String> {
    Ok(())
}

const PROXY_ENV: [&str; 6] = [
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
];

fn direct_command(bin: &Path, paths: &Paths, debug: bool) -> Command {
    let mut command = Command::new(bin);
    command
        .arg("run")
        .arg("-c")
        .arg(&paths.cfg)
        .env("FERROX_STOP_FILE", &paths.stop_file);
    for key in PROXY_ENV {
        command.env_remove(key);
    }
    if debug {
        command.env("FOXY_DEBUG", "1");
    }
    command
}

/// The app is the only privileged process: `sudo` runs a shell that records its
/// own pid (the app after `exec`) into the user-owned pid file and hands over.
#[cfg(unix)]
fn sudo_command(bin: &Path, paths: &Paths, debug: bool) -> Command {
    let mut command = Command::new(crate::paths::sudo_binary());
    command.arg("/usr/bin/env");
    command.arg(format!("FERROX_STOP_FILE={}", paths.stop_file.display()));
    for key in PROXY_ENV {
        command.arg(format!("{key}="));
    }
    // sudo resets HOME and drops the asset environment; carry them across so the engine finds its assets.
    for key in [
        "HOME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "FERROX_ASSET_DIR",
        "FERROX_CONF_DIR",
        "FERROX_STATE_DIR",
        "xray.location.asset",
        "XRAY_LOCATION_ASSET",
    ] {
        if let Some(value) = std::env::var_os(key) {
            command.arg(format!("{}={}", key, value.to_string_lossy()));
        }
    }
    if debug {
        command.arg("FOXY_DEBUG=1");
    }
    command
        .arg("/bin/sh")
        .arg("-c")
        .arg("set -C; echo $$ > \"$1\" || exit 1; shift; exec \"$@\"")
        .arg("ferrox-sudo")
        .arg(&paths.pid_file)
        .arg(bin)
        .arg("run")
        .arg("-c")
        .arg(&paths.cfg);
    command
}

#[cfg(not(unix))]
fn sudo_command(bin: &Path, paths: &Paths, debug: bool) -> Command {
    direct_command(bin, paths, debug)
}

#[cfg(unix)]
fn wait_pid_file(paths: &Paths, child: &mut std::process::Child) -> Result<u32, String> {
    for _ in 0..1200 {
        if let Some(pid) = pid(paths) {
            if std::fs::symlink_metadata(&paths.pid_file)
                .is_ok_and(|meta| meta.file_type().is_symlink())
            {
                return Err(format!(
                    "{} is a symlink; refusing to trust the pid it names",
                    paths.pid_file.display()
                ));
            }
            if alive(pid) {
                match process_exe(pid) {
                    Some(_) if !is_ferrox(paths, pid) => return Err(not_ferrox(paths, pid)),
                    _ => return Ok(pid),
                }
            }
            return Err(format!(
                "the privileged app exited before it served (pid {pid}); the TUN device may be unavailable"
            ));
        }
        if child.try_wait().ok().flatten().is_some() {
            return Err(
                "sudo did not start the app (a password prompt needs a terminal)".to_owned(),
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("sudo did not start the app (a password prompt needs a terminal)".to_owned())
}

#[cfg(not(unix))]
fn wait_pid_file(_paths: &Paths, _child: &mut std::process::Child) -> Result<u32, String> {
    Err("privileged start is Unix-only".to_owned())
}

#[cfg(unix)]
fn can_signal(pid: u32) -> bool {
    i32::try_from(pid).is_ok_and(|pid| unsafe { libc::kill(pid, 0) } == 0)
}

#[cfg(unix)]
fn sudo_ready() -> bool {
    Command::new(crate::paths::sudo_binary())
        .args(["-n", "true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

#[cfg(unix)]
fn sudo_prompt() -> bool {
    use std::io::IsTerminal;
    (std::io::stdin().is_terminal() || std::io::stderr().is_terminal())
        && Command::new(crate::paths::sudo_binary())
            .arg("-v")
            .status()
            .is_ok_and(|status| status.success())
}

#[cfg(unix)]
fn sudo_path(args: &[&str]) -> Option<PathBuf> {
    let read = || {
        let output = Command::new(crate::paths::sudo_binary())
            .args(args)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let path = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        (!path.is_empty()).then(|| PathBuf::from(path))
    };
    if let Some(path) = read() {
        return Some(path);
    }
    if sudo_ready() || !sudo_prompt() {
        return None;
    }
    read()
}

#[cfg(target_os = "linux")]
fn privileged_exe(pid: u32) -> Option<PathBuf> {
    let exe = format!("/proc/{pid}/exe");
    sudo_path(&["-n", "readlink", "-f", &exe])
}

#[cfg(target_os = "macos")]
fn privileged_exe(pid: u32) -> Option<PathBuf> {
    let pid_arg = pid.to_string();
    sudo_path(&["-n", "/bin/ps", "-p", &pid_arg, "-o", "comm="])
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn privileged_exe(_pid: u32) -> Option<PathBuf> {
    None
}

#[cfg(unix)]
fn privileged_is_ferrox(paths: &Paths, pid: u32) -> Option<bool> {
    let bins = recorded_bins(paths);
    privileged_exe(pid).map(|actual| bins.iter().any(|bin| same_exe(&actual, bin)))
}

#[cfg(unix)]
fn sudo_signal(pid: u32, signal: &str) -> bool {
    Command::new(crate::paths::sudo_binary())
        .args(["-n", "kill", signal, &pid.to_string()])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

#[cfg(unix)]
fn privileged_kill(pid: u32, signal: &str) -> bool {
    if sudo_signal(pid, signal) {
        return true;
    }
    if sudo_ready() || !sudo_prompt() {
        return false;
    }
    sudo_signal(pid, signal)
}

pub fn stop(paths: &Paths) -> Result<(), String> {
    let recorded = match read_trim_checked(&paths.pid_file) {
        Ok(text) => Some(text),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(format!("cannot read {}: {error}", paths.pid_file.display()));
        }
    };
    let pid = match recorded.as_deref() {
        Some("") | None => None,
        Some(text) => Some(text.parse::<u32>().map_err(|_| {
            format!(
                "{} does not name a process; the lane record is left in place",
                paths.pid_file.display()
            )
        })?),
    };
    if let Some(pid) = pid
        && alive(pid)
    {
        let executable = process_exe(pid);
        // A readable executable that is not ours is a stale pid: say so at once instead of spending the grace period on it. An unreadable one may be the root lane, which an unprivileged `down` still stops through the file.
        if executable.is_some() && !is_ferrox(paths, pid) {
            return Err(not_ferrox(paths, pid));
        }
        // The app restores the routes and exits on its own; the signal makes a same-user lane leave at once, while the stop file carries the root lane whose signal this account cannot send.
        let _ = write_private(&paths.stop_file, "stop\n");
        #[cfg(unix)]
        if is_ferrox(paths, pid)
            && let Ok(process) = i32::try_from(pid)
        {
            let _ = unsafe { libc::kill(process, libc::SIGTERM) };
        }
        #[cfg(any(unix, windows))]
        if !wait_exit(pid, 50) {
            #[cfg(unix)]
            if executable.is_none() || !can_signal(pid) {
                match privileged_is_ferrox(paths, pid) {
                    Some(true) => {}
                    Some(false) => return Err(not_ferrox(paths, pid)),
                    None => {
                        return Err(format!(
                            "process {pid} cannot be confirmed as ferrox-app without sudo; it was not stopped. Run 'sudo kill {pid}' if it is the lane."
                        ));
                    }
                }
                let _ = privileged_kill(pid, "-TERM");
                if !wait_exit(pid, 30) {
                    match privileged_is_ferrox(paths, pid) {
                        Some(true) => {}
                        Some(false) => return Err(not_ferrox(paths, pid)),
                        None => {
                            return Err(format!(
                                "process {pid} cannot be confirmed as ferrox-app for SIGKILL; it was terminated but not killed. Run 'sudo kill -9 {pid}' if it still runs."
                            ));
                        }
                    }
                    let _ = privileged_kill(pid, "-KILL");
                    if !wait_exit(pid, 10) {
                        return Err(format!(
                            "process {pid} did not stop; run 'sudo kill -9 {pid}' and then 'ferrox-cli down'."
                        ));
                    }
                }
            } else {
                kill(paths, pid)?;
            }
            #[cfg(windows)]
            kill(paths, pid)?;
        }
    }
    let _ = std::fs::remove_file(&paths.stop_file);
    match std::fs::remove_file(&paths.pid_file) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!(
            "cannot remove {}: {error}",
            paths.pid_file.display()
        )),
    }
}

enum Listener {
    Ready(Vec<SocketAddr>),
    Pending(std::sync::mpsc::Receiver<Vec<SocketAddr>>),
}

impl Listener {
    fn new(listen: &str, port: u16) -> Self {
        let listen = listen.trim();
        let host = listen
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(listen);
        match host.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) if ip.is_unspecified() => {
                Self::Ready(vec![SocketAddr::from((Ipv4Addr::LOCALHOST, port))])
            }
            Ok(IpAddr::V4(ip)) => Self::Ready(vec![SocketAddr::from((ip, port))]),
            Ok(IpAddr::V6(ip)) if ip.is_unspecified() => {
                Self::Ready(vec![SocketAddr::from((Ipv6Addr::LOCALHOST, port))])
            }
            Ok(IpAddr::V6(ip)) => Self::Ready(vec![SocketAddr::from((ip, port))]),
            Err(_) if host.is_empty() => Self::Ready(loopback_addresses(port)),
            Err(_) => {
                let (sender, receiver) = std::sync::mpsc::channel();
                let host = host.to_owned();
                let _ = std::thread::spawn(move || {
                    let addresses = (host.as_str(), port)
                        .to_socket_addrs()
                        .map_or_default(std::iter::Iterator::collect::<Vec<_>>);
                    let _ = sender.send(addresses);
                });
                Self::Pending(receiver)
            }
        }
    }

    fn addresses(&mut self) -> Vec<SocketAddr> {
        match self {
            Self::Ready(addresses) => addresses.clone(),
            Self::Pending(receiver) => match receiver.try_recv() {
                Ok(addresses) => {
                    *self = Self::Ready(addresses.clone());
                    addresses
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => Vec::new(),
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    *self = Self::Ready(Vec::new());
                    Vec::new()
                }
            },
        }
    }
}

fn loopback_addresses(port: u16) -> Vec<SocketAddr> {
    vec![
        SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
    ]
}

pub fn port_open(addresses: &[SocketAddr]) -> bool {
    addresses
        .iter()
        .any(|address| TcpStream::connect_timeout(address, Duration::from_millis(300)).is_ok())
}

pub fn wait_port(port: u16) -> bool {
    let addresses = loopback_addresses(port);
    for _ in 0..90 {
        if port_open(&addresses) {
            return true;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    false
}

pub fn wait_fronts(list: &str, ports: Ports, paths: &Paths) -> bool {
    let listeners = front_listeners(&paths.cfg, list);
    for front in fronts(list) {
        let listen = listeners
            .iter()
            .find(|(name, _)| name == &front)
            .map_or("", |(_, listen)| listen.as_str());
        let port = port_of(&front, ports);
        let mut listener = Listener::new(listen, port);
        let mut opened = false;
        for _ in 0..90 {
            if !running(paths) {
                return false;
            }
            if port_open(&listener.addresses()) {
                opened = true;
                break;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        if !opened || !running(paths) {
            return false;
        }
    }
    true
}

/// Whether a TUN log tail carries a terminal line: the device could not open, the routes could not install, the handler ended, the inbound was refused, or the generic `tun inbound: failed:` line. Warnings under the same prefix precede a healthy up and must not fail the wait.
fn tun_log_terminal(text: &str) -> bool {
    text.lines().any(|line| {
        line.contains("could not open the device")
            || line.contains("could not install the routes")
            || line.contains("tun handler ended")
            || line.contains("tun inbound: failed:")
            || line.contains("system tun stack is Linux-only")
            || (line.starts_with("bad config") && line.contains("tun inbound"))
    })
}

/// Wait for the app's readiness line: the device is open and its routes are in.
pub fn wait_tun(paths: &Paths) -> bool {
    for _ in 0..600 {
        let text = crate::read_tail(&paths.log, 1024 * 1024).text;
        if tun_log_terminal(&text) {
            return false;
        }
        if text
            .lines()
            .any(|line| line.starts_with("tun inbound: interface ") && line.contains(" up (stack "))
        {
            return true;
        }
        if !running(paths) {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

pub fn uptime(paths: &Paths) -> Option<String> {
    let created = std::fs::metadata(&paths.pid_file).ok()?.created().ok()?;
    let elapsed = created.elapsed().ok()?;
    let seconds = elapsed.as_secs();
    let hours = seconds / 3600;
    let minutes = (seconds % 3600) / 60;
    let seconds = seconds % 60;
    Some(if hours > 0 {
        format!("{hours}:{minutes:02}:{seconds:02}")
    } else {
        format!("{minutes}:{seconds:02}")
    })
}

pub fn foxy_configured(paths: &Paths) -> bool {
    read_trim(&paths.cfg)
        .is_some_and(|text| text.contains("\"protocol\"") && text.contains("\"foxy\""))
}

fn session_lane_is_ferrox(dir: &Path, name: &str, pid: u32) -> bool {
    let mut bins = Vec::new();
    if let Some(bin) = meta_bin(&dir.join(format!("{name}.meta"))) {
        bins.push(bin);
    }
    if let Some(bin) = env_bin() {
        bins.push(bin);
    }
    if let Some(bin) = beside_bin() {
        bins.push(bin);
    }
    bins.push(candidate_bin());
    let cfg = dir.join(format!("{name}.json"));
    let Some(command) = process_command(pid) else {
        return false;
    };
    if !command_names_config(&command, &cfg) {
        return false;
    }
    command_binary_matches(&command, &bins)
        || process_exe(pid).is_some_and(|actual| bins.iter().any(|bin| same_exe(&actual, bin)))
}

pub fn session_lanes(conf_dir: &Path) -> Vec<(String, u32)> {
    let dir = conf_dir.join("lanes");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let file_name = entry.file_name().to_string_lossy().into_owned();
        let Some(name) = file_name.strip_suffix(".pid") else {
            continue;
        };
        if name.is_empty() || name.starts_with('.') {
            continue;
        }
        let Some(pid) = read_trim(&entry.path())
            .and_then(|text| text.parse::<u32>().ok())
            .filter(|pid| *pid > 0)
        else {
            continue;
        };
        if alive(pid) && session_lane_is_ferrox(&dir, name, pid) {
            found.push((name.to_owned(), pid));
        }
    }
    found.sort();
    found
}

fn stop_session_pid(pid: u32, pid_file: &Path, dir: &Path, name: &str) -> Result<(), String> {
    #[cfg(not(unix))]
    let _ = dir;
    #[cfg(unix)]
    {
        let process =
            i32::try_from(pid).map_err(|_| "the pid does not fit a process id".to_owned())?;
        if unsafe { libc::kill(process, libc::SIGTERM) } != 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(format!("cannot stop session lane {name} ({pid}): {error}"));
            }
            return Ok(());
        }
        if wait_exit(pid, 50) {
            return Ok(());
        }
        if !session_lane_is_ferrox(dir, name, pid) {
            return Err(format!(
                "process {pid} is no longer session lane {name}; it was not killed"
            ));
        }
        if unsafe { libc::kill(process, libc::SIGKILL) } != 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(format!("cannot kill session lane {name} ({pid}): {error}"));
            }
            return Ok(());
        }
        if wait_exit(pid, 20) {
            return Ok(());
        }
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_TERMINATE, TerminateProcess,
        };
        let handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
        if handle.is_null() {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(87) {
                return Ok(());
            }
            return Err(format!("cannot open session lane {name} ({pid}): {error}"));
        }
        let stopped = unsafe { TerminateProcess(handle, 1) };
        unsafe { CloseHandle(handle) };
        if stopped == 0 {
            let error = std::io::Error::last_os_error();
            if !wait_exit(pid, 5) {
                return Err(format!("cannot stop session lane {name} ({pid}): {error}"));
            }
        }
        if wait_exit(pid, 50) {
            return Ok(());
        }
        let _ = dir;
    }
    Err(format!(
        "session lane {name} ({pid}) did not stop; its files were kept ({})",
        pid_file.display()
    ))
}

fn stop_session_lane(dir: &Path, name: &str) -> Result<(), String> {
    let pid_file = dir.join(format!("{name}.pid"));
    let meta_file = dir.join(format!("{name}.meta"));
    let cfg_file = dir.join(format!("{name}.json"));
    if pid_file.exists() {
        let text = read_trim_checked(&pid_file)
            .map_err(|error| format!("cannot read {}: {error}", pid_file.display()))?;
        let pid = match text.parse::<u32>() {
            Ok(pid) if pid > 0 => pid,
            _ => {
                return Err(format!(
                    "{} does not name a process; the session lane record is left in place",
                    pid_file.display()
                ));
            }
        };
        if alive(pid) && session_lane_is_ferrox(dir, name, pid) {
            stop_session_pid(pid, &pid_file, dir, name)?;
        }
    }
    for path in [&pid_file, &meta_file, &cfg_file] {
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("cannot remove {}: {error}", path.display())),
        }
    }
    Ok(())
}

/// Stop and clean up the per-session lanes under `<conf_dir>/lanes`, leaving logs and tokens in place.
pub fn stop_session_lanes(conf_dir: &Path) -> Result<(), String> {
    let dir = conf_dir.join("lanes");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Ok(());
    };
    let mut names = std::collections::BTreeSet::new();
    for entry in entries.flatten() {
        let file_name = entry.file_name().to_string_lossy().into_owned();
        for suffix in [".pid", ".meta"] {
            if let Some(name) = file_name.strip_suffix(suffix)
                && !name.is_empty()
                && !name.starts_with('.')
            {
                names.insert(name.to_owned());
            }
        }
    }
    let mut first = None;
    for name in names {
        if let Err(error) = stop_session_lane(&dir, &name)
            && first.is_none()
        {
            first = Some(error);
        }
    }
    first.map_or(Ok(()), Err)
}

pub fn other_lanes(paths: &Paths) -> Vec<(String, u32)> {
    let mut lanes = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&paths.conf_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(rest) = name.strip_prefix("lane-") else {
                continue;
            };
            let Some(instance) = rest.strip_suffix(".pid") else {
                continue;
            };
            if let Some(pid) = read_trim(&entry.path()).and_then(|text| text.parse().ok()) {
                let lane_paths = Paths::with_dirs(
                    paths.conf_dir.clone(),
                    paths.state_dir.clone(),
                    Some(instance),
                );
                if alive(pid) && is_ferrox(&lane_paths, pid) {
                    lanes.push((instance.to_owned(), pid));
                }
            }
        }
    }
    for (name, pid) in session_lanes(&paths.conf_dir) {
        lanes.push((format!("lanes/{name}"), pid));
    }
    lanes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn free_within(path: &std::path::Path) -> bool {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        loop {
            let probe = OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .unwrap();
            if probe.try_lock().is_ok() {
                return true;
            }
            if std::time::Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    #[test]
    fn lanes_in_one_root_share_the_port_probe_lock() {
        let root = std::env::temp_dir().join(format!("ferrox-ports-{}", std::process::id()));
        let one = Paths::with_dirs(root.clone(), root.join("state"), Some("one"));
        let two = Paths::with_dirs(root.clone(), root.join("state"), Some("two"));
        let held = port_lock(&one).unwrap();
        let probe = OpenOptions::new()
            .read(true)
            .write(true)
            .open(port_lock_path(&two))
            .unwrap();
        assert!(probe.try_lock().is_err());
        drop(probe);
        drop(held);
        assert!(free_within(&port_lock_path(&two)));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn lanes_in_two_roots_sharing_state_share_the_port_probe_lock() {
        let root = std::env::temp_dir().join(format!("ferrox-ports-roots-{}", std::process::id()));
        let one = Paths::with_dirs(root.join("one"), root.join("state"), None);
        let two = Paths::with_dirs(root.join("two"), root.join("state"), None);
        let held = port_lock(&one).unwrap();
        let probe = OpenOptions::new()
            .read(true)
            .write(true)
            .open(port_lock_path(&two))
            .unwrap();
        assert!(probe.try_lock().is_err());
        drop(probe);
        drop(held);
        assert!(free_within(&port_lock_path(&two)));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_config_marker_preserves_a_trailing_space_in_the_path() {
        let root = std::env::temp_dir().join(format!("ferrox-config-space-{}", std::process::id()));
        let mut paths = Paths::with_dirs(root.join("conf"), root.join("state"), Some("work"));
        paths.cfg = root.join("custom.json ");
        remember_user_config(&paths).unwrap();
        assert_eq!(user_config(&paths), Some(paths.cfg.clone()));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn an_open_port_without_a_running_engine_is_not_ready() {
        let root = std::env::temp_dir().join(format!("ferrox-no-engine-{}", std::process::id()));
        let paths = Paths::with_dirs(root.join("conf"), root.join("state"), Some("work"));
        std::fs::create_dir_all(&paths.conf_dir).unwrap();
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        std::fs::write(
            &paths.cfg,
            format!(
                r#"{{"inbounds":[{{"protocol":"socks","listen":"127.0.0.1","port":{port}}}]}}"#
            ),
        )
        .unwrap();
        let ports = Ports {
            socks: port,
            http: 0,
            mixed: 0,
        };
        assert!(!wait_fronts("socks", ports, &paths));
        drop(listener);
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn an_existing_shared_config_dir_is_refused_not_repermissioned() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = std::env::temp_dir().join(format!("ferrox-shared-conf-{}", std::process::id()));
        let paths = Paths::with_dirs(root.join("conf"), root.join("state"), Some("work"));
        std::fs::create_dir_all(&paths.conf_dir).unwrap();
        std::fs::create_dir_all(&paths.state_dir).unwrap();
        std::fs::set_permissions(&paths.conf_dir, std::fs::Permissions::from_mode(0o770)).unwrap();
        assert!(lock(&paths).is_err());
        assert_eq!(
            std::fs::metadata(&paths.conf_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o770
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_user_config_marker_round_trips_and_can_be_forgotten() {
        let root = std::env::temp_dir().join(format!("ferrox-config-{}", std::process::id()));
        let mut paths = Paths::with_dirs(root.join("conf"), root.join("state"), Some("work"));
        paths.cfg = root.join("custom.json");
        remember_user_config(&paths).unwrap();
        assert_eq!(user_config(&paths), Some(paths.cfg.clone()));
        let mut adopted = Paths::with_dirs(root.join("conf"), root.join("state"), Some("work"));
        adopt_config(&mut adopted);
        assert_eq!(adopted.cfg, paths.cfg);
        forget_user_config(&paths);
        assert_eq!(user_config(&paths), None);
        let _ = std::fs::remove_dir_all(root);
    }

    /// Only a missing record means "already stopped"; an unreadable one must be kept so a later
    /// `down` still knows a lane may be running.
    #[test]
    fn an_unreadable_pid_record_is_not_removed() {
        let root = std::env::temp_dir().join(format!(
            "ferrox-unreadable-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let paths = Paths::with_dirs(root.join("conf"), root.join("state"), None);
        std::fs::create_dir_all(&paths.conf_dir).expect("the config directory");
        std::fs::write(
            &paths.pid_file,
            vec![b'x'; crate::paths::MAX_PRIVATE_BYTES as usize + 1],
        )
        .expect("an oversized pid record");
        let error = stop(&paths).expect_err("an unreadable record cannot be stopped");
        assert!(
            error.contains(&paths.pid_file.display().to_string()),
            "the refusal names the pid file: {error}"
        );
        assert!(
            paths.pid_file.exists(),
            "the unreadable record is left in place"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn a_live_foreign_pid_is_kept_for_retry() {
        let root = std::env::temp_dir().join(format!("ferrox-foreign-{}", std::process::id()));
        let paths = Paths::with_dirs(root.join("conf"), root.join("state"), None);
        let current = std::process::id();
        assert!(
            !is_ferrox(&paths, current),
            "the test process looks like the lane"
        );
        write_private(&paths.pid_file, &format!("{current}\n")).unwrap();
        assert!(!running(&paths));
        let started = std::time::Instant::now();
        let error = stop(&paths).expect_err("a foreign pid is not stopped");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "a foreign pid is refused without the stop grace period"
        );
        assert!(
            error.contains(&paths.pid_file.display().to_string()),
            "the refusal names the pid file: {error}"
        );
        assert_eq!(pid(&paths), Some(current));
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn a_live_lane_is_signalled_instead_of_waiting_for_the_stop_file() {
        let root = std::env::temp_dir().join(format!("ferrox-signal-{}", std::process::id()));
        let paths = Paths::with_dirs(root.join("conf"), root.join("state"), None);
        let mut child = Command::new("sleep")
            .arg("60")
            .spawn()
            .expect("spawn sleep");
        let pid = child.id();
        let executable = process_exe(pid).expect("the child executable");
        write_private(&paths.pid_file, &format!("{pid}\n")).unwrap();
        write_private(&bin_marker(&paths), &format!("{}\n", executable.display())).unwrap();
        let reaper = std::thread::spawn(move || child.wait());
        let started = std::time::Instant::now();
        stop(&paths).expect("the lane stops");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "a same-user lane leaves on SIGTERM, not after the stop-file grace"
        );
        assert!(!alive(pid), "the lane process exited");
        let _ = reaper.join().expect("reaper");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_lane_is_recognised_by_its_recorded_or_overridden_binary() {
        let root = std::env::temp_dir().join(format!("ferrox-rename-{}", std::process::id()));
        let paths = Paths::with_dirs(root.join("conf"), root.join("state"), None);
        let recorded = root.join("ferrox-app");
        let overridden = root.join("renamed-ferrox-app");
        write_private(&bin_marker(&paths), &format!("{}\n", recorded.display())).unwrap();
        assert_eq!(recorded_bin(&paths), recorded);
        assert!(recognises(&recorded, &recorded, None));
        assert!(!recognises(&overridden, &recorded, None));
        assert!(recognises(&recorded, &recorded, Some(&overridden)));
        assert!(recognises(&overridden, &recorded, Some(&overridden)));
        assert!(!recognises(
            &root.join("other"),
            &recorded,
            Some(&overridden)
        ));
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn a_lane_is_recognised_from_the_binary_its_meta_records() {
        let root = std::env::temp_dir().join(format!("ferrox-meta-bin-{}", std::process::id()));
        let paths = Paths::with_dirs(root.join("conf"), root.join("state"), None);
        std::fs::create_dir_all(&paths.conf_dir).unwrap();
        let mut child = Command::new("sleep")
            .arg("60")
            .spawn()
            .expect("spawn sleep");
        let pid = child.id();
        let executable = process_exe(pid).expect("the child executable");
        write_private(&paths.pid_file, &format!("{pid}\n")).unwrap();
        write_private(
            &paths.pid_file.with_extension("meta"),
            &format!(
                "config={}\nfronts=socks\ngenerated=1\nbin={}\n",
                paths.cfg.display(),
                executable.display()
            ),
        )
        .unwrap();
        let reaper = std::thread::spawn(move || child.wait());
        assert!(
            running(&paths),
            "the meta's recorded binary identifies the lane"
        );
        stop(&paths).expect("the lane stops");
        let _ = reaper.join().expect("reaper");
        assert!(!alive(pid));
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn session_lanes_are_discovered_and_stopped_while_reused_pids_are_left_alone() {
        let root = std::env::temp_dir().join(format!("ferrox-session-lane-{}", std::process::id()));
        let paths = Paths::with_dirs(root.join("conf"), root.join("state"), None);
        let lanes = paths.conf_dir.join("lanes");
        std::fs::create_dir_all(&lanes).unwrap();
        std::fs::create_dir_all(&paths.state_dir).unwrap();
        let cfg = lanes.join("live.json");
        std::fs::write(&cfg, "{}").unwrap();
        std::fs::write(lanes.join("live.log"), "foxy: allowance 50.0 GiB\n").unwrap();
        std::fs::write(lanes.join("live-token.json"), "{}\n").unwrap();
        let mut child = Command::new("sh")
            .args([
                "-c",
                "trap 'kill \"$child\" 2>/dev/null; exit 0' TERM; sleep 60 & child=$!; wait \"$child\"",
                "ferrox-app",
                "run",
                "-c",
            ])
            .arg(&cfg)
            .spawn()
            .expect("spawn live session lane");
        let pid = child.id();
        let executable = process_exe(pid).expect("the child executable");
        write_private(&lanes.join("live.pid"), &format!("{pid}\n")).unwrap();
        write_private(
            &lanes.join("live.meta"),
            &format!("name=live\nbin={}\n", executable.display()),
        )
        .unwrap();
        let reaper = std::thread::spawn(move || child.wait());
        let mut stale = Command::new("sleep")
            .arg("60")
            .spawn()
            .expect("spawn stale process");
        let stale_pid = stale.id();
        write_private(&lanes.join("stale.pid"), &format!("{stale_pid}\n")).unwrap();
        write_private(&lanes.join("stale.meta"), "name=stale\n").unwrap();
        std::fs::write(lanes.join("stale.json"), "{}").unwrap();

        assert_eq!(
            session_lanes(&paths.conf_dir),
            vec![("live".to_owned(), pid)],
            "only the live session lane is reported"
        );
        stop_session_lanes(&paths.conf_dir).expect("session lanes stop");
        let _ = reaper.join().expect("reaper");
        assert!(!alive(pid), "the live session lane exited");
        assert!(alive(stale_pid), "a reused pid was not signalled");
        for gone in [
            "live.pid",
            "live.meta",
            "live.json",
            "stale.pid",
            "stale.meta",
            "stale.json",
        ] {
            assert!(!lanes.join(gone).exists(), "{gone} was removed");
        }
        assert!(lanes.join("live.log").exists(), "the log is kept");
        assert!(
            lanes.join("live-token.json").exists(),
            "the session token is kept"
        );
        let _ = stale.kill();
        let _ = stale.wait();
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_configured_listener_address_is_probed_where_it_listens() {
        assert_eq!(
            Listener::new("127.0.0.2", 1080).addresses(),
            [SocketAddr::from(([127, 0, 0, 2], 1080))]
        );
        assert_eq!(
            Listener::new("[::1]", 1080).addresses(),
            [SocketAddr::from((Ipv6Addr::LOCALHOST, 1080))]
        );
        assert_eq!(
            Listener::new("", 1080).addresses(),
            [
                SocketAddr::from((Ipv4Addr::LOCALHOST, 1080)),
                SocketAddr::from((Ipv6Addr::LOCALHOST, 1080))
            ]
        );
        assert_eq!(
            Listener::new("0.0.0.0", 1080).addresses(),
            [SocketAddr::from((Ipv4Addr::LOCALHOST, 1080))]
        );
        assert_eq!(
            Listener::new("[::]", 1080).addresses(),
            [SocketAddr::from((Ipv6Addr::LOCALHOST, 1080))]
        );
    }

    #[cfg(unix)]
    fn lock_root(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("ferrox-lane-{name}-{}", std::process::id()))
    }

    #[cfg(unix)]
    #[test]
    fn a_second_lane_lock_in_this_process_is_refused() {
        let root = lock_root("held");
        let paths = Paths::with_dirs(root.join("conf"), root.join("state"), None);
        let held = lock(&paths).unwrap();
        assert!(lock(&paths).is_err());
        drop(held);
        assert!(lock(&paths).is_ok());
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn a_forked_child_does_not_keep_the_lane_lock() {
        let root = lock_root("fork");
        let paths = Paths::with_dirs(root.join("conf"), root.join("state"), None);
        let held = lock(&paths).unwrap();
        let child = unsafe { libc::fork() };
        assert!(child >= 0);
        if child == 0 {
            unsafe { libc::usleep(20_000) };
            unsafe { libc::_exit(0) };
        }
        drop(held);
        let again = lock(&paths);
        let mut status = 0;
        unsafe { libc::waitpid(child, &mut status, 0) };
        assert!(
            again.is_ok(),
            "a child forked while the lane was held must not pin the lock"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn an_older_flock_holder_is_still_refused() {
        let root = lock_root("older");
        let paths = Paths::with_dirs(root.join("conf"), root.join("state"), None);
        drop(lock(&paths).unwrap());
        let path = paths.pid_file.with_extension("lock");
        let older = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        older.try_lock().unwrap();
        assert!(lock(&paths).is_err());
        drop(older);
        assert!(lock(&paths).is_ok());
        let _ = std::fs::remove_dir_all(root);
    }
}
