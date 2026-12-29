//! Where a lane keeps its config, pid, log and proxy transaction. The release
//! package owns no repository, so the paths are the platform's own per-user
//! directories, and `FERROX_CONF_DIR`/`FERROX_STATE_DIR` can move them.

use std::fs::OpenOptions;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP: AtomicU64 = AtomicU64::new(0);

pub const MAX_PRIVATE_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct Paths {
    pub conf_dir: PathBuf,
    pub state_dir: PathBuf,
    pub cfg: PathBuf,
    pub pid_file: PathBuf,
    pub log: PathBuf,
    pub stop_file: PathBuf,
    pub proxy_ports: PathBuf,
    pub proxy_state: PathBuf,
    pub supervisor_file: PathBuf,
    pub supervisor_pid: PathBuf,
    pub location_file: PathBuf,
    pub locations_file: PathBuf,
    pub psiphon_location: PathBuf,
    pub psiphon_locations: PathBuf,
    pub veepn_location: PathBuf,
    pub veepn_locations: PathBuf,
    pub opera_state: PathBuf,
    pub opera_api_cache: PathBuf,
    pub opera_location: PathBuf,
    pub opera_locations: PathBuf,
    pub warp_identity: PathBuf,
    pub psiphon_dir: PathBuf,
    pub lanes_file: PathBuf,
    pub proxy_owner: PathBuf,
    pub creds: PathBuf,
    pub token_file: PathBuf,
}

/// The invoking account's home when `sudo` raised this process: `sudo` resets
/// `HOME` to the target account, so credentials saved without it would vanish.
#[cfg(unix)]
fn passwd_home(uid: Option<u32>, name: Option<&str>) -> Option<PathBuf> {
    use std::ffi::{CStr, CString};

    let mut info: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buffer = vec![0 as libc::c_char; 16 * 1024];
    let mut found: *mut libc::passwd = std::ptr::null_mut();
    let result = if let Some(uid) = uid {
        unsafe {
            libc::getpwuid_r(
                uid as libc::uid_t,
                &mut info,
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut found,
            )
        }
    } else {
        let name = CString::new(name?).ok()?;
        unsafe {
            libc::getpwnam_r(
                name.as_ptr(),
                &mut info,
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut found,
            )
        }
    };
    if result != 0 || found.is_null() || info.pw_dir.is_null() {
        return None;
    }
    let home = unsafe { CStr::from_ptr(info.pw_dir) }.to_str().ok()?;
    (!home.is_empty()).then(|| PathBuf::from(home))
}

#[cfg(unix)]
pub(crate) fn sudo_home() -> Option<PathBuf> {
    let uid = std::env::var("SUDO_UID")
        .ok()
        .and_then(|uid| uid.parse::<u32>().ok());
    let name = std::env::var("SUDO_USER").ok();
    if uid.is_none() && name.is_none() {
        return None;
    }
    passwd_home(uid, name.as_deref())
}

/// A root CLI started through `sudo` hands its files back to the invoking
/// account, so a later unprivileged `status` and `down` can read and remove them.
#[cfg(unix)]
pub fn hand_back(path: &Path) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt as _;

    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let Some(uid) = std::env::var("SUDO_UID")
        .ok()
        .and_then(|uid| uid.parse::<u32>().ok())
    else {
        return;
    };
    let gid = std::env::var("SUDO_GID")
        .ok()
        .and_then(|gid| gid.parse::<u32>().ok());
    let Ok(path) = CString::new(path.as_os_str().as_bytes()) else {
        return;
    };
    let _ = unsafe {
        libc::lchown(
            path.as_ptr(),
            uid as libc::uid_t,
            gid.map_or(libc::gid_t::MAX, |gid| gid as libc::gid_t),
        )
    };
}

#[cfg(not(unix))]
pub fn hand_back(_path: &Path) {}

/// An environment directory only counts when it is absolute: an empty or relative value must not relocate config and credentials into the working directory.
fn absolute_dir(value: Option<std::ffi::OsString>) -> Option<PathBuf> {
    value
        .filter(|value| Path::new(value).is_absolute())
        .map(PathBuf::from)
}

fn home() -> PathBuf {
    #[cfg(unix)]
    if unsafe { libc::geteuid() } == 0
        && let Some(home) = sudo_home()
    {
        return home;
    }
    if let Some(home) = absolute_dir(std::env::var_os("HOME"))
        .or_else(|| absolute_dir(std::env::var_os("USERPROFILE")))
    {
        return home;
    }
    #[cfg(unix)]
    if let Some(home) = passwd_home(Some(unsafe { libc::geteuid() }), None) {
        return home;
    }
    PathBuf::from(".")
}

fn conf_root() -> PathBuf {
    if let Some(dir) = absolute_dir(std::env::var_os("FERROX_CONF_DIR")) {
        return dir;
    }
    if cfg!(windows)
        && let Some(base) = absolute_dir(std::env::var_os("APPDATA"))
    {
        return base.join("ferrox");
    }
    if let Some(base) = absolute_dir(std::env::var_os("XDG_CONFIG_HOME")) {
        return base.join("ferrox");
    }
    home().join(".config").join("ferrox")
}

fn state_root() -> PathBuf {
    if let Some(dir) = absolute_dir(std::env::var_os("FERROX_STATE_DIR")) {
        return dir;
    }
    if cfg!(windows)
        && let Some(base) = absolute_dir(std::env::var_os("LOCALAPPDATA"))
    {
        return base.join("ferrox");
    }
    if cfg!(target_os = "macos") {
        return home()
            .join("Library")
            .join("Application Support")
            .join("ferrox");
    }
    if let Some(base) = absolute_dir(std::env::var_os("XDG_STATE_HOME")) {
        return base.join("ferrox");
    }
    home().join(".local").join("state").join("ferrox")
}

fn credential_path(conf_dir: &Path, named: Option<std::ffi::OsString>) -> PathBuf {
    named
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .unwrap_or_else(|| conf_dir.join("credentials"))
}

impl Paths {
    pub fn new(instance: Option<&str>) -> Self {
        Self::with_dirs(conf_root(), state_root(), instance)
    }

    pub fn with_dirs(conf_dir: PathBuf, state_dir: PathBuf, instance: Option<&str>) -> Self {
        let suffix = instance.map_or_else(String::new, |name| format!("-{name}"));
        let creds = credential_path(&conf_dir, std::env::var_os("FOXY_CREDENTIALS"));
        Self {
            cfg: conf_dir.join(format!("lane{suffix}.json")),
            pid_file: conf_dir.join(format!("lane{suffix}.pid")),
            log: conf_dir.join(format!("lane{suffix}.log")),
            stop_file: state_dir.join(format!("lane{suffix}.stop")),
            proxy_ports: state_dir.join(format!("system-proxy{suffix}.ports")),
            proxy_state: state_dir.join(format!("system-proxy{suffix}.state")),
            supervisor_file: state_dir.join(format!("system-proxy{suffix}.supervisor")),
            supervisor_pid: state_dir.join(format!("system-proxy{suffix}.supervisor.pid")),
            location_file: conf_dir.join(format!("foxy-location{suffix}")),
            locations_file: conf_dir.join("foxy-locations.jsonl"),
            psiphon_location: conf_dir.join(format!("psiphon-location{suffix}")),
            psiphon_locations: conf_dir.join("psiphon-locations.jsonl"),
            veepn_location: conf_dir.join(format!("veepn-location{suffix}")),
            veepn_locations: conf_dir.join("veepn-locations.jsonl"),
            opera_state: conf_dir.join(format!("opera{suffix}.state")),
            opera_api_cache: conf_dir.join(format!("opera{suffix}.api")),
            opera_location: conf_dir.join(format!("opera-location{suffix}")),
            opera_locations: conf_dir.join("opera-locations.jsonl"),
            warp_identity: conf_dir.join(format!("warp-identity{suffix}.json")),
            psiphon_dir: conf_dir.join(format!("psiphon{suffix}")),
            lanes_file: state_dir.join("lanes"),
            proxy_owner: state_dir.join("system-proxy.owner"),
            creds,
            token_file: conf_dir.join("foxy-token.json"),
            conf_dir,
            state_dir,
        }
    }
}

/// The kernel names its own system directory; `SystemRoot` is caller-controlled and must not choose the binary run later as Administrator.
#[cfg(windows)]
fn icacls_exe() -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt as _;

    let mut buffer = [0u16; 1024];
    // SAFETY: the buffer is writable for `buffer.len()` UTF-16 units.
    let length = unsafe {
        windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW(
            buffer.as_mut_ptr(),
            buffer.len() as u32,
        )
    } as usize;
    if length == 0 || length >= buffer.len() {
        return None;
    }
    Some(PathBuf::from(std::ffi::OsString::from_wide(&buffer[..length])).join("icacls.exe"))
}

#[cfg(windows)]
fn plain_user(name: &str) -> std::io::Result<String> {
    if name.is_empty() || name.contains([':', '(', ')', ',', '*', '"']) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "USERNAME is not a plain account name; refusing to build an ACL grant",
        ));
    }
    Ok(name.to_owned())
}

#[cfg(windows)]
fn current_user() -> std::io::Result<String> {
    plain_user(&std::env::var("USERNAME").unwrap_or_default())
}

#[cfg(windows)]
fn icacls(path: &Path, grant: &str) -> std::io::Result<()> {
    let exe = icacls_exe().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "cannot locate the Windows system directory for icacls",
        )
    })?;
    for args in [vec!["/reset"], vec!["/inheritance:r", "/grant:r", grant]] {
        let output = std::process::Command::new(&exe)
            .arg(path)
            .args(&args)
            .output()?;
        if !output.status.success() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "icacls {} {} failed: {}",
                    path.display(),
                    args.join(" "),
                    String::from_utf8_lossy(&output.stderr).trim()
                ),
            ));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn trusted_owner(uid: u32) -> bool {
    let euid = unsafe { libc::geteuid() };
    if euid == 0 {
        uid == 0
            || std::env::var("SUDO_UID")
                .ok()
                .and_then(|uid| uid.parse::<u32>().ok())
                == Some(uid)
    } else {
        uid == euid
    }
}

/// A binary worth executing: canonical, regular, executable, owned by this
/// account (or root), and not writable by group or others.
#[cfg(unix)]
pub(crate) fn checked_binary(path: &Path) -> Option<PathBuf> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let path = std::fs::canonicalize(path).ok()?;
    let meta = std::fs::metadata(&path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let mode = meta.permissions().mode();
    if mode & 0o111 == 0 || mode & 0o022 != 0 {
        return None;
    }
    if meta.uid() != 0 && !trusted_owner(meta.uid()) {
        return None;
    }
    Some(path)
}

#[cfg(not(unix))]
pub(crate) fn checked_binary(path: &Path) -> Option<PathBuf> {
    if path.is_file() {
        Some(path.to_path_buf())
    } else {
        None
    }
}

/// An absolute sudo, so a planted `sudo` earlier on `PATH` is never run.
#[cfg(unix)]
pub(crate) fn sudo_binary() -> PathBuf {
    ["/usr/bin/sudo", "/bin/sudo", "/usr/local/bin/sudo"]
        .iter()
        .map(PathBuf::from)
        .find(|path| path.is_file())
        .unwrap_or_else(|| PathBuf::from("/usr/bin/sudo"))
}

pub fn secure_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
        use std::os::unix::io::AsRawFd as _;
        let mut created = false;
        match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "{} is a symlink; refusing it as a private directory",
                        path.display()
                    ),
                ));
            }
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("{} is not a directory", path.display()),
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir_all(path)?;
                created = true;
            }
            Err(error) => return Err(error),
        }
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        let meta = dir.metadata()?;
        let mode = meta.permissions().mode();
        let owner = meta.uid();
        let ours = trusted_owner(owner);
        if ours {
            if mode & 0o077 != 0 && unsafe { libc::fchmod(dir.as_raw_fd(), 0o700) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if created || mode & 0o077 != 0 {
                hand_back(path);
            }
        } else if owner != 0 && mode & 0o002 != 0 && mode & 0o1000 == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("{} is world-writable and not sticky", path.display()),
            ));
        }
    }
    #[cfg(windows)]
    {
        std::fs::create_dir_all(path)?;
        let user = current_user()?;
        icacls(path, &format!("{user}:(OI)(CI)F"))?;
    }
    Ok(())
}

#[cfg(windows)]
pub fn secure_file(path: &Path) -> std::io::Result<()> {
    let user = current_user()?;
    icacls(path, &format!("{user}:F"))?;
    Ok(())
}

/// Replace a private file atomically: a reader never sees a half-written
/// credential, and the new inode is owner-only before a byte lands in it.
pub fn write_private(path: &Path, contents: &str) -> std::io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    secure_dir(parent)?;
    let name = path
        .file_name()
        .map_or_else(|| "ferrox".into(), |name| name.to_string_lossy());
    for _ in 0..32 {
        let serial = TEMP.fetch_add(1, Ordering::Relaxed);
        let temp = parent.join(format!(".{name}.tmp.{}.{serial}", std::process::id()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = match options.open(&temp) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        };
        #[cfg(windows)]
        if let Err(error) = secure_file(&temp) {
            drop(file);
            let _ = std::fs::remove_file(&temp);
            return Err(error);
        }
        let written = file
            .write_all(contents.as_bytes())
            .and_then(|()| file.sync_all());
        drop(file);
        if let Err(error) = written {
            let _ = std::fs::remove_file(&temp);
            return Err(error);
        }
        match std::fs::rename(&temp, path) {
            Ok(()) => {
                // Sync the directory so the rename itself is durable, matching the file sync above.
                #[cfg(unix)]
                if let Ok(dir) = std::fs::File::open(parent) {
                    let _ = dir.sync_all();
                }
                hand_back(path);
                return Ok(());
            }
            Err(error) => {
                let _ = std::fs::remove_file(&temp);
                return Err(error);
            }
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "cannot create a private temporary file",
    ))
}

/// Read a small private file, refusing instead of silently truncating when a
/// planted file is larger than the launcher ever writes.
fn read_text(path: &Path) -> std::io::Result<String> {
    let mut text = Vec::new();
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    options
        .open(path)?
        .take(MAX_PRIVATE_BYTES + 1)
        .read_to_end(&mut text)?;
    if text.len() as u64 > MAX_PRIVATE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file is larger than 8 MiB",
        ));
    }
    Ok(String::from_utf8_lossy(&text).into_owned())
}

pub fn read_trim_checked(path: &Path) -> std::io::Result<String> {
    Ok(read_text(path)?.trim().to_owned())
}

/// Remove only the writer's final newline, keeping significant trailing spaces.
pub fn read_line_checked(path: &Path) -> std::io::Result<String> {
    Ok(read_text(path)?.trim_end_matches(['\r', '\n']).to_owned())
}

pub fn read_trim(path: &Path) -> Option<String> {
    read_trim_checked(path).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_sudo_uid_resolves_the_invoking_users_home_from_passwd() {
        let uid = unsafe { libc::geteuid() };
        let expected = std::env::var_os("HOME").map(PathBuf::from);
        let resolved =
            passwd_home(Some(uid), None).expect("the current account has a passwd entry");
        if let Some(expected) = expected {
            assert_eq!(resolved, expected);
        }
        assert!(!resolved.as_os_str().is_empty());
    }

    #[test]
    fn only_absolute_environment_directories_count() {
        assert_eq!(absolute_dir(Some("".into())), None);
        assert_eq!(absolute_dir(Some("relative/dir".into())), None);
        let absolute = std::env::temp_dir();
        assert_eq!(
            absolute_dir(Some(absolute.as_os_str().to_owned())),
            Some(absolute)
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_private_dir_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let serial = TEMP.fetch_add(1, Ordering::Relaxed);
        let base =
            std::env::temp_dir().join(format!("ferrox-secure-{}-{serial}", std::process::id()));
        let target = base.join("target");
        std::fs::create_dir_all(&target).expect("target dir");
        let link = base.join("link");
        std::os::unix::fs::symlink(&target, &link).expect("link");
        assert!(secure_dir(&link).is_err(), "a symlinked dir is refused");
        assert!(secure_dir(&target).is_ok(), "a real dir is accepted");
        let mode = std::fs::metadata(&target)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700, "the private dir is tightened to 0700");
        let file = base.join("afile");
        std::fs::write(&file, b"x").expect("file");
        assert!(secure_dir(&file).is_err(), "a plain file is refused");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn a_binary_is_trusted_only_when_executable_and_owned() {
        use std::os::unix::fs::PermissionsExt as _;
        let serial = TEMP.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ferrox-bin-{}-{serial}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let good = dir.join("good");
        std::fs::write(&good, b"#!/bin/sh\n").expect("write");
        std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        assert!(checked_binary(&good).is_some(), "0755 is trusted");
        let group = dir.join("group");
        std::fs::write(&group, b"#!/bin/sh\n").expect("write");
        std::fs::set_permissions(&group, std::fs::Permissions::from_mode(0o775)).expect("chmod");
        assert!(
            checked_binary(&group).is_none(),
            "group-writable is refused"
        );
        let plain = dir.join("plain");
        std::fs::write(&plain, b"#!/bin/sh\n").expect("write");
        std::fs::set_permissions(&plain, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        assert!(
            checked_binary(&plain).is_none(),
            "non-executable is refused"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_named_credentials_file_leaves_the_default_beside_the_config() {
        let conf = Path::new("/tmp/ferrox-conf");
        assert_eq!(credential_path(conf, None), conf.join("credentials"));
        assert_eq!(
            credential_path(conf, Some(std::ffi::OsString::from(""))),
            conf.join("credentials")
        );
        assert_eq!(
            credential_path(conf, Some(std::ffi::OsString::from("relative"))),
            conf.join("credentials")
        );
        let named = if cfg!(windows) {
            PathBuf::from(r"C:\foxy-account")
        } else {
            PathBuf::from("/tmp/foxy-account")
        };
        assert_eq!(
            credential_path(conf, Some(named.clone().into_os_string())),
            named
        );
    }

    #[cfg(windows)]
    #[test]
    fn a_system_directory_icacls_comes_from_the_kernel() {
        let exe = icacls_exe().expect("the system directory resolves");
        assert_eq!(
            exe.file_name().and_then(std::ffi::OsStr::to_str),
            Some("icacls.exe")
        );
        assert!(exe.is_file(), "{}", exe.display());
    }

    #[cfg(windows)]
    #[test]
    fn an_acl_breaking_username_is_refused() {
        assert!(plain_user("").is_err());
        assert!(plain_user("user:name").is_err());
        assert!(plain_user("user,(x)").is_err());
        assert!(plain_user("user name").is_ok());
        assert!(plain_user("DOMAIN\\user").is_ok());
    }

    #[test]
    fn an_oversized_private_read_is_refused_not_truncated() {
        let serial = TEMP.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("ferrox-paths-big-{}-{serial}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("oversized");
        std::fs::write(&path, vec![b'x'; MAX_PRIVATE_BYTES as usize + 1]).expect("write");
        assert!(read_trim_checked(&path).is_err());
        assert!(read_trim(&path).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_private_write_replaces_the_file_and_leaves_no_temp() {
        let serial = TEMP.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("ferrox-paths-{}-{serial}", std::process::id()));
        let path = dir.join("credentials");
        let _ = std::fs::remove_dir_all(&dir);
        write_private(&path, "first\n").expect("write");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let file = std::fs::metadata(&path).expect("file");
            let parent = std::fs::metadata(&dir).expect("dir");
            assert_eq!(file.permissions().mode() & 0o777, 0o600);
            assert_eq!(parent.permissions().mode() & 0o777, 0o700);
        }
        write_private(&path, "second\n").expect("replace");
        assert_eq!(read_trim(&path).as_deref(), Some("second"));
        let names: Vec<String> = std::fs::read_dir(&dir)
            .expect("dir")
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["credentials"]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
