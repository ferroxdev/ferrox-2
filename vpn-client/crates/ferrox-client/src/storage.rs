//! Where the app keeps its one document, and how it writes it safely.
//!
//! A save goes to a sibling temporary file and is renamed over the real one, so
//! a crash or a full disk leaves the previous document intact. On Unix the file
//! is created `0600` because profiles carry credentials.

pub use crate::model::Store;
use crate::model::now_ms;
use std::fs;
use std::io::{self, Read as _, Write};
use std::path::{Path, PathBuf};

/// The per-user data directory. No `dirs` crate: three `env` reads cover the
/// three platforms and keep the dependency graph small. A relative env value is
/// ignored: it would otherwise relocate the credential store under the CWD.
pub fn data_dir() -> PathBuf {
    if let Some(dir) = absolute_env("FERROX_CLIENT_DIR") {
        return dir;
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = absolute_env("HOME") {
            return home
                .join("Library")
                .join("Application Support")
                .join("Ferrox");
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(appdata) = absolute_env("APPDATA") {
            return appdata.join("Ferrox");
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(config) = absolute_env("XDG_CONFIG_HOME") {
            return config.join("ferrox");
        }
        if let Some(home) = absolute_env("HOME") {
            return home.join(".config").join("ferrox");
        }
    }
    PathBuf::from(".ferrox-client")
}

fn absolute_env(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

/// Create `path` and keep it private: the final component is opened without
/// following a symlink and must belong to this user before it is tightened to 0700.
#[cfg(unix)]
pub(crate) fn secure_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
    use std::os::unix::io::AsRawFd as _;
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{} is a symlink; refusing it as a private directory",
                    path.display()
                ),
            ));
        }
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is not a directory", path.display()),
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => fs::create_dir_all(path)?,
        Err(error) => return Err(error),
    }
    let dir = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let meta = dir.metadata()?;
    if meta.uid() != unsafe { libc::geteuid() } {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is not owned by this user", path.display()),
        ));
    }
    if meta.permissions().mode() & 0o077 != 0
        && unsafe { libc::fchmod(dir.as_raw_fd(), 0o700) } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn secure_dir(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)
}

pub fn store_path() -> PathBuf {
    data_dir().join("store.json")
}

pub fn runtime_dir() -> PathBuf {
    let dir = data_dir().join("run");
    if let Err(error) = secure_dir(&dir) {
        eprintln!("storage: cannot secure {}: {error}", dir.display());
    }
    dir
}

pub fn logs_dir() -> PathBuf {
    let dir = data_dir().join("logs");
    if let Err(error) = secure_dir(&dir) {
        eprintln!("storage: cannot secure {}: {error}", dir.display());
    }
    dir
}

impl Store {
    /// Reads the document, or the default one when this is the first run. A
    /// malformed document is an error rather than a silent reset: a user's
    /// profiles are not something to overwrite because one byte moved.
    pub fn load() -> io::Result<Self> {
        Self::load_inner().inspect_err(|_| Self::quarantine_corrupt())
    }

    /// Move an unreadable store aside byte-for-byte before the caller falls back to defaults: a later save then writes a fresh document without destroying the corrupt original a recovery could still read.
    fn quarantine_corrupt() {
        let path = store_path();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |span| span.as_nanos());
        let aside = path.with_extension(format!("json.corrupt-{nanos}"));
        let _ = fs::rename(&path, &aside);
    }

    fn load_inner() -> io::Result<Self> {
        let path = store_path();
        let mut file = match fs::File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let mut store = Self::default();
                store.settings.normalize_ports();
                return Ok(store);
            }
            Err(error) => return Err(error),
        };
        let mut bytes = Vec::new();
        std::io::Read::by_ref(&mut file)
            .take(16 * 1024 * 1024 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > 16 * 1024 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: store is too large", path.display()),
            ));
        }
        let mut store: Self = serde_json::from_slice(&bytes).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: {error}", path.display()),
            )
        })?;
        store.settings.normalize_ports();
        Ok(store)
    }

    pub fn save(&self) -> io::Result<()> {
        let dir = data_dir();
        secure_dir(&dir)?;
        let path = store_path();
        let text = serde_json::to_vec_pretty(self)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        write_atomic(&path, &text)
    }

    /// Writes the document to an arbitrary path, for a backup or an export.
    pub fn export(&self, path: &Path) -> io::Result<()> {
        let text = serde_json::to_vec_pretty(self)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        write_atomic(path, &text)
    }

    /// Reads a backup and replaces the in-memory document. The caller persists.
    pub fn import(path: &Path) -> io::Result<Self> {
        let mut bytes = Vec::new();
        let mut file = fs::File::open(path)?;
        std::io::Read::by_ref(&mut file)
            .take(16 * 1024 * 1024 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > 16 * 1024 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "backup is too large",
            ));
        }
        let mut store: Self = serde_json::from_slice(&bytes)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        store.settings.normalize_ports();
        Ok(store)
    }

    /// A stable, sortable backup name.
    pub fn backup_path(&self) -> PathBuf {
        data_dir()
            .join("backups")
            .join(format!("ferrox-backup-{}.json", now_ms()))
    }
}

/// Writes a secret owner-only, replacing any previous file atomically.
pub fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_atomic(path, bytes)
}

pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let stamp = now_ms();
    let tmp = parent.join(format!(
        ".{}.{}.{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("store"),
        std::process::id(),
        stamp
    ));
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    match fs::rename(&tmp, path) {
        Ok(()) => {
            // Sync the directory so the rename itself survives the same power loss the file sync above covers.
            #[cfg(unix)]
            if let Ok(dir) = fs::File::open(parent) {
                let _ = dir.sync_all();
            }
            Ok(())
        }
        Err(error) => {
            let _ = fs::remove_file(&tmp);
            Err(error)
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::secure_dir;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("ferrox-store-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn a_world_writable_dir_is_tightened() {
        let dir = temp_dir("tighten");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).expect("chmod");
        secure_dir(&dir).expect("secure");
        let mode = std::fs::metadata(&dir).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_symlinked_dir_is_refused() {
        let dir = temp_dir("link");
        let target = dir.join("target");
        std::fs::create_dir_all(&target).expect("target");
        let link = dir.join("link");
        symlink(&target, &link).expect("symlink");
        assert!(secure_dir(&link).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
