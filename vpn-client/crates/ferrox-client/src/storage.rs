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
/// three platforms and keep the dependency graph small.
pub fn data_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("FERROX_CLIENT_DIR") {
        return PathBuf::from(dir);
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("Ferrox");
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            return PathBuf::from(appdata).join("Ferrox");
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(config) = std::env::var_os("XDG_CONFIG_HOME") {
            return PathBuf::from(config).join("ferrox");
        }
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(".config").join("ferrox");
        }
    }
    PathBuf::from(".ferrox-client")
}

pub fn store_path() -> PathBuf {
    data_dir().join("store.json")
}

pub fn runtime_dir() -> PathBuf {
    let dir = data_dir().join("run");
    let _ = fs::create_dir_all(&dir);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    dir
}

pub fn logs_dir() -> PathBuf {
    let dir = data_dir().join("logs");
    let _ = fs::create_dir_all(&dir);
    dir
}

impl Store {
    /// Reads the document, or the default one when this is the first run. A
    /// malformed document is an error rather than a silent reset: a user's
    /// profiles are not something to overwrite because one byte moved.
    pub fn load() -> io::Result<Self> {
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
        fs::create_dir_all(&dir)?;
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
        Ok(()) => Ok(()),
        Err(error) => {
            let _ = fs::remove_file(&tmp);
            Err(error)
        }
    }
}
