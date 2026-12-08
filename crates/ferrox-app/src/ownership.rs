#[cfg(unix)]
fn invoking_uid() -> Option<u32> {
    if unsafe { libc::geteuid() } != 0 {
        return None;
    }
    let uid: u32 = std::env::var("SUDO_UID").ok()?.parse().ok()?;
    (uid != 0 && uid as libc::uid_t == unsafe { libc::getuid() }).then_some(uid)
}

#[cfg(unix)]
pub(crate) fn is_invoking(uid: u32) -> bool {
    invoking_uid() == Some(uid)
}

/// A root app started through `sudo` hands its files back to the account that
/// raised it, so a later unprivileged lane can still read and replace them.
#[cfg(unix)]
pub(crate) fn hand_back(path: &std::path::Path) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt as _;

    let Some(uid) = invoking_uid() else {
        return;
    };
    let mut ancestor = path.parent();
    while let Some(dir) = ancestor {
        if std::fs::symlink_metadata(dir).is_ok_and(|meta| meta.file_type().is_symlink()) {
            // macOS system links (/var -> /private/var, /tmp -> /private/tmp) resolve to their canonical twin.
            let system_link = std::fs::canonicalize(dir)
                .is_ok_and(|real| real.to_string_lossy() == format!("/private{}", dir.display()));
            if !system_link {
                return;
            }
        }
        ancestor = dir.parent();
    }
    let gid = std::env::var("SUDO_GID")
        .ok()
        .and_then(|gid| gid.parse::<u32>().ok())
        .filter(|gid| *gid as libc::gid_t == unsafe { libc::getgid() });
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
pub(crate) fn hand_back(_: &std::path::Path) {}
