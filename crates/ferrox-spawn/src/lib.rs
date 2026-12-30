//! Android spawn shim: vfork+execve the engine with its TUN descriptor handed
//! over, plus the capture-pipe command runner the Kotlin client falls back to.
//!
//! The JNI boundary never substitutes `""` for a failed conversion and never
//! calls back into the JNI environment with an exception pending: every failed string or
//! array read clears the exception and fails the whole call. Panics are caught
//! at each export so a Rust panic aborts nothing the JVM owns.

mod pure {
    use std::ffi::CString;

    /// The most argv/env strings one JNI call may carry.
    #[allow(
        dead_code,
        reason = "the bounds the android JNI conversions enforce; host builds exercise only the helpers"
    )]
    pub(crate) const MAX_STRINGS: usize = 512;
    /// The most output bytes `nativeRunCommand` collects before it kills the child.
    #[allow(
        dead_code,
        reason = "the bounds the android JNI conversions enforce; host builds exercise only the helpers"
    )]
    pub(crate) const OUTPUT_CAP: usize = 1024 * 1024;

    /// Bytes to C strings; an interior NUL is a hard failure, never a silent empty string.
    #[allow(
        dead_code,
        reason = "exercised by host tests; called from the android JNI path"
    )]
    pub(crate) fn c_strings(values: &[String]) -> Result<Vec<CString>, ()> {
        values
            .iter()
            .map(|value| CString::new(value.as_str()).map_err(|_| ()))
            .collect()
    }

    /// Strict modified-UTF-8 (CESU-8) decode: valid UTF-8 passes through; surrogate pairs combine; lone surrogates, overlong forms, and invalid sequences refuse instead of lossy substitution.
    #[allow(
        dead_code,
        reason = "exercised by host tests; called from the android JNI path"
    )]
    pub(crate) fn decode_cesu8(bytes: &[u8]) -> Option<String> {
        if let Ok(text) = std::str::from_utf8(bytes) {
            // `from_utf8` already rejects surrogate encodings, so a clean decode needs no combining.
            return Some(text.to_owned());
        }
        let mut out = String::with_capacity(bytes.len());
        let mut at = 0usize;
        while at < bytes.len() {
            let first = bytes[at];
            if first < 0x80 {
                out.push(first as char);
                at += 1;
                continue;
            }
            let unit = |at: usize| -> Option<u32> {
                let b0 = *bytes.get(at)?;
                let b1 = *bytes.get(at + 1)?;
                let b2 = *bytes.get(at + 2)?;
                if !(0xe0..=0xef).contains(&b0) || b1 & 0xc0 != 0x80 || b2 & 0xc0 != 0x80 {
                    return None;
                }
                Some(
                    (u32::from(b0 & 0x0f) << 12)
                        | (u32::from(b1 & 0x3f) << 6)
                        | u32::from(b2 & 0x3f),
                )
            };
            let code = unit(at)?;
            at += 3;
            if (0xd800..0xdc00).contains(&code) {
                let low = unit(at)?;
                if !(0xdc00..0xe000).contains(&low) {
                    return None;
                }
                at += 3;
                let combined = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
                out.push(char::from_u32(combined)?);
            } else if (0xdc00..0xe000).contains(&code) {
                return None;
            } else {
                out.push(char::from_u32(code)?);
            }
        }
        Some(out)
    }

    /// The key of one `KEY=value` env pair (the whole pair when it has no `=`).
    #[allow(
        dead_code,
        reason = "exercised by host tests; called from the android JNI path"
    )]
    pub(crate) fn env_key(pair: &str) -> &str {
        pair.split('=').next().unwrap_or(pair)
    }

    /// Pairs whose key is not `key`, order preserved.
    #[allow(
        dead_code,
        reason = "exercised by host tests; called from the android JNI path"
    )]
    pub(crate) fn without_key(pairs: Vec<String>, key: &str) -> Vec<String> {
        pairs
            .into_iter()
            .filter(|pair| env_key(pair) != key)
            .collect()
    }

    /// Env pairs with the last value per key kept, in last-occurrence order.
    #[allow(
        dead_code,
        reason = "exercised by host tests; called from the android JNI path"
    )]
    pub(crate) fn dedupe_env(pairs: &[String]) -> Vec<String> {
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for pair in pairs.iter().rev() {
            let key = pair.split('=').next().unwrap_or("");
            if seen.insert(key.to_owned()) {
                out.push(pair.clone());
            }
        }
        out.reverse();
        out
    }

    /// Append one chunk; `true` once the cap is exceeded.
    #[allow(
        dead_code,
        reason = "exercised by host tests; called from the android JNI path"
    )]
    pub(crate) fn offer(collected: &mut Vec<u8>, chunk: &[u8], cap: usize) -> bool {
        collected.extend_from_slice(chunk);
        collected.len() > cap
    }
}

#[cfg(target_os = "android")]
pub(crate) mod android {
    // The exports rely on catch_unwind; a panic=abort build would abort the host app instead. The release-unwind profile exists for this shim alone.
    #[cfg(panic = "abort")]
    compile_error!(
        "ferrox-spawn JNI shim requires the release-unwind profile (panic = \"unwind\"); plain --release aborts the host app on any panic"
    );
    use crate::pure;
    use jni::objects::{JClass, JObjectArray, JString, Reference};
    use jni::strings::JNIString;
    use jni::sys::{jboolean, jint, jstring};
    use jni::{Env, EnvUnowned, Outcome, jni_str};
    use std::ffi::{CString, c_char};
    use std::io::Read;
    use std::os::fd::FromRawFd;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    /// Log read-ends by engine pid: overlapping spawns never cross-attribute or close each other's pump.
    static LOG_FDS: std::sync::OnceLock<Mutex<std::collections::HashMap<i32, i32>>> =
        std::sync::OnceLock::new();

    /// Fds handed out by `nativeTakeLogFd` and not yet closed through `nativeCloseFd`: only these may be closed by that export, so a stray or repeated call cannot close an arbitrary (possibly recycled) descriptor.
    static TAKEN_LOG_FDS: std::sync::OnceLock<Mutex<std::collections::HashSet<i32>>> =
        std::sync::OnceLock::new();

    fn taken_log_fds() -> std::sync::MutexGuard<'static, std::collections::HashSet<i32>> {
        TAKEN_LOG_FDS
            .get_or_init(|| Mutex::new(std::collections::HashSet::new()))
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    unsafe extern "C" {
        static environ: *mut *mut c_char;
        fn vfork() -> i32;
    }

    fn fail(env: &Env) {
        env.exception_clear();
    }

    fn string(env: &Env, value: &JString) -> Result<String, ()> {
        let java = value.mutf8_chars(env).map_err(|_| {
            fail(env);
            ()
        })?;
        // Strict decode: the lossy fallback would silently substitute U+FFFD for lone surrogates, contradicting the module contract that failed conversions fail the call.
        pure::decode_cesu8(java.to_bytes()).ok_or_else(|| {
            fail(env);
            ()
        })
    }

    fn strings<'local>(
        env: &mut Env<'local>,
        array: &JObjectArray<'local, JString<'local>>,
    ) -> Result<Vec<String>, ()> {
        let len = array.len(env).map_err(|_| {
            fail(env);
            ()
        })?;
        if len > pure::MAX_STRINGS {
            return Err(());
        }
        // One local frame for the whole conversion bounds per-element string refs until the frame pops at return.
        env.with_local_frame(
            pure::MAX_STRINGS + 8,
            |env| -> jni::errors::Result<Vec<String>> {
                let mut out = Vec::with_capacity(len);
                for index in 0..len {
                    let text = array.get_element(env, index)?;
                    if text.is_null() {
                        fail(env);
                        return Err(jni::errors::Error::NullPtr("array element"));
                    }
                    let converted = string(env, &text)
                        .map_err(|_| jni::errors::Error::NullPtr("array element"))?;
                    env.delete_local_ref(text);
                    out.push(converted);
                }
                Ok(out)
            },
        )
        .map_err(|_| {
            fail(env);
            ()
        })
    }

    fn make_pipe() -> Option<(i32, i32)> {
        let mut fds = [0i32; 2];
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } == 0 {
            // A host process with stdio closed could land a pipe on 0/1/2, where the child's dup2 dance would close its own stdout: bump anything below 3 above the stdio range.
            for slot in &mut fds {
                if *slot < 3 {
                    let moved = unsafe { libc::fcntl(*slot, libc::F_DUPFD_CLOEXEC, 3) };
                    if moved >= 0 {
                        unsafe { libc::close(*slot) };
                        *slot = moved;
                    }
                }
            }
            Some((fds[0], fds[1]))
        } else {
            None
        }
    }

    fn wait_pid(pid: i32, block: bool) -> i32 {
        loop {
            let mut status = 0;
            let flags = if block { 0 } else { libc::WNOHANG };
            let result = unsafe { libc::waitpid(pid, &raw mut status, flags) };
            if result == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return result;
        }
    }

    fn wait_status(pid: i32) -> (i32, i32) {
        loop {
            let mut status = 0;
            let result = unsafe { libc::waitpid(pid, &raw mut status, 0) };
            if result == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return (result, status);
        }
    }

    /// Wait for the child, killing it once the deadline passes; the status is the child's own.
    fn wait_status_deadline(pid: i32, deadline: Instant) -> (i32, i32) {
        loop {
            let mut status = 0;
            let result = unsafe { libc::waitpid(pid, &raw mut status, libc::WNOHANG) };
            if result != 0 {
                if result == -1
                    && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR)
                {
                    continue;
                }
                return (result, status);
            }
            if Instant::now() >= deadline {
                unsafe { libc::kill(pid, libc::SIGKILL) };
                return wait_status(pid);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Merged environment: the inherited pairs the overrides do not name, then the deduped overrides. When a tunnel fd is handed over, any inherited or overridden `FERROX_TUN_FD` is dropped so exactly the real one (appended by `spawn`) survives — `getenv` returns the first match.
    fn envp(overrides: &[String], drop_tun: bool) -> Result<Vec<CString>, ()> {
        let mut overrides = pure::dedupe_env(overrides);
        if drop_tun {
            overrides = pure::without_key(overrides, "FERROX_TUN_FD");
        }
        let keys: Vec<&str> = overrides
            .iter()
            .map(|pair| pair.split('=').next().unwrap_or(pair.as_str()))
            .collect();
        let mut merged: Vec<CString> = Vec::new();
        // One read per string: copy the bytes the moment the pointer is read and derive the name from the copy, so name and value can never be torn from different generations. The host process must not `setenv` concurrently with a spawn (POSIX makes `environ` itself racy then); nothing in the app sets env vars after startup.
        unsafe {
            let mut index = 0;
            loop {
                let ptr = *environ.add(index);
                if ptr.is_null() {
                    break;
                }
                let owned_bytes = std::ffi::CStr::from_ptr(ptr).to_bytes().to_vec();
                let eq = owned_bytes
                    .iter()
                    .position(|byte| *byte == b'=')
                    .unwrap_or(owned_bytes.len());
                let name = std::str::from_utf8(&owned_bytes[..eq]).unwrap_or("");
                if (drop_tun && name == "FERROX_TUN_FD") || keys.contains(&name) {
                    index += 1;
                    continue;
                }
                if let Ok(value) = CString::new(owned_bytes) {
                    merged.push(value);
                }
                index += 1;
            }
        }
        merged.extend(pure::c_strings(&overrides)?);
        Ok(merged)
    }

    /// The raw errno without constructing an `io::Error` (allocation): the vfork child must only call async-signal-safe operations until exec, and after a failed exec it may not unwind either.
    fn errno_raw() -> i32 {
        #[cfg(target_os = "android")]
        {
            unsafe { *libc::__errno() }
        }
        #[cfg(target_os = "linux")]
        {
            unsafe { *libc::__errno_location() }
        }
        #[cfg(target_os = "macos")]
        {
            unsafe { *libc::__error() }
        }
        #[cfg(not(any(target_os = "android", target_os = "linux", target_os = "macos")))]
        {
            std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(127)
        }
    }

    fn spawn(
        argv: &[String],
        env_pairs: &[String],
        tun_fd: jint,
        capture: bool,
        started: &std::sync::atomic::AtomicI32,
    ) -> Result<(i32, i32), i32> {
        if argv.is_empty() {
            return Err(-1);
        }
        // A handed-over tunnel fd must be a live fd at or above 3 before any fork: 0/1/2 would alias the child's stdio, and a dead number could be reused by our own pipes below.
        if tun_fd >= 0 && (tun_fd < 3 || unsafe { libc::fcntl(tun_fd, libc::F_GETFD) } < 0) {
            return Err(-1);
        }
        // Fork the tunnel fd into a non-CLOEXEC duplicate for the child: vfork shares the fd table, so clearing CLOEXEC on the caller's fd in the child would silently make the host process's own copy inheritable by every later exec. The duplicate is closed in the parent only after the exec verdict (closing earlier would, under vfork sharing, close the child's pre-exec fd too).
        let inherit_fd = if tun_fd >= 0 {
            let dup = unsafe { libc::fcntl(tun_fd, libc::F_DUPFD, 3) };
            if dup < 0 {
                return Err(-1);
            }
            dup
        } else {
            -1
        };
        let effective_fd = if inherit_fd >= 0 { inherit_fd } else { tun_fd };
        let c_argv = pure::c_strings(argv).map_err(|_| -1)?;
        let mut c_env = envp(env_pairs, tun_fd >= 0).map_err(|_| -1)?;
        if effective_fd >= 0
            && let Ok(value) = CString::new(format!("FERROX_TUN_FD={effective_fd}"))
        {
            c_env.push(value);
        }
        let (read_fd, write_fd) = if capture {
            match make_pipe() {
                Some(pair) => pair,
                None => return Err(-1),
            }
        } else {
            (-1, -1)
        };
        // Exec verdict pipe: the child writes its errno here when execve fails; a successful exec closes the write end (O_CLOEXEC) and the parent's read hits EOF. The parent therefore never reports a pid for a binary that never ran.
        let Some((err_read, err_write)) = make_pipe() else {
            if capture {
                unsafe {
                    libc::close(read_fd);
                    libc::close(write_fd);
                }
            }
            return Err(-1);
        };
        let null_fd = if capture {
            let fd = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY) };
            if fd < 0 {
                unsafe {
                    libc::close(err_read);
                    libc::close(err_write);
                    libc::close(read_fd);
                    libc::close(write_fd);
                }
                return Err(-1);
            }
            fd
        } else {
            -1
        };
        let mut argv_ptrs: Vec<*const c_char> = c_argv
            .iter()
            .map(|value| value.as_c_str().as_ptr())
            .collect();
        argv_ptrs.push(std::ptr::null());
        let mut env_ptrs: Vec<*const c_char> = c_env
            .iter()
            .map(|value| value.as_c_str().as_ptr())
            .collect();
        env_ptrs.push(std::ptr::null());
        let parent_pid = unsafe { libc::getpid() };
        let pid = unsafe { vfork() };
        if pid == 0 {
            unsafe {
                // Die with the host process: without PDEATHSIG an LMK/host-process kill orphans the engine holding the TUN fd and the front ports.
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
                if libc::getppid() != parent_pid {
                    libc::_exit(127);
                }
                libc::close(err_read);
                if capture {
                    libc::dup2(write_fd, 1);
                    libc::dup2(write_fd, 2);
                    libc::close(read_fd);
                    if write_fd > 2 {
                        libc::close(write_fd);
                    }
                    if null_fd >= 0 {
                        libc::dup2(null_fd, 0);
                        if null_fd > 2 {
                            libc::close(null_fd);
                        }
                    }
                }
                // The inherited duplicate is already non-CLOEXEC; nothing to clear (and clearing on the shared vfork fd table would mutate the parent's copy).
                libc::execve(c_argv[0].as_ptr(), argv_ptrs.as_ptr(), env_ptrs.as_ptr());
                let errno = errno_raw();
                let bytes = errno.to_ne_bytes();
                let mut off = 0usize;
                while off < bytes.len() {
                    let n = libc::write(
                        err_write,
                        bytes[off..].as_ptr().cast::<libc::c_void>(),
                        bytes.len() - off,
                    );
                    if n > 0 {
                        off += n as usize;
                    } else if n < 0 && errno_raw() == libc::EINTR {
                        continue;
                    } else {
                        break;
                    }
                }
                libc::_exit(127);
            }
        }
        // Record the fork so a panic anywhere below reaches a guard that kills and reaps this pid instead of stranding it.
        if pid > 0 {
            started.store(pid, std::sync::atomic::Ordering::Relaxed);
        }
        unsafe { libc::close(err_write) };
        if null_fd >= 0 {
            unsafe { libc::close(null_fd) };
        }
        if capture {
            unsafe { libc::close(write_fd) };
        }
        if pid < 0 {
            unsafe { libc::close(err_read) };
            if capture {
                unsafe { libc::close(read_fd) };
            }
            if inherit_fd >= 0 {
                unsafe { libc::close(inherit_fd) };
            }
            return Err(-1);
        }
        // Bounded verdict wait: poll in slices, reaping-checking between them, so a child wedged pre-exec cannot park this thread forever. Any bytes at all are a failure verdict (full errno or a torn partial write); EOF with none is exec success.
        let mut verdict = [0u8; 4];
        let mut got = 0usize;
        let mut exec_failed = false;
        let deadline = Instant::now() + Duration::from_secs(10);
        while got < verdict.len() {
            if Instant::now() >= deadline {
                unsafe { libc::kill(pid, libc::SIGKILL) };
                exec_failed = true;
                break;
            }
            let mut pfd = libc::pollfd {
                fd: err_read,
                events: libc::POLLIN,
                revents: 0,
            };
            let ready = unsafe { libc::poll(&raw mut pfd, 1, 100) };
            if ready > 0 {
                let read = unsafe {
                    libc::read(
                        err_read,
                        verdict[got..].as_mut_ptr().cast::<libc::c_void>(),
                        verdict.len() - got,
                    )
                };
                if read > 0 {
                    got += read as usize;
                    continue;
                }
                if read == 0 {
                    break;
                }
                if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                    break;
                }
                continue;
            }
            if ready < 0 {
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break;
            }
            // Slice elapsed with no verdict yet: a finished child closed the write end, so one last read settles it without blocking. Peek with WNOWAIT: reaping here would discard the exit status the caller's own wait must observe.
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            let peeked = unsafe {
                libc::waitid(
                    libc::P_PID,
                    pid as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
                )
            };
            let exited =
                peeked == 0 && info.si_signo == libc::SIGCHLD && unsafe { info.si_pid() } == pid;
            if exited {
                loop {
                    let read = unsafe {
                        libc::read(
                            err_read,
                            verdict[got..].as_mut_ptr().cast::<libc::c_void>(),
                            verdict.len() - got,
                        )
                    };
                    if read > 0 {
                        got += read as usize;
                        if got == verdict.len() {
                            break;
                        }
                    } else {
                        break;
                    }
                }
                break;
            }
            if Instant::now() >= deadline {
                unsafe { libc::kill(pid, libc::SIGKILL) };
                exec_failed = true;
                break;
            }
        }
        unsafe { libc::close(err_read) };
        // Exec verdict is in: the child either exec'd (its own fd table now) or is being reaped below, so the inherited duplicate can close in the parent on every path.
        if inherit_fd >= 0 {
            unsafe { libc::close(inherit_fd) };
        }
        if exec_failed || got > 0 {
            let _ = wait_pid(pid, true);
            if capture {
                unsafe { libc::close(read_fd) };
            }
            return Err(-1);
        }
        Ok((pid, if capture { read_fd } else { -1 }))
    }

    /// Poll-read the capture pipe until EOF, the output cap, or the deadline; an overflow or a timeout kills the child here.
    fn read_capped(file: &mut std::fs::File, pid: i32, deadline: Instant) -> (Vec<u8>, bool, bool) {
        use std::os::fd::AsRawFd;
        let fd = file.as_raw_fd();
        let mut collected = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let now = Instant::now();
            if now >= deadline {
                unsafe { libc::kill(pid, libc::SIGKILL) };
                return (collected, false, true);
            }
            let slice = deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(100));
            let millis = i32::try_from(slice.as_millis()).unwrap_or(i32::MAX);
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let ready = unsafe { libc::poll(&raw mut pfd, 1, millis) };
            if ready == -1 {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return (collected, false, false);
            }
            if ready == 0 {
                continue;
            }
            match file.read(&mut chunk) {
                Ok(0) => return (collected, false, false),
                Ok(read) => {
                    if pure::offer(&mut collected, &chunk[..read], pure::OUTPUT_CAP) {
                        unsafe { libc::kill(pid, libc::SIGKILL) };
                        return (collected, true, false);
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return (collected, false, false),
            }
        }
    }

    /// Drop log fds whose pid no longer exists (never taken by a pump): the engine's pipe would otherwise stay open here forever.
    fn sweep_log_fds() {
        let mut map = log_fds();
        map.retain(|pid, fd| {
            let alive = unsafe { libc::kill(*pid, 0) } == 0
                || std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH);
            if !alive {
                unsafe { libc::close(*fd) };
            }
            alive
        });
    }

    fn log_fds() -> std::sync::MutexGuard<'static, std::collections::HashMap<i32, i32>> {
        LOG_FDS
            .get_or_init(|| Mutex::new(std::collections::HashMap::new()))
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn spawn_inner<'local>(
        env: &mut Env<'local>,
        _this: &JClass<'local>,
        argv: &JObjectArray<'local, JString<'local>>,
        env_pairs: &JObjectArray<'local, JString<'local>>,
        tun_fd: jint,
    ) -> jint {
        let Ok(argv) = strings(env, argv) else {
            return -1;
        };
        let Ok(env_pairs) = strings(env, env_pairs) else {
            return -1;
        };
        sweep_log_fds();
        let started = std::sync::atomic::AtomicI32::new(-1);
        // A panic inside `spawn` after vfork must kill and reap the forked child here: returning the bare -1 fallback signal would leave it running while Kotlin launches a second engine beside it.
        let spawned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            spawn(&argv, &env_pairs, tun_fd, true, &started)
        }));
        let spawned = match spawned {
            Ok(spawned) => spawned,
            Err(_) => {
                let pid = started.load(std::sync::atomic::Ordering::Relaxed);
                if pid > 0 {
                    unsafe { libc::kill(pid, libc::SIGKILL) };
                    let _ = wait_pid(pid, true);
                }
                return -1;
            }
        };
        match spawned {
            Ok((pid, read_fd)) => {
                // The child already exec'd: a panic here must not fall through to the entry wrapper's bare -1 with the child left running (Kotlin would launch a second engine beside it).
                let guarded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let displaced = log_fds().insert(pid, read_fd);
                    if let Some(old) = displaced {
                        unsafe { libc::close(old) };
                    }
                    pid
                }));
                match guarded {
                    Ok(pid) => pid,
                    Err(_) => {
                        unsafe { libc::kill(pid, libc::SIGKILL) };
                        let _ = wait_pid(pid, true);
                        -1
                    }
                }
            }
            Err(_) => -1,
        }
    }

    /// Close and forget one engine's log read end (after its death is confirmed).
    fn close_log_fd(pid: i32) {
        if let Some(fd) = log_fds().remove(&pid) {
            unsafe { libc::close(fd) };
        }
    }

    fn stop_inner(pid: jint) -> jboolean {
        if pid <= 0 {
            return true;
        }
        // Only a child this process still owns may be signalled: a recycled pid is not ours to kill.
        if wait_pid(pid, false) != 0 {
            close_log_fd(pid);
            return true;
        }
        unsafe { libc::kill(pid, libc::SIGTERM) };
        for _ in 0..80 {
            if wait_pid(pid, false) != 0 {
                close_log_fd(pid);
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        unsafe { libc::kill(pid, libc::SIGKILL) };
        wait_pid(pid, true);
        close_log_fd(pid);
        true
    }

    fn is_running_inner(pid: jint) -> jboolean {
        if pid <= 0 {
            return false;
        }
        // Peek without consuming: `waitpid(WNOHANG)` here would reap the child and steal the exit status a `Process`-based caller's wait must observe. `WNOWAIT` reports the exited child while leaving it reapable; only a child this process still owns counts as the engine.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let peeked = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
            )
        };
        if peeked != 0 {
            return false;
        }
        let exited = info.si_signo == libc::SIGCHLD && unsafe { info.si_pid() } == pid;
        !exited
    }

    fn run_command_inner<'local>(
        env: &mut Env<'local>,
        _this: &JClass<'local>,
        argv: &JObjectArray<'local, JString<'local>>,
        env_pairs: &JObjectArray<'local, JString<'local>>,
        timeout_ms: jint,
    ) -> jstring {
        let argv = match strings(env, argv) {
            Ok(values) => values,
            Err(()) => {
                let _ = env.throw_new(
                    jni_str!("java/lang/Exception"),
                    jni_str!("invalid argument"),
                );
                return std::ptr::null_mut();
            }
        };
        let env_pairs = match strings(env, env_pairs) {
            Ok(values) => values,
            Err(()) => {
                let _ = env.throw_new(
                    jni_str!("java/lang/Exception"),
                    jni_str!("invalid argument"),
                );
                return std::ptr::null_mut();
            }
        };
        let budget = Duration::from_millis(u64::try_from(timeout_ms.max(1)).unwrap_or(1));
        let deadline = Instant::now() + budget;
        // Spawn failure (the command never ran) returns null with no exception: the Kotlin side falls back to its process launch only for this signal, never for a command that ran and failed.
        let started = std::sync::atomic::AtomicI32::new(-1);
        let spawned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            spawn(&argv, &env_pairs, -1, true, &started)
        }));
        let (pid, read_fd) = match spawned {
            Ok(Ok(pair)) => pair,
            Ok(Err(_)) => return std::ptr::null_mut(),
            Err(_) => {
                // A panic after vfork: kill and reap the forked child, then throw — the bare-null fallback would re-run a command that may already have run.
                let pid = started.load(std::sync::atomic::Ordering::Relaxed);
                if pid > 0 {
                    unsafe { libc::kill(pid, libc::SIGKILL) };
                    let _ = wait_pid(pid, true);
                }
                let _ = env.throw_new(
                    jni_str!("java/lang/Exception"),
                    jni_str!("command aborted after start; not retried"),
                );
                return std::ptr::null_mut();
            }
        };
        // From here the command has started: a panic must throw (never the bare-null fallback signal, which would re-run it) after killing and reaping the child.
        let guarded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let (mut collected, overflowed, timed_out) = if read_fd >= 0 {
                let mut file = unsafe { std::fs::File::from_raw_fd(read_fd) };
                read_capped(&mut file, pid, deadline)
            } else {
                (Vec::new(), false, false)
            };
            let (waited, status) = if overflowed || timed_out {
                wait_status(pid)
            } else {
                wait_status_deadline(pid, deadline)
            };
            if timed_out {
                collected.clear();
            }
            let text = if overflowed {
                "output exceeded 1 MiB".to_owned()
            } else if timed_out {
                "command timed out".to_owned()
            } else {
                String::from_utf8_lossy(&collected).into_owned()
            };
            let success = !overflowed
                && !timed_out
                && waited == pid
                && libc::WIFEXITED(status)
                && libc::WEXITSTATUS(status) == 0;
            if success {
                match env.new_string(&text) {
                    Ok(value) => value.into_raw(),
                    // An encode failure is not a spawn failure: throw so the caller never re-runs a command that already ran.
                    Err(_) => {
                        let _ = env.throw_new(
                            jni_str!("java/lang/Exception"),
                            jni_str!("command result could not be encoded"),
                        );
                        std::ptr::null_mut()
                    }
                }
            } else {
                let message = if libc::WIFEXITED(status) {
                    format!("{text} (exit {})", libc::WEXITSTATUS(status))
                } else {
                    text
                };
                let _ = env.throw_new(jni_str!("java/lang/Exception"), JNIString::new(&message));
                std::ptr::null_mut()
            }
        }));
        match guarded {
            Ok(value) => value,
            Err(_) => {
                unsafe { libc::kill(pid, libc::SIGKILL) };
                let _ = wait_pid(pid, true);
                let _ = env.throw_new(
                    jni_str!("java/lang/Exception"),
                    jni_str!("command aborted after start; not retried"),
                );
                std::ptr::null_mut()
            }
        }
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_dev_ferrox_client_data_Engine_nativeSpawn<'local>(
        mut env: EnvUnowned<'local>,
        this: JClass<'local>,
        argv: JObjectArray<'local, JString<'local>>,
        env_pairs: JObjectArray<'local, JString<'local>>,
        tun_fd: jint,
    ) -> jint {
        match env
            .with_env(|env| -> jni::errors::Result<jint> {
                Ok(spawn_inner(env, &this, &argv, &env_pairs, tun_fd))
            })
            .into_outcome()
        {
            Outcome::Ok(pid) => pid,
            Outcome::Err(_) | Outcome::Panic(_) => -1,
        }
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_dev_ferrox_client_data_Engine_nativeTakeLogFd<'local>(
        _env: EnvUnowned<'local>,
        _this: JClass<'local>,
        pid: jint,
    ) -> jint {
        // Take, do not peek: the returned fd is now the caller's (adopted into `ParcelFileDescriptor`), so `stop`/`sweep` must not close it behind the stream reading it.
        std::panic::catch_unwind(|| {
            let fd = log_fds().remove(&pid).unwrap_or(-1);
            if fd >= 0 {
                taken_log_fds().insert(fd);
            }
            fd
        })
        .unwrap_or(-1)
    }

    /// Close a raw fd `nativeTakeLogFd` handed out but the caller could not adopt. The take already removed it from the map, so this is the only owner.
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_dev_ferrox_client_data_Engine_nativeCloseFd<'local>(
        _env: EnvUnowned<'local>,
        _this: JClass<'local>,
        fd: jint,
    ) {
        let _ = std::panic::catch_unwind(|| {
            if fd < 0 {
                return;
            }
            // Only a fd this shim handed out (and still owns) may be closed, and the close happens under the registry lock so a racing take/pid-reuse cannot recycle the number mid-flight.
            let mut taken = taken_log_fds();
            if taken.remove(&fd) {
                unsafe { libc::close(fd) };
            }
        });
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_dev_ferrox_client_data_Engine_nativeStop<'local>(
        _env: EnvUnowned<'local>,
        _this: JClass<'local>,
        pid: jint,
    ) -> jboolean {
        std::panic::catch_unwind(|| stop_inner(pid)).unwrap_or(false)
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_dev_ferrox_client_data_Engine_nativeIsRunning<'local>(
        _env: EnvUnowned<'local>,
        _this: JClass<'local>,
        pid: jint,
    ) -> jboolean {
        std::panic::catch_unwind(|| is_running_inner(pid)).unwrap_or(false)
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_dev_ferrox_client_data_Engine_nativeRunCommand<'local>(
        mut env: EnvUnowned<'local>,
        this: JClass<'local>,
        argv: JObjectArray<'local, JString<'local>>,
        env_pairs: JObjectArray<'local, JString<'local>>,
        timeout_ms: jint,
    ) -> jstring {
        match env
            .with_env(|env| -> jni::errors::Result<jstring> {
                Ok(run_command_inner(env, &this, &argv, &env_pairs, timeout_ms))
            })
            .into_outcome()
        {
            Outcome::Ok(value) => value,
            Outcome::Err(_) | Outcome::Panic(_) => std::ptr::null_mut(),
        }
    }
}

#[cfg(target_os = "android")]
pub use android::Java_dev_ferrox_client_data_Engine_nativeCloseFd;
#[cfg(target_os = "android")]
pub use android::Java_dev_ferrox_client_data_Engine_nativeIsRunning;
#[cfg(target_os = "android")]
pub use android::Java_dev_ferrox_client_data_Engine_nativeRunCommand;
#[cfg(target_os = "android")]
pub use android::Java_dev_ferrox_client_data_Engine_nativeSpawn;
#[cfg(target_os = "android")]
pub use android::Java_dev_ferrox_client_data_Engine_nativeStop;
#[cfg(target_os = "android")]
pub use android::Java_dev_ferrox_client_data_Engine_nativeTakeLogFd;

#[cfg(test)]
mod tests {
    use super::pure;

    #[test]
    fn an_interior_nul_is_a_hard_failure_not_an_empty_string() {
        let values = vec!["ok".to_owned(), "a\0b".to_owned()];
        assert!(pure::c_strings(&values).is_err());
        assert!(pure::c_strings(&["ok".to_owned()]).is_ok());
    }

    #[test]
    fn without_key_drops_only_the_named_key() {
        let pairs: Vec<String> = ["FERROX_TUN_FD=99", "A=1", "FERROX_TUN_FDX=2"]
            .iter()
            .map(|pair| (*pair).to_owned())
            .collect();
        assert_eq!(
            pure::without_key(pairs, "FERROX_TUN_FD"),
            vec!["A=1".to_owned(), "FERROX_TUN_FDX=2".to_owned()]
        );
        assert_eq!(pure::env_key("NOEQUALS"), "NOEQUALS");
    }

    #[test]
    fn env_dedupe_keeps_the_last_value_per_key() {
        let pairs: Vec<String> = ["A=1", "B=2", "A=3"]
            .iter()
            .map(|pair| (*pair).to_owned())
            .collect();
        assert_eq!(
            pure::dedupe_env(&pairs),
            vec!["B=2".to_owned(), "A=3".to_owned()]
        );
    }

    #[test]
    fn cesu8_decodes_ascii_utf8_and_surrogate_pairs_strictly() {
        assert_eq!(pure::decode_cesu8(b"plain").as_deref(), Some("plain"));
        assert_eq!(
            pure::decode_cesu8("héllo".as_bytes()).as_deref(),
            Some("héllo")
        );
        // U+1F600 as a CESU-8 surrogate pair.
        assert_eq!(
            pure::decode_cesu8(&[0xed, 0xa0, 0xbd, 0xed, 0xb8, 0x80]).as_deref(),
            Some("\u{1f600}")
        );
        // Lone high surrogate and lone low surrogate refuse.
        assert_eq!(pure::decode_cesu8(&[0xed, 0xa0, 0xbd]), None);
        assert_eq!(pure::decode_cesu8(&[0xed, 0xb0, 0x80]), None);
        // Invalid continuation refuses.
        assert_eq!(pure::decode_cesu8(&[0xe2, 0x28, 0xa1]), None);
    }

    #[test]
    fn offer_reports_overflow_only_past_the_cap() {
        let mut collected = Vec::new();
        assert!(!pure::offer(&mut collected, &[1, 2], 4));
        assert!(!pure::offer(&mut collected, &[3, 4], 4));
        assert!(pure::offer(&mut collected, &[5], 4));
        assert_eq!(collected, vec![1, 2, 3, 4, 5]);
    }
}
