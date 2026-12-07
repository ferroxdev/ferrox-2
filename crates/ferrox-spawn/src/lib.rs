use jni::JNIEnv;
use jni::objects::{JClass, JObjectArray, JString};
use jni::sys::{jboolean, jint, jstring};
use std::ffi::{CString, c_char};
use std::io::Read;
use std::sync::Mutex;

static LOG_FD: Mutex<Option<i32>> = Mutex::new(None);

unsafe extern "C" {
    static environ: *mut *mut c_char;
}

fn string(env: &mut JNIEnv, value: &JString) -> String {
    match env.get_string(value) {
        Ok(text) => text.into(),
        Err(_) => String::new(),
    }
}

fn strings(env: &mut JNIEnv, array: &JObjectArray) -> Vec<String> {
    let len = env.get_array_length(array).unwrap_or(0);
    let mut out = Vec::new();
    for index in 0..len {
        match env.get_object_array_element(array, index) {
            Ok(object) => {
                let text = unsafe { JString::from_raw(object.as_raw()) };
                out.push(string(env, &text));
            }
            Err(_) => out.push(String::new()),
        }
    }
    out
}

fn make_pipe() -> Option<(i32, i32)> {
    let mut fds = [0i32; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } == 0 {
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

fn envp(overrides: &[String]) -> Vec<CString> {
    let mut merged: Vec<CString> = Vec::new();
    let keys: Vec<&str> = overrides
        .iter()
        .map(|pair| pair.split('=').next().unwrap_or(pair.as_str()))
        .collect();
    unsafe {
        let mut cursor = *environ;
        while !cursor.is_null() && !(*cursor).is_null() {
            let existing = std::ffi::CStr::from_ptr(*cursor);
            let owned = existing.to_string_lossy();
            let name = owned.split('=').next().unwrap_or("");
            if !keys.contains(&name) {
                if let Ok(value) = CString::new(existing.to_bytes()) {
                    merged.push(value);
                }
            }
            cursor = cursor.add(1);
        }
    }
    for pair in overrides {
        if let Ok(value) = CString::new(pair.as_str()) {
            merged.push(value);
        }
    }
    merged
}

fn spawn(
    argv: &[String],
    env_pairs: &[String],
    tun_fd: jint,
    capture: bool,
) -> Result<(i32, i32), i32> {
    if argv.is_empty() {
        return Err(-1);
    }
    let (read_fd, write_fd) = if capture {
        match make_pipe() {
            Some(pair) => pair,
            None => return Err(-1),
        }
    } else {
        (-1, -1)
    };
    let c_argv: Vec<CString> = argv
        .iter()
        .map(|value| CString::new(value.as_str()).unwrap_or_default())
        .collect();
    let mut c_env = envp(env_pairs);
    if tun_fd >= 0 {
        if let Ok(value) = CString::new("FERROX_TUN_FD=3") {
            c_env.push(value);
        }
    }
    let mut argv_ptrs: Vec<*const c_char> = c_argv.iter().map(CString::as_ptr).collect();
    argv_ptrs.push(std::ptr::null());
    let mut env_ptrs: Vec<*const c_char> = c_env.iter().map(CString::as_ptr).collect();
    env_ptrs.push(std::ptr::null());
    let mut actions = std::mem::MaybeUninit::<libc::posix_spawn_file_actions_t>::uninit();
    let mut pid: libc::pid_t = 0;
    let rc = unsafe {
        libc::posix_spawn_file_actions_init(actions.as_mut_ptr());
        if capture {
            libc::posix_spawn_file_actions_adddup2(actions.as_mut_ptr(), write_fd, 1);
            libc::posix_spawn_file_actions_adddup2(actions.as_mut_ptr(), write_fd, 2);
            libc::posix_spawn_file_actions_addclose(actions.as_mut_ptr(), read_fd);
            if write_fd > 2 {
                libc::posix_spawn_file_actions_addclose(actions.as_mut_ptr(), write_fd);
            }
        }
        if tun_fd >= 0 {
            libc::posix_spawn_file_actions_adddup2(actions.as_mut_ptr(), tun_fd, 3);
        }
        let spawned = libc::posix_spawn(
            &raw mut pid,
            c_argv[0].as_ptr(),
            actions.as_ptr(),
            std::ptr::null(),
            argv_ptrs.as_ptr(),
            env_ptrs.as_ptr(),
        );
        libc::posix_spawn_file_actions_destroy(actions.as_mut_ptr());
        spawned
    };
    if capture {
        unsafe { libc::close(write_fd) };
    }
    if rc != 0 {
        if capture {
            unsafe { libc::close(read_fd) };
        }
        return Err(rc);
    }
    Ok((pid, if capture { read_fd } else { -1 }))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_ferrox_client_data_Engine_nativeSpawn(
    mut env: JNIEnv,
    _this: JClass,
    argv: JObjectArray,
    env_pairs: JObjectArray,
    tun_fd: jint,
) -> jint {
    let argv = strings(&mut env, &argv);
    let env_pairs = strings(&mut env, &env_pairs);
    match spawn(&argv, &env_pairs, tun_fd, true) {
        Ok((pid, read_fd)) => {
            if let Ok(mut slot) = LOG_FD.lock() {
                *slot = Some(read_fd);
            }
            pid
        }
        Err(_) => -1,
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_ferrox_client_data_Engine_nativeTakeLogFd(
    _env: JNIEnv,
    _this: JClass,
) -> jint {
    match LOG_FD.lock() {
        Ok(mut slot) => slot.take().unwrap_or(-1),
        Err(_) => -1,
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_ferrox_client_data_Engine_nativeStop(
    _env: JNIEnv,
    _this: JClass,
    pid: jint,
) -> jboolean {
    if pid <= 0 {
        return 1;
    }
    unsafe { libc::kill(pid, libc::SIGTERM) };
    for _ in 0..80 {
        if wait_pid(pid, false) != 0 {
            return 1;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    unsafe { libc::kill(pid, libc::SIGKILL) };
    wait_pid(pid, true);
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_ferrox_client_data_Engine_nativeIsRunning(
    _env: JNIEnv,
    _this: JClass,
    pid: jint,
) -> jboolean {
    if pid <= 0 {
        return 0;
    }
    let waited = wait_pid(pid, false);
    if waited == 0 {
        return 1;
    }
    if waited > 0 {
        return 0;
    }
    u8::from(unsafe { libc::kill(pid, 0) } == 0)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_ferrox_client_data_Engine_nativeRunCommand(
    mut env: JNIEnv,
    _this: JClass,
    argv: JObjectArray,
    env_pairs: JObjectArray,
) -> jstring {
    let argv = strings(&mut env, &argv);
    let env_pairs = strings(&mut env, &env_pairs);
    let Ok((pid, read_fd)) = spawn(&argv, &env_pairs, -1, true) else {
        let _ = env.throw_new("java/lang/Exception", "spawn failed");
        return std::ptr::null_mut();
    };
    let mut collected = Vec::new();
    if read_fd >= 0 {
        let mut file = unsafe { std::fs::File::from_raw_fd(read_fd) };
        let _ = file.read_to_end(&mut collected);
    }
    let (waited, status) = wait_status(pid);
    let text = String::from_utf8_lossy(&collected).into_owned();
    let success = waited == pid && libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0;
    if success {
        match env.new_string(&text) {
            Ok(value) => value.into_raw(),
            Err(_) => std::ptr::null_mut(),
        }
    } else {
        let _ = env.throw_new("java/lang/Exception", &text);
        std::ptr::null_mut()
    }
}
