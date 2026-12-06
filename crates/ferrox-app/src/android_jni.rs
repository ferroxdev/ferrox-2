use jni::JNIEnv;
use jni::objects::{JClass, JObjectArray, JString};
use jni::sys::{jboolean, jint, jstring};
use std::io::Read;
use std::os::unix::io::FromRawFd;
use std::sync::Mutex;

static LOG_FD: Mutex<Option<i32>> = Mutex::new(None);

fn string(env: &mut JNIEnv, value: &JString) -> String {
    match env.get_string(value) {
        Ok(text) => text.into(),
        Err(_) => String::new(),
    }
}

fn pipe() -> Option<(i32, i32)> {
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

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_ferrox_client_data_Engine_nativeStart(
    mut env: JNIEnv,
    _this: JClass,
    config: JString,
    stop_file: JString,
    conf_dir: JString,
    state_dir: JString,
    asset_dir: JString,
    tun_fd: jint,
) -> jint {
    let config = string(&mut env, &config);
    let stop_file = string(&mut env, &stop_file);
    let conf_dir = string(&mut env, &conf_dir);
    let state_dir = string(&mut env, &state_dir);
    let asset_dir = string(&mut env, &asset_dir);
    let state_c = std::ffi::CString::new(state_dir.clone()).unwrap_or_default();
    let Some((read_fd, write_fd)) = pipe() else {
        return -1;
    };
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        unsafe {
            libc::close(read_fd);
            libc::dup2(write_fd, 1);
            libc::dup2(write_fd, 2);
            if write_fd > 2 {
                libc::close(write_fd);
            }
        }
        unsafe { libc::chdir(state_c.as_ptr()) };
        unsafe {
            std::env::set_var("FERROX_CONF_DIR", &conf_dir);
            std::env::set_var("FERROX_STATE_DIR", &state_dir);
            std::env::set_var("FERROX_ASSET_DIR", &asset_dir);
            std::env::set_var("FERROX_STOP_FILE", &stop_file);
            if tun_fd >= 0 {
                std::env::set_var("FERROX_TUN_FD", tun_fd.to_string());
            }
        }
        crate::cli_main_with(vec!["run".to_owned(), "-c".to_owned(), config].into_iter());
        unsafe { libc::_exit(0) }
    }
    if pid < 0 {
        unsafe {
            libc::close(read_fd);
            libc::close(write_fd);
        }
        return -1;
    }
    unsafe { libc::close(write_fd) };
    if let Ok(mut slot) = LOG_FD.lock() {
        *slot = Some(read_fd);
    }
    pid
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
    args: JObjectArray,
) -> jstring {
    let len = env.get_array_length(&args).unwrap_or(0);
    let mut arguments: Vec<String> = Vec::new();
    for index in 0..len {
        match env.get_object_array_element(&args, index) {
            Ok(object) => {
                let text = unsafe { JString::from_raw(object.as_raw()) };
                arguments.push(string(&mut env, &text));
            }
            Err(_) => arguments.push(String::new()),
        }
    }
    let Some((read_fd, write_fd)) = pipe() else {
        return std::ptr::null_mut();
    };
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        unsafe {
            libc::close(read_fd);
            libc::dup2(write_fd, 1);
            libc::dup2(write_fd, 2);
            if write_fd > 2 {
                libc::close(write_fd);
            }
        }
        crate::cli_main_with(arguments.into_iter());
        unsafe { libc::_exit(0) }
    }
    if pid < 0 {
        unsafe {
            libc::close(read_fd);
            libc::close(write_fd);
        }
        let _ = env.throw_new("java/lang/Exception", "fork failed");
        return std::ptr::null_mut();
    }
    unsafe { libc::close(write_fd) };
    let mut collected = Vec::new();
    let mut file = unsafe { std::fs::File::from_raw_fd(read_fd) };
    let _ = file.read_to_end(&mut collected);
    let mut status = 0;
    let waited = unsafe { libc::waitpid(pid, &raw mut status, 0) };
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
