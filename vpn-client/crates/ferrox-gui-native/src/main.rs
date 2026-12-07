#[cfg(target_os = "macos")]
mod macos;

#[cfg(target_os = "linux")]
mod linux_gtk;

#[cfg(target_os = "macos")]
fn main() {
    macos::run();
}

#[cfg(target_os = "linux")]
fn main() {
    linux_gtk::run();
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn main() {
    eprintln!(
        "the native frontend on this platform is built from the platform toolkit; run the Slint frontend meanwhile"
    );
}
