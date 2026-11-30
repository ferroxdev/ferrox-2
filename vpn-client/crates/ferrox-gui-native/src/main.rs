#[cfg(target_os = "macos")]
mod macos;

#[cfg(target_os = "macos")]
fn main() {
    macos::run();
}

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!(
        "the native frontend on this platform is built from the platform toolkit; run the Slint frontend meanwhile"
    );
}
