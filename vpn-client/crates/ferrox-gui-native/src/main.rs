#[cfg(target_os = "macos")]
mod macos;
// Compiled on every platform so CI type-checks it everywhere; run on non-macOS targets.
mod linux;

#[cfg(target_os = "macos")]
fn main() {
    macos::run();
}

#[cfg(not(target_os = "macos"))]
fn main() {
    linux::run();
}
