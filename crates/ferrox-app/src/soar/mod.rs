//! Soar v1: TCP over a DNS tunnel (Lantern). Row 101.
#![allow(
    dead_code,
    clippy::pedantic,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::missing_const_for_fn,
    clippy::unreadable_literal,
    clippy::too_many_lines
)]

mod base32;
mod client;
mod crypto;
mod dns;
#[cfg(test)]
mod e2e;
mod frames;
mod packet;
mod server;
mod session;
mod varint;
#[cfg(test)]
mod vectors;

pub(crate) type Res<T> = std::result::Result<T, String>;

pub(crate) const TAG: usize = 8;
pub(crate) const SAMPLE: usize = 12;
pub(crate) const MIN_PLAIN: usize = 4;
pub(crate) const HELLO_REPLY: usize = 98;
pub(crate) const PUB: usize = 32;
pub(crate) const SIG: usize = 64;
pub(crate) const DEFAULT_PORT: u16 = 53;
pub(crate) const INITIAL_WINDOW: u64 = 32768;

pub(crate) fn wrong(what: &str) -> String {
    what.to_owned()
}
