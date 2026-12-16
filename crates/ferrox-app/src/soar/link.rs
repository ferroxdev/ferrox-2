//! The outbound's shared link: one handshake, verified by the server's own answer, carries
//! every flow as a stream; a resolver that stops answering is replaced by the next.

use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use super::Res;
use super::SoarClient;

const REFUSED: &str = "soar: destination dial failed";

pub(crate) struct SoarLink {
    zone: String,
    key: [u8; 32],
    candidates: Vec<String>,
    state: Mutex<Option<(usize, Arc<Mutex<SoarClient>>)>>,
    connects: AtomicUsize,
}

impl SoarLink {
    pub(crate) fn new(zone: &str, key: [u8; 32], candidates: Vec<String>) -> Self {
        debug_assert!(!candidates.is_empty(), "a link needs one candidate");
        SoarLink {
            zone: zone.to_owned(),
            key,
            candidates,
            state: Mutex::new(None),
            connects: AtomicUsize::new(0),
        }
    }

    /// A stream on the verified session, connecting and rotating resolvers when the session is
    /// gone; a destination the server refuses is reported rather than retried down every path.
    pub(crate) fn open(&self, dest: &str) -> Res<(Arc<Mutex<SoarClient>>, u64)> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (start, reused) = match state.as_ref() {
            Some((index, client)) => (index + 1, Some(Arc::clone(client))),
            None => (0, None),
        };
        let mut last = None;
        if let Some(client) = reused {
            let opened = client
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .open(dest);
            match opened {
                Ok(id) => return Ok((client, id)),
                Err(error) if error.starts_with(REFUSED) => return Err(error),
                Err(error) => {
                    *state = None;
                    last = Some(error);
                }
            }
        }
        let len = self.candidates.len();
        for index in (0..len).map(|offset| (start + offset) % len) {
            let Some(address) = resolve(&self.candidates[index]) else {
                continue;
            };
            let session = match SoarClient::session(&self.zone, self.key, address) {
                Ok(session) => session,
                Err(error) => {
                    last = Some(error);
                    continue;
                }
            };
            self.connects.fetch_add(1, Ordering::Relaxed);
            let client = Arc::new(Mutex::new(session));
            let opened = client
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .open(dest);
            match opened {
                Ok(id) => {
                    *state = Some((index, Arc::clone(&client)));
                    return Ok((client, id));
                }
                Err(error) if error.starts_with(REFUSED) => return Err(error),
                Err(error) => last = Some(error),
            }
        }
        Err(match last {
            Some(error) => {
                format!("soar: no resolver answered an authenticated handshake ({error})")
            }
            None => "soar: no resolver answered an authenticated handshake".to_owned(),
        })
    }

    pub(crate) fn open_queued(&self, dest: &str) -> Res<(Arc<Mutex<SoarClient>>, u64)> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (start, reused) = match state.as_ref() {
            Some((index, client)) => (index + 1, Some(Arc::clone(client))),
            None => (0, None),
        };
        let mut last = None;
        if let Some(client) = reused {
            let opened = client
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .open_queued(dest);
            match opened {
                Ok(id) => return Ok((client, id)),
                Err(error) => {
                    *state = None;
                    last = Some(error);
                }
            }
        }
        let len = self.candidates.len();
        for index in (0..len).map(|offset| (start + offset) % len) {
            let Some(address) = resolve(&self.candidates[index]) else {
                continue;
            };
            let session = match SoarClient::session(&self.zone, self.key, address) {
                Ok(session) => session,
                Err(error) => {
                    last = Some(error);
                    continue;
                }
            };
            self.connects.fetch_add(1, Ordering::Relaxed);
            let client = Arc::new(Mutex::new(session));
            let opened = client
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .open_queued(dest);
            match opened {
                Ok(id) => {
                    *state = Some((index, Arc::clone(&client)));
                    return Ok((client, id));
                }
                Err(error) => last = Some(error),
            }
        }
        Err(match last {
            Some(error) => {
                format!("soar: no resolver answered an authenticated handshake ({error})")
            }
            None => "soar: no resolver answered an authenticated handshake".to_owned(),
        })
    }

    pub(crate) fn edges(&self) -> Vec<SocketAddr> {
        let mut out = Vec::new();
        for candidate in &self.candidates {
            if let Some(address) = resolve(candidate) {
                out.push(address);
            }
        }
        out
    }

    #[cfg(test)]
    pub(crate) fn candidates(&self) -> &[String] {
        &self.candidates
    }

    #[cfg(test)]
    pub(crate) fn connects(&self) -> usize {
        self.connects.load(Ordering::Relaxed)
    }
}

impl std::fmt::Debug for SoarLink {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SoarLink")
            .field("zone", &self.zone)
            .field("candidates", &self.candidates)
            .finish_non_exhaustive()
    }
}

fn resolve(candidate: &str) -> Option<SocketAddr> {
    if let Ok(address) = candidate.parse::<SocketAddr>() {
        return Some(address);
    }
    candidate.to_socket_addrs().ok()?.next()
}
