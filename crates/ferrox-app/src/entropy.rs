//! One thread-local pool of CSPRNG bytes for the small draws the data path makes per dial or per
//! datagram: a WebSocket key, a Shadowsocks salt or stream IV, a 2022 `ChaCha` nonce. (The
//! WebSocket frame mask keeps the batch it already had in `ws.rs` — per-frame draws are the hot
//! path, and the pool's generic length checks cost more there than the batch they replaced.)
//! Each was its own `getrandom` syscall — one per WebSocket dial, one per UDP datagram on those
//! lanes — and every drawn value is public on the wire (it keys or masks bytes the peer reads), so
//! handing out consecutive slices of one fill changes no byte's secrecy and no wire shape. A draw
//! that would straddle the pool refills it whole and discards the tail (under the draw's size), so
//! draws never wrap a fill. Draws wider than the pool bypass it with a direct fill.

use std::cell::RefCell;

const POOL_LEN: usize = 2048;

struct Pool {
    buf: [u8; POOL_LEN],
    at: usize,
    #[allow(
        dead_code,
        reason = "incremented and read only in test builds; production draws never branch on it"
    )]
    fills: usize,
}

thread_local! {
    static POOL: RefCell<Pool> = const {
        RefCell::new(Pool {
            buf: [0u8; POOL_LEN],
            at: POOL_LEN,
            fills: 0,
        })
    };
}

/// Fill `dst` with the next bytes of this thread's pool, refilling it when the draw would
/// straddle. `None` is the pool gone (thread teardown) or the OS fill refused, the same verdict
/// a direct `getrandom::fill` gave its callers.
pub(crate) fn fill(dst: &mut [u8]) -> Option<()> {
    if dst.is_empty() {
        return Some(());
    }
    if dst.len() > POOL_LEN {
        return getrandom::fill(dst).ok();
    }
    POOL.try_with(|cell| {
        let mut pool = cell.borrow_mut();
        if pool.at + dst.len() > POOL_LEN {
            getrandom::fill(&mut pool.buf).ok()?;
            pool.at = 0;
            #[cfg(test)]
            {
                pool.fills += 1;
            }
        }
        dst.copy_from_slice(&pool.buf[pool.at..pool.at + dst.len()]);
        pool.at += dst.len();
        Some(())
    })
    .ok()?
}

/// Fills this thread's pool has paid. Test-only: the witness that a run of draws rode fills
/// rather than syscalls, read on the thread that drew them.
#[cfg(test)]
pub(crate) fn fills() -> usize {
    POOL.try_with(|cell| cell.borrow().fills).unwrap_or(0)
}

/// Leave this thread's pool exactly exhausted, so the next draw refills it whole. Test-only:
/// a witness that aligns first counts fills from a known boundary on any test harness, instead
/// of assuming the thread it runs on has drawn nothing yet.
#[cfg(test)]
pub(crate) fn drain_to_boundary() {
    let mut drain = [0u8; POOL_LEN];
    fill(&mut drain).expect("the boundary drain draws");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pool_refills_once_per_2048_bytes_drawn() {
        drain_to_boundary();
        let start = fills();
        let mut chunk = [0u8; 100];
        for _ in 0..20 {
            fill(&mut chunk).expect("draws");
        }
        assert_eq!(
            fills() - start,
            1,
            "twenty hundred-byte draws ride one fill"
        );
        fill(&mut chunk).expect("draws");
        assert_eq!(
            fills() - start,
            2,
            "the twenty-first refills rather than straddling"
        );
    }

    #[test]
    fn an_oversize_draw_bypasses_the_pool_and_an_empty_one_costs_nothing() {
        drain_to_boundary();
        let start = fills();
        fill(&mut []).expect("an empty draw");
        assert_eq!(fills() - start, 0, "an empty draw never refills");
        let mut big = vec![0u8; POOL_LEN + 1];
        fill(&mut big).expect("draws");
        assert_eq!(
            fills() - start,
            0,
            "a draw wider than the pool is a direct fill"
        );
        assert!(big.iter().any(|&byte| byte != 0), "and it is filled");
    }

    /// Eight threads draw 256 sixteen-byte slices each from their own pools: no thread hands
    /// the same slice twice within its two fills, and 4096 drawn bytes cost two fills per thread.
    #[test]
    fn concurrent_threads_each_draw_from_their_own_pool() {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                std::thread::spawn(|| {
                    drain_to_boundary();
                    let start = fills();
                    let mut seen = std::collections::HashSet::new();
                    let mut chunk = [0u8; 16];
                    for _ in 0..256 {
                        fill(&mut chunk).expect("draws");
                        assert!(seen.insert(chunk), "one thread never repeats a slice");
                    }
                    assert_eq!(fills() - start, 2, "4096 bytes ride two fills");
                })
            })
            .collect();
        for handle in handles {
            handle.join().expect("the drawing thread finishes");
        }
    }
}
