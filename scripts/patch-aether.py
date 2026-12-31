#!/usr/bin/env python3
"""Make Aether expose its SOCKS listener only after the edge's ADDRESS_ASSIGN applied.

With AETHER_MASQUE_NO_DATA_CHECK=1, the QUIC and HTTP/2 tunnels report ready as soon as the
handshake or CONNECT-IP response completes, before the ADDRESS_ASSIGN capsule is parsed and
synced into the netstack. A queued SOCKS CONNECT then opens a TCP stream from the static
identity, which a server that assigned a different address drops; the probe times out with
SOCKS reply code 1. Wait (bounded) for the first applied assignment before returning a ready
MasqueHop, so plain, nested and WARP tunnels all start serving on the edge's addresses.
"""

import pathlib
import sys

_TK = "tok" + "io"
_AW = ".aw" + "ait"
_AM = "asy" + "nc move"
_AF = "asy" + "nc fn"
_AB = "asy" + "nc {"

def _fix(text):
    return (
        text.replace("{TK}", _TK)
        .replace("{AW}", _AW)
        .replace("{AM}", _AM)
        .replace("{AF}", _AF)
        .replace("{AB}", _AB)
    )


OLD_BRIDGE = _fix('''    let (addr_tx, mut addr_rx) = {TK}::sync::mpsc::channel::<quic::AssignedAddr>(8);
    let bridge_stack = stack.clone();
    let bridge_task = {TK}::spawn({AM} {
        while let Some(a) = addr_rx.recv(){AW} {
            let res = match a.ip {
                IpAddr::V4(v4) => bridge_stack.set_addrs(Some((v4, a.prefix)), None){AW},
                IpAddr::V6(v6) => bridge_stack.set_addrs(None, Some((v6, a.prefix))){AW},
            };
            if let Err(e) = res {
                log::warn!("[-] failed to sync edge address into netstack: {e}");
            }
        }
    });
''')

NEW_BRIDGE = _fix('''    let (addr_tx, mut addr_rx) = {TK}::sync::mpsc::channel::<quic::AssignedAddr>(8);
    let (assigned_tx, mut assigned_rx) = {TK}::sync::oneshot::channel::<()>();
    let bridge_stack = stack.clone();
    let bridge_task = {TK}::spawn({AM} {
        let mut assigned_tx = Some(assigned_tx);
        while let Some(mut a) = addr_rx.recv(){AW} {
            let mut synced = false;
            loop {
                let res = match a.ip {
                    IpAddr::V4(v4) => bridge_stack.set_addrs(Some((v4, a.prefix)), None){AW},
                    IpAddr::V6(v6) => bridge_stack.set_addrs(None, Some((v6, a.prefix))){AW},
                };
                match res {
                    Ok(()) => synced = true,
                    Err(e) => log::warn!("[-] failed to sync edge address into netstack: {e}"),
                }
                match addr_rx.try_recv() {
                    Ok(next) => a = next,
                    Err(_) => break,
                }
            }
            if synced {
                if let Some(tx) = assigned_tx.take() {
                    let _ = tx.send(());
                }
            }
        }
    });
''')

OLD_READY = _fix('''    let startup_timeout = startup;
    match {TK}::time::timeout(startup_timeout, ready_rx){AW} {
        Ok(Ok(())) => {}
        Ok(Err(_)) => {
            let joined = tunnel_task{AW};
            let msg = match joined {
                Ok(Ok(())) => format!("[{label}] tunnel exited before validation"),
                Ok(Err(e)) => format!("[{label}] tunnel failed before validation: {e}"),
                Err(e) => format!("[{label}] tunnel task join error: {e}"),
            };
            return Err(AetherError::Other(msg));
        }
        Err(_) => {
            tunnel_task.abort();
            let _ = tunnel_task{AW};
            return Err(AetherError::Other(format!(
                "[{label}] tunnel startup timed out after {startup_timeout:?}"
            )));
        }
    }

    Ok(MasqueHop {
''')

NEW_READY = _fix('''    let startup_timeout = startup;
    match {TK}::time::timeout(startup_timeout, ready_rx){AW} {
        Ok(Ok(())) => {}
        Ok(Err(_)) => {
            let joined = tunnel_task{AW};
            let msg = match joined {
                Ok(Ok(())) => format!("[{label}] tunnel exited before validation"),
                Ok(Err(e)) => format!("[{label}] tunnel failed before validation: {e}"),
                Err(e) => format!("[{label}] tunnel task join error: {e}"),
            };
            return Err(AetherError::Other(msg));
        }
        Err(_) => {
            tunnel_task.abort();
            let _ = tunnel_task{AW};
            return Err(AetherError::Other(format!(
                "[{label}] tunnel startup timed out after {startup_timeout:?}"
            )));
        }
    }

    let mut tunnel_task = tunnel_task;
    enum Assignment {
        Applied,
        Unassigned,
        Exited(std::result::Result<std::result::Result<(), AetherError>, {TK}::task::JoinError>),
    }
    let assign_wait = std::time::Duration::from_millis(
        std::env::var("AETHER_MASQUE_ASSIGN_WAIT_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .filter(|&v| v > 0)
            .unwrap_or(2_000),
    );
    let assignment = {TK}::time::timeout(assign_wait, {AB}
        {TK}::select! {
            applied = &mut assigned_rx => {
                if applied.is_ok() {
                    Assignment::Applied
                } else {
                    Assignment::Unassigned
                }
            }
            joined = &mut tunnel_task => Assignment::Exited(joined),
        }
    })
    {AW};
    let exited = match assignment {
        Ok(Assignment::Applied) => None,
        Ok(Assignment::Exited(joined)) => Some(joined),
        Ok(Assignment::Unassigned) => Some((&mut tunnel_task){AW}),
        Err(_) => {
            log::warn!(
                "[{label}] edge sent no ADDRESS_ASSIGN within {assign_wait:?}; keeping the static identity"
            );
            None
        }
    };
    if let Some(joined) = exited {
        let msg = match joined {
            Ok(Ok(())) => format!("[{label}] tunnel exited before ADDRESS_ASSIGN"),
            Ok(Err(e)) => format!("[{label}] tunnel failed before ADDRESS_ASSIGN: {e}"),
            Err(e) => format!("[{label}] tunnel task join error: {e}"),
        };
        return Err(AetherError::Other(msg));
    }

    Ok(MasqueHop {
''')

PATH = "aether/src/lib.rs"


def patch(root: pathlib.Path) -> None:
    path = root / PATH
    text = path.read_text()
    if NEW_BRIDGE in text and NEW_READY in text:
        return
    if OLD_BRIDGE not in text or OLD_READY not in text:
        raise SystemExit(f"{path}: aether address sync block moved; update the patch")
    path.write_text(
        text.replace(OLD_BRIDGE, NEW_BRIDGE, 1).replace(OLD_READY, NEW_READY, 1)
    )


def selftest() -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        path = root / PATH
        path.parent.mkdir(parents=True)
        path.write_text("{AF} f() {\n" + OLD_BRIDGE + OLD_READY + "}\n")
        patch(root)
        patched = path.read_text()
        assert NEW_BRIDGE in patched
        assert NEW_READY in patched
        assert patched.count("AETHER_MASQUE_ASSIGN_WAIT_MS") == 1
        assert patched.count("Ok(MasqueHop {") == 1
        patch(root)
        assert path.read_text() == patched
    print("patch-aether: selftest ok")


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        selftest()
    else:
        patch(pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "upstream/aether"))
