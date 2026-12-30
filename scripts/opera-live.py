#!/usr/bin/env python3
"""Opera lane live comparison helpers.

`adapter` writes a disposable headless wrapper around the pinned `x-vpn` Opera
engine, `run` drives ferrox-app and each pinned reference one at a time on one
runner, and `report` turns the measured legs into the summary and ratio gates.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

DOWNLOAD_CANDIDATES = (
    "https://proof.ovh.net/files/10Mb.dat",
    "https://speed.hetzner.de/10MB.bin",
    "https://ipv4.download.thinkbroadband.com/10MB.zip",
    "https://speed.cloudflare.com/__down?bytes={bytes}",
)
TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"
LOOPBACK = "127.0.0.1"
PYPROXY_PORT = 18080
DEFAULT_BYTES = 10_000_000
DEFAULT_ROUNDS = 5
DEFAULT_SPEED_RATIO = 1.0
DEFAULT_CPU_RATIO = 1.0
DEFAULT_MEM_RATIO = 1.0
DEFAULT_LATENCY_RATIO = 1.0
DEFAULT_JITTER_RATIO = 1.0
LATENCY_ROUNDS = 32
SETTLE_SECS = 0.3
ENDPOINT_ATTEMPTS = 2
ENDPOINT_TIMEOUT_SECS = 180
ENGINE_FILES = ("mod.rs", "proxy.rs", "se.rs", "tls.rs", "servers.csv")
ADAPTER_LOCK = Path(__file__).with_name("xvpn-adapter.lock")
FRONT_LANES = {
    "socks": ("native", "opera-proxy-cli", "x-vpn"),
    "http": ("native", "opera-proxy-cli", "opera-vpn-proxy"),
}

ADAPTER_CARGO = """[package]
name = "x-vpn"
version = "0.1.0"
edition = "2021"

[dependencies]
tokio = { version = "=1.54.1", features = ["rt", "rt-multi-thread", "macros", "time", "net", "process", "io-util", "sync", "signal"] }
serde_json = "=1.0.157"
tokio-rustls = { version = "=0.26.6", default-features = false, features = ["ring", "tls12"] }
rustls = { version = "=0.23.46", default-features = false, features = ["ring", "std", "tls12"] }
webpki-roots = "=0.26.11"
md-5 = "=0.10.6"
sha1 = "=0.10.7"
sha2 = "=0.10.9"
base64 = "=0.22.1"
getrandom = "=0.2.17"

[profile.release]
opt-level = "s"
lto = true
codegen-units = 1
strip = true
"""

ADAPTER_ENGINE_MOD = """pub(crate) type Say<'a> = &'a (dyn Fn(String) + Sync);

#[derive(Clone, PartialEq, Debug)]
pub struct Loc {
    pub id: String,
    pub name: String,
}

pub(crate) fn country_name(cc: &str) -> String {
    cc.to_ascii_uppercase()
}

pub(crate) mod relay {
    pub fn port() -> Option<u16> {
        None
    }
}

pub mod opera;
"""

ADAPTER_PIN = """
pub fn pin_endpoint(
    mut prepared: Prepared,
    endpoint: Option<&str>,
    region: &str,
) -> Result<Prepared, String> {
    let Some(raw) = endpoint.filter(|value| !value.trim().is_empty()) else {
        return Ok(prepared);
    };
    let addr = raw
        .trim()
        .parse::<SocketAddr>()
        .map_err(|why| format!("bad pinned endpoint {raw:?}: {why}"))?;
    let found = prepared
        .eps
        .iter()
        .find(|entry| entry.addr == addr)
        .cloned()
        .unwrap_or_else(|| Endpoint {
            cc: region.to_ascii_uppercase(),
            name: format!("{}0.{}", region.to_ascii_lowercase(), se::PROXY_SUFFIX),
            addr,
        });
    eprintln!("adapter endpoint pinned: {}", found.addr);
    prepared.eps = vec![found];
    Ok(prepared)
}
"""

ADAPTER_MAIN = """mod engine;

use std::io::Write;
use std::path::Path;
use std::time::Duration;

const REGION_ATTEMPTS: u32 = 3;

#[tokio::main]
async fn main() {
    let store = std::env::args().nth(1).unwrap_or_else(|| ".".to_owned());
    let region = std::env::var("OPERA_REGION").unwrap_or_else(|_| "EU".to_owned());
    let endpoint = std::env::var("OPERA_ENDPOINT").ok();
    let say: engine::Say<'_> = &|line| eprintln!("{line}");
    let mut last = String::from("no attempt");
    let mut chosen: Option<engine::opera::Instance> = None;
    for attempt in 1..=REGION_ATTEMPTS {
        let prepared = match engine::opera::prepare(Path::new(&store), None, say).await {
            Ok(prepared) => prepared,
            Err(why) => {
                eprintln!("prepared failed (attempt {attempt}/{REGION_ATTEMPTS}): {why}");
                last = format!("prepare: {why}");
                tokio::time::sleep(Duration::from_millis(250)).await;
                continue;
            }
        };
        let prepared = match engine::opera::pin_endpoint(prepared, endpoint.as_deref(), &region) {
            Ok(prepared) => prepared,
            Err(why) => {
                eprintln!("endpoint pin failed: {why}");
                std::process::exit(1);
            }
        };
        let instance = match engine::opera::Instance::launch(prepared, false, say).await {
            Ok(instance) => instance,
            Err(why) => {
                eprintln!("launch failed (attempt {attempt}/{REGION_ATTEMPTS}): {why}");
                last = format!("launch: {why}");
                tokio::time::sleep(Duration::from_millis(250)).await;
                continue;
            }
        };
        if region.is_empty() {
            chosen = Some(instance);
            break;
        }
        let locations: Vec<String> = instance
            .locations()
            .into_iter()
            .map(|location| location.id)
            .collect();
        let before = instance.current_location();
        eprintln!(
            "adapter attempt {attempt}/{REGION_ATTEMPTS}: locations={locations:?} current={before}"
        );
        let Some(target) = locations.iter().find(|id| id.eq_ignore_ascii_case(&region)) else {
            eprintln!(
                "adapter attempt {attempt}: requested region {region} unavailable; stopping and retrying"
            );
            last = format!("requested region {region} missing from {locations:?}");
            instance.stop().await;
            tokio::time::sleep(Duration::from_millis(250)).await;
            continue;
        };
        instance.select_location(target);
        let after = instance.current_location();
        eprintln!("adapter attempt {attempt}: selected {after} ({})", instance.label());
        if !after.eq_ignore_ascii_case(target) {
            eprintln!(
                "adapter attempt {attempt}: requested region {target} not selected; current={after}; stopping and retrying"
            );
            last = format!("select_location({target}) left current={after}");
            instance.stop().await;
            tokio::time::sleep(Duration::from_millis(250)).await;
            continue;
        }
        chosen = Some(instance);
        break;
    }
    let Some(instance) = chosen else {
        eprintln!("failed to select requested region {region}: {last}");
        std::process::exit(1);
    };
    match engine::opera::verify(instance.socks_port).await {
        Ok(elapsed) => eprintln!("verify ok in {:?}", elapsed),
        Err(why) => eprintln!("verify failed: {why}"),
    }
    println!("SOCKS_PORT={}", instance.socks_port);
    let _ = std::io::stdout().flush();
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    loop {
        tick.tick().await;
        if !instance.alive() {
            eprintln!("instance died");
            std::process::exit(1);
        }
    }
}
"""


def write_adapter(source: Path, out: Path) -> None:
    engine_src = source / "src" / "engine" / "opera"
    missing = [name for name in ENGINE_FILES if not (engine_src / name).is_file()]
    if missing:
        raise SystemExit(
            "x-vpn engine is missing " + ", ".join(missing) + " under " + str(engine_src)
        )
    if out.exists():
        shutil.rmtree(out)
    (out / "src" / "engine" / "opera").mkdir(parents=True)
    if not ADAPTER_LOCK.is_file():
        raise SystemExit(f"x-vpn adapter lockfile is missing: {ADAPTER_LOCK}")
    (out / "Cargo.toml").write_text(ADAPTER_CARGO, encoding="utf-8")
    shutil.copyfile(ADAPTER_LOCK, out / "Cargo.lock")
    (out / "src" / "engine" / "mod.rs").write_text(ADAPTER_ENGINE_MOD, encoding="utf-8")
    (out / "src" / "main.rs").write_text(ADAPTER_MAIN, encoding="utf-8")
    for name in ENGINE_FILES:
        shutil.copyfile(engine_src / name, out / "src" / "engine" / "opera" / name)
    opera_mod = out / "src" / "engine" / "opera" / "mod.rs"
    opera_mod.write_text(opera_mod.read_text(encoding="utf-8") + ADAPTER_PIN, encoding="utf-8")


def clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    for key in (
        "NO_PROXY",
        "no_proxy",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ):
        env.pop(key, None)
    if extra:
        env.update(extra)
    return env


def valid_endpoint(value: str) -> bool:
    host, sep, port = value.rpartition(":")
    if not sep or not host or not port.isdigit():
        return False
    number = int(port)
    return 1 <= number <= 65535 and not any(ch.isspace() for ch in value)


def parse_cli_endpoints(output: str) -> list[str]:
    endpoints: list[str] = []
    for line in output.splitlines():
        value = line.strip()
        if value.startswith("#") or not valid_endpoint(value):
            continue
        if value not in endpoints:
            endpoints.append(value)
    return endpoints


def discover_cli_endpoint(
    cli: Path, runtime: Path, work_dir: Path, region: str = "EU"
) -> str | None:
    state = runtime / "cli-discover-state.json"
    last = "no attempt"
    for attempt in range(1, ENDPOINT_ATTEMPTS + 1):
        state.write_text(
            json.dumps({"feed_attempt_at": int(time.time() * 1000)}),
            encoding="utf-8",
        )
        try:
            result = subprocess.run(
                [
                    str(cli),
                    "-country",
                    region.lower(),
                    "-list-proxies",
                    "-state",
                    str(state),
                    "-no-relay",
                    "-no-feed",
                ],
                cwd=work_dir,
                capture_output=True,
                text=True,
                env=clean_env(),
                timeout=ENDPOINT_TIMEOUT_SECS,
            )
        except (OSError, subprocess.SubprocessError) as why:
            last = str(why)
            time.sleep(1.0)
            continue
        if result.returncode != 0:
            last = f"exit {result.returncode}: {result.stderr.strip()[-300:]}"
            time.sleep(1.0)
            continue
        endpoints = parse_cli_endpoints(result.stdout)
        if endpoints:
            return endpoints[0]
        last = f"no endpoint in output: {result.stdout.strip()[:300]!r}"
        time.sleep(1.0)
    print(
        f"::error::could not discover one Opera endpoint to pin every lane: {last}",
        file=sys.stderr,
    )
    return None


def write_pinned_native_config(source: Path, target: Path, endpoint: str) -> None:
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as why:
        raise SystemExit(f"cannot read native config {source}: {why}")
    outbounds = document.get("outbounds")
    if not isinstance(outbounds, list):
        raise SystemExit(f"native config {source} has no outbounds list")
    for outbound in outbounds:
        if isinstance(outbound, dict) and outbound.get("protocol") == "opera":
            settings = outbound.setdefault("settings", {})
            if not isinstance(settings, dict):
                raise SystemExit(f"native config {source} has non-object Opera settings")
            settings["overrideProxyAddress"] = endpoint
            target.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
            return
    raise SystemExit(f"native config {source} has no opera outbound")


def write_pinned_cli_state(path: Path, endpoint: str, region: str = "EU") -> None:
    document = {
        "endpoints": {region.upper(): [endpoint]},
        "endpoint_cooldown": {},
        "api_profile_preferred": {},
        "api_profile_cooldown": {},
        "launch_plan_stats": {},
        "plan_promoted": {},
        "sni_stats": {},
        "mask_stats": {},
        "sessions": {},
    }
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


PYPROXY_WRAPPER = r"""import os
import runpy
import sys

source = sys.argv[1]
sys.path.insert(0, source)
from core.seclient import SEClient

endpoint = os.environ.get("OPERA_ENDPOINT", "")
if endpoint:
    host, _, port = endpoint.rpartition(":")
    host = host.strip("[]")
    port = int(port)
    original = SEClient.discover

    def pinned(self, country_code):
        original(self, country_code)
        return [{"ip": host, "ports": [port]}]

    SEClient.discover = pinned
    sys.stderr.write(f"opera-vpn-proxy pinned endpoint: {host}:{port}\n")

runpy.run_path(os.path.join(source, "proxy.py"), run_name="__main__")
"""


def write_pyproxy_wrapper(runtime: Path) -> Path:
    wrapper = runtime / "pyproxy_wrapper.py"
    wrapper.write_text(PYPROXY_WRAPPER, encoding="utf-8")
    return wrapper


def log_contains(path: Path, needle: str) -> bool:
    try:
        return needle in path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False


def curl(
    front: str,
    port: int | None,
    url: str,
    out_path: Path,
    timeout: int,
    write_out: bool = True,
    range_bytes: int = 0,
) -> tuple[int, float, float, float, str]:
    command = [
        "curl",
        "-sS",
        "--fail",
        "--max-time",
        str(timeout),
    ]
    if front == "http":
        command += ["-x", f"http://{LOOPBACK}:{port}"]
    elif front == "socks":
        command += ["--socks5-hostname", f"{LOOPBACK}:{port}"]
    else:
        command += ["--noproxy", "*"]
    if write_out:
        command += ["-w", "%{size_download} %{time_total} %{speed_download}"]
    if range_bytes > 0:
        command += ["-r", f"0-{range_bytes - 1}"]
    command += ["-o", str(out_path), url]
    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        env=clean_env(),
        timeout=timeout + 30,
    )
    timing = (0.0, 0.0, 0.0)
    if write_out:
        lines = [line for line in result.stdout.splitlines() if line.strip()]
        if lines:
            parts = lines[-1].split()
            if len(parts) == 3:
                try:
                    timing = (float(parts[0]), float(parts[1]), float(parts[2]))
                except ValueError:
                    timing = (0.0, 0.0, 0.0)
    return result.returncode, timing[0], timing[1], timing[2], result.stderr


def front_curl_args(front: str, port: int | None) -> list[str]:
    if front == "http":
        return ["-x", f"http://{LOOPBACK}:{port}"]
    if front == "socks":
        return ["--socks5-hostname", f"{LOOPBACK}:{port}"]
    return ["--noproxy", "*"]


def curl_latency(
    front: str, port: int | None, url: str, out_path: Path, timeout: int = 20
) -> tuple[float | None, str]:
    command = [
        "curl",
        "-sS",
        "--fail",
        "--max-time",
        str(timeout),
    ]
    command += front_curl_args(front, port)
    command += ["-w", "%{time_starttransfer}", "-o", str(out_path), url]
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            env=clean_env(),
            timeout=timeout + 30,
        )
    except (OSError, subprocess.SubprocessError) as why:
        return None, str(why)
    if result.returncode != 0:
        return None, result.stderr.strip()
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    if not lines:
        return None, "curl printed no timing"
    try:
        return float(lines[-1]) * 1000.0, result.stderr
    except ValueError:
        return None, f"unparsable curl timing: {lines[-1]!r}"


def probe_front(front: str, port: int, work_dir: Path, timeout: int = 20) -> bool:
    with tempfile.NamedTemporaryFile(dir=work_dir, delete=False) as handle:
        body = Path(handle.name)
    try:
        code, _, _, _, _ = curl(front, port, TRACE_URL, body, timeout)
        return code == 0 and b"loc=" in body.read_bytes()
    finally:
        body.unlink(missing_ok=True)


def read_cpu(pid: int) -> float | None:
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        rest = stat[stat.rfind(")") + 2 :].split()
        utime = int(rest[11])
        stime = int(rest[12])
        ticks = os.sysconf("SC_CLK_TCK")
        return (utime + stime) / ticks
    except (OSError, ValueError, IndexError, AttributeError):
        return None


def read_mem(pid: int) -> tuple[int | None, int | None]:
    rss = None
    peak = None
    try:
        for line in Path(f"/proc/{pid}/status").read_text(encoding="utf-8").splitlines():
            if line.startswith("VmRSS:"):
                rss = int(line.split()[1])
            elif line.startswith("VmHWM:"):
                peak = int(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    if rss is None:
        try:
            result = subprocess.run(
                ["ps", "-o", "rss=", "-p", str(pid)],
                capture_output=True,
                text=True,
            )
            if result.returncode == 0 and result.stdout.strip().isdigit():
                rss = int(result.stdout.strip())
        except OSError:
            pass
    return rss, peak


def launch(cmd: list[str], cwd: Path, log_path: Path, env: dict[str, str]) -> tuple[subprocess.Popen, object]:
    handle = open(log_path, "w", encoding="utf-8")
    try:
        proc = subprocess.Popen(
            cmd,
            cwd=str(cwd),
            stdout=handle,
            stderr=subprocess.STDOUT,
            env=clean_env(env),
            start_new_session=True,
        )
    except BaseException:
        handle.close()
        raise
    return proc, handle


SECRET_PATTERNS = (
    (
        re.compile(
            r"(?i)((?:proxy[-_ ]?)?authorization\s*[\"']?\s*[:=]\s*[\"']?)[^\r\n\"',}]+"
        ),
        r"\1<redacted>",
    ),
    (
        re.compile(
            r"(?i)((?:proxy[-_ ]?|device[-_ ]?|api[-_ ]?)?"
            r"(?:password|passwd|secret|token|api[-_ ]?key)\s*[\"']?\s*[:=]\s*[\"']?)"
            r"[^\s\"',}\r\n]+"
        ),
        r"\1<redacted>",
    ),
    (
        re.compile(
            r"(?i)((?:assigned[-_ ]?)?(?:device[-_ ]?(?:id|hash)|username|user[-_ ]?id|"
            r"assigned[-_ ]?id|email)\s*[\"']?\s*[:=]\s*[\"']?)[^\s\"',}\r\n]+"
        ),
        r"\1<redacted>",
    ),
    (
        re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"),
        "<redacted-token>",
    ),
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "<redacted-email>"),
)


def redact_secrets(text: str) -> str:
    for pattern, replacement in SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def redact_log(path: Path) -> None:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return
    cleaned = redact_secrets(text)
    if cleaned != text:
        try:
            path.write_text(cleaned, encoding="utf-8")
        except OSError:
            pass


def stop(proc: subprocess.Popen | None, handle: object | None) -> None:
    if proc is not None and proc.poll() is None:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except OSError:
            try:
                proc.terminate()
            except OSError:
                pass
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except OSError:
                try:
                    proc.kill()
                except OSError:
                    pass
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
    if handle is not None:
        try:
            handle.close()
        except OSError:
            pass


def append_row(path: Path, fields: list[str]) -> None:
    with open(path, "a", encoding="utf-8") as handle:
        handle.write("\t".join(fields) + "\n")


def wait_ready(
    front: str,
    port: int,
    proc: subprocess.Popen,
    work_dir: Path,
    limit: int = 600,
) -> bool:
    deadline = time.monotonic() + limit
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return False
        if probe_front(front, port, work_dir, timeout=20):
            return True
        time.sleep(2)
    return False


def wait_socks_port(log_path: Path, proc: subprocess.Popen, limit: int = 600) -> int | None:
    deadline = time.monotonic() + limit
    pattern = re.compile(r"SOCKS_PORT=(\d+)")
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return None
        try:
            match = pattern.search(log_path.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            match = None
        if match:
            return int(match.group(1))
        time.sleep(1)
    return None


def mark_ready(
    marks_path: Path,
    lane: str,
    front: str,
    pid: int,
    elapsed: float,
) -> None:
    cpu = read_cpu(pid)
    rss, peak = read_mem(pid)
    append_row(
        marks_path,
        [
            lane,
            front,
            "ready",
            f"{elapsed:.2f}",
            f"{cpu or 0.0:.3f}",
            str(rss if rss is not None else 0),
            str(peak if peak is not None else 0),
        ],
    )


def select_target(
    bytes_each: int, work_dir: Path, timeout: int = 120
) -> tuple[str | None, tuple[int, float, float, int, str]]:
    body = work_dir / "select-target.bin"
    last = (0, 0.0, 0.0, 1, "no download candidate")
    try:
        for template in DOWNLOAD_CANDIDATES:
            url = template.format(bytes=bytes_each)
            try:
                rc, _, seconds, speed, stderr = curl(
                    "direct",
                    None,
                    url,
                    body,
                    timeout,
                    range_bytes=bytes_each,
                )
                actual = body.stat().st_size if body.exists() else 0
            except (OSError, subprocess.SubprocessError) as why:
                rc, seconds, speed, actual, stderr = 1, 0.0, 0.0, 0, str(why)
            finally:
                body.unlink(missing_ok=True)
            if rc == 0 and actual == bytes_each and seconds > 0:
                return url, (actual, seconds, speed, rc, "")
            last = (actual, seconds, speed, rc, stderr.strip())
    finally:
        body.unlink(missing_ok=True)
    return None, last


def control_command(args: argparse.Namespace) -> int:
    work_dir = Path(args.work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    url, (got, secs, speed, code, stderr) = select_target(args.bytes, work_dir)
    Path(args.out).write_text(
        f"no lane\t{got}\t{secs:.3f}\t{speed:.3f}\t{code}\n", encoding="utf-8"
    )
    if url is not None:
        Path(args.target_out).write_text(url + "\n", encoding="utf-8")
        print(
            f"egress control: curl exit {code}, {got} bytes of {args.bytes} in "
            f"{secs:.3f}s via {url}"
        )
        return 0
    Path(args.target_out).write_text("", encoding="utf-8")
    print(
        f"::warning::this runner cannot itself download {args.bytes} bytes "
        f"(curl exit {code}, {got} bytes): {stderr or 'all candidates failed'}"
    )
    return 0


def measure_front(
    lane: str,
    front: str,
    port: int,
    proc: subprocess.Popen,
    runtime: Path,
    legs_path: Path,
    latency_path: Path,
    bytes_each: int,
    rounds: int,
    target_url: str,
) -> bool:
    pid = proc.pid
    cpu_before = read_cpu(pid)
    total_bytes = 0
    total_seconds = 0.0
    code = 0
    for index in range(rounds):
        body = runtime / f"body-{lane}-{front}-{index}.bin"
        try:
            rc, size_field, seconds, _, stderr = curl(
                front,
                port,
                target_url,
                body,
                timeout=300,
                range_bytes=bytes_each,
            )
            actual = body.stat().st_size if body.exists() else 0
            total_bytes += actual
            total_seconds += seconds
            if rc != 0 or actual != bytes_each:
                code = rc if rc != 0 else 1
                print(
                    f"leg {lane} {front} round {index + 1} failed: curl exit {rc}, "
                    f"{actual} of {bytes_each} bytes: {stderr.strip()}",
                    file=sys.stderr,
                )
                break
        except (OSError, subprocess.SubprocessError) as why:
            code = 1
            print(f"leg {lane} {front} round {index + 1} failed: {why}", file=sys.stderr)
            break
        finally:
            body.unlink(missing_ok=True)
    time.sleep(SETTLE_SECS)
    cpu_after = read_cpu(pid)
    rss, peak = read_mem(pid)
    cpu_delta = 0.0
    if cpu_before is not None and cpu_after is not None:
        cpu_delta = max(0.0, cpu_after - cpu_before)
    for _ in range(LATENCY_ROUNDS):
        body = runtime / f"latency-{lane}-{front}.bin"
        try:
            ms, stderr = curl_latency(front, port, TRACE_URL, body, timeout=20)
            if ms is not None and b"loc=" not in body.read_bytes():
                ms, stderr = None, "trace answer missed loc="
            if ms is None:
                print(
                    f"latency {lane} {front} probe failed: {stderr.strip()}",
                    file=sys.stderr,
                )
                continue
            append_row(latency_path, [lane, front, f"{ms:.3f}"])
        finally:
            body.unlink(missing_ok=True)
    speed = total_bytes / total_seconds if total_seconds > 0 else 0.0
    append_row(
        legs_path,
        [
            lane,
            front,
            str(total_bytes),
            f"{total_seconds:.3f}",
            f"{speed:.3f}",
            str(code),
            str(rss if rss is not None else 0),
            str(peak if peak is not None else 0),
            f"{cpu_delta:.3f}",
            str(rounds),
        ],
    )
    complete = code == 0 and total_bytes == bytes_each * rounds and total_seconds > 0
    return complete


def port_18080_free() -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind((LOOPBACK, PYPROXY_PORT))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def run_lane(
    lane: str,
    command: list[str],
    cwd: Path,
    env: dict[str, str],
    fronts: list[tuple[str, int]],
    runtime: Path,
    work_dir: Path,
    legs_path: Path,
    marks_path: Path,
    latency_path: Path,
    bytes_each: int,
    rounds: int,
    target_url: str,
    port_from_log: bool = False,
) -> bool:
    log_path = work_dir / f"opera-{lane}.log"
    print(f"starting {lane}: {' '.join(command)}")
    try:
        proc, handle = launch(command, cwd, log_path, env)
    except OSError as why:
        print(
            f"::{ 'error' if lane == 'native' else 'warning' }::{lane} could not start: {why}",
            file=sys.stderr,
        )
        return False
    started = time.monotonic()
    ok = True
    try:
        realized: list[tuple[str, int]] = []
        if port_from_log:
            port = wait_socks_port(log_path, proc, limit=600)
            if port is None:
                ok = False
                status = proc.poll()
                print(
                    f"::{ 'error' if lane == 'native' else 'warning' }::{lane} did not publish a SOCKS port"
                    + (f" (exit {status})" if status is not None else ""),
                    file=sys.stderr,
                )
                return False
            realized.append((fronts[0][0], port))
        else:
            realized = list(fronts)
        for front, port in realized:
            if not wait_ready(front, port, proc, runtime, limit=600):
                ok = False
                status = proc.poll()
                print(
                    f"::{ 'error' if lane == 'native' else 'warning' }::{lane} {front} front was not ready in 600s"
                    + (f" (exit {status})" if status is not None else ""),
                    file=sys.stderr,
                )
                return False
            mark_ready(marks_path, lane, front, proc.pid, time.monotonic() - started)
        for front, port in realized:
            if not measure_front(
                lane,
                front,
                port,
                proc,
                runtime,
                legs_path,
                latency_path,
                bytes_each,
                rounds,
                target_url,
            ):
                ok = False
                if lane == "native":
                    print(f"::error::native {front} leg failed", file=sys.stderr)
                else:
                    print(f"::warning::{lane} {front} leg failed", file=sys.stderr)
                break
        return ok
    finally:
        stop(proc, handle)
        redact_log(log_path)
        print(f"stopped {lane}")


def run_live(args: argparse.Namespace) -> int:
    runtime = Path(args.runtime_dir)
    if runtime.exists():
        shutil.rmtree(runtime)
    runtime.mkdir(parents=True)
    work_dir = Path(args.work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    legs_path = Path(args.legs)
    marks_path = Path(args.marks)
    latency_path = Path(args.latency)
    legs_path.write_text("", encoding="utf-8")
    marks_path.write_text("", encoding="utf-8")
    latency_path.write_text("", encoding="utf-8")
    native_state = runtime / "native-state"
    native_state.mkdir()
    cli_state = runtime / "cli-state"
    cli_state.mkdir()
    cli_state_file = cli_state / "state.json"
    xvpn_store = runtime / "xvpn-store"
    xvpn_store.mkdir()

    bytes_each = args.bytes
    rounds = args.rounds
    target_url = None
    if args.target_file:
        try:
            target_url = Path(args.target_file).read_text(encoding="utf-8").strip() or None
        except OSError:
            target_url = None
    if target_url is None:
        target_url, _ = select_target(bytes_each, runtime)
    if target_url is None:
        target_url = DOWNLOAD_CANDIDATES[0].format(bytes=bytes_each)
    print(f"download target: {target_url}")
    results: dict[str, bool] = {}

    cli = Path(args.cli)
    endpoint = discover_cli_endpoint(cli, runtime, work_dir, args.region)
    if endpoint is None:
        return 1
    print(f"pinned endpoint: {endpoint}")
    pinned_native_config = runtime / "native-live.json"
    write_pinned_native_config(Path(args.native_config), pinned_native_config, endpoint)
    write_pinned_cli_state(cli_state_file, endpoint, args.region)

    native = Path(args.ferrox)
    results["native"] = run_lane(
        "native",
        [str(native), "run", "-c", str(pinned_native_config)],
        work_dir,
        {"RUST_BACKTRACE": "full"},
        [("socks", args.socks_port), ("http", args.http_port)],
        runtime,
        work_dir,
        legs_path,
        marks_path,
        latency_path,
        bytes_each,
        rounds,
        target_url,
    )
    if results["native"] and not log_contains(
        work_dir / "opera-native.log", f"opera: tunnel pinned to {endpoint}"
    ):
        print("::error::native lane did not log the pinned endpoint", file=sys.stderr)
        return 1

    results["opera-proxy-cli"] = run_lane(
        "opera-proxy-cli",
        [
            str(cli),
            "-country",
            "eu",
            "-http-bind",
            f"{LOOPBACK}:{args.http_port}",
            "-socks-bind",
            f"{LOOPBACK}:{args.socks_port}",
            "-state",
            str(cli_state_file),
            "-no-relay",
            "-no-feed",
        ],
        work_dir,
        {},
        [("socks", args.socks_port), ("http", args.http_port)],
        runtime,
        work_dir,
        legs_path,
        marks_path,
        latency_path,
        bytes_each,
        rounds,
        target_url,
    )
    if results["opera-proxy-cli"] and not log_contains(
        work_dir / "opera-opera-proxy-cli.log", f"Endpoint override: {endpoint}"
    ):
        print("::error::opera-proxy-cli did not log the pinned endpoint", file=sys.stderr)
        return 1

    xvpn = Path(args.xvpn)
    results["x-vpn"] = run_lane(
        "x-vpn",
        [str(xvpn), str(xvpn_store)],
        work_dir,
        {
            "OPERA_REGION": args.region.upper(),
            "OPERA_ENDPOINT": endpoint,
        },
        [("socks", 0)],
        runtime,
        work_dir,
        legs_path,
        marks_path,
        latency_path,
        bytes_each,
        rounds,
        target_url,
        port_from_log=True,
    )
    if results["x-vpn"] and not log_contains(
        work_dir / "opera-x-vpn.log", f"adapter endpoint pinned: {endpoint}"
    ):
        print("::error::x-vpn adapter did not log the pinned endpoint", file=sys.stderr)
        return 1

    pyproxy_wrapper = write_pyproxy_wrapper(runtime)
    if port_18080_free():
        results["opera-vpn-proxy"] = run_lane(
            "opera-vpn-proxy",
            [
                str(args.pyproxy_python),
                str(pyproxy_wrapper),
                str(Path(args.pyproxy_dir).resolve()),
            ],
            Path(args.pyproxy_dir),
            {"OPERA_ENDPOINT": endpoint},
            [("http", PYPROXY_PORT)],
            runtime,
            work_dir,
            legs_path,
            marks_path,
            latency_path,
            bytes_each,
            rounds,
            target_url,
        )
        if results["opera-vpn-proxy"] and not log_contains(
            work_dir / "opera-opera-vpn-proxy.log", f"Using proxy: {endpoint}"
        ):
            print(
                "::error::opera-vpn-proxy wrapper did not log the pinned endpoint",
                file=sys.stderr,
            )
            return 1
    else:
        print(
            f"::warning::loopback port {PYPROXY_PORT} is already in use; skipping the opera-vpn-proxy HTTP leg"
        )
        results["opera-vpn-proxy"] = False

    if not results["native"]:
        print("native lane failed", file=sys.stderr)
        return 1
    print("native lane legs complete")
    return 0


def parse_legs(path: Path) -> dict[tuple[str, str], dict[str, float | int]]:
    rows: dict[tuple[str, str], dict[str, float | int]] = {}
    if not path.is_file():
        return rows
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.split("\t")
        if len(parts) != 10:
            continue
        try:
            rows[(parts[0], parts[1])] = {
                "bytes": int(parts[2]),
                "seconds": float(parts[3]),
                "speed": float(parts[4]),
                "code": int(parts[5]),
                "rss": int(parts[6]),
                "peak": int(parts[7]),
                "cpu": float(parts[8]),
                "rounds": int(parts[9]),
            }
        except ValueError:
            continue
    return rows


def parse_marks(path: Path) -> dict[tuple[str, str, str], dict[str, float | int]]:
    rows: dict[tuple[str, str, str], dict[str, float | int]] = {}
    if not path.is_file():
        return rows
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.split("\t")
        if len(parts) != 7:
            continue
        try:
            rows[(parts[0], parts[1], parts[2])] = {
                "seconds": float(parts[3]),
                "cpu": float(parts[4]),
                "rss": int(parts[5]),
                "peak": int(parts[6]),
            }
        except ValueError:
            continue
    return rows


def parse_latency(path: Path) -> dict[tuple[str, str], list[float]]:
    samples: dict[tuple[str, str], list[float]] = {}
    if not path.is_file():
        return samples
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.split("\t")
        if len(parts) != 3:
            continue
        try:
            value = float(parts[2])
        except ValueError:
            continue
        if math.isfinite(value) and value > 0:
            samples.setdefault((parts[0], parts[1]), []).append(value)
    return samples


def median(values: list[float]) -> float:
    ordered = sorted(values)
    mid = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[mid]
    return (ordered[mid - 1] + ordered[mid]) / 2.0


def latency_stats(samples: list[float]) -> tuple[float, float, float] | None:
    if len(samples) < 3:
        return None
    ordered = sorted(samples)
    med = median(ordered)
    p95 = ordered[min(len(ordered) - 1, max(0, math.ceil(0.95 * len(ordered)) - 1))]
    jitter = median([abs(value - med) for value in ordered])
    return med, p95, jitter


def parse_control(path: Path | None) -> dict[str, float | int] | None:
    if path is None or not path.is_file():
        return None
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.split("\t")
        if len(parts) != 5:
            continue
        try:
            return {
                "label": parts[0],
                "bytes": int(float(parts[1])),
                "seconds": float(parts[2]),
                "speed": float(parts[3]),
                "code": int(parts[4]),
            }
        except ValueError:
            continue
    return None


def threshold(value: str | None, fallback: float, name: str) -> float:
    if value is None or value == "":
        return fallback
    try:
        parsed = float(value)
    except ValueError:
        raise SystemExit(f"{name} must be a positive number, got {value!r}")
    if not math.isfinite(parsed) or parsed <= 0:
        raise SystemExit(f"{name} must be a positive number, got {value!r}")
    return parsed


def complete(row: dict[str, float | int] | None, expected_bytes: int) -> bool:
    return bool(
        row
        and row["code"] == 0
        and row["bytes"] == expected_bytes
        and row["seconds"] > 0
        and row["speed"] > 0
    )


def ratio_text(reference: float, native: float) -> tuple[str, float | None]:
    if native <= 0:
        return "n/a", None
    value = reference / native
    return f"{value:.2f}x", value


RATIO_TOLERANCE = 1e-9


def below_ratio(value: float, minimum: float, noise: float = 0.0) -> bool:
    boundary = minimum * (1.0 - noise)
    if value >= boundary:
        return False
    return not math.isclose(value, boundary, rel_tol=RATIO_TOLERANCE)


def lower_ratio_text(reference: float, native: float) -> tuple[str, float | None]:
    if native <= 0:
        if reference <= 0:
            return "1.00x", 1.0
        return "inf", math.inf
    return ratio_text(reference, native)


def build_report(
    legs: dict[tuple[str, str], dict[str, float | int]],
    marks: dict[tuple[str, str, str], dict[str, float | int]],
    control: dict[str, float | int] | None,
    bytes_each: int,
    rounds: int,
    min_speed: float,
    min_cpu: float,
    min_mem: float,
    latency: dict[tuple[str, str], list[float]] | None = None,
    min_latency: float = DEFAULT_LATENCY_RATIO,
    min_jitter: float = DEFAULT_JITTER_RATIO,
) -> tuple[str, list[str]]:
    expected = bytes_each * rounds
    lines: list[str] = []
    failures: list[str] = []
    warnings: list[str] = []
    lines.append("### Opera lane, live comparison")
    lines.append("")
    lines.append(
        "The native lane and each pinned reference run one at a time on the same runner, "
        "fresh state and the same loopback ports; each front carries "
        f"{rounds} x {bytes_each // 1_000_000} MB sequentially "
        "from the same direct-selected HTTPS target. "
        "`opera-proxy-cli` runs with `-country eu -no-relay -no-feed` so its bootstrap API "
        "path matches the native default. Every lane is pinned to the same discovered EU edge "
        "endpoint (the native override, the CLI endpoint cache, and the CI adapter/wrapper "
        "endpoint selection) so all ratios compare implementations on one server; `x-vpn` "
        "is a CI-generated headless adapter around "
        "the pinned engine that retries bounded sessions until the requested region is "
        "present, selected and current, failing the reference leg when it is unavailable; "
        "`opera-vpn-proxy` serves HTTP only on its fixed "
        f"loopback port {PYPROXY_PORT}. Each leg then takes {LATENCY_ROUNDS} small trace "
        "probes for median latency, p95 latency and jitter (median absolute deviation). Speed "
        "ratio is native over reference; CPU, RSS, latency and jitter ratios are reference "
        "over native; every ratio is higher-is-better for native and gates at speed >= "
        f"{min_speed:g}x, CPU >= {min_cpu:g}x, RSS >= {min_mem:g}x, latency >= "
        f"{min_latency:g}x and jitter >= {min_jitter:g}x, with no noise band. Reference "
        "failures are warning lines, not gates; native legs and ratios against complete "
        "references gate."
    )
    lines.append("")
    lines.append(
        "| implementation | front | bytes | seconds | MiB/s | CPU s | RSS KiB | peak RSS KiB | ready s |"
    )
    lines.append("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for front, lanes in FRONT_LANES.items():
        for lane in lanes:
            row = legs.get((lane, front))
            ready = marks.get((lane, front, "ready"))
            ready_s = f"{ready['seconds']:.2f}" if ready else "n/a"
            if row is None:
                lines.append(
                    f"| {lane} | {front} | 0 | 0.00 | n/a | 0.00 | 0 | 0 | {ready_s} |"
                )
                continue
            ok = complete(row, expected)
            speed = f"{row['speed'] / 1048576:.2f}" if ok else "n/a"
            lines.append(
                f"| {lane} | {front} | {row['bytes']} | {row['seconds']:.2f} | {speed} | "
                f"{row['cpu']:.2f} | {row['rss']} | {row['peak']} | {ready_s} |"
            )
    if control is not None:
        speed = (
            f"{control['speed'] / 1048576:.2f}"
            if control["code"] == 0 and control["bytes"] == bytes_each
            else "n/a"
        )
        lines.append(
            f"| control no lane | direct | {control['bytes']} | {control['seconds']:.2f} | "
            f"{speed} | 0.00 | 0 | 0 | n/a |"
        )
    stats_cache: dict[tuple[str, str], tuple[float, float, float] | None] = {}
    lines.append("")
    lines.append(
        "| implementation | front | latency median ms | latency p95 ms | jitter MAD ms | samples |"
    )
    lines.append("| --- | --- | ---: | ---: | ---: | ---: |")
    for front, lanes in FRONT_LANES.items():
        for lane in lanes:
            samples = (latency or {}).get((lane, front), [])
            info = latency_stats(samples)
            stats_cache[(lane, front)] = info
            if info is None:
                lines.append(
                    f"| {lane} | {front} | n/a | n/a | n/a | {len(samples)} |"
                )
            else:
                med, p95, jitter = info
                lines.append(
                    f"| {lane} | {front} | {med:.1f} | {p95:.1f} | {jitter:.1f} | "
                    f"{len(samples)} |"
                )
    if control is not None and (control["code"] != 0 or control["bytes"] != bytes_each):
        lines.append("")
        lines.append(
            f"Runner control warning: the direct 10 MB fetch ended with curl exit "
            f"{control['code']} after {control['bytes']} bytes; a failed leg below may be "
            "the runner rather than the implementation."
        )
    lines.append("")
    lines.append(
        "| front | reference | speed (native / ref) MiB/s | speed ratio | CPU (native / ref) s "
        "| CPU ratio | RSS (native / ref) KiB | RSS ratio | latency ratio | jitter ratio | gate |"
    )
    lines.append(
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |"
    )
    for front, lanes in FRONT_LANES.items():
        native = legs.get(("native", front))
        native_ok = complete(native, expected)
        if not native_ok:
            failures.append(f"native {front} leg is missing or incomplete")
        native_latency = stats_cache.get(("native", front)) if latency is not None else None
        for reference_lane in lanes[1:]:
            reference = legs.get((reference_lane, front))
            if not complete(reference, expected):
                lines.append(
                    f"| {front} | {reference_lane} | n/a | n/a | n/a | n/a | n/a | n/a | "
                    "n/a | n/a | not gated (reference unavailable or failed) |"
                )
                continue
            if not native_ok:
                lines.append(
                    f"| {front} | {reference_lane} | n/a (native) | n/a | n/a (native) | n/a | "
                    "n/a (native) | n/a | n/a | n/a | native missing |"
                )
                continue
            speed_ratio_text, speed_ratio = ratio_text(native["speed"], reference["speed"])
            cpu_ratio_text, cpu_ratio = ratio_text(reference["cpu"], native["cpu"])
            rss_ratio_text, rss_ratio = ratio_text(reference["rss"], native["rss"])
            latency_ratio_text = "n/a"
            jitter_ratio_text = "n/a"
            gates = []
            if speed_ratio is not None and below_ratio(speed_ratio, min_speed):
                gates.append(f"speed {speed_ratio:.2f}x < {min_speed:g}x")
            if cpu_ratio is not None and below_ratio(cpu_ratio, min_cpu):
                gates.append(f"CPU {cpu_ratio:.2f}x < {min_cpu:g}x")
            if rss_ratio is not None and below_ratio(rss_ratio, min_mem):
                gates.append(f"RSS {rss_ratio:.2f}x < {min_mem:g}x")
            if native["cpu"] <= 0 or native["rss"] <= 0:
                gates.append("native CPU/RSS not sampled")
            if latency is not None:
                reference_latency = stats_cache.get((reference_lane, front))
                if native_latency is None:
                    gates.append("native latency not sampled")
                elif reference_latency is None:
                    warnings.append(
                        f"{front} vs {reference_lane}: reference latency not sampled"
                    )
                else:
                    latency_ratio_text, latency_ratio = lower_ratio_text(
                        reference_latency[0], native_latency[0]
                    )
                    jitter_ratio_text, jitter_ratio = lower_ratio_text(
                        reference_latency[2], native_latency[2]
                    )
                    if latency_ratio is not None and below_ratio(
                        latency_ratio, min_latency
                    ):
                        gates.append(
                            f"latency {latency_ratio:.2f}x < {min_latency:g}x"
                        )
                    if jitter_ratio is not None and below_ratio(
                        jitter_ratio, min_jitter
                    ):
                        gates.append(f"jitter {jitter_ratio:.2f}x < {min_jitter:g}x")
            if gates:
                for item in gates:
                    failures.append(f"{front} vs {reference_lane}: {item}")
                verdict = "FAIL: " + "; ".join(gates)
            else:
                verdict = "PASS"
            lines.append(
                f"| {front} | {reference_lane} | "
                f"{native['speed'] / 1048576:.2f} / {reference['speed'] / 1048576:.2f} | "
                f"{speed_ratio_text} | {native['cpu']:.2f} / {reference['cpu']:.2f} | "
                f"{cpu_ratio_text} | {native['rss']} / {reference['rss']} | "
                f"{rss_ratio_text} | {latency_ratio_text} | {jitter_ratio_text} | "
                f"{verdict} |"
            )
    lines.append("")
    if warnings:
        for item in warnings:
            lines.append(f"Warning: {item}")
        lines.append("")
    if failures:
        lines.append("**Result: FAIL**")
        for item in failures:
            lines.append(f"- {item}")
    else:
        lines.append("**Result: PASS**")
    return "\n".join(lines) + "\n", failures


def report_command(args: argparse.Namespace) -> int:
    legs = parse_legs(Path(args.legs))
    marks = parse_marks(Path(args.marks))
    control = parse_control(Path(args.control) if args.control else None)
    min_speed = threshold(args.min_speed, DEFAULT_SPEED_RATIO, "min_speed")
    min_cpu = threshold(args.min_cpu, DEFAULT_CPU_RATIO, "min_cpu_ratio")
    min_mem = threshold(args.min_mem, DEFAULT_MEM_RATIO, "min_mem_ratio")
    min_latency = threshold(args.min_latency, DEFAULT_LATENCY_RATIO, "min_latency")
    min_jitter = threshold(args.min_jitter, DEFAULT_JITTER_RATIO, "min_jitter")
    latency = parse_latency(Path(args.latency)) if args.latency else None
    report, failures = build_report(
        legs,
        marks,
        control,
        args.bytes,
        args.rounds,
        min_speed,
        min_cpu,
        min_mem,
        latency,
        min_latency,
        min_jitter,
    )
    if args.out:
        Path(args.out).write_text(report, encoding="utf-8")
    sys.stdout.write(report)
    if failures:
        for item in failures:
            print(f"::error::{item}", file=sys.stderr)
        return 1
    return 0


def report_selftest() -> int:
    expected = DEFAULT_BYTES * DEFAULT_ROUNDS
    rows: dict[tuple[str, str], dict[str, float | int]] = {}

    def put(lane: str, front: str) -> None:
        rows[(lane, front)] = {
            "bytes": expected,
            "seconds": 10.0,
            "speed": 100.0,
            "code": 0,
            "rss": 1000,
            "peak": 1200,
            "cpu": 1.0,
            "rounds": DEFAULT_ROUNDS,
        }

    for front in ("socks", "http"):
        put("native", front)
        rows[("native", front)]["speed"] = 120.0
        rows[("native", front)]["cpu"] = 0.5
        rows[("native", front)]["rss"] = 500
    put("opera-proxy-cli", "socks")
    put("opera-proxy-cli", "http")
    put("x-vpn", "socks")
    put("opera-vpn-proxy", "http")
    report, failures = build_report(rows, {}, None, DEFAULT_BYTES, DEFAULT_ROUNDS, 1.0, 1.0, 1.0)
    if failures or "FAIL" in report:
        print("selftest: a faster and leaner native lane was gated", file=sys.stderr)
        return 1
    latency: dict[tuple[str, str], list[float]] = {}
    for front in ("socks", "http"):
        for lane in ("native", "opera-proxy-cli", "x-vpn", "opera-vpn-proxy"):
            latency[(lane, front)] = [10.0 + index * 0.2 for index in range(8)]
        latency[("native", front)] = [5.0 + index * 0.02 for index in range(8)]
    report, failures = build_report(
        rows,
        {},
        None,
        DEFAULT_BYTES,
        DEFAULT_ROUNDS,
        1.0,
        1.0,
        1.0,
        latency,
    )
    if failures or "FAIL" in report:
        print("selftest: a faster, lower-latency native lane was gated", file=sys.stderr)
        return 1
    latency[("native", "socks")] = [
        40.0 + (0.0 if index % 2 else 80.0) for index in range(8)
    ]
    report, failures = build_report(
        rows,
        {},
        None,
        DEFAULT_BYTES,
        DEFAULT_ROUNDS,
        1.0,
        1.0,
        1.0,
        latency,
    )
    if not all(
        needle in report
        for needle in (
            "socks vs opera-proxy-cli: latency",
            "socks vs opera-proxy-cli: jitter",
        )
    ):
        print("selftest: a slower, jitterier native leg was not gated", file=sys.stderr)
        return 1
    rows[("native", "socks")]["speed"] = 50.0
    rows[("native", "socks")]["cpu"] = 2.0
    rows[("native", "socks")]["rss"] = 2000
    report, failures = build_report(rows, {}, None, DEFAULT_BYTES, DEFAULT_ROUNDS, 1.0, 1.0, 1.0)
    if not all(
        needle in report
        for needle in (
            "socks vs opera-proxy-cli: speed",
            "socks vs opera-proxy-cli: CPU",
            "socks vs opera-proxy-cli: RSS",
        )
    ):
        print("selftest: a slower, heavier native leg was not gated", file=sys.stderr)
        return 1
    del rows[("x-vpn", "socks")]
    rows[("native", "http")]["code"] = 1
    report, failures = build_report(rows, {}, None, DEFAULT_BYTES, DEFAULT_ROUNDS, 1.0, 1.0, 1.0)
    if not any("native http" in item for item in failures):
        print("selftest: a broken native leg was not gated", file=sys.stderr)
        return 1
    redacted = redact_secrets(
        "Proxy password: hunter2\n"
        "Proxy-Authorization: Basic dXNlcjpzZWNyZXQ=\n"
        "subscriber a@b.vpn password=zzz\n"
        "2026-12-30 07:38:43,315 - SEClient - INFO - Password: 3816DE6F46889D17\n"
        "2026-12-30 07:38:43,352 - SEClient - INFO - Assigned Device ID: se0316-deviceid\n"
        "2026-12-30 07:38:43,352 - SEClient - INFO - Device password: "
        "eyJhbGciOiJFQ0RILUVTK0EyNTZLVyIsInR5cCI6IkpXVCJ9.payload.sig\n"
        "2026-12-30 07:38:43,352 - SEClient - INFO - Device hash: A03DB816A5C5BADA\n"
        "2026-12-30 07:38:43,503 - opera-vpn-proxy - DEBUG - Username: A03DB816A5C5BADA\n"
        '{"password":"jsonsecret","token":"tok123","device_id":"jsondevice"}\n'
    )
    for leaked in (
        "hunter2",
        "dXNlcjpzZWNyZXQ=",
        "a@b.vpn",
        "zzz",
        "3816DE6F46889D17",
        "se0316-deviceid",
        "A03DB816A5C5BADA",
        "jsondevice",
        "eyJhbGci",
        "jsonsecret",
        "tok123",
    ):
        if leaked in redacted:
            print(f"selftest: secret {leaked!r} survived redaction", file=sys.stderr)
            return 1
    fresh: dict[tuple[str, str], dict[str, float | int]] = {}
    for front, lanes in FRONT_LANES.items():
        for lane in lanes:
            efficient = lane == "native"
            fresh[(lane, front)] = {
                "bytes": expected, "seconds": 1.0,
                "speed": float(expected) * (2.0 if efficient else 1.0),
                "code": 0, "rss": 500 if efficient else 1000,
                "peak": 600 if efficient else 1100,
                "cpu": 0.5 if efficient else 1.0, "rounds": DEFAULT_ROUNDS,
            }
    full_latency = {}
    for front, lanes in FRONT_LANES.items():
        for lane in lanes:
            base = 5.0 if lane == "native" else 10.0
            full_latency[(lane, front)] = [base + index * 0.1 for index in range(8)]
    control = {"label": "no lane", "bytes": DEFAULT_BYTES, "seconds": 1.0,
               "speed": float(DEFAULT_BYTES), "code": 0}
    report, failures = build_report(
        fresh, {}, control, DEFAULT_BYTES, DEFAULT_ROUNDS, 1.0, 1.0, 1.0,
        full_latency,
    )
    if failures or "control no lane | direct" not in report:
        print("selftest: control row or latency gate broke", file=sys.stderr)
        return 1
    partial = {key: value for key, value in full_latency.items()
               if key != ("opera-proxy-cli", "socks")}
    report, failures = build_report(
        fresh, {}, None, DEFAULT_BYTES, DEFAULT_ROUNDS, 1.0, 1.0, 1.0, partial,
    )
    if failures or "Warning: socks vs opera-proxy-cli: reference latency not sampled" not in report:
        print("selftest: missing reference latency should warn, not gate", file=sys.stderr)
        return 1
    if below_ratio(0.9999999999999949, 1.0) or not below_ratio(0.99, 1.0):
        print("selftest: near-equal ratio tolerance is wrong", file=sys.stderr)
        return 1
    edge_jitter: dict[tuple[str, str], list[float]] = {}
    for front, lanes in FRONT_LANES.items():
        for lane in lanes:
            high = 16.5 if lane == "native" else 9.4
            edge_jitter[(lane, front)] = [10.0 - high, 10.0 + high] * 4
    report, failures = build_report(
        fresh, {}, None, DEFAULT_BYTES, DEFAULT_ROUNDS, 1.0, 1.0, 1.0, edge_jitter,
    )
    if not failures or "socks vs opera-proxy-cli: jitter" not in report:
        print("selftest: a jitterier native leg was not gated", file=sys.stderr)
        return 1
    equal_jitter: dict[tuple[str, str], list[float]] = {}
    for front, lanes in FRONT_LANES.items():
        for lane in lanes:
            value = 5.618000000000023 if lane == "native" else 5.617999999999995
            equal_jitter[(lane, front)] = [
                10.0, 10.0, 10.0, 10.0, 10.0 + 2 * value, 10.0 + 2 * value,
                10.0 + 2 * value, 10.0 + 2 * value,
            ]
    report, failures = build_report(
        fresh, {}, None, DEFAULT_BYTES, DEFAULT_ROUNDS, 1.0, 1.0, 1.0, equal_jitter,
    )
    if failures or "FAIL" in report:
        print("selftest: equal jitter failed through float rounding", file=sys.stderr)
        return 1
    if parse_cli_endpoints(
        "log line\n# discovered endpoint for EU\n192.0.2.44:443\n"
    ) != ["192.0.2.44:443"]:
        print("selftest: CLI endpoint output was not parsed", file=sys.stderr)
        return 1
    if valid_endpoint("192.0.2.44:99999") or valid_endpoint("not an endpoint"):
        print("selftest: invalid endpoint passed validation", file=sys.stderr)
        return 1
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        source = root / "native.json"
        source.write_text(
            json.dumps(
                {
                    "inbounds": [],
                    "outbounds": [
                        {"protocol": "opera", "settings": {"country": "eu"}}
                    ],
                }
            ),
            encoding="utf-8",
        )
        target = root / "pinned.json"
        write_pinned_native_config(source, target, "192.0.2.44:443")
        pinned = json.loads(target.read_text(encoding="utf-8"))
        if (
            pinned["outbounds"][0]["settings"].get("overrideProxyAddress")
            != "192.0.2.44:443"
        ):
            print("selftest: native config was not pinned", file=sys.stderr)
            return 1
        state = root / "cli-state.json"
        write_pinned_cli_state(state, "192.0.2.44:443")
        seeded = json.loads(state.read_text(encoding="utf-8"))
        if seeded.get("endpoints", {}).get("EU") != ["192.0.2.44:443"]:
            print("selftest: CLI endpoint cache was not seeded", file=sys.stderr)
            return 1
    for needle in (
        "REGION_ATTEMPTS",
        "pin_endpoint",
        "OPERA_ENDPOINT",
        "adapter endpoint pinned",
        ".locations()",
        ".current_location()",
        ".select_location(target)",
        ".stop().await",
        "requested region {region} unavailable",
        "select_location({target}) left current={after}",
    ):
        if needle not in ADAPTER_MAIN and needle not in ADAPTER_PIN:
            print(f"selftest: x-vpn adapter lost {needle!r}", file=sys.stderr)
            return 1
    for needle in ("SEClient.discover", "OPERA_ENDPOINT", "pinned endpoint"):
        if needle not in PYPROXY_WRAPPER:
            print(f"selftest: pyproxy wrapper lost {needle!r}", file=sys.stderr)
            return 1
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        source = root / "source"
        (source / "core").mkdir(parents=True)
        (source / "core" / "__init__.py").write_text("", encoding="utf-8")
        (source / "core" / "seclient.py").write_text(
            "class SEClient:\n"
            "    def discover(self, country_code):\n"
            "        return [{'ip': '192.0.2.1', 'ports': [443]}]\n",
            encoding="utf-8",
        )
        (source / "proxy.py").write_text(
            "from core.seclient import SEClient\n"
            "print(SEClient().discover('EU'))\n",
            encoding="utf-8",
        )
        wrapper = write_pyproxy_wrapper(root)
        env = os.environ.copy()
        env["OPERA_ENDPOINT"] = "192.0.2.44:443"
        result = subprocess.run(
            [sys.executable, str(wrapper), str(source)],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        if (
            result.returncode != 0
            or "192.0.2.44" not in result.stdout
            or "opera-vpn-proxy pinned endpoint: 192.0.2.44:443" not in result.stderr
        ):
            print(f"selftest: pyproxy wrapper did not pin: {result.stderr}", file=sys.stderr)
            return 1
    print("opera-live selftest ok")
    return 0


def redact_command(args: argparse.Namespace) -> int:
    for raw in args.files:
        redact_log(Path(raw))
    return 0


def adapter_command(args: argparse.Namespace) -> int:
    write_adapter(Path(args.source), Path(args.out))
    print(f"x-vpn adapter written to {args.out}")
    return 0


def run_command(args: argparse.Namespace) -> int:
    return run_live(args)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    adapter = sub.add_parser("adapter")
    adapter.add_argument("--source", required=True)
    adapter.add_argument("--out", required=True)
    adapter.set_defaults(func=adapter_command)

    redact = sub.add_parser("redact")
    redact.add_argument("files", nargs="+")
    redact.set_defaults(func=redact_command)

    run = sub.add_parser("run")
    run.add_argument("--ferrox", required=True)
    run.add_argument("--cli", required=True)
    run.add_argument("--xvpn", required=True)
    run.add_argument("--pyproxy-python", required=True)
    run.add_argument("--pyproxy-dir", required=True)
    run.add_argument("--native-config", required=True)
    run.add_argument("--socks-port", required=True, type=int)
    run.add_argument("--http-port", required=True, type=int)
    run.add_argument("--runtime-dir", required=True)
    run.add_argument("--work-dir", default=".")
    run.add_argument("--legs", default="opera-live-legs.tsv")
    run.add_argument("--marks", default="opera-live-marks.tsv")
    run.add_argument("--latency", default="opera-live-latency.tsv")
    run.add_argument("--region", default="EU")
    run.add_argument("--bytes", type=int, default=DEFAULT_BYTES)
    run.add_argument("--rounds", type=int, default=DEFAULT_ROUNDS)
    run.add_argument("--target-file", default="")
    run.set_defaults(func=run_command)

    control = sub.add_parser("control")
    control.add_argument("--out", required=True)
    control.add_argument("--target-out", required=True)
    control.add_argument("--work-dir", default=".")
    control.add_argument("--bytes", type=int, default=DEFAULT_BYTES)
    control.set_defaults(func=control_command)

    report = sub.add_parser("report")
    report.add_argument("--legs", required=True)
    report.add_argument("--marks", required=True)
    report.add_argument("--latency", default="opera-live-latency.tsv")
    report.add_argument("--control", default="")
    report.add_argument("--out", default="")
    report.add_argument("--bytes", type=int, default=DEFAULT_BYTES)
    report.add_argument("--rounds", type=int, default=DEFAULT_ROUNDS)
    report.add_argument("--min-speed", default="")
    report.add_argument("--min-cpu", default="")
    report.add_argument("--min-mem", default="")
    report.add_argument("--min-latency", default="")
    report.add_argument("--min-jitter", default="")
    report.set_defaults(func=report_command)

    selftest = sub.add_parser("selftest")
    selftest.set_defaults(func=lambda _args: report_selftest())

    args = parser.parse_args()
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
