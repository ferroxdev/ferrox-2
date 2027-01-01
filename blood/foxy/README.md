# Foxy in Blood

A separate Blood implementation of the Ferrox `foxy` lane and a side-by-side CLI. The existing Rust `ferrox` binary and `foxy-connect.sh` are unchanged.

See [`PROOF.md`](PROOF.md) for the crypto provider red/green tests and benchmark evidence.

## Build and test

```sh
export PATH="$HOME/.blood/bin:$PATH"
cd blood/foxy
blood check .
blood test .
blood lint .
BLOOD_CPU=native blood build . --release --opt 3 --lto full -o foxy-blood-bin
```

`./foxy-blood.sh` (or `./foxy-blood`) runs `foxy-blood-bin` and rebuilds it when missing. Release packages ship the compiled `foxy-blood` binary beside `foxy-blood.sh`.

By default TLS uses the Blood `tls.awslc` package and the Foxy password stretch
and Hawk request MAC use `crypto.awslc`, which link the pinned, symbol-prefixed
static AWS-LC archives fetched on first build into the shared package cache.
The Hawk payload digest in `foxy_crypto.c` is a small C FFI shim
over OpenSSL `libcrypto` (`SHA256_*`), and HTTP/3 (`--carrier h3`, and the
fallback after HTTP/2 and HTTP/1 in `auto`) links the Blood `http.h3` and `quic`
packages against native OpenSSL 3.5+ and libngtcp2 1.16+. On macOS install them
with Homebrew (`libngtcp2`, which pulls `openssl@4`); on Linux CI installs the
same bottles and links their headers and shared libraries into
`/usr/local/{include,lib}`. The QUIC carrier uses its own UDP socket, so
`--upstream` applies only to the TCP carriers and `h3` falls back to `auto` when
it is set or the edge does not answer QUIC.

### Unaudited native TLS and crypto

The experimental pure-Blood TLS and crypto implementations are selected
together at runtime with `--unaudited` (also `--tls unaudited`,
`--tls=unaudited`, `--tls-native`, `FOXY_UNAUDITED=1`,
`FOXY_TLS_UNAUDITED=1`); `--safe` or `--tls awslc` forces the default path. The
unaudited path replaces the AWS-LC TLS provider with `tls.Unaudited` for client
workers and pass renewal, and replaces `crypto.awslc` with `crypto.Unaudited`
for the Foxy password stretch and Hawk request MAC. It is not audited, has no
security guarantee, and must not be used for untrusted traffic. The native build
still links the bundled AWS-LC and OpenSSL libraries because the single binary
also serves the default mode, and QUIC/HTTP/3 and the Hawk payload digest still
use native C libraries. General hashing and HKDF use the Blood standard library.

## CLI

```sh
./foxy-blood.sh up --foxy --country AU
./foxy-blood.sh status
./foxy-blood.sh ports
./foxy-blood.sh locations --country AU
./foxy-blood.sh down
```

`up` spawns the lane supervisor detached and writes `lane.pid`, `lane.meta` and `lane.log` under the Ferrox config directory (`FERROX_CONF_DIR`, else `XDG_CONFIG_HOME/ferrox`, else `~/.config/ferrox`). Defaults are SOCKS `10808`, HTTP `8080`, mixed `10809`; override with `FOXY_SOCKS_PORT`, `FOXY_HTTP_PORT`, `FOXY_MIXED_PORT`.

## Proof harness

```sh
./foxy-blood-bin proof <scenario>        # one benchmark result as JSON
./foxy-blood-bin checksum <scenario>     # scenario checksum
```

The 71 Blood scenarios are the subset of `crates/ferrox-bench/src/bin/foxy-proof.rs`
that currently has a Blood implementation; every shared scenario matches the
Rust checksum, but the two scenario sets are not identical (40 newer Rust-only
scenarios remain). Compare the Rust and Blood binaries with alternating runs of
each scenario and median the per-run `time_ns` (for example `python3` around
`proof` and the Rust `foxy-proof` binary); compare the `checksum` fields at the
same time.

## Status

The default implementation is Blood with a sans-I/O TLS layer over static
AWS-LC (`tls.awslc`) and `crypto.awslc` for PBKDF2 password stretching and Hawk
request HMAC; general hashing and HKDF come from the Blood standard library,
the Hawk payload digest uses the OpenSSL `libcrypto` FFI shim described above,
and QUIC/HTTP/3 additionally use the Blood `quic`/`http.h3` packages over
`libngtcp2` + OpenSSL. `--unaudited` (or `--tls unaudited`) selects the
experimental pure-Blood providers (`tls.Unaudited` + `crypto.Unaudited`)
instead. All of these are pre-alpha and unaudited.
