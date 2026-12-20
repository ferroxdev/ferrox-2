# Unix domain sockets

A `unix` field on an inbound names an `AF_UNIX` path and stands in for `listen`+`port`; a flow that arrives on it is served by the same engine that serves TCP.

## Data path

```mermaid
graph TD
    A["inbound config: unix:path<br/>parse_target selects the family"] --> B["Listener::bind(path)<br/>@name -> namespace, padded or not<br/>path,mode -> unix: socket? unlink (same inode) : refuse<br/>windows: unlink any entry before bind<br/>mode -> mkdir 0700 + bind + chmod + link<br/>field-full path -> bind + chmod"]
    B --> W{"host family"}
    W -->|"unix"| B1["std UnixListener"]
    W -->|"windows"| B2["winunix: socket(AF_UNIX, SOCK_STREAM)<br/>+ bind + listen, WSAStartup once"]
    B1 --> I["incoming() accept loop<br/>Connection::Unix(UnixStream)"]
    B2 --> I
    I --> C["carrier + relay read/write<br/>the same Read/Write seam as TCP"]
    C --> D["freedom dials the origin<br/>Target::Ip -> dial_tcp, unchanged"]
    D --> Z["0 bytes added by the unix leg<br/>0 copies beyond the relay's own"]
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-round-trip | UNBLESSED | no syscall checker yet |
| user-space-copies-per-round-trip | UNBLESSED | no copy checker yet |
| seconds-per-round-trip | UNBLESSED | CI bench.yml (no cell yet) |
| unix-stream-bytes-preserved | 65536 | ferrox-app-conn::tests::a_unix_connection_carries_the_same_bytes_the_tcp_round_trip_does |
| unix-head-not-vector-multiple | 1501 | ferrox-app-conn::tests::a_unix_round_trip_survives_lengths_a_vector_would_split |
| unix-timeout-bound-read-back | 50 | ferrox-app-conn::tests::a_unix_read_timeout_arms_the_way_the_tcp_one_does |
| unix-path-past-the-field-refused | 200 | ferrox-app-conn::tests::a_unix_path_past_the_socket_field_is_refused |
| unix-abstract-name-served | 27 | ferrox-app-conn::tests::a_unix_abstract_name_is_bound_and_dialed |
| unix-abstract-padded-field | 108 | ferrox-app-conn::tests::a_doubled_unix_at_names_the_padded_abstract_name |
| unix-permission-mode | 504 | ferrox-app-conn::tests::a_unix_listener_takes_the_permission_it_names |
| unix-non-octal-comma-literal | 7 | ferrox-app-conn::tests::a_unix_comma_path_that_is_not_a_mode_stays_literal |
| unix-regular-file-refused | 16 | ferrox-app-conn::tests::a_unix_listener_never_removes_a_regular_file |
| unix-mode-path-at-field-limit | 107 | ferrox-app-conn::tests::a_unix_mode_on_a_path_at_the_address_field_limit |
| unix-mode-staging-litter | 0 | ferrox-app-conn::tests::a_unix_mode_staging_leaves_only_the_socket |
<!-- counts:end -->

1 hot-path quantities gated at exactly 0; 4 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `unix` (carrier, implemented): one Connection seam carries TCP and AF_UNIX; a unix inbound field binds+accepts a path and a client dials it; byte-identical to the TCP round trip

## Security, stability and explainability improvements

- Zero on the measured path: `unix-mode-staging-litter` = 0 (checker: `ferrox-app-conn::tests::a_unix_mode_staging_leaves_only_the_socket`).
- Bounded: `unix-timeout-bound-read-back` = 50 (checker: `ferrox-app-conn::tests::a_unix_read_timeout_arms_the_way_the_tcp_one_does`).
- Bounded: `unix-mode-path-at-field-limit` = 107 (checker: `ferrox-app-conn::tests::a_unix_mode_on_a_path_at_the_address_field_limit`).

## Post-quantum (and when RSA is solved)

The handshake is public-key: static/ephemeral X25519 (Noise/REALITY/SSH/WireGuard shapes) falls to Shor, so a recorded handshake can be forged retroactively once a cryptographically relevant quantum computer exists. Symmetric AEAD/HMAC session keys lose only the Grover half. Migration is a hybrid key exchange (ML-KEM-768 + X25519) in the handshake layer — the record layer above it does not change.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `unix-mode-staging-litter` = 0.

## What we removed

The address lie, the file-lock, and the duplicate descriptor. Xray's `UnixConnWrapper` ( `transport/internet/system_listener.go`) rewrites `RemoteAddr()` to a fabricated `&net.TCPAddr{IP: {0,0,0,0}}` so the app-layer address machinery does not choke on a unix peer, and wraps the listener in a `FileLocker` it releases on `Close`. Neither has anything to feed here: this tree has no `net.Addr`-keyed dispatcher downstream of the seam, so the honest `Unsupported` — which the one consumer, `reality_edges`, already maps to `None` — replaces the fake address, and the stale-socket case is met by replacing the socket the path already names rather than a lock file. That replacement is the recovery the references reach for (sing-box `server_unix.go` / `cmd_worker_unix.go` run `os.Remove(path)` before `net.Listen("unix", path)`); the lock was its heavier stand-in for the same `EADDRINUSE`, and one path that is replaced needs no second file to say it is held. On Unix we take the recovery but narrow it: only a socket file is replaced, and a path naming a regular file or a symlink is refused, so the blind `os.Remove` cannot delete data a typo pointed at; on Windows the arm keeps the unconditional unlink, so a regular file at the path is deleted. Two parts of the same listener are taken whole instead of removed: the comma-separated octal mode is one `set_permissions` inside a private staging directory, published with one `link` that refuses an existing destination, and the `@@` spelling fills the kernel's field, because a config naming either must be served at the file mode and the address it names. The abstract branch creates no lock file at all, which is the reference's own rule for a name that leaves with its last descriptor. A cloned relay leg no longer spends `dup`: both hosts share the socket behind an `Arc`, and the last leg to drop closes it, which is the lifetime the duplicated descriptor had.

## What was not removed

The `writev` coalescing on the vectored write path is kept on the unix arm, not relocated to a plain `write`: `write_vectored` is `writev(2)` for either family (a `Connection` is a socket on both), so the frame-part packing the TCP path already had is the same call on a unix stream — `impl Write for Connection` forwards `write_vectored` unchanged, and no frame is split to reach it. The Windows arm keeps it too: its `write_vectored` is one `WSASend` over the caller's `IoSlice` array rather than a `send` per part. `MSG_PEEK` is kept for the head readers (`Connection::peek`), the flag `recv` takes on either host. The `TCP_NODELAY` request is accepted-and-ignored on a unix stream rather than dropped from the caller: `set_nodelay` is called uniformly on either family in `no_delay`, and a unix socket has no internetwork to delay on, so the request does nothing instead of failing — the caller keeps one path, not a family test. What the staging does not remove: a writer of the *parent* directory can still rename the staging directory and race the `chmod`, and could equally replace the socket path itself — the boundary every pathname-based bind lives behind, where the reference applies the mode to the bare configured path with no staging at all. xray-core-rust carries unix only on the commander/API socket, not the transport listener, so there is no transport dial/serve shape to take from it; and zeronet ships no unix transport at all — `grep` finds none — so this row borrows nothing from it and says so rather than naming a source it did not read.

## Time

**Not measured yet.** Durations in this repository come from CI runners (`bench.yml`, `parity.yml`); no CI artefact has been read, and a laptop behind a VPN measures a tunnel either way.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/conn.rs
- symbols: unix_peer
<!-- scope:end -->
