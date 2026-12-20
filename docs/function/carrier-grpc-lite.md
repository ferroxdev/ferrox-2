# The gRPC-lite carrier

gRPC-lite is sing-box's dependency-free alternative to the gRPC transport. It is not a second framing format: a `GunConn` writes the same five-byte gRPC envelope and the same protobuf `Hunk` message as the full gRPC carrier, over the same HTTP/2 stream. This tree therefore serves and dials it through the existing gRPC implementation rather than carrying a duplicate parser.

The empty service name resolves to the same path in both pinned projects: xray's gRPC service name derivation emits `//Tun` and `//TunMulti`, and sing-box's gRPC-lite client builds `"/" + serviceName + "/Tun"`, which is also `//Tun` for an empty service. A non-empty service name is `/service/Tun` in both. The listener accepts the configured `Tun` and `TunMulti` paths, checks `POST`, `application/grpc` and the opening status, and its reply carries `content-type: application/grpc` plus `grpc-encoding: identity`.

The client sends the wire-contract headers `content-type: application/grpc` and `te: trailers`, plus `grpc-encoding: identity` and `grpc-accept-encoding: identity` from the shared gRPC carrier. Its `user-agent` follows xray's `grpcSettings.userAgent` mapping (`chrome` by default, `golang` emitting none, or a literal value) rather than sing-box's fixed `grpc-go/1.48.0`. TLS and REALITY clients use `:scheme https`; plaintext keeps xray's `http` while sing-box's lite client always sends `https`. The gRPC-lite and full-gRPC servers at the pins do not validate those headers, the scheme or the user agent. The default `//Tun` gate also accepts the collapsed `/Tun` spelling.

## Data path

```mermaid
graph TD
    A["payload from the protocol above"] --> B["gRPC envelope: 0x00 + length,<br/>Hunk tag 0x0a + varint length"]
    B --> C["HTTP/2 DATA frame on the stream<br/>shared with the full gRPC carrier"]
    C --> S["server H2 demux: path gate, POST gate,<br/>content-type gate, then Hunk/MultiHunk reader"]
    S --> R["same payload bytes to the protocol handler"]
    R --> T["reply Hunk frames, then HEADERS trailer<br/>with grpc-status and END_STREAM"]
```

## What was removed, and what remains

There is no second gRPC stack here: no generated protobuf code, no `google.golang.org/grpc` dependency, no extra framing buffer, and no copied gun implementation. The gRPC-lite row is a compatibility claim checked against the existing gRPC parser and writer rather than new hot-path code.

Not removed: the full gRPC carrier's HPACK, flow-control and message-buffer costs remain, and the gRPC-lite client's `User-Agent` default is not duplicated. The full gRPC carrier's `grpcSettings` controls the authority, path, multi-mode and keepalive; gRPC-lite has only the shared service name, idle timeout, ping timeout and permit-without-stream fields, which map onto the same settings.

## Measured

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-relayed-byte | UNBLESSED | scripts/count-ops.sh |
| memory-copies-per-relayed-byte | UNBLESSED | no copy checker yet |
| nanoseconds-per-relayed-byte | UNBLESSED | .github/workflows/benchmark-matrix.yml |
<!-- counts:end -->

The gRPC carrier's own method page (`carrier-grpc.md`) carries the framing, HPACK and relay counts; this page only records that the lite dialect shares them. `ferrox-app-grpc::tests::the_default_grpc_service_accepts_xray_and_singbox_paths` pins the default service-path spelling, and the existing `one_connection_serves_two_streams_at_once` and Hunk echo tests exercise the shared server path.

## Time

Not measured as a separate cell. No `benchmark-matrix.yml` row names gRPC-lite yet; the full gRPC carrier's time rows are on `carrier-grpc.md`.

<!-- scope:begin -->
- paths: -
- scenarios: vless-grpc, vless-tls-grpc, vless-reality-grpc
- oracle: grpc
<!-- scope:end -->
