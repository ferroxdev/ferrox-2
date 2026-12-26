# Psiphon lane (native SSH/OSSH and fronted-meek, signed server list, local SOCKS and HTTP edges)

The lane no longer starts `psiphon-tunnel-core`. It fetches the signed server list, verifies the publisher's RSA signature, decodes the SSH entries, and speaks the OSSH/SSH transport itself: RC4 obfuscation with the seed message, curve25519 key exchange, AES-128-CTR with HMAC-SHA-256, password authentication, and multiplexed `direct-tcpip` channels.

## Data path

```mermaid
graph TD
    A["outbound JSON: listen, region, readySeconds,<br/>serverList, serverListURLs,<br/>localProxyUsername/localProxyPassword,<br/>LocalHttpProxyPort, UpstreamProxyURL,<br/>LimitTunnelProtocols, LimitTunnelDialPortNumbers,<br/>PrioritizeTunnelProtocols, ObfuscatedSSHMinPadding/MaxPadding,<br/>TargetServerEntry, CustomHeaders"] --> B["Settings: one read of every field<br/>env fallbacks only when the field holds no usable value"]
    B --> C["fetch_list: zlib, JSON package,<br/>SHA-256 key digest, RSA PKCS#1 v1.5 signature,<br/>custom request headers"]
    B --> B2["identity: PropagationChannelId,<br/>ClientPlatform, ClientVersion,<br/>DeviceRegion, DeviceLocation, ClientFeatures;<br/>pause and affinity grace"]
    B --> B3["replay: per-host server variant + shape seed,<br/>config/TTL/candidate gates,<br/>target bytes and duration promotion"]
    B --> B4["feedback: RSA-OAEP key wrap,<br/>AES-128-CBC + HMAC-SHA-256 envelope,<br/>transfer URL retry"]
    B --> B5["exchange: affinity entry, sorted Go JSON,<br/>ed25519 verify, secretbox payload,<br/>exchanged.jsonl + affinity.txt"]
    C --> D["decode_entry: hex, five fields, JSON entry"]
    D --> E["Server: host, port, user, password,<br/>host key, OSSH key, region,<br/>capability names without -OSSH"]
    E --> E2["meek: fronted loopback relay or direct unfronted,<br/>HTTP or HTTPS, version-4 NaCl cookie + OSSH RC4"]
    E --> E3["TLS-OSSH: shaped TLS with the passthrough proof in the<br/>ClientHello random, then the OSSH seed layer"]
    E --> E4["SHADOWSOCKS-OSSH: chacha20-ietf-poly1305 AEAD chunks<br/>over the entry's own port, then the OSSH seed layer"]
    E2 --> F
    E3 --> F
    E4 --> F
    E --> E5["QUIC-OSSH: QUICv1 stream,<br/>h3 ALPN, passthrough ClientHello"]
    E5 --> F
    E --> F["Session::connect: ConnectionWorkerPoolSize servers raced,<br/>optional upstream CONNECT or SOCKS5 hop,<br/>OSSH preamble, curve25519 KEX, host-key check,<br/>password auth, identity handshake"]
    B2 --> F
    B3 --> F
    F --> P["TunnelPoolSize: 1..32 sessions filled eight at a time,<br/>last good server first, flows spread round-robin"]
    B2 --> D2["DSL: psiphon-dsl discover/get over SSH,<br/>zlib reply, packed entries, tag priority"]
    D2 --> P
    P --> G["Psiphon local SOCKS listener"]
    G --> H["SOCKS4/4a CONNECT or SOCKS5 CONNECT"]
    H --> I["Channel: direct-tcpip, 2 MiB window,<br/>32 KiB packets, one reader dispatch"]
    H --> I2["split tunnel: server classifies direct-tcpip,<br/>0xFE000000 rejects to a direct dial,<br/>host:port cache for 24 hours"]
    I --> Z["download: queued packet buffers written<br/>with one vectored call, then recycled"]
    I2 --> Z2["direct relay: both directions pumped,<br/>each half closed after EOF"]
    G --> J["SOCKS5 UDP ASSOCIATE"]
    J --> K["udpgw: one channel to 127.0.0.1:7300,<br/>16-bit flow ids, framed datagrams"]
    K --> I
    L["LocalHttpProxyPort listener"] --> M["CONNECT only; 407 when a credential<br/>is configured and the request is not authorized"]
    M --> I
    M --> I2
    N["conduit: tactics specs, broker fronts,<br/>Noise XK + ClientOfferRequest"] --> O["WebRtc::offer: host candidate,<br/>STUN XOR-MAPPED, str0m SDP"]
    O --> Q["client_offer: answer SDP,<br/>connectionID, relay packet"]
    Q --> R["persistent data channel: DTLS/SCTP<br/>over direct UDP, 16 KiB writes"]
    R --> S["SSH handshake: connection id +<br/>first inproxy_relay_packet"]
    S --> T["session bytes: psiphon-inproxy-relay<br/>global request / success"]
    T --> R
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-per-ssh-handshake | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-relayed-megabyte | UNBLESSED | scripts/count-ops.sh |
| relay-staging-copies-per-byte | UNBLESSED | not measured |
| download-staging-copies-per-byte | 0 | ferrox-app-psiphon-ssh::tests::a_channel_chunk_is_the_packet_allocation |
| ss-vectored-write-extra-buffers | 0 | ferrox-app-psiphon-shadowsocks::tests::a_vectored_write_allocates_only_the_wire_buffer |
| flow-clone-allocations | 0 | ferrox-app-psiphon::tests::a_flow_clone_shares_the_credential_words |
| affinity-lookup-allocations | 0 | ferrox-app-psiphon::tests::an_affinity_lookup_does_not_format_each_entry |
| move-to-front-allocations | 0 | ferrox-app-psiphon::tests::a_live_server_moves_to_the_front |
| capability-name-allocations | 0 | ferrox-app-psiphon::tests::capability_names_borrow_when_no_mask_is_needed |
| preresolved-pick-allocations | 0 | ferrox-app-psiphon-dns::tests::a_preresolved_pick_takes_no_heap |
| ss-direct-write-probe-ops | UNBLESSED | scripts/count-ops.sh |
| ss-flatten-write-probe-ops | 49812779 | scripts/count-ops.sh |
| quic-varint-probe-ops | 131079 | scripts/count-ops.sh |
| seconds-per-live-transfer | UNBLESSED | .github/workflows/psiphon-live.yml |
| rc4-passes-per-byte | 1 | ferrox-app-psiphon-ssh::tests::rc4_apply_matches_the_stream_across_every_length |
| basic-credential-compare-instructions | 2457 | ferrox-app-psiphon::math_order14_eq_cost::eq_fast |
| ssh-packet-mac-compare-instructions | 3999 | ferrox-app-psiphon-ssh::math_order14_eq_cost::eq_fast |
<!-- counts:end -->

7 hot-path quantities gated at exactly 0; 5 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `carrier-psiphon` (carrier, implemented): the Psiphon console client as its own program: generated config, borrowed notice scan, first tunnel, announced local SOCKS, and its SOCKS5 UDP association; split-tunnel regions, local proxy credentials and pool/worker/protocol knobs are carried.

## Security, stability and explainability improvements

- Zero on the measured path: `download-staging-copies-per-byte` = 0 (checker: `ferrox-app-psiphon-ssh::tests::a_channel_chunk_is_the_packet_allocation`).
- Zero on the measured path: `flow-clone-allocations` = 0 (checker: `ferrox-app-psiphon::tests::a_flow_clone_shares_the_credential_words`).
- Zero on the measured path: `affinity-lookup-allocations` = 0 (checker: `ferrox-app-psiphon::tests::an_affinity_lookup_does_not_format_each_entry`).
- Bounded: `capability-name-allocations` = 0 (checker: `ferrox-app-psiphon::tests::capability_names_borrow_when_no_mask_is_needed`).

## Post-quantum (and when RSA is solved)

Crypto in play here: Ed25519, RSA. The handshake is X25519-based (Noise/SSH/REALITY shapes): ephemeral and static ECDH fall to Shor, so recorded handshakes become forgeable and static-key authentication spoofable once a cryptographically relevant quantum computer exists. Symmetric AEAD/HMAC session keys lose only the Grover half. Migration is a hybrid ML-KEM key exchange in the handshake; the record layer above it does not change.

## Are we faster than pinned projects?

Zero-copy/zero-allocation on the hot path: `download-staging-copies-per-byte` = 0, `flow-clone-allocations` = 0, `affinity-lookup-allocations` = 0, `move-to-front-allocations` = 0. CI-priced ratios on record: 1.00, 3.10 (see Time).

## What we removed against the reference



The Basic credential compare and the SSH packet MAC compare folded one byte at a time; both now call the relay's word-folded `constant_time_eq`, taking the warm compares from **4499** to **2457** and **6425** to **3999** retired instructions (`ops.yml`).

The protocol reference is the pinned `psiphon-tunnel-core` console client; both live workflows now run it (or the engine the Windows client bundles) on the same runner and server as the native lane, with the SOCKS fronts on the same port, each HTTP front on its own port, and `TargetServerEntry` plus `LimitTunnelProtocols` pinning the server and SSH/OSSH shape, so a ratio compares the implementations rather than two carriers. Xray-core, `sing-box` and Zray-Core carry no Psiphon lane.


## References



| what | where |
| --- | --- |
| the signed package and server-list format | `upstream/psiphon-tunnel-core/psiphon/common/authPackage.go`, `psiphon/remoteServerList.go` |
| the server entry fields and capability names | `upstream/psiphon-tunnel-core/psiphon/common/protocol/serverEntry.go` (`GetCapability`) |
| the entry iterator, restrictions and provider hold-offs | `upstream/psiphon-tunnel-core/psiphon/dataStore.go`, `psiphon/dialParameters.go` |
| the server's handshake reply and steering IP | `upstream/psiphon-tunnel-core/psiphon/common/protocol/protocol.go` (`HandshakeResponse`), `psiphon/serverApi.go`, `psiphon/dialParameters.go` |
| the legacy web API handshake and certificate check | `upstream/psiphon-tunnel-core/psiphon/serverApi.go` (`NewServerContext`, `makeRequestUrl`, `makePsiphonHttpsClient`), `psiphon/utils.go` (`DecodeCertificate`) |
| the DNS protocol transforms, scoped names and verified cache extension | `upstream/psiphon-tunnel-core/psiphon/common/transforms/transforms.go`, `psiphon/common/regen/`, `psiphon/common/resolver/resolver.go` (`MakeResolveParameters`, `VerifyCacheExtension`) |
| the compressed tactics request and CBOR response | `upstream/psiphon-tunnel-core/psiphon/common/protocol/protocol.go` |
| the Android identity and protocol selection | `upstream/shirokhorshid-android/app/src/main/java/com/psiphon3/psiphonlibrary/TunnelManager.java` |
| the OSSH seed message and RC4 key derivation | `upstream/psiphon-tunnel-core/psiphon/common/obfuscator/obfuscator.go` |
| the TLS-OSSH dial and its passthrough proof | `upstream/psiphon-tunnel-core/psiphon/tlsTunnelConn.go`, `psiphon/common/obfuscator/passthrough.go` |
| the Shadowsocks-OSSH dial and server framing | `upstream/psiphon-tunnel-core/psiphon/shadowsocksConn.go`, `psiphon/server/shadowsocks.go` |
| the QUIC-OSSH dial and ClientHello proof | `upstream/psiphon-tunnel-core/psiphon/common/quic/quic.go`, `psiphon/common/protocol/protocol.go` |
| the QUIC 0-RTT and path-MTU dial parameters | `upstream/psiphon-tunnel-core/psiphon/dialParameters.go` (`QUICDialEarly`, `QUICDisablePathMTUDiscovery`), `psiphon/common/parameters/parameters.go` |
| the fronted-meek relay, cookie and polling | `upstream/psiphon-tunnel-core/psiphon/meekConn.go`, `psiphon/common/protocol/meek.go` |
| the fronting address, SNI and Host selection | `upstream/psiphon-tunnel-core/psiphon/frontingDialParameters.go` |
| the ClientHello fragmentor and User-Agent picker | `upstream/psiphon-tunnel-core/psiphon/tlsDialer.go` (`TLSFragmentorConn`), `psiphon/common/values/values.go` (`GetUserAgent`), `psiphon/dialParameters.go` (`selectUserAgentIfUnset`) |
| the SSH client and `direct-tcpip` | `upstream/psiphon-tunnel-core/psiphon/common/crypto/ssh` |
| the udpgw framing and flags | `upstream/psiphon-tunnel-core/psiphon/udpgw.go` |
| the local SOCKS client and UDP relay | `upstream/xray-core/proxy/socks` |
| the local HTTP front and its credential | `upstream/psiphon-tunnel-core/psiphon/httpProxy.go`, `psiphon/localProxyAuth_test.go` |
| the QUIC noise presets the fork adds | `upstream/psiphon-tunnel-core/psiphon/common/noise/noise.go` |
| the fronted-meek CDN scan sets the fork adds | `upstream/psiphon-tunnel-core/psiphon/frontedMeekCDNScanBuiltIn.go` |
| the light proxy entry, framing and SNI selection | `upstream/psiphon-tunnel-core/psiphon/common/light/` (`client.go`, `common.go`, `conn.go`, `dial.go`, `proxy.go`), `psiphon/dialParameters.go` |
| the client burst monitor | `upstream/psiphon-tunnel-core/psiphon/common/burst.go`, `psiphon/dialParameters.go` |


## Time

No bench cell and no conformance suite. Psiphon is a live network service, and a local duration measures the path to its servers, not this code. The local edge is bound before a tunnel exists, so a refused startup is a retried dial rather than a lane that refuses to run; each dial gets at most `TunnelConnectTimeoutSeconds` (20 by default, with `EstablishTunnelTimeoutSeconds` as the older spelling), scaled by `NetworkLatencyMultiplier` or by a per-dial multiplier sampled from the reference's `NetworkLatencyMultiplierMin`/`Max` range with its `NetworkLatencyMultiplierLambda` shape, `readySeconds` (default 180, capped at one day) bounds the whole race, and `ConnectionWorkerPoolSize` servers (ten by default, thirty or more with `beastMode`/`AggressiveEstablishment`) form one batch, with each scan group leading with the entry's own front so a stalled scan cannot hide it, spaced by `StaggerConnectionWorkersMilliseconds` only when the last delay plus a full dial budget still fits `readySeconds`; a server that accepts and then stalls costs one slot instead of the whole window, held by `a_stalled_server_does_not_hold_the_one_that_answers`. A batch that answers nothing is cut at the same dial budget, held by `a_stalled_batch_is_cut_at_its_budget`, so one slow batch cannot spend the whole readiness window; a session that finishes after its batch was decided is dropped and closes its own socket. `.github/workflows/psiphon-live.yml` starts the lane, asserts an exact 10 MB transfer through the SOCKS, mixed and HTTP fronts and a DNS query through the SOCKS5 UDP association, then runs the pinned Go console client on the same runner and pins it to the server and SSH/OSSH or fronted-meek protocol the native lane selected, its SOCKS front on the same 10808 and its HTTP front on 10809 (the native lane's own HTTP edge is 10819, since its mixed inbound holds 10809), and prints native/reference speed, RSS and CPU. `.github/workflows/psiphon-windows.yml` runs the same SOCKS, HTTP and mixed transfer legs beside the engine `Psiphon-Inc/psiphon-windows` ships, checked against the blob hash the pin names, and takes the same `region`, `pool` and `window` dispatch inputs; it does not run the UDP DNS check. The native legs gate; the reference legs are measurements, and the runner's own egress is the control. Its `protocol` dispatch input chooses `direct` (SSH/OSSH) or `cdn` (fronted meek); the CDN leg fails unless the native lane establishes a fronted tunnel. Live CDN a CI run carried 10 MB through the Linux lane at 3.69/5.17/5.28 MiB/s (SOCKS, HTTP, warm) against the pinned console client's 0.35/0.36/0.36; Windows a CI run carried the same at 4.66/5.98/7.31/5.46/6.31 MiB/s against the shipped engine's 0.40/0.41/0.40/0.40, both through the entry's own front on `FRONTED-MEEK-HTTP-OSSH`, with native ready in 8 s against the reference's 2 s. The Linux workflow runs on dispatch and weekly; the Windows one runs on dispatch only; neither runs per push, and their durations gate nothing.

<!-- scope:begin -->
- paths: crates/ferrox-core/src/psiphon.rs, crates/ferrox-app/src/psiphon.rs, crates/ferrox-app/src/psiphon_ssh.rs, crates/ferrox-app/src/psiphon_meek.rs, crates/ferrox-app/src/psiphon_quic.rs, crates/ferrox-app/src/psiphon_shadowsocks.rs, crates/ferrox-app/src/psiphon_tactics.rs, crates/ferrox-app/src/psiphon_broker.rs, crates/ferrox-app/src/psiphon_webrtc.rs, crates/ferrox-app/src/psiphon_light.rs, crates/ferrox-app/src/psiphon_burst.rs, crates/ferrox-app/src/psiphon_cdn.rs, crates/ferrox-app/src/psiphon_osl.rs, crates/ferrox-app/src/psiphon_dns.rs, dist/ferrox-cli.sh
- symbols: psiphon_ssh
<!-- scope:end -->
