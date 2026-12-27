# Foxy control-plane relayer and failover

Row 209: on a blocked network the Guardian or Firefox Accounts origin answers `406`/`451`, and the account call has to leave through a worker or PHP hop instead. `foxy_relay.rs` reads the pinned clients' relayer configuration into a small ordered list of HTTPS origins; `foxy_account.rs` tries the plane first and walks that list only when the plane refuses, then keeps the direct reply when every hop fails so the existing `406` solver still runs.

## Data path

```mermaid
graph TD
    A["send: absolute = https://host + path"] --> B{"relay configured<br/>and route matches?"}
    B -->|no| C["exchange: h2 for the browser challenge,<br/>h1 otherwise"]
    B -->|yes| D["relayed: direct attempt first"]
    D -->|answer not in failoverCodes| E["return the direct answer"]
    D -->|406/451 or unreachable| F["next candidate in configuration order"]
    F --> G["ask h1: base?url=&lt;percent-encoded target&gt;<br/>account headers, target cookie"]
    G -->|X-Relay-Error, 406/451, 502-504, or unreachable| F
    G -->|any other status| H["return the relayed answer<br/>absorb its cookies under the target"]
    F -->|every candidate failed| I["return the direct reply<br/>the 406 solver still runs"]
```

## Counts

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| default-routes | 4 | ferrox-app::foxy_relay::tests::the_defaults_are_the_references_own_routes_and_codes |
| default-failover-codes | 2 | ferrox-app::foxy_relay::tests::the_defaults_are_the_references_own_routes_and_codes |
| direct-attempts-before-a-relay | 1 | ferrox-app::relay_loopback::a_blocked_plane_answers_through_the_relay |
| relay-attempts-before-an-answer | 2 | ferrox-app::relay_loopback::a_failed_relay_hands_over_to_the_next |
| relayed-requests-per-blocked-call | 1 | ferrox-app::relay_loopback::a_blocked_plane_answers_through_the_relay |
| relay-requests-when-the-plane-answers | 0 | ferrox-app::relay_loopback::a_plane_answer_that_is_not_a_failover_code_is_not_relayed |
| direct-answer-returned-when-every-relay-fails | 1 | ferrox-app::relay_loopback::a_direct_failover_remains_when_every_relay_fails |
| syscalls-per-relayed-call | UNBLESSED | scripts/count-ops.sh |
| user-space-copies-per-relayed-call | UNBLESSED | no copy checker yet |
| seconds-per-relayed-call | UNBLESSED | CI bench.yml (gate 3) |
<!-- counts:end -->

1 hot-path quantities gated at exactly 0; 4 still `UNBLESSED` pending CI pricing.

## Why we're a superset

Ledger row `foxy-relay` (engine, partial): row 209: the account plane tries the origin first and walks an ordered list of HTTPS relays (relayers, relayerProvider/relayProvider, customRelayerUrl, relayerRoutes/relayedEndpoints, failoverCodes) when the direct answer is 406/451 or the dial fails; a hop is skipped on X-Relay-Error, a configured failover status or 502/503/504, and the direct reply is returned when every hop fails so the 406 solver and a body-carrying 451 survive. The catalogue fetch follows the configured relay when its route mask matches, while the live exit check stays direct; the remote-config document is row 210, the reference's one-shot-body skip and 5 s direct timeout are not reproduced, and the worker's ALLOWED_HOSTS/base64 form are not enforced client-side.

## Security, stability and explainability improvements

- Counts above are the stability gate: every bound the wire carries is a checked row, and unmeasured quantities stay `UNBLESSED` instead of being quoted.

## Post-quantum (and when RSA is solved)

The handshake is TLS 1.3: X25519 key exchange and any RSA/ECDSA certificates fall to Shor, so recorded handshakes must be treated as forgeable by a future quantum adversary. AEAD session keys lose only the Grover half. Migration is a hybrid ML-KEM key exchange in the TLS layer; this method's wire does not change.

## Are we faster than pinned projects?

Not yet priced against a pinned comparator in CI; the counts above are the gate, and unmeasured cells stay `UNBLESSED`.

## The hop



`Relay::parse` takes the outbound's settings, the `foxy://` link and the trust anchors. The provider is `relayerProvider` (or `relayProvider`), defaulting to `AUTOMATIC`; `DIRECT` names no hop and returns `None`. `AUTOMATIC` walks every value of the `relayers` object in configuration order and, when that object is empty, takes `customRelayerUrl`/`customRelayUrl`/`relay` so a settings block that carries only the custom URL still relays; `CUSTOM` takes the custom URL; any other provider names an entry in `relayers`, and a provider that itself looks like a URL (a scheme, a dot or a port) is used as the URL, so a link carries either form. The link spells the same keys, and settings win. Duplicate origin-and-base triples are dropped, so a relayer listed twice is dialled once while two workers on one host keep their own paths.

A candidate must be an HTTPS origin. The reference's `isValidRelayerUrl` accepts `http` and silently prefixes `https://`; this tree refuses a plain `http://` by name — `only https:// relays carry the account credentials` — because a password, a session token and a Hawk signature cross this hop. A URL with whitespace, a fragment, user information or port 0 is refused the same way and named in one warning. A URL with no scheme, or an upper-case one, gets a lower-case `https://`, and the base keeps its exact path, including a trailing slash and a query with no path (`relay.example?token=x` forwards through `/?token=x`), so `relay.example/worker` forwards through `/worker` and `relay.example/worker/` keeps the slash. Every candidate is pinned before the capture, and its address is added to `account_edges`, so the tunnel sees the hop as an account dependency.


## Failover



`send` checks `route_matches` against the host and origin-form path, without building the absolute target. The default mask is the reference's four — `guardian`, `fxa`, `config`, `server_list` — read from `relayerRoutes` (the remote document's key, with the preference spelling `relayedEndpoints` accepted) as an array or a comma-separated link value; an unknown name is warned once, an empty configured list falls back to all four, and a non-empty list of only unknown names leaves no route, so nothing is relayed. `route_of` recognises Guardian by its `/api/v1/fpn/` path, not by the host alone, so a challenge solver under `vpn.mozilla.org` stays direct; FxA by `accounts.firefox.com` and its subdomains, configuration by `FoxyConfig`/`foxy_config`, and the catalogue by `firefox.settings.services.mozilla.com` or `vpn-serverlist`. Failover statuses are `failoverCodes`, an array or a comma-separated link value, clamped to 100–599 and deduplicated, with the reference's `[406, 451]` when both are absent or empty.

The direct attempt uses `exchange`: h2 only for a browser challenge the plane itself serves, h1 otherwise. A direct answer returns immediately when it is successful or its status is not a failover code — so an ordinary `200`, `403` or `404` is the plane's answer, not a reason to move, and a `200` mistakenly listed in `failoverCodes` cannot make a successful sign-in retry. When the direct reply is a failover status, or the dial fails, `relayed` walks the candidates in order with `ask` (h1). A hop is skipped when it carries `X-Relay-Error`, answers a configured failover status, or answers a gateway `502`/`503`/`504`; every skip is named in one line with the hop. Any other answer is the call's answer. When every hop fails, the direct reply is returned rather than the last relay error, so a direct `406` still reaches the solver that earns the cookie, and a direct `451` keeps its body and status. A POST that reached the plane is replayed to the relay on its failover status; the account lane has no one-shot body, so there is no stream the reference would have skipped here.


## What was removed



- **A wider acceptance of relays.** The reference accepts `http` and rewrites it to `https` silently; this tree refuses plain HTTP and any scheme other than `https` by name, and refuses a fragment, user information, whitespace and port 0 rather than parsing a half-valid hop. That is a deliberate narrowing of the accepted configuration, not a missing feature: the account credentials are what the hop carries.
- **A blind replay of the last failure.** When every candidate fails, the direct reply is returned instead of the final hop's error, so the plane's own `406` answer still reaches the challenge solver and the plane's own `451` keeps its meaning.
- **A per-candidate copy of the headers.** The header list and target cookie are built once per call and borrowed by the direct attempt and every hop; only the origin-form path is built per candidate. The route check reads the host and origin-form path directly, and the absolute target is built only when the call is actually relayed, so a direct call pays neither the format nor a hop.

What is **not** removed: a POST is replayed to each hop after its direct attempt fails; the reference's one-shot-body skip has no counterpart because the account lane's bodies are small buffers, not streams. The reference's 5-second direct timeout is not reproduced — this lane uses its existing `ASK_TIMEOUT` — and the worker's `ALLOWED_HOSTS` list and base64 `url` form are not enforced or produced client-side. The catalogue fetch uses the relay when its route mask matches; the live exit check stays direct (row 208), the remote configuration document that would carry these settings is still row 210, and the Android dialogs are not built locally.


## Time

Nothing here is timed by a local run: `bench.yml` has no relay cell and a local duration would measure the contributor's tunnel. The hop adds one direct attempt plus one request per candidate, each a fresh HTTP/1.1 connection; those are counted below, not timed. `scripts/count-ops.sh` does not exist on macOS/aarch64, so the instruction and syscall counts stay CI-only and `UNBLESSED` until the `ops.yml` artefact measures them.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/foxy_relay.rs
- symbols: Relay, request_path
<!-- scope:end -->
