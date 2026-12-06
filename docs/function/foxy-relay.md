# Foxy control-plane relayer and failover

<!-- scope:begin -->
- paths: crates/ferrox-app/src/foxy_relay.rs
- symbols: Relay, request_path
<!-- scope:end -->

Row 229: on a blocked network the Guardian or Firefox Accounts origin answers `406`/`451`, and the account call has to leave through a worker or PHP hop instead. `foxy_relay.rs` reads the pinned clients' relayer configuration into a small ordered list of HTTPS origins; `foxy_account.rs` tries the plane first and walks that list only when the plane refuses, then keeps the direct reply when every hop fails so the existing `406` solver still runs. The carrier itself is `carrier-foxy`; this page is the account plane's hop. The catalogue (row 227) and the live check (row 228) do not ride it yet.

## The hop

`Relay::parse` takes the outbound's settings, the `foxy://` link and the trust anchors. The provider is `relayerProvider` (or `relayProvider`), defaulting to `AUTOMATIC`; `DIRECT` names no hop and returns `None`. `AUTOMATIC` walks every value of the `relayers` object in configuration order and, when that object is empty, takes `customRelayerUrl`/`customRelayUrl`/`relay` so a settings block that carries only the custom URL still relays; `CUSTOM` takes the custom URL; any other provider names an entry in `relayers`, and a provider that itself looks like a URL (a scheme, a dot or a port) is used as the URL, so a link carries either form. The link spells the same keys, and settings win. Duplicate origin-and-base triples are dropped, so a relayer listed twice is dialled once while two workers on one host keep their own paths.

A candidate must be an HTTPS origin. The reference's `isValidRelayerUrl` accepts `http` and silently prefixes `https://`; this tree refuses a plain `http://` by name — `only https:// relays carry the account credentials` — because a password, a session token and a Hawk signature cross this hop. A URL with whitespace, a fragment, user information or port 0 is refused the same way and named in one warning. A URL with no scheme, or an upper-case one, gets a lower-case `https://`, and the base keeps its exact path, including a trailing slash and a query with no path (`relay.example?token=x` forwards through `/?token=x`), so `relay.example/worker` forwards through `/worker` and `relay.example/worker/` keeps the slash. Every candidate is pinned before the capture, and its address is added to `account_edges`, so the tunnel sees the hop as an account dependency.

`request_path` writes the origin-form path a worker expects: the candidate's base (`/` when it has none), then its own query parameters with any existing `url` replaced, `url=` and the absolute target percent-encoded over the unreserved set. Replacing rather than appending matches the reference's `setQueryParameter`, so a relay whose own base already carries a `url` cannot choose the target the worker fetches. The header set is the account call's own — user agent, accept, authorization, cookie for the target and `Connection: close` — so the hop forwards the same credential the plane would have seen. A relay is asked over HTTP/1.1 even when the direct browser challenge would have ridden h2, and the `Endpoint::challenged` clone keeps the relay field, so a solve request for a relayed endpoint rides the same hops. A candidate carries no relay of its own, so the loop cannot recurse.

## Failover

`send` checks `route_matches` against the host and origin-form path, without building the absolute target. The default mask is the reference's four — `guardian`, `fxa`, `config`, `server_list` — read from `relayerRoutes` (the remote document's key, with the preference spelling `relayedEndpoints` accepted) as an array or a comma-separated link value; an unknown name is warned once, an empty configured list falls back to all four, and a non-empty list of only unknown names leaves no route, so nothing is relayed. `route_of` recognises Guardian by its `/api/v1/fpn/` path, not by the host alone, so a challenge solver under `vpn.mozilla.org` stays direct; FxA by `accounts.firefox.com` and its subdomains, configuration by `FoxyConfig`/`foxy_config`, and the catalogue by `firefox.settings.services.mozilla.com` or `vpn-serverlist`. Failover statuses are `failoverCodes`, an array or a comma-separated link value, clamped to 100–599 and deduplicated, with the reference's `[406, 451]` when both are absent or empty.

The direct attempt uses `exchange`: h2 only for a browser challenge the plane itself serves, h1 otherwise. A direct answer returns immediately when it is successful or its status is not a failover code — so an ordinary `200`, `403` or `404` is the plane's answer, not a reason to move, and a `200` mistakenly listed in `failoverCodes` cannot make a successful sign-in retry. When the direct reply is a failover status, or the dial fails, `relayed` walks the candidates in order with `ask` (h1). A hop is skipped when it carries `X-Relay-Error`, answers a configured failover status, or answers a gateway `502`/`503`/`504`; every skip is named in one line with the hop. Any other answer is the call's answer. When every hop fails, the direct reply is returned rather than the last relay error, so a direct `406` still reaches the solver that earns the cookie, and a direct `451` keeps its body and status. A POST that reached the plane is replayed to the relay on its failover status; the account lane has no one-shot body, so there is no stream the reference would have skipped here.

Cookies are still absorbed under the target host, not the relay: a `Set-Cookie` from the forwarded answer lands in the jar as if the plane had sent it. A relayed call is one request per hop, one direct attempt, and no retry of a hop that answered.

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

## What was removed

- **A wider acceptance of relays.** The reference accepts `http` and rewrites it to `https` silently; this tree refuses plain HTTP and any scheme other than `https` by name, and refuses a fragment, user information, whitespace and port 0 rather than parsing a half-valid hop. That is a deliberate narrowing of the accepted configuration, not a missing feature: the account credentials are what the hop carries.
- **A blind replay of the last failure.** When every candidate fails, the direct reply is returned instead of the final hop's error, so the plane's own `406` answer still reaches the challenge solver and the plane's own `451` keeps its meaning.
- **A per-candidate copy of the headers.** The header list and target cookie are built once per call and borrowed by the direct attempt and every hop; only the origin-form path is built per candidate. The route check reads the host and origin-form path directly, and the absolute target is built only when the call is actually relayed, so a direct call pays neither the format nor a hop.

What is **not** removed: a POST is replayed to each hop after its direct attempt fails; the reference's one-shot-body skip has no counterpart because the account lane's bodies are small buffers, not streams. The reference's 5-second direct timeout is not reproduced — this lane uses its existing `ASK_TIMEOUT` — and the worker's `ALLOWED_HOSTS` list and base64 `url` form are not enforced or produced client-side. The catalogue and the live exit check do not use the relay (row 227/228 stay direct), the remote configuration document that would carry these settings is still row 230, and the Android dialogs are not built locally.

## Time

Nothing here is timed by a local run: `bench.yml` has no relay cell and a local duration would measure the contributor's tunnel. The hop adds one direct attempt plus one request per candidate, each a fresh HTTP/1.1 connection; those are counted below, not timed. `scripts/count-ops.sh` does not exist on macOS/aarch64, so the instruction and syscall counts stay CI-only and `UNBLESSED` until the `ops.yml` artefact measures them.

## Gated counts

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

The seven counted rows are wire counts read at a scripted loopback edge, not instruction counts: the defaults test asserts the mask and codes the parser produces, and the three loopback tests assert how many connections reached the edge, which host each named, and which body came back. The direct answer kept when every hop fails is observed as the returned status and body, so it witnesses the solver hand-off rather than a duration. The hops are skipped on a marker, a failover status or a gateway status, and the tests that drive them assert the exact first-line path the worker reads. An instruction count for the encode-and-walk path and the syscall count for each extra connection belong to `ops.yml`; no loopback gate may claim them, which is why both rows stay `UNBLESSED` here.
