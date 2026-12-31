# IKEv2 endpoint

The IKEv2 endpoint is a client outbound (`"ikev2"`, alias `"ikev2-client"`) and
a server inbound (`"ikev2-server"`) carried in `crates/ferrox-app/src/ikev2/`.
It speaks IKEv2 with pre-shared-key, X.509 certificate, EAP-MSCHAPv2 or EAP-TLS authentication and carries ESP over UDP
port 500, UDP encapsulation port 4500, optional TCP encapsulation with TCP
fallback, and optional NAT traversal keepalives. The server assigns addresses
from configured IPv4/IPv6 pools, answers configuration payloads with DNS and
split-DNS attributes, advertises routes, and feeds inner TCP/UDP flows through
the shared userspace stack and route plan.

The client parses `server`/`address`/`host` (or a `server` object with
`address`/`port`), `server_port`/`port`, `transport` (`udp`,
`udp_encapsulation`, `tcp`), `nat_traversal_port`, `tcp_fallback`,
`tcp_fallback_port`, `local_id`, `remote_id`, `pre_shared_key`/`psk`,
`username`/`password`, `certificate`/`certificate_path`,
`client_certificate`/`client_certificate_path`, `client_key`/`client_key_path`,
`eap_tls` (`certificate`, `client_certificate`, `client_key`, `server_name`,
`identity`), `mtu`, `dpd_interval`, `ike_lifetime`, `child_lifetime`,
`ike_proposals`, `esp_proposals`, `post_quantum`, `accept_default_resolvers` and
`accept_search_domain`. The server parses `users`, `pre_shared_key`/`psk`,
`address`/`addresses`/`pool`, `advertise_routes`, `dns`, `split_dns_domains`,
`dns_hijack`, `ike_proposals`, `esp_proposals`, `post_quantum`, `mtu`,
`dpd_interval`, `ike_lifetime`, `child_lifetime`, `nat_traversal_port`,
`tcp_encapsulation`, `tcp_port`, `local_id`, `certificate`/`certificate_path`,
`certificate_provider`, `key`/`key_path`,
`client_certificate`/`client_certificate_path` and `eap_tls.client_certificate`;
`users` supplies EAP-MSCHAPv2 credentials and may carry per-user addresses, and
`eap_tls` configures EAP-TLS with `identity`, `server_name`, server CA and
client certificate/key fields on the client.
A top-level `certificate` object selects the client trust store with `store`
(`system`, `mozilla`, `chrome` or `none`), inline `certificate`,
`certificate_path` and `certificate_directory_path`; a per-client
`certificate`/`certificate_path` overrides the store for that outbound.
Proposal lists follow the reference's encryption, integrity, PRF, DH group and
post-quantum token order.

Pre-shared-key and X.509 certificate authentication are carried: the client
selects one method, loads its leaf and key with the configured CA or native
roots, and verifies the responder's identity and certificate chain; the server
verifies the initiator's certificate against its configured client CA and may
also accept PSK peers. RSA PKCS#1/PSS, ECDSA P-256/P-384/P-521, Ed25519,
legacy authentication methods and signature-hash negotiation are carried.
EAP-MSCHAPv2 and EAP-TLS are carried. The server takes `certificate_provider`
as a tag in top-level `certificate_providers` or as an inline object and starts
it with the inbound; `cloudflare-origin-ca` is carried (RSA or ECC key and CSR,
`domain` normalization and wildcard validation, token or Origin CA key auth,
`request_type`, `requested_validity`, `data_directory` cache, renewal at a third
of lifetime capped at 30 days and the comparator's retry backoff, plus custom
HTTP client headers and TLS trust); `acme` is carried (Let's Encrypt, ZeroSSL
with email or external-account binding, custom `https://` directories, listable
domains including IP identifiers and wildcard validation, all five key types,
`profile` with the Let's Encrypt IP `shortlived` default, account-key PEM or a
per-directory generated key, HTTP-01, TLS-ALPN-01 and DNS-01 challenges, and
Cloudflare, AliDNS, ACME-DNS or Tailscale `set-dns` record providers with
propagation delay/timeout and override-domain options, plus custom HTTP client
headers and TLS trust); `tailscale` is carried through the endpoint's MagicDNS
`cert_domains` and control-plane `set-dns` TXT record API with a Let's Encrypt
certificate cache and renewal. Rekeying (IKE and Child, including ML-KEM followups and old-SA
deletion), IKE/ESP lifetime windows, dead-peer detection, fragmentation/SKF,
cookie generation and verification, AES-192-GCM, P-521, the non-MODP-2048 MODP
groups and the ML-KEM intermediate chain are carried. Traffic selectors are
narrowed by intersection, checked bidirectionally on rekey, and enforced
against inner-packet source, destination, protocol and port; applied flows
avoid unrestricted selector use. An upstream conformance suite remains open;
unsupported proposal tokens are refused rather than mapped to a different
suite. The PSK loopback round trip is gated by
`ikev2::client::tests::psk_loopback_handshake_and_echo`, and certificate
handshakes by
`ikev2::client::tests::certificate_loopback_handshakes_with_ecdsa_and_rsa`,
`ikev2::client::tests::certificate_store_loopback_handshakes` and
`ikev2::client::tests::certificate_response_requires_authentication_and_certificate`;
store option validation by `ikev2::store::tests::certificate_store_options_validate`;
EAP-MSCHAPv2 and EAP-TLS by `ikev2::client::tests::eap_mschapv2_loopback_handshakes`
and `ikev2::client::tests::eap_tls_loopback_handshakes`; certificate-provider
config by `ikev2::cert_provider::tests::registry_parses_tagged_and_inline_providers`
and `ikev2::cert_provider::tests::registry_reports_invalid_entries`, hostname and
option validation by `ikev2::cert_provider::tests::hostnames_normalize_sort_and_validate`
and `ikev2::cert_provider::tests::request_options_validate`, and ACME/Tailscale
provider options by `ikev2::cert_provider::tests::acme_and_tailscale_options_parse`;
selector narrowing and
matching by `ikev2::session::tests::selector_narrowing_intersects_prefixes_and_ports`;
post-quantum IKE and Child rekeying by
`ikev2::client::tests::psk_loopback_rekeys_with_post_quantum`, and old-SA IKE
Delete retransmission by
`ikev2::client::tests::psk_loopback_retransmits_lost_ike_rekey_delete`; rekey chain
agreement by `ikev2::rekey::tests::kem_chain_without_primary_agrees` and
`ikev2::rekey::tests::kem_chain_additional_round_agrees`; lifetime windows by
`ikev2::session::tests::lifetime_window_soft_is_jittered_half_of_hard`.

## Data path

```mermaid
graph TD
    C["client outbound: ikev2 / ikev2-client"] --> I["IKE_SA_INIT / IKE_AUTH exchange"]
    I --> K["IKE keys and child SA"]
    K --> E["ESP seal/open with 8-byte IV and 4-byte salt"]
    K --> TS["traffic-selector narrowing and inner flow checks"]
    I --> EAP["EAP-MSCHAPv2 or EAP-TLS"]
    EAP --> K
    S --> CP["certificate_provider: static, Cloudflare Origin CA, ACME or Tailscale"]
    CP --> SI
    E --> L["UDP 500, UDP/4500 encapsulation, or TCP encapsulation"]
    S["server inbound: ikev2-server"] --> SI["IKE_SA_INIT / IKE_AUTH responder"]
    SI --> SK["PSK, certificate, EAP-MSCHAPv2 or EAP-TLS authentication and address pool"]
    SK --> SE["ESP server lane"]
    SE --> W["shared userspace stack"]
    W --> R["shared route plan"]
    C --> L
    L --> SI
```

## What was removed

There was no earlier IKEv2 path in this tree, so this is a rewrite against the
pinned sing-ikev2/sing-box code, not a port: it does not embed the Go library or
its userspace network stack, and it reuses Ferrox's synchronous UDP/TCP lanes
and shared userspace stack. The providers carry their own JSON certificate cache
and ACME account key under `data_directory` instead of certmagic's storage
layout, and the ACME client and Tailscale `set-dns` bridge are rewritten here
rather than embedding certmagic or tailscaled; the upstream conformance harness
is also not carried yet.

## Measured

<!-- counts:begin -->
| key | value | checked by |
| --- | --- | --- |
| ops-retired-instructions | UNBLESSED | scripts/count-ops.sh |
| syscalls-per-connect | UNBLESSED | scripts/count-ops.sh |
| payload-copies-per-data-record | UNBLESSED | scripts/count-ops.sh |
| nanoseconds-per-data-record | UNBLESSED | .github/workflows/bench.yml |
<!-- counts:end -->

## Time

The benchmark matrix carries IKEv2 standard and full cells over plain UDP,
UDP encapsulation and TCP encapsulation, with ferrox and sing-box in both
server roles. No CI benchmark has measured an IKEv2 handshake or ESP data
record yet, so `nanoseconds-per-data-record` is `UNBLESSED` and no local
duration is quoted.

<!-- scope:begin -->
- paths: crates/ferrox-app/src/ikev2.rs, crates/ferrox-app/src/ikev2/client.rs, crates/ferrox-app/src/ikev2/server.rs, crates/ferrox-app/src/ikev2/cert.rs, crates/ferrox-app/src/ikev2/cert_provider.rs, crates/ferrox-app/src/ikev2/acme.rs, crates/ferrox-app/src/ikev2/acme_dns.rs, crates/ferrox-app/src/ikev2/crypto.rs, crates/ferrox-app/src/ikev2/session.rs, crates/ferrox-app/src/ikev2/wire.rs, crates/ferrox-app/src/ikev2/policy.rs, crates/ferrox-app/src/ikev2/rekey.rs, crates/ferrox-app/src/ikev2/eap.rs, crates/ferrox-app/src/ikev2/eap_tls.rs, crates/ferrox-app/src/ikev2/store.rs, crates/ferrox-app/src/ikev2/mozilla_roots.pem, crates/ferrox-app/src/ikev2/chrome_roots.pem
- scenarios: ikev2-
<!-- scope:end -->
