#!/usr/bin/env python3
"""Redact credentials from a live-speedtest target URL."""

import re
import sys
from urllib.parse import unquote_plus

# A query or path key naming any of these carries a credential in the URLs a
# speedtest target can take (signed download URLs included: their signature
# and credential parameters are exactly the secrets a public log must not keep).
SENSITIVE = (
    "password",
    "passwd",
    "pass",
    "pwd",
    "token",
    "secret",
    "auth",
    "key",
    "signature",
    "credential",
    "session",
    "cookie",
    "sid",
    "pbk",
    "spx",
    "uuid",
    "jwt",
    "bearer",
)


def _sensitive(key):
    decoded = unquote_plus(key).lower()
    return any(mark in decoded for mark in SENSITIVE)


def _redact_pair(pair):
    key, sep, _value = pair.partition("=")
    if sep and _sensitive(key):
        return f"{key}=<redacted>"
    return pair


def _redact_query(query):
    parts = re.split(r"([&;])", query)
    return "".join(
        _redact_pair(part) if index % 2 == 0 else part
        for index, part in enumerate(parts)
    )


def redact_target(target):
    """The link as far as it is safe to print: no userinfo, no key or token values."""
    head, sep, rest = target.partition("://")
    if not sep:
        head, rest = "", target
    authority_end = min(
        [at for at in (rest.find("/"), rest.find("?"), rest.find("#")) if at >= 0]
        or [len(rest)]
    )
    at = rest.rfind("@", 0, authority_end)
    if at >= 0:
        rest = rest[at + 1 :]
    rest = rest.split("#", 1)[0]
    before, question, query = rest.partition("?")
    segments = "/".join(_redact_pair(segment) for segment in before.split("/"))
    if question:
        segments += "?" + _redact_query(query)
    return (head + sep if sep else "") + segments


def _selftest():
    cases = [
        (
            "https://user:hunter2@dl.example.com/big.bin?Expires=9",
            "https://dl.example.com/big.bin?Expires=9",
        ),
        (
            "https://a:b@c@host.example/f",
            "https://host.example/f",
        ),
        (
            "https://dl.example.com/big.bin?X-Amz-Signature=SIGSECRET&X-Amz-Credential=AKIDSECRET&Expires=9",
            "https://dl.example.com/big.bin?X-Amz-Signature=<redacted>&X-Amz-Credential=<redacted>&Expires=9",
        ),
        (
            "https://host.example/f.bin?pass=hunter2secret&ok=1",
            "https://host.example/f.bin?pass=<redacted>&ok=1",
        ),
        (
            "https://host.example/f?api_key=KEYSECRET;ok=1",
            "https://host.example/f?api_key=<redacted>;ok=1",
        ),
        (
            "vless://11111111-2222-3333-4444-555555555555@host.example:443?type=tcp&security=tls&pbk=PBKSECRET&sid=SIDSECRET#remark",
            "vless://host.example:443?type=tcp&security=tls&pbk=<redacted>&sid=<redacted>",
        ),
        (
            "https://host.example/a/token=PATHSECRET/b?ok=1",
            "https://host.example/a/token=<redacted>/b?ok=1",
        ),
        (
            "https://host.example/f?type=tcp&security=tls&flow=xtls-rprx-vision",
            "https://host.example/f?type=tcp&security=tls&flow=xtls-rprx-vision",
        ),
    ]
    for given, want in cases:
        got = redact_target(given)
        if got != want:
            print(f"redact_target({given!r}) = {got!r}, want {want!r}", file=sys.stderr)
            raise SystemExit(1)
    print("live_speedtest_redact selftest ok")


def main():
    """Print one redacted target URL."""
    if len(sys.argv) == 2 and sys.argv[1] == "--selftest":
        _selftest()
        return
    if len(sys.argv) != 2:
        print("usage: live_speedtest_redact.py <url>", file=sys.stderr)
        raise SystemExit(2)
    print(redact_target(sys.argv[1]))


if __name__ == "__main__":
    main()
