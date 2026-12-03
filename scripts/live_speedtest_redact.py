#!/usr/bin/env python3
"""Redact credentials from a live-speedtest target URL."""

import sys


def redact_target(target):
    """The link as far as it is safe to print: no userinfo, no key or token values."""
    head, sep, tail = target.partition("://")
    rest = tail if sep else target
    authority_end = min(
        [at for at in (rest.find("/"), rest.find("?"), rest.find("#")) if at >= 0]
        or [len(rest)]
    )
    at = rest.find("@")
    if 0 <= at < authority_end:
        rest = rest[at + 1:]
    for key in ("password", "pbk", "sid", "spx", "uuid", "token"):
        lower = rest.lower()
        search = 0
        while True:
            found = lower.find(f"{key}=", search)
            if found < 0:
                break
            ends = [at for at in (rest.find("&", found), rest.find("#", found)) if at >= 0]
            end = min(ends) if ends else len(rest)
            rest = rest[: found + len(key) + 1] + "<redacted>" + rest[end:]
            lower = rest.lower()
            search = found + len(key) + 1 + len("<redacted>")
    return (head + sep if sep else "") + rest


def main():
    """Print one redacted target URL."""
    if len(sys.argv) != 2:
        print("usage: live_speedtest_redact.py <url>", file=sys.stderr)
        raise SystemExit(2)
    print(redact_target(sys.argv[1]))


if __name__ == "__main__":
    main()
