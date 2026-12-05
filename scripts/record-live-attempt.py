"""Append one live-speedtest attempt record as a JSON line.

Arguments, in order: config label core repeat status stage
throughput_mib_s cpu_millis_per_gib rss_mib ttfb_s bytes http_code hash.
Empty strings become null (absent measurement), never zero: the renderer
reads every row with the same shape and a zero would read as "free".
"""

import json
import math
import sys

KEYS = (
    "config",
    "label",
    "core",
    "repeat",
    "status",
    "stage",
    "throughput_mib_s",
    "cpu_millis_per_gib",
    "rss_mib",
    "ttfb_s",
    "bytes",
    "http_code",
    "hash",
)

NUMERIC = {
    "throughput_mib_s",
    "cpu_millis_per_gib",
    "rss_mib",
    "ttfb_s",
    "bytes",
    "http_code",
}


def main(argv):
    """One JSON object on stdout."""
    if len(argv) != len(KEYS):
        print(
            f"record-live-attempt: expected {len(KEYS)} fields "
            f"({', '.join(KEYS)}), got {len(argv)}",
            file=sys.stderr,
        )
        return 2
    values = []
    for key, arg in zip(KEYS, argv):
        if arg == "":
            values.append(None)
        elif key in NUMERIC:
            try:
                number = float(arg)
            except ValueError:
                print(
                    f"record-live-attempt: {key} is not a number: {arg!r}",
                    file=sys.stderr,
                )
                return 2
            if not math.isfinite(number):
                print(
                    f"record-live-attempt: {key} is not finite: {arg!r}",
                    file=sys.stderr,
                )
                return 2
            values.append(number)
        else:
            values.append(arg)
    print(json.dumps(dict(zip(KEYS, values)), allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
