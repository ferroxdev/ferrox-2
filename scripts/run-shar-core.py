#!/usr/bin/env python3
"""Run the matrix's Xray-dialect client config through the pinned SharCore FFI library."""

import ctypes
import json
import os
import pathlib
import signal
import sys

LIB_NAMES = ("libsharcore.dylib", "libsharcore.so", "sharcore.dll")


def fail(message):
    """Report an adapter error and exit 2."""
    print(f"shar-core adapter: {message}", file=sys.stderr)
    raise SystemExit(2)


def library_path():
    """Find the pinned SharCore library: the env override, then beside this adapter."""
    override = os.environ.get("SHAR_CORE_LIB")
    if override:
        return pathlib.Path(override)
    here = pathlib.Path(__file__).resolve().parent
    for name in LIB_NAMES:
        candidate = here / name
        if candidate.exists():
            return candidate
    return here / LIB_NAMES[0]


def invoke(lib, request):
    """Call `sc_engine_invoke` once and return the decoded response, freeing its buffer."""
    lib.sc_engine_invoke.restype = ctypes.c_void_p
    lib.sc_engine_invoke.argtypes = [ctypes.c_char_p]
    lib.sc_engine_free_str.argtypes = [ctypes.c_void_p]
    raw = lib.sc_engine_invoke(json.dumps(request).encode())
    if not raw:
        fail("sc_engine_invoke returned null")
    try:
        return json.loads(ctypes.string_at(raw).decode("utf-8", "replace"))
    finally:
        lib.sc_engine_free_str(raw)


def main():
    """Load the pinned library, start `runXray` on the matrix config, and serve until signalled."""
    args = sys.argv[1:]
    if len(args) != 3 or args[0] != "run" or args[1] not in ("-config", "--config"):
        fail("expected `run -config <path>`")
    cfg_path = pathlib.Path(args[2])
    try:
        config_text = cfg_path.read_text()
        json.loads(config_text)
    except (OSError, json.JSONDecodeError) as error:
        fail(f"cannot read {cfg_path}: {error}")
    lib_path = library_path()
    if not lib_path.exists():
        fail(f"the pinned SharCore library is missing at {lib_path}")
    lib = ctypes.CDLL(str(lib_path))
    response = invoke(
        lib,
        {
            "apiVersion": 3,
            "method": "runXray",
            "payload": {"xrayJson": config_text},
        },
    )
    if not response.get("success"):
        fail(f"runXray rejected the config: {response.get('error') or response}")
    stopping = False

    def stop(_signum, _frame):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    while not stopping:
        signal.pause()
    invoke(lib, {"apiVersion": 3, "method": "stopXray"})


if __name__ == "__main__":
    main()
