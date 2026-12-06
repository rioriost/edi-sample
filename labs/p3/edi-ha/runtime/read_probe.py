"""Verify one run-bound receipt from an independently retrieved VM boot log."""

import argparse
import ast
import base64
import hashlib
import json
from pathlib import Path
import re
import sys
import zlib


_LOG_LIMIT = 8 * 1024 * 1024
_PREFIX = b"P3_EDI_RUNTIME "
_CHECKS = frozenset({
    "peer_pidfd", "pidfd_reap", "cgroup_v2_handle", "tracefs_abi",
    "credential_mount", "private_noswap_stage",
})


def _require(condition, reason):
    if not condition:
        raise ValueError(reason)


def _unique(pairs):
    result = {}
    for key, value in pairs:
        _require(key not in result, "duplicate JSON field")
        result[key] = value
    return result


def _cli_bytes(raw):
    parts = []
    for line in raw.splitlines():
        _require(line.startswith((b"b'", b'b"')), "unexpected CLI byte representation")
        try:
            piece = ast.literal_eval(line.decode("ascii"))
        except (ValueError, SyntaxError) as exc:
            raise ValueError("invalid CLI byte representation") from exc
        _require(type(piece) is bytes, "unexpected CLI boot log type")
        parts.append(piece)
    return b"".join(parts)


def trace_format_bytes(detail):
    _require(isinstance(detail, dict)
             and detail.keys() == {"event", "format_sha256", "format_zlib_b64", "kernel_package_version"},
             "invalid trace diagnostic fields")
    event, digest, text, package = (
        detail[key] for key in ("event", "format_sha256", "format_zlib_b64", "kernel_package_version")
    )
    _require(event in ("sched_process_fork", "cgroup_mkdir", "cgroup_rmdir")
             and isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest)
             and isinstance(package, str) and re.fullmatch(r"(?:unknown|[0-9][A-Za-z0-9.+~:-]{0,95})", package)
             and isinstance(text, str) and 0 < len(text) <= 512, "invalid trace diagnostic values")
    try:
        compressed = base64.b64decode(text, validate=True)
        decoder = zlib.decompressobj()
        raw = decoder.decompress(compressed, 2049)
    except (ValueError, zlib.error) as exc:
        raise ValueError("invalid trace diagnostic encoding") from exc
    _require(base64.b64encode(compressed).decode("ascii") == text and decoder.eof
             and not decoder.unused_data and not decoder.unconsumed_tail and 0 < len(raw) <= 2048
             and raw.startswith(f"name: {event}\n".encode("ascii")) and raw.endswith(b"\n")
             and all(byte in (9, 10) or 32 <= byte <= 126 for byte in raw)
             and hashlib.sha256(raw).hexdigest() == digest, "trace diagnostic integrity failure")
    return raw


def read_probe(raw, run_id):
    _require(len(raw) <= _LOG_LIMIT, "serial log too large")
    _require(re.fullmatch(r"p3-runtime-[0-9]{8}t[0-9]{4}z", run_id), "invalid run ID")
    if raw.startswith((b"b'", b'b"')):
        raw = _cli_bytes(raw)
    records = [line[len(_PREFIX):] for line in raw.splitlines() if line.startswith(_PREFIX)]
    _require(len(records) == 1, "expected exactly one probe marker")
    _require(0 < len(records[0]) <= 1024 and all(32 <= x <= 126 for x in records[0]), "invalid marker bytes")
    data = json.loads(records[0], object_pairs_hook=_unique)
    _require(isinstance(data, dict) and set(data) - {"reasons", "trace_format"} ==
             {"schema", "run_id", "kernel", "machine", "systemd", "checks"}, "invalid report fields")
    _require(type(data["schema"]) is int and data["schema"] == 1 and data["run_id"] == run_id,
             "wrong schema or run")
    for key in ("kernel", "machine", "systemd"):
        _require(isinstance(data[key], str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+~:-]{0,95}", data[key]),
                 f"invalid {key}")
    checks = data["checks"]
    _require(isinstance(checks, dict) and checks.keys() == _CHECKS
             and all(type(value) is bool for value in checks.values()), "invalid check statuses")
    reasons = data.get("reasons", {})
    _require(isinstance(reasons, dict) and reasons.keys() <= _CHECKS | {"setup"}, "invalid reason fields")
    for key, value in reasons.items():
        _require((key == "setup" or checks[key] is False)
                 and isinstance(value, str) and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", value), "invalid reason")
    if "trace_format" in data:
        _require(reasons.get("tracefs_abi") == "tracefs-event", "unexpected ABI diagnostic")
        trace_format_bytes(data["trace_format"])
    qualified = (not reasons and data["machine"] == "x86_64" and data["kernel"] != "unknown"
                 and data["systemd"] != "unknown" and all(checks.values()))
    return data, qualified


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("boot_log", type=Path)
    parser.add_argument("run_id")
    parser.add_argument("--format-only", action="store_true", help="emit only the verified static format bytes")
    args = parser.parse_args()
    try:
        with args.boot_log.open("rb") as stream:
            data, qualified = read_probe(stream.read(_LOG_LIMIT + 1), args.run_id)
        if args.format_only:
            _require("trace_format" in data, "receipt has no static format")
            sys.stdout.buffer.write(trace_format_bytes(data["trace_format"]))
        else:
            print(json.dumps(data, sort_keys=True))
    except (ValueError, OSError) as exc:
        sys.exit(f"Runtime receipt rejected: {exc}")
    return 0 if qualified else 2


if __name__ == "__main__":
    sys.exit(main())
