"""Verify a run-bound synthetic Azure trace sample, not a continuity or stop proof."""

import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import zlib

from runtime.read_probe import _LOG_LIMIT, _cli_bytes, _require, _unique
from tracefs_snapshot import AZURE_LINUX_7_FORK, Rejected, decode_snapshot


_RECEIPT = re.compile(rb"P3_EDI_TRACE ([a-z0-9-]+) ([1-6])/([1-6]) ([0-9a-f]{64}) ([A-Za-z0-9+/=]{1,640})")
_ERROR = re.compile(rb"P3_EDI_TRACE_ERROR ([a-z0-9-]+) ([a-z0-9-]{1,40})")


def read_records(raw, run_id):
    _require(len(raw) <= _LOG_LIMIT, "serial log too large")
    _require(re.fullmatch(r"p3-runtime-[0-9]{8}t[0-9]{4}z", run_id), "invalid run ID")
    if raw.startswith((b"b'", b'b"')):
        raw = _cli_bytes(raw)
    lines = [line for line in raw.splitlines() if line.startswith((b"P3_EDI_TRACE ", b"P3_EDI_TRACE_ERROR "))]
    _require(0 < len(lines) <= 6, "missing or excessive trace receipt lines")
    if len(lines) == 1 and (error := _ERROR.fullmatch(lines[0])) and error[1] == run_id.encode("ascii"):
        raise ValueError(f"guest trace probe failed: {error[2].decode('ascii')}")
    chunks = []
    digest = None
    for sequence, line in enumerate(lines, 1):
        match = _RECEIPT.fullmatch(line)
        _require(match and match[1] == run_id.encode("ascii") and int(match[2]) == sequence
                 and int(match[3]) == len(lines) and digest in (None, match[4]), "trace receipt order or run mismatch")
        digest = match[4]
        chunks.append(match[5])
    encoded = b"".join(chunks)
    try:
        packed = base64.b64decode(encoded, validate=True)
        decoder = zlib.decompressobj()
        body = decoder.decompress(packed, 16385)
    except (ValueError, zlib.error) as exc:
        raise ValueError("invalid trace receipt encoding") from exc
    _require(base64.b64encode(packed) == encoded and decoder.eof and not decoder.unused_data
             and not decoder.unconsumed_tail and 0 < len(body) <= 16384
             and hashlib.sha256(body).hexdigest().encode("ascii") == digest, "trace receipt integrity failure")
    data = json.loads(body, object_pairs_hook=_unique)
    _require(isinstance(data, dict) and set(data) == {
        "schema", "run_id", "kernel", "machine", "producer", "online_cpus", "per_cpu_stats", "pages", "controls",
        "event_formats", "header_page", "header_event",
    }, "trace receipt fields")
    _require(type(data["schema"]) is int and data["schema"] == 1 and data["run_id"] == run_id
             and data["machine"] == "x86_64" and data["kernel"] == "7.0.0-1020-azure", "trace receipt runtime")
    return data, body


def _ascii(text):
    _require(isinstance(text, str), "non-text trace metadata")
    return text.encode("ascii")


def qualify(data):
    producer = data["producer"]
    _require(isinstance(producer, dict) and producer.keys() == {"pid", "children", "cgroup_id", "cpu"},
             "producer fields")
    parent, children, ident, cpu = (producer[key] for key in ("pid", "children", "cgroup_id", "cpu"))
    _require(type(parent) is int and 0 < parent < (1 << 31)
             and isinstance(children, list) and len(children) == 2
             and all(type(child) is int and 0 < child < (1 << 31) for child in children)
             and len(set([parent, *children])) == 3 and type(ident) is int and 0 < ident < (1 << 64)
             and type(cpu) is int and 0 <= cpu < 32, "producer inventory")
    stats_in, pages = data["per_cpu_stats"], data["pages"]
    _require(isinstance(stats_in, dict) and 1 <= len(stats_in) <= 32
             and all(re.fullmatch(r"(?:[0-9]|[12][0-9]|3[01])", key) for key in stats_in)
             and isinstance(pages, dict) and pages.keys() == {str(cpu)} and str(cpu) in stats_in
             and isinstance(pages[str(cpu)], list) and 1 <= len(pages[str(cpu)]) <= 2, "trace CPU export")
    decoded_pages = []
    for page in pages[str(cpu)]:
        _require(isinstance(page, str) and re.fullmatch(r"[0-9a-f]{40,8192}", page) and len(page) % 8 == 0,
                 "trace page prefix")
        prefix = bytes.fromhex(page)
        commit = struct.unpack_from("<Q", prefix, 8)[0]
        _require(0 < commit <= 4080 and len(prefix) == 16 + commit, "trace page commit")
        decoded_pages.append(prefix.ljust(4096, b"\0"))
    stats = {int(key): _ascii(value) for key, value in stats_in.items()}
    _require(all(isinstance(data[key], dict) for key in ("controls", "event_formats")), "trace metadata maps")
    stream = decode_snapshot(
        controls={key: _ascii(value) for key, value in data["controls"].items()},
        online_cpus=_ascii(data["online_cpus"]), header_page=_ascii(data["header_page"]),
        header_event=_ascii(data["header_event"]),
        event_formats={key: _ascii(value) for key, value in data["event_formats"].items()},
        per_cpu_stats=stats, per_cpu_raw=dict.fromkeys(stats, b"") | {cpu: b"".join(decoded_pages)},
        profile=AZURE_LINUX_7_FORK, include_forks=True,
    )
    rows = json.loads(stream)
    _require([row["event"] for row in rows] == [
        "cgroup_mkdir", "sched_process_fork", "sched_process_fork", "cgroup_rmdir",
    ], "decoded event inventory")
    _require(all(row["parent_tid"] == parent and row["child_tid"] == child
                 for row, child in zip(rows[1:3], children, strict=True))
             and all(row["id"] == ident and row["level"] == 1 and row["path"] == "/edi-abi-" + data["run_id"]
                     for row in (rows[0], rows[-1])), "decoded event identity")
    return stream


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("boot_log", type=Path)
    parser.add_argument("run_id")
    parser.add_argument("--receipt-only", action="store_true", help="emit the integrity-checked receipt without decoding")
    args = parser.parse_args()
    try:
        with args.boot_log.open("rb") as stream:
            data, body = read_records(stream.read(_LOG_LIMIT + 1), args.run_id)
        sys.stdout.buffer.write(body if args.receipt_only else qualify(data))
    except (OSError, ValueError, Rejected) as exc:
        sys.exit(f"Runtime trace receipt rejected: {exc}")


if __name__ == "__main__":
    main()
