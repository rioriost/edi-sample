"""Shared non-oracle helper utilities for edi-framework (Phase 02).

Provides reusable, deterministic utilities for UTC timestamp formatting,
case-insensitive Azure Resource Manager (ARM) ID comparison, strict JSON decoding
without duplicate keys, and atomic JSON artifact writing.

Independence Rule (Section 03-A / Section 08):
Independent verifiers (`labs/p3/audit/verify_audit.py`, `labs/p3/recovery/verify_recovery.py`,
`labs/p3/release/verify_release.py`, `spec/lean/`, `spec/tla/`) MUST NOT delegate their
domain verdict or cryptographic oracle calculation to product runtime code (`src/`).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import tempfile
from pathlib import Path
from typing import Any


def utc_now() -> str:
    """Returns the current UTC timestamp in canonical ISO-8601 `YYYY-MM-DDTHH:MM:SSZ` format."""
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def same_arm_id(left: str, right: str) -> bool:
    """Compares two Azure Resource Manager (ARM) resource IDs case-insensitively after stripping trailing slashes."""
    if not isinstance(left, str) or not isinstance(right, str):
        return False
    norm_left = left.strip().rstrip("/")
    norm_right = right.strip().rstrip("/")
    return bool(norm_left) and norm_left.casefold() == norm_right.casefold()


def unique_json_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Object-pairs hook for `json.loads` that rejects duplicate keys in JSON objects."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON object key: {key!r}")
        result[key] = value
    return result


def loads_strict_json(raw: str | bytes) -> Any:
    """Parses JSON while rejecting duplicate object keys and NaN/Infinity constants."""
    text = raw.decode("utf-8") if isinstance(raw, bytes) else raw

    def reject_constant(constant: str) -> Any:
        raise ValueError(f"non-standard JSON constant rejected: {constant}")

    return json.loads(
        text,
        object_pairs_hook=unique_json_object_pairs,
        parse_constant=reject_constant,
    )


def canonical_json_bytes(value: Any) -> bytes:
    """Serializes `value` into deterministic UTF-8 JSON bytes with sorted keys and compact separators."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def sha256_hex(data: bytes | str) -> str:
    """Computes lowercase hexadecimal SHA-256 over `data`."""
    payload = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(payload).hexdigest()


def require_non_empty_str(mapping: dict[str, Any], key: str) -> str:
    """Extracts a required non-empty string field from `mapping`."""
    val = mapping.get(key)
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"missing or empty required string field: {key!r}")
    return val


def atomic_write_json(path: Path, payload: Any, mode: int = 0o600) -> str:
    """Atomically writes formatted JSON to `path` and returns the SHA-256 hex of the written bytes."""
    path.parent.mkdir(parents=True, exist_ok=True)
    rendered = (
        json.dumps(payload, indent=2, sort_keys=False, ensure_ascii=False, allow_nan=False) + "\n"
    ).encode("utf-8")
    digest = hashlib.sha256(rendered).hexdigest()
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(rendered)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink()
        raise
    return digest
