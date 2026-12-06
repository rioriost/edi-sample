"""Local inventory envelopes; custody must verify the independent envelope pin."""

import base64
from dataclasses import dataclass, field

import inventory
from p2_evidence import P2
import watch


_B64_LIMIT = 4 * ((watch.MAX_INPUT + 2) // 3)
SOURCE_LIMIT = _B64_LIMIT + 8192
_SOURCE_FIELDS = ("observer_id", "scope", "captured_at", "sha256")
_REASON = "inventory-source"
_INVALID = (watch.Rejected, P2.Failure, TypeError, ValueError, RecursionError)


@dataclass(frozen=True)
class CapturedInventory:
    kind: str
    plan_sha256: str
    raw: bytes = field(repr=False)
    source: dict

    def envelope(self, *, phase, fence_epoch):
        return encode_source(plan_sha256=self.plan_sha256, phase=phase, fence_epoch=fence_epoch,
                             kind=self.kind, source=self.source, artifact=self.raw)


def _plausible_sha256(value):
    return inventory.string_matches(inventory.DIGEST, value) and value != "0" * 64


def _serialize(plan_sha256, phase, fence_epoch, kind, source, artifact):
    watch.check(_plausible_sha256(plan_sha256)
                and isinstance(phase, str) and phase in ("ready", "final")
                and P2.uuid_is_canonical(fence_epoch)
                and isinstance(kind, str) and kind in inventory.FILES, _REASON)
    watch.object_fields(source, *_SOURCE_FIELDS)
    watch.check(P2.uuid_is_canonical(source["observer_id"]) and isinstance(source["scope"], dict), _REASON)
    watch.time_utc(source["captured_at"])
    watch.check(type(artifact) is bytes and len(artifact) <= watch.MAX_INPUT
                and (artifact or kind in ("dispatch", "partner")), _REASON)
    watch.check(_plausible_sha256(source["sha256"]) and P2.digest(artifact) == source["sha256"], _REASON)
    raw = P2.json_bytes({
        "version": 1,
        "plan_sha256": plan_sha256,
        "phase": phase,
        "fence_epoch": fence_epoch,
        "kind": kind,
        "source": {field: source[field] for field in _SOURCE_FIELDS},
        "artifact_b64": base64.b64encode(artifact).decode("ascii"),
    })
    watch.check(len(raw) <= SOURCE_LIMIT, _REASON)
    return raw


def encode_source(*, plan_sha256, phase, fence_epoch, kind, source, artifact):
    """Serialize a single envelope without interpreting its scope or payload."""
    try:
        raw = _serialize(plan_sha256, phase, fence_epoch, kind, source, artifact)
        # JSON must preserve the metadata, not coerce it or emit duplicate keys.
        watch.check(watch.decode(raw)["source"] == source, _REASON)
        return raw
    except _INVALID:
        raise watch.Rejected(_REASON) from None


def decode_source(raw, *, plan_sha256, phase, fence_epoch, kind):
    """Return checked manifest metadata and the original artifact bytes."""
    try:
        watch.check(type(raw) is bytes and 0 < len(raw) <= SOURCE_LIMIT, _REASON)
        row = watch.decode(raw)
        watch.check(isinstance(row, dict), _REASON)
        encoded = row.get("artifact_b64")
        watch.check(isinstance(encoded, str) and len(encoded) <= _B64_LIMIT, _REASON)
        artifact = base64.b64decode(encoded, validate=True)
        source = row.get("source")
        # Reconstructing with the caller's bindings checks both the exact fields
        # and their canonical JSON/base64 representation.
        watch.check(raw == _serialize(plan_sha256, phase, fence_epoch, kind, source, artifact), _REASON)
        return source, artifact
    except _INVALID:
        raise watch.Rejected(_REASON) from None
