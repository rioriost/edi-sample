#!/usr/bin/env python3
"""Run one independently approved readback of a closed audit prefix."""

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
from time import monotonic

from export_batch import MAX_RESPONSE, SHA256, managed_identity, matches
from reconcile_blob import CheckpointMismatch, ObservationError, reconcile_azure, unique_fields, verify_checkpoint


MAX_APPROVAL = 4096
UNBOUND_REASONS = {"invalid_arguments", "approval_unverifiable"}
BOUND_STATUS = {
    "checkpoint_verified": "healthy",
    "checkpoint_drift": "alert",
    "approval_expired": "invalid",
    "checkpoint_unverifiable": "invalid",
    "blob_observation_failed": "invalid",
}


@dataclass(frozen=True)
class Approval:
    sha256: str
    checkpoint_sha256: str
    reader_client_id: str
    expires: datetime


class GateError(ValueError):
    pass


class Parser(argparse.ArgumentParser):
    def error(self, _message):
        raise GateError("invalid_arguments")


def read_regular(path, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise OSError()
        return stream.read(limit + 1)


def load_approval(path, pin_path):
    try:
        pin = read_regular(pin_path, 65).decode("ascii").removesuffix("\n")
        if not matches(SHA256, pin):
            raise ValueError()
        raw = read_regular(path, MAX_APPROVAL)
        if len(raw) > MAX_APPROVAL or hashlib.sha256(raw).hexdigest() != pin:
            raise ValueError()
        approval = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields)
        if (type(approval) is not dict
                or approval.keys() != {"schemaVersion", "checkpointSha256", "readerClientId", "expiresUtc"}
                or type(approval["schemaVersion"]) is not int or approval["schemaVersion"] != 1
                or not matches(SHA256, approval["checkpointSha256"])
                or type(approval["readerClientId"]) is not str or type(approval["expiresUtc"]) is not str):
            raise ValueError()
        reader_id = managed_identity(approval["readerClientId"])
        stamp = approval["expiresUtc"]
        expires = datetime.fromisoformat(stamp)
        if not stamp.endswith("Z") or expires.isoformat(timespec="seconds") != stamp[:-1] + "+00:00":
            raise ValueError()
        return Approval(pin, approval["checkpointSha256"], reader_id, expires)
    except (OSError, ValueError, RecursionError, argparse.ArgumentTypeError):
        raise GateError("approval_unverifiable") from None


def utc_now():
    return datetime.now(timezone.utc)


def require_current(expires, deadline):
    if monotonic() >= deadline or utc_now() >= expires:
        raise GateError("approval_expired")


def readback(checkpoint, approval):
    expires = approval.expires
    # A backward wall-clock step cannot extend a run already in progress.
    deadline = monotonic() + (expires - utc_now()).total_seconds()
    require_current(expires, deadline)
    try:
        account, ledger, expected = verify_checkpoint(read_regular(checkpoint, MAX_RESPONSE), approval.checkpoint_sha256)
    except (OSError, ObservationError):
        raise GateError("checkpoint_unverifiable") from None
    require_current(expires, deadline)
    try:
        reconcile_azure(account, ledger, expected, approval.reader_client_id)
    except CheckpointMismatch:
        reason = "checkpoint_drift"
    except ObservationError:
        reason = "blob_observation_failed"
    else:
        reason = "checkpoint_verified"
    require_current(expires, deadline)
    return reason


def main(argv=None):
    approval = None
    try:
        parser = Parser(description=__doc__, allow_abbrev=False)
        parser.add_argument("--approval", required=True, type=Path)
        parser.add_argument("--approval-pin", required=True, type=Path)
        parser.add_argument("--checkpoint", required=True, type=Path)
        args = parser.parse_args(argv)
        approval = load_approval(args.approval, args.approval_pin)
        reason = readback(args.checkpoint, approval)
    except GateError as exc:
        reason = str(exc)
    status = "invalid" if approval is None else BOUND_STATUS[reason]
    result = {"status": status, "reason": reason}
    if approval is not None:
        result.update(approvalSha256=approval.sha256, checkpointSha256=approval.checkpoint_sha256)
    print(json.dumps(result, separators=(",", ":")), flush=True)
    return {"healthy": 0, "alert": 1, "invalid": 2}[status]


if __name__ == "__main__":
    sys.exit(main())
