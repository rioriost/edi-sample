#!/usr/bin/env python3
"""Verify signed operator ACKs against a Blob inbox or pinned SQL receipts."""

import base64
from contextlib import closing
from datetime import datetime, timedelta
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory

from blob_notice_runtime import SHA256, UTC, directory, read_profile, utc_now
from blob_reconciliation_notices import identity, notice_blob_target, stream_binding
from evaluate_reconciliation import InvalidInput, SQL_UTC, decode_observation, report, require, timestamp
from read_local_reconciliation_notices import NOTICE_ID, REASONS
from receive_local_reconciliation_notices import INBOX_FILE
from stage_local_reconciliation import existing_state_path


NAMESPACE = "edi-p3-audit-oncall-ack"
SQL_NAMESPACE = "edi-p3-audit-oncall-ack-sql"
SSH_KEYGEN = "/usr/bin/ssh-keygen"
ED25519_KEY = re.compile(r"ssh-ed25519 ([A-Za-z0-9+/]{68})")
ED25519_PREFIX = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
SIGNATURE = re.compile(
    rb"-----BEGIN SSH SIGNATURE-----\n(?:[A-Za-z0-9+/]{1,70}\n)*"
    rb"[A-Za-z0-9+/]{1,70}={0,2}\n-----END SSH SIGNATURE-----\n"
)
COMMON_APPROVAL_FIELDS = {
    "version", "runId", "notificationId", "reason", "signerId", "signerPublicKey", "notBefore", "expiresAt",
}
APPROVAL_FIELDS = COMMON_APPROVAL_FIELDS | {"target", "monitorClientId", "inboxDir"}
SQL_APPROVAL_FIELDS = COMMON_APPROVAL_FIELDS | {"queueId", "receiptSha256"}
SQL_RUN_FIELDS = {"version", "runId", "queueId", "notices"}
SQL_RUN_REASONS = ("backlog_age_exceeded", "collector_unavailable")
SQL_RUN_NOTICE_FIELDS = {"notificationId", "approvalSha256"}
ACK_FIELDS = {
    "version", "approvalSha256", "notificationId", "reason", "receivedAtUtc", "acknowledgedAtUtc",
}


def versioned(data, fields):
    return type(data) is dict and data.keys() == fields and type(data["version"]) is int and data["version"] == 1


def canonical(data):
    return (json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")


def is_ed25519_public_key(value):
    match = ED25519_KEY.fullmatch(value) if type(value) is str else None
    return match is not None and base64.b64decode(match[1]).startswith(ED25519_PREFIX)


def check_signature(signer_id, public_key, ack_raw, signature, *, namespace=NAMESPACE):
    require(SIGNATURE.fullmatch(signature), "invalid_oncall_ack_signature")
    try:
        with TemporaryDirectory(prefix="edi-oncall-ack-") as work:
            root = Path(work)
            signers = root / "allowed_signers"
            proof = root / "ack.sig"
            signers.write_text(f'{signer_id} namespaces="{namespace}" {public_key}\n', encoding="ascii")
            proof.write_bytes(signature)
            result = subprocess.run(
                [SSH_KEYGEN, "-Y", "verify", "-f", str(signers), "-I", signer_id, "-n", namespace, "-s", str(proof)],
                input=ack_raw, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5,
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, cwd=work,
            )
    except (OSError, subprocess.SubprocessError):
        raise InvalidInput("oncall_ack_verifier_unavailable") from None
    require(result.returncode == 0, "invalid_oncall_ack_signature")


def require_receipt(inbox_dir, binding, notice_id, reason, received):
    path = existing_state_path(inbox_dir, "oncall_ack_inbox_unavailable", INBOX_FILE)
    require(path is not None, "oncall_ack_inbox_unavailable")
    try:
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
            db.execute("PRAGMA trusted_schema = OFF")
            db.execute("BEGIN")
            tables = db.execute("""SELECT name FROM main.sqlite_schema
                WHERE type = 'table' AND name IN ('received', 'source_binding') ORDER BY name""").fetchall()
            require(tables == [("received",), ("source_binding",)], "oncall_ack_inbox_unavailable")
            scope = db.execute("SELECT singleton, source_path, file_identity FROM main.source_binding LIMIT 2").fetchall()
            require(scope == [(1, *binding)], "oncall_ack_inbox_scope_mismatch")
            rows = db.execute(
                "SELECT reason, received_utc FROM main.received WHERE notification_id = ? LIMIT 2", (notice_id,),
            ).fetchall()
    except sqlite3.Error:
        raise InvalidInput("oncall_ack_inbox_unavailable") from None
    require(rows == [(reason, received)], "oncall_ack_receipt_mismatch")


def require_sql_receipt(raw, approval, ack):
    require(type(raw) is bytes and 0 < len(raw) <= 4096
            and hashlib.sha256(raw).hexdigest() == approval["receiptSha256"], "oncall_ack_receipt_digest_mismatch")
    receipt = decode_observation(raw)
    expected = {"version": 1, "queueId": approval["queueId"], "notificationId": ack["notificationId"],
                "reason": ack["reason"], "receivedAtUtc": ack["receivedAtUtc"]}
    require(versioned(receipt, expected.keys()) and receipt == expected, "oncall_ack_receipt_mismatch")


def _pinned_document(raw, approved_sha256, reason):
    require(type(raw) is bytes and 0 < len(raw) <= 4096 and type(approved_sha256) is str
            and SHA256.fullmatch(approved_sha256) and hashlib.sha256(raw).hexdigest() == approved_sha256, reason)
    return decode_observation(raw)


def _read_approval(raw, approved_sha256, *, is_sql):
    approval = _pinned_document(raw, approved_sha256, "oncall_ack_approval_mismatch")
    require(versioned(approval, SQL_APPROVAL_FIELDS if is_sql else APPROVAL_FIELDS), "invalid_oncall_ack_approval")
    return approval


def _verify_approval(approval, approval_sha256, ack_raw, signature, clock, sql_receipt):
    is_sql = "queueId" in approval
    for key in ("runId", "notificationId"):
        require(type(approval[key]) is str and NOTICE_ID.fullmatch(approval[key]), "invalid_oncall_ack_approval")
    require(approval["reason"] in REASONS, "invalid_oncall_ack_approval")
    signer = identity(approval["signerId"])
    if is_sql:
        require(type(approval["queueId"]) is str and NOTICE_ID.fullmatch(approval["queueId"])
                and type(approval["receiptSha256"]) is str and SHA256.fullmatch(approval["receiptSha256"]),
                "invalid_oncall_ack_approval")
    else:
        account, ledger, private_ip = notice_blob_target(approval["target"])
        monitor = identity(approval["monitorClientId"])
        inbox_dir = directory(approval["inboxDir"])
        require(signer != monitor, "invalid_oncall_ack_signer")
    public_key = approval["signerPublicKey"]
    require(is_ed25519_public_key(public_key), "invalid_oncall_ack_signer")
    start = timestamp(approval["notBefore"], "invalid_oncall_ack_approval", UTC)
    expiry = timestamp(approval["expiresAt"], "invalid_oncall_ack_approval", UTC)
    require(start < expiry, "invalid_oncall_ack_approval")

    def active_time():
        now = clock()
        require(isinstance(now, datetime) and now.utcoffset() == timedelta(0) and start <= now < expiry,
                "oncall_ack_out_of_window")
        return now

    observed = active_time()
    require(type(ack_raw) is bytes and type(signature) is bytes and 0 < len(signature) <= 1024, "invalid_oncall_ack")
    ack = decode_observation(ack_raw)
    require(versioned(ack, ACK_FIELDS) and ack["approvalSha256"] == approval_sha256
            and ack["notificationId"] == approval["notificationId"] and ack["reason"] == approval["reason"]
            and ack_raw == canonical(ack), "invalid_oncall_ack")
    received = timestamp(ack["receivedAtUtc"], "invalid_oncall_ack_time", SQL_UTC)
    acknowledged = timestamp(ack["acknowledgedAtUtc"], "invalid_oncall_ack_time", SQL_UTC)
    require(start <= received <= acknowledged <= observed, "invalid_oncall_ack_time")

    if is_sql:
        require_sql_receipt(sql_receipt, approval, ack)
    else:
        binding = (stream_binding(account, ledger, private_ip), f"entra:{monitor}")
        require_receipt(inbox_dir, binding, approval["notificationId"], approval["reason"], ack["receivedAtUtc"])
    confirmed_at = active_time()
    require(confirmed_at >= observed, "oncall_ack_clock_regressed")
    check_signature(signer, public_key, ack_raw, signature, namespace=SQL_NAMESPACE if is_sql else NAMESPACE)
    require(active_time() >= confirmed_at, "oncall_ack_clock_regressed")
    result = {
        "status": "verified", "notificationId": ack["notificationId"], "receivedAtUtc": ack["receivedAtUtc"],
        "acknowledgedAtUtc": ack["acknowledgedAtUtc"], "approvalSha256": approval_sha256,
        "signatureSha256": hashlib.sha256(signature).hexdigest(),
    }
    if is_sql:
        result.update(queueId=approval["queueId"], receiptSha256=approval["receiptSha256"])
    return result, expiry


def verify(approval_raw, approval_sha256, ack_raw, signature, clock, *, sql_receipt=None):
    approval = _read_approval(approval_raw, approval_sha256, is_sql=sql_receipt is not None)
    result, _ = _verify_approval(approval, approval_sha256, ack_raw, signature, clock, sql_receipt)
    return result


def verify_sql_run(scope_raw, scope_sha256, proofs, clock):
    scope = _pinned_document(scope_raw, scope_sha256, "oncall_ack_run_approval_mismatch")
    invalid_scope = "invalid_oncall_ack_run_approval"
    require(versioned(scope, SQL_RUN_FIELDS), invalid_scope)
    run_id, queue_id = scope["runId"], scope["queueId"]
    require(all(type(value) is str and NOTICE_ID.fullmatch(value) for value in (run_id, queue_id)), invalid_scope)
    notices = scope["notices"]
    require(type(notices) is dict and notices.keys() == set(SQL_RUN_REASONS), invalid_scope)
    notice_ids = set()
    for pinned in notices.values():
        require(type(pinned) is dict and pinned.keys() == SQL_RUN_NOTICE_FIELDS, invalid_scope)
        notice_id, digest = pinned["notificationId"], pinned["approvalSha256"]
        require(type(notice_id) is str and NOTICE_ID.fullmatch(notice_id) and notice_id not in notice_ids
                and type(digest) is str and SHA256.fullmatch(digest), invalid_scope)
        notice_ids.add(notice_id)
    require(len(proofs) == len(SQL_RUN_REASONS), "invalid_arguments")

    last_observed = None

    def ordered_clock():
        nonlocal last_observed
        now = clock()
        require(isinstance(now, datetime) and now.utcoffset() == timedelta(0), "oncall_ack_out_of_window")
        require(last_observed is None or now >= last_observed, "oncall_ack_clock_regressed")
        last_observed = now
        return now

    verified, expiries = {}, []
    for reason, (approval_raw, ack_raw, signature, receipt) in zip(SQL_RUN_REASONS, proofs):
        pinned = notices[reason]
        digest = pinned["approvalSha256"]
        approval = _read_approval(approval_raw, digest, is_sql=True)
        require((approval["runId"], approval["queueId"], approval["notificationId"], approval["reason"])
                == (run_id, queue_id, pinned["notificationId"], reason), "oncall_ack_run_scope_mismatch")
        result, expiry = _verify_approval(approval, digest, ack_raw, signature, ordered_clock, receipt)
        verified[reason] = {key: value for key, value in result.items() if key not in {"status", "queueId"}}
        expiries.append(expiry)
    require(ordered_clock() < min(expiries), "oncall_ack_out_of_window")
    return {"status": "verified", "runId": run_id, "queueId": queue_id,
            "scopeSha256": scope_sha256, "notices": verified}


def _read_artifacts(paths):
    return tuple(read_profile(path, reason="unsafe_oncall_ack_artifact") for path in paths)


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    try:
        if argv and argv[0] == "--sql-run":
            require(len(argv) == 11, "invalid_arguments")
            scope, digest = argv[1:3]
            (scope_raw,) = _read_artifacts((scope,))
            proofs = tuple(_read_artifacts(argv[i:i + 4]) for i in (3, 7))
            result = verify_sql_run(scope_raw, digest, proofs, utc_now)
        else:
            is_sql = len(argv) == 6 and argv[0] == "--sql-receipt"
            require(len(argv) == 4 or is_sql, "invalid_arguments")
            approval, digest, ack, signature = argv[1:5] if is_sql else argv
            approval_raw, ack_raw, signature_raw = _read_artifacts((approval, ack, signature))
            (receipt_raw,) = _read_artifacts(argv[5:]) if is_sql else (None,)
            result = verify(approval_raw, digest, ack_raw, signature_raw, utc_now, sql_receipt=receipt_raw)
    except InvalidInput as exc:
        return report("invalid", str(exc))
    print(json.dumps(result, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
