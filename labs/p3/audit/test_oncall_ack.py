from contextlib import closing, redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
import hashlib
from io import StringIO
from itertools import chain, repeat
import json
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from blob_reconciliation_notices import stream_binding
from evaluate_reconciliation import InvalidInput
from oncall_ack import SQL_NAMESPACE, verify, verify_sql_run


TARGET = {
    "account": "stp3notice0123456789abc",
    "ledgerId": "4267125fac7f4a9495f0d7b40cdc4435",
    "privateIp": "10.76.16.4",
}
MONITOR = "cccc3333-3333-4333-8333-333333333333"
SIGNER = "dddd4444-4444-4444-8444-444444444444"
NOTICE = "eeee5555-5555-4555-8555-555555555555"
OTHER_ID = "ffff6666-6666-4666-8666-666666666666"
REASON = "backlog_age_exceeded"
OTHER_REASON = "collector_unavailable"
START = datetime(2026, 12, 1, tzinfo=timezone.utc)
RECEIVED = START + timedelta(seconds=5, microseconds=123456)
ACKNOWLEDGED = START + timedelta(seconds=10, microseconds=654321)
NOW = START + timedelta(seconds=20)
EXPIRY = START + timedelta(minutes=1)
TICK = timedelta(microseconds=1)
SSH_KEYGEN = "/usr/bin/ssh-keygen"
NAMESPACE = "edi-p3-audit-oncall-ack"


def stamp(value, precision="microseconds"):
    return value.isoformat(timespec=precision).replace("+00:00", "Z")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(body):
    return (json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")


class OnCallAckTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(cls.enterClassContext(tempfile.TemporaryDirectory(dir=Path.cwd())))
        cls.key, cls.other_key = root / "operator", root / "other"
        for key in (cls.key, cls.other_key):
            subprocess.run([SSH_KEYGEN, "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                           check=True, capture_output=True, timeout=5)

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=Path.cwd())))
        self.enterContext(patch.object(tempfile, "tempdir", str(self.root)))
        self.inbox = self.root / "inbox"
        self.inbox.mkdir(mode=0o700)
        self.database = self.inbox / "reconciliation-inbox.sqlite3"
        self.database.touch(mode=0o600)
        self.binding = (stream_binding(TARGET["account"], TARGET["ledgerId"], TARGET["privateIp"]),
                        f"entra:{MONITOR}")
        self.receipt = (NOTICE, REASON, stamp(RECEIVED))
        with closing(sqlite3.connect(self.database)) as db, db:
            db.executescript("""
                CREATE TABLE source_binding (
                    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                    source_path TEXT NOT NULL, file_identity TEXT NOT NULL
                );
                CREATE TABLE received (
                    sequence INTEGER PRIMARY KEY, notification_id TEXT UNIQUE NOT NULL,
                    reason TEXT NOT NULL, received_utc TEXT NOT NULL
                );
            """)
        self.write_inbox(self.binding, self.receipt)
        self.approval = {
            "version": 1, "runId": "aaaa1111-1111-4111-8111-111111111111", "target": TARGET,
            "monitorClientId": MONITOR, "inboxDir": str(self.inbox), "notificationId": NOTICE,
            "reason": REASON, "signerId": SIGNER, "signerPublicKey": self.public_key(self.key),
            "notBefore": stamp(START, "seconds"), "expiresAt": stamp(EXPIRY, "seconds"),
        }
        self.valid = self.proof()

    @staticmethod
    def public_key(path):
        return " ".join(path.with_suffix(".pub").read_text(encoding="ascii").split()[:2])

    def write_inbox(self, binding, receipt):
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("DELETE FROM source_binding")
            db.execute("DELETE FROM received")
            if binding is not None:
                db.execute("INSERT INTO source_binding VALUES (1, ?, ?)", binding)
            if receipt is not None:
                db.execute("INSERT INTO received VALUES (1, ?, ?, ?)", receipt)

    def proof(self, approval=None, *, ack=None, updates=None, namespace=NAMESPACE):
        raw = json.dumps(self.approval if approval is None else approval, indent=2).encode("ascii")
        approved = digest(raw)
        body = {
            "version": 1, "approvalSha256": approved, "notificationId": NOTICE, "reason": REASON,
            "receivedAtUtc": stamp(RECEIVED), "acknowledgedAtUtc": stamp(ACKNOWLEDGED),
        }
        payload = encode(body | (updates or {})) if ack is None else ack
        signature = subprocess.run(
            [SSH_KEYGEN, "-Y", "sign", "-q", "-f", str(self.key), "-n", namespace],
            input=payload, check=True, capture_output=True, timeout=5,
        ).stdout
        return raw, approved, payload, signature

    def snapshot(self):
        state = {}
        for entry in self.inbox.iterdir():
            info = entry.lstat()
            state[entry.name] = (info.st_ino, info.st_mode, info.st_nlink, info.st_mtime_ns, entry.read_bytes())
        return state

    def assert_rejected(self, proof=None, *, clock=lambda: NOW):
        before = self.snapshot()
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err), self.assertRaises(InvalidInput):
            verify(*(self.valid if proof is None else proof), clock)
        self.assertEqual((out.getvalue(), err.getvalue()), ("", ""))
        self.assertEqual(self.snapshot(), before)

    def test_verifies_signed_ack_for_bound_receipt_without_mutation(self):
        other = self.proof(self.approval | {"reason": OTHER_REASON}, updates={"reason": OTHER_REASON})
        for reason, proof in ((REASON, self.valid), (OTHER_REASON, other)):
            with self.subTest(reason=reason):
                self.write_inbox(self.binding, (NOTICE, reason, stamp(RECEIVED)))
                before = self.snapshot()
                self.assertEqual(verify(*proof, lambda: NOW), {
                    "status": "verified", "notificationId": NOTICE, "receivedAtUtc": stamp(RECEIVED),
                    "acknowledgedAtUtc": stamp(ACKNOWLEDGED), "approvalSha256": proof[1],
                    "signatureSha256": digest(proof[3]),
                })
                self.assertEqual(self.snapshot(), before)

    def sql_proof(self, receipt, *, namespace=SQL_NAMESPACE):
        approval = {key: value for key, value in self.approval.items()
                    if key not in {"target", "monitorClientId", "inboxDir"}}
        return self.proof(approval | {"queueId": OTHER_ID, "receiptSha256": digest(receipt)}, namespace=namespace)

    def test_sql_ack_requires_the_pinned_receipt_and_sql_signature_namespace(self):
        receipt = encode({"version": 1, "queueId": OTHER_ID, "notificationId": NOTICE,
                          "reason": REASON, "receivedAtUtc": stamp(RECEIVED)})
        proof = self.sql_proof(receipt)
        self.assertEqual(verify(*proof, lambda: NOW, sql_receipt=receipt), {
            "status": "verified", "queueId": OTHER_ID, "receiptSha256": digest(receipt),
            "notificationId": NOTICE, "receivedAtUtc": stamp(RECEIVED), "acknowledgedAtUtc": stamp(ACKNOWLEDGED),
            "approvalSha256": proof[1], "signatureSha256": digest(proof[3]),
        })
        with self.assertRaisesRegex(InvalidInput, "oncall_ack_receipt_digest_mismatch"):
            verify(*proof, lambda: NOW, sql_receipt=receipt + b"\n")
        with self.assertRaisesRegex(InvalidInput, "invalid_oncall_ack_signature"):
            verify(*self.sql_proof(receipt, namespace=NAMESPACE), lambda: NOW, sql_receipt=receipt)
        for item, artifact in ((proof, None), (self.valid, receipt)):
            with self.assertRaisesRegex(InvalidInput, "invalid_oncall_ack_approval"):
                verify(*item, lambda: NOW, sql_receipt=artifact)

    def test_sql_ack_checks_receipt_fields_even_if_the_bytes_were_approved(self):
        data = {"version": 1, "queueId": OTHER_ID, "notificationId": NOTICE,
                "reason": REASON, "receivedAtUtc": stamp(RECEIVED)}
        for field, value in (("queueId", MONITOR), ("notificationId", MONITOR), ("reason", OTHER_REASON),
                             ("receivedAtUtc", stamp(RECEIVED + TICK)), ("version", True)):
            with self.subTest(field=field):
                artifact = encode(data | {field: value})
                with self.assertRaisesRegex(InvalidInput, "oncall_ack_receipt_mismatch"):
                    verify(*self.sql_proof(artifact), lambda: NOW, sql_receipt=artifact)

    def test_sql_run_requires_both_approvals_to_be_current_at_verdict(self):
        approval = {key: value for key, value in self.approval.items()
                    if key not in {"target", "monitorClientId", "inboxDir"}}
        scope = {"version": 1, "runId": approval["runId"], "queueId": OTHER_ID, "notices": {}}
        proofs = []
        for notice_id, reason, expiry in ((NOTICE, REASON, EXPIRY),
                                          (MONITOR, OTHER_REASON, EXPIRY + timedelta(minutes=1))):
            notice = {"notificationId": notice_id, "reason": reason}
            receipt = encode({"version": 1, "queueId": OTHER_ID, "receivedAtUtc": stamp(RECEIVED), **notice})
            raw, approved, payload, signature = self.proof(
                approval | notice | {"queueId": OTHER_ID, "receiptSha256": digest(receipt),
                                     "expiresAt": stamp(expiry, "seconds")},
                updates=notice, namespace=SQL_NAMESPACE,
            )
            scope["notices"][reason] = {"notificationId": notice_id, "approvalSha256": approved}
            proofs.append((raw, payload, signature, receipt))
        raw_scope = encode(scope)
        args = (raw_scope, digest(raw_scope), proofs)
        self.assertEqual(verify_sql_run(*args, lambda: EXPIRY - TICK)["status"], "verified")
        for times, reason in (
            (chain(repeat(NOW, 3), repeat(EXPIRY)), "oncall_ack_out_of_window"),
            (chain(repeat(NOW + TICK, 3), repeat(NOW)), "oncall_ack_clock_regressed"),
        ):
            with self.assertRaisesRegex(InvalidInput, reason):
                verify_sql_run(*args, times.__next__)

    def test_rejects_different_signing_key_payload_or_namespace(self):
        raw, approved, payload, signature = self.valid
        altered = encode(json.loads(payload) | {"acknowledgedAtUtc": stamp(ACKNOWLEDGED + TICK)})
        for label, proof in (
            ("other key", self.proof(self.approval | {"signerPublicKey": self.public_key(self.other_key)})),
            ("other bytes", (raw, approved, altered, signature)),
            ("other namespace", self.proof(namespace="synthetic-unrelated")),
        ):
            with self.subTest(label=label):
                self.assert_rejected(proof)

    def test_approval_digest_binds_raw_bytes_and_ack(self):
        raw, approved, ack, signature = self.valid
        self.assert_rejected((raw + b"\n", approved, ack, signature))
        self.assert_rejected((raw, approved.upper(), ack, signature))
        self.assert_rejected(self.proof(updates={"approvalSha256": "0" * 64}))

    def test_requires_exact_approval_fields_and_canonical_identifiers(self):
        for changes in (
            {"unexpected": True},
            {"version": True},
            {"runId": self.approval["runId"].upper()},
            {"runId": "aaaa1111-1111-1111-8111-111111111111"},
            {"signerId": "00000000-0000-0000-0000-000000000000"},
            {"signerId": SIGNER.upper()},
            {"signerPublicKey": self.approval["signerPublicKey"] + " comment"},
            {"notBefore": "2026-12-01T00:00:00+00:00"},
        ):
            with self.subTest(field=next(iter(changes)), change=changes):
                self.assert_rejected(self.proof(self.approval | changes))

    def test_rejects_noncanonical_ack_even_if_signed(self):
        canonical = self.valid[2]
        body = json.loads(canonical)
        reverse_sorted = dict(reversed(tuple(body.items())))
        for label, raw in (
            ("no final newline", canonical[:-1]),
            ("spaces", json.dumps(body, sort_keys=True).encode("ascii") + b"\n"),
            ("wrong order", json.dumps(reverse_sorted, separators=(",", ":")).encode("ascii") + b"\n"),
            ("duplicate field", b'{"version":1,' + canonical[1:]),
            ("unknown field", encode(body | {"unexpected": "field"})),
            ("wrong version type", encode(body | {"version": True})),
            ("other notice", encode(body | {"notificationId": OTHER_ID})),
            ("other reason", encode(body | {"reason": OTHER_REASON})),
        ):
            with self.subTest(label=label):
                self.assert_rejected(self.proof(ack=raw))

    def test_requires_exact_receipt_and_scope(self):
        source, monitor = self.binding
        for label, binding, receipt in (
            ("missing receipt", self.binding, None),
            ("wrong ID", self.binding, (OTHER_ID, REASON, stamp(RECEIVED))),
            ("wrong reason", self.binding, (NOTICE, OTHER_REASON, stamp(RECEIVED))),
            ("wrong receipt time", self.binding, (NOTICE, REASON, stamp(RECEIVED + TICK))),
            ("missing binding", None, self.receipt),
            ("wrong private IP", (source.replace(TARGET["privateIp"], "10.76.16.5"), monitor), self.receipt),
            ("wrong monitor", (source, f"entra:{OTHER_ID}"), self.receipt),
        ):
            with self.subTest(label=label):
                self.write_inbox(binding, receipt)
                self.assert_rejected()

    def test_refuses_a_view_in_place_of_the_committed_receipt_table(self):
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("ALTER TABLE received RENAME TO old_received")
            db.execute("CREATE VIEW received AS SELECT * FROM old_received")
        self.assert_rejected()

    def test_rejects_nonprivate_or_missing_inbox(self):
        self.inbox.chmod(0o755)
        self.assert_rejected()
        self.inbox.chmod(0o700)
        self.database.chmod(0o640)
        self.assert_rejected()
        self.database.chmod(0o600)
        moved = self.database.rename(self.root / "moved.sqlite3")
        self.assert_rejected()
        self.database.symlink_to(moved)
        self.assert_rejected()
        self.database.unlink()
        self.database.hardlink_to(moved)
        self.assert_rejected()

    def test_rejects_invalid_ack_time_order_or_spelling(self):
        for value in (stamp(RECEIVED - TICK), stamp(NOW + TICK), stamp(ACKNOWLEDGED).lower(),
                      stamp(ACKNOWLEDGED, "seconds"), ACKNOWLEDGED.isoformat()):
            with self.subTest(acknowledged=value):
                self.assert_rejected(self.proof(updates={"acknowledgedAtUtc": value}))

    def test_checks_window_and_monotonic_clock_through_verification(self):
        for times in (
            (START - TICK,), (EXPIRY,), (NOW.replace(tzinfo=None),),
            (NOW, NOW - TICK), (NOW, NOW, EXPIRY), (NOW, NOW + 2 * TICK, NOW + TICK),
        ):
            with self.subTest(times=times):
                self.assert_rejected(clock=chain(times, repeat(times[-1])).__next__)
