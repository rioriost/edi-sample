#!/usr/bin/env python3
"""Exercise the existing PostgreSQL notice fixture through a network-free Blob and ACK rehearsal."""

from contextlib import closing
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4

import requests

from blob_notice_runtime import run
from export.export_batch import ExportError
from oncall_ack import NAMESPACE, SSH_KEYGEN, canonical, verify
from receive_local_reconciliation_notices import INBOX_FILE
from test_blob_reconciliation_notices import FixtureAdapter, MONITOR, OfflineBlobTest, READBACK, TARGET, WRITER, key


def utc(value):
    return value.isoformat().replace("+00:00", "Z")


class PostgreSQLNoticeRehearsal(OfflineBlobTest):
    def __init__(self, source, expected):
        super().__init__("rehearse")
        self.source = source
        self.expected = expected

    def rehearse(self):
        root = Path(self.enterContext(TemporaryDirectory(dir=self.source)))
        journal, inbox = root / "journal", root / "inbox"
        for directory in (journal, inbox):
            directory.mkdir(mode=0o700)
        observation = datetime.now(timezone.utc).replace(microsecond=0)
        started = observation + timedelta(seconds=1)
        expiry = utc(started + timedelta(minutes=1))
        observed = started + timedelta(seconds=1)
        acknowledged = observed + timedelta(seconds=1)
        fixture = FixtureAdapter(self)
        self.enterContext(patch.object(requests.Session, "get_adapter", return_value=fixture))

        def poll(mode, when, **fields):
            raw = canonical({"version": 1, "mode": mode, "target": TARGET, "expiresAt": expiry, **fields})
            return run(mode, raw, hashlib.sha256(raw).hexdigest(), lambda: when, {})

        profile = {"sourceDir": str(self.source), "journalDir": str(journal),
                   "publisherClientId": WRITER, "readbackClientId": READBACK}
        fixture.lose_put_response = True
        with self.assertRaisesRegex(ExportError, "outcome unknown"):
            poll("publish", started, **profile)
        for count, more in ((1, True), (1, False), (0, False)):
            self.assertEqual(poll("publish", started, **profile), {"published": count, "hasMore": more})
        second_key = key(self.expected[0]["notificationId"])
        self.assertEqual([path for method, path, _ in fixture.calls if method == "PUT"], [key(), second_key])
        self.assertEqual(fixture.blobs, dict(zip((key(), second_key), map(canonical, self.expected), strict=True)))

        for count in (2, 0):
            self.assertEqual(poll("receive", observed, monitorClientId=MONITOR, inboxDir=str(inbox)),
                             {"received": count, "hasMore": False})
        db_uri = (inbox / INBOX_FILE).as_uri() + "?mode=ro"
        with closing(sqlite3.connect(db_uri, uri=True)) as db:
            receipts = db.execute("SELECT notification_id, reason, received_utc FROM received ORDER BY sequence").fetchall()
        self.assertEqual([{"notificationId": ident, "reason": reason} for ident, reason, _ in receipts], self.expected)

        signer_key = root / "synthetic-operator"
        subprocess.run([SSH_KEYGEN, "-q", "-t", "ed25519", "-N", "", "-f", str(signer_key)],
                       capture_output=True, check=True, timeout=5)
        public_key = " ".join(signer_key.with_suffix(".pub").read_text(encoding="ascii").split()[:2])
        run_id, signer_id = str(uuid4()), str(uuid4())
        for ident, reason, received in receipts:
            approval = canonical({
                "version": 1, "runId": run_id, "target": TARGET, "monitorClientId": MONITOR, "inboxDir": str(inbox),
                "notificationId": ident, "reason": reason, "signerId": signer_id, "signerPublicKey": public_key,
                "notBefore": utc(observation), "expiresAt": expiry,
            })
            digest = hashlib.sha256(approval).hexdigest()
            ack = canonical({
                "version": 1, "approvalSha256": digest, "notificationId": ident, "reason": reason,
                "receivedAtUtc": received,
                "acknowledgedAtUtc": acknowledged.isoformat(timespec="microseconds").replace("+00:00", "Z"),
            })
            signed = subprocess.run([SSH_KEYGEN, "-Y", "sign", "-q", "-n", NAMESPACE, "-f", str(signer_key)],
                                    input=ack, capture_output=True, check=True, timeout=5).stdout
            result = verify(approval, digest, ack, signed, lambda: acknowledged)
            self.assertEqual((result["status"], result["notificationId"], result["receivedAtUtc"]),
                             ("verified", ident, received))


if __name__ == "__main__":
    source, page = sys.argv[1:]
    result = unittest.TextTestRunner().run(PostgreSQLNoticeRehearsal(Path(source), json.loads(page)["notices"]))
    sys.exit(not result.wasSuccessful() or bool(result.skipped))
