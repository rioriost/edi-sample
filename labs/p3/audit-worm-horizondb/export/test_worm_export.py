import hashlib
import http.client
import json
import unittest
from collections import deque
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit
from xml.sax.saxutils import escape

from worm_export import (AuditError, AuditReader, BlobEvidence, Credential, GateReceipt, LockedExport,
                         PrivateBlob, issue_checkpoint)


ACCOUNT = "stp3wormdb0123456789abc"
HOST = f"{ACCOUNT}.blob.core.windows.net"
TARGET = {"account": ACCOUNT, "ledgerId": "1234567890abcdef" * 2}
KEY = f"{TARGET['ledgerId']}/batch-0000000000000000007.json"
WORM, CONTROL = "/audit-worm", "/audit-control"
OBJECT, COUNTERFACTUAL = f"{WORM}/{KEY}", f"{CONTROL}/synthetic-run/control.json"
ETAG, CHANGED = '"0x1234"', '"0x4567"'
GATE = GateReceipt(ACCOUNT, TARGET["ledgerId"], "audit-worm", "Locked", 1, False, False, '"external-policy"')
WRITER = Credential("11111111-1111-4111-8111-111111111111", "synthetic-writer")
PROBE = Credential("22222222-2222-4222-8222-222222222222", "synthetic-probe")
READER = Credential("33333333-3333-4333-8333-333333333333", "synthetic-reader")
SOURCE = {
    "tenant_id": "edi_tenant_a", "agreement_id": "order-v1", "message_key": "synthetic",
    "event": "received", "actor_role": "edi_tenant_a", "message_sha256": "a" * 64,
    "occurred_at": "2026-11-28T00:00:00.000000Z",
}
BATCH = {"batchId": 7, "records": [SOURCE]}


def canonical(doc):
    return (json.dumps(doc, separators=(",", ":"), sort_keys=True) + "\n").encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


PAYLOAD = canonical(BATCH)
CHECKPOINT = canonical({"schemaVersion": 1, "target": TARGET,
                        "batches": [{"batchId": 7, "size": len(PAYLOAD), "sha256": digest(PAYLOAD)}]})
PIN = digest(CHECKPOINT)


class Fixture:
    def __init__(self, case):
        self.case = case
        self.steps = deque()
        self.delivered = []

    def add(self, method, path, identity, status, *, headers=None, reply=None, body=None,
            if_match=None, create=False, marker=None):
        self.steps.append((method, path, identity, status, headers or {}, reply, body, if_match, create, marker))

    def connection(self, host, ip, port, context):
        self.case.assertEqual((host, ip, port), (HOST, "10.67.0.68", 443))
        self.case.assertTrue(context.check_hostname)
        fixture = self

        class FakeConnection:
            def request(self, method, url, *, headers, body):
                self.method = method
                self.response = fixture.request(method, url, headers, body)

            def getresponse(self):
                if isinstance(self.response, Exception):
                    raise self.response
                wire = self.response

                class FakeSocket:
                    def makefile(self, _mode):
                        return BytesIO(wire)

                raw = http.client.HTTPResponse(FakeSocket(), method=self.method)
                raw.begin()
                return raw

            def close(self):
                pass

        return FakeConnection()

    def request(self, method, url, headers, body):
        self.case.assertTrue(self.steps, "unexpected wire call")
        mode, path, identity, status, response_headers, reply, payload, etag, create, marker = self.steps.popleft()
        uri = urlsplit(url)
        self.case.assertEqual((method, uri.path, uri.netloc, body), (mode, path, "", payload))
        self.case.assertEqual(headers["Host"], HOST)
        self.case.assertEqual(headers["Authorization"], "Bearer " + identity.access_token)
        self.case.assertEqual(headers.get("If-None-Match"), "*" if create else None)
        self.case.assertEqual(headers.get("If-Match"), etag)
        self.case.assertNotIn("Range", headers)
        if method == "PUT":
            self.case.assertEqual(headers["x-ms-blob-type"], "BlockBlob")
        query = {"timeout": ["5"]}
        if path in (WORM, CONTROL):
            query.update(restype=["container"], comp=["list"], maxresults=["33"],
                         include=["snapshots,versions,deleted,uncommittedblobs"])
            if marker is not None:
                query["marker"] = [marker]
        self.case.assertEqual(parse_qs(uri.query), query)
        self.delivered.append((method, path, identity.client_id))
        if isinstance(status, Exception):
            return status
        wire = f"HTTP/1.1 {status} Fixture\r\n"
        response_headers.setdefault("Content-Length", str(len(reply or b"")))
        for key, value in response_headers.items():
            wire += f"{key}: {value}\r\n"
        return wire.encode() + b"\r\n" + (reply or b"")

    def error(self, method, path, identity, status, code, *, xml_code=None, **options):
        payload = f"<Error><Code>{xml_code or code}</Code><Message>private fixture detail</Message></Error>".encode()
        self.add(method, path, identity, status, headers={"x-ms-error-code": code, "Content-Type": "application/xml"},
                 reply=payload if method != "HEAD" else None, **options)

    def blob(self, path=OBJECT, identity=READER, etag=ETAG, data=PAYLOAD, *, head=False):
        self.add("HEAD" if head else "GET", path, identity, 200,
                 headers={"ETag": etag, "x-ms-blob-type": "BlockBlob", "Content-Length": str(len(data))},
                 reply=None if head else data, if_match=None if head else etag)

    def list(self, path=WORM, identity=READER, *, name=KEY, etag=ETAG, marker=None, next_marker="", extra=""):
        listing = ""
        if name is not None:
            listing = (f"<Blob><Name>{name}</Name><Properties><Content-Length>{len(PAYLOAD)}</Content-Length>"
                       f"<Etag>{etag.strip(chr(34))}</Etag><BlobType>BlockBlob</BlobType></Properties>{extra}</Blob>")
        root = (f'<EnumerationResults ServiceEndpoint="https://{HOST}/" ContainerName="{path[1:]}">'
                + (f"<Marker>{escape(marker)}</Marker>" if marker else "")
                + f"<MaxResults>33</MaxResults><Blobs>{listing}</Blobs>"
                  f"<NextMarker>{escape(next_marker)}</NextMarker></EnumerationResults>")
        self.add("GET", path, identity, 200, headers={"Content-Type": "application/xml"}, reply=root.encode(),
                 marker=marker)

    def observe(self):
        self.list()
        self.blob()
        self.list()


class RetentionBaselineTests(unittest.TestCase):
    def setUp(self):
        self.wire = Fixture(self)
        self.blob = PrivateBlob(ACCOUNT, "10.67.0.68", connection_factory=self.wire.connection)
        self.now = datetime(2026, 11, 28, 14, 2, tzinfo=timezone.utc)
        clock = self.enterContext(patch("worm_export.datetime"))
        clock.now.return_value = self.now
        self.created = self.now - timedelta(minutes=5)
        self.modified = self.now - timedelta(minutes=4)
        self.locked = self.created - timedelta(seconds=1)
        self.evidence = BlobEvidence(7, len(PAYLOAD), digest(PAYLOAD), ETAG)
        self.headers = {"ETag": ETAG, "Content-Length": str(len(PAYLOAD)), "x-ms-blob-type": "BlockBlob",
                        "Date": format_datetime(self.now, usegmt=True),
                        "x-ms-creation-time": format_datetime(self.created, usegmt=True),
                        "Last-Modified": format_datetime(self.modified, usegmt=True),
                        "x-ms-request-id": "0a9ef788-201e-0038-46ae-623cd6000000"}

    def capture(self, headers):
        self.wire.add("HEAD", OBJECT, READER, 200, headers=headers, if_match=ETAG)
        return self.blob.retention_baseline(READER, TARGET, self.evidence, self.locked)

    def test_pins_original_headers_and_uses_latest_retention_anchor(self):
        until = self.modified + timedelta(days=2)
        for headers, anchor in (
            (self.headers, self.modified + timedelta(days=1)),
            (self.headers | {"x-ms-immutability-policy-until-date": format_datetime(until, usegmt=True)}, until),
        ):
            with self.subTest(anchor=anchor):
                result = self.capture(headers)
                self.assertEqual(result["lastModifiedAt"], self.modified.isoformat().replace("+00:00", "Z"))
                self.assertEqual(result["deleteNotBefore"],
                                 (anchor + timedelta(minutes=10)).isoformat().replace("+00:00", "Z"))
                self.assertEqual(result["retentionHead"]["blobKey"], KEY)
                self.assertEqual(result["retentionHead"]["headers"]["Last-Modified"], self.headers["Last-Modified"])
                self.assertEqual(result["retentionHead"]["headers"]["x-ms-request-id"], self.headers["x-ms-request-id"])
                self.assertFalse(self.wire.steps)

    def test_missing_modified_stale_response_or_different_object_cannot_create_baseline(self):
        for headers, reason in (
            ({k: v for k, v in self.headers.items() if k != "Last-Modified"}, "retention_head_time"),
            (self.headers | {"Last-Modified": format_datetime(self.locked, usegmt=True)}, "retention_head_time"),
            (self.headers | {"Date": format_datetime(self.now - timedelta(minutes=1), usegmt=True)}, "retention_head_time"),
            (self.headers | {"x-ms-immutability-policy-until-date": "not-a-date"}, "retention_head_time"),
            (self.headers | {"ETag": CHANGED}, "retention_head_response"),
            (self.headers | {"x-ms-request-id": "unverifiable"}, "retention_head_request_id"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(AuditError, reason):
                self.capture(headers)
            self.assertFalse(self.wire.steps)


class Ledger:
    def __init__(self, wire):
        self.wire = wire
        self.ack = []
        self.batch = BATCH
        self.binding = TARGET
        self.accept = True

    def bind_for_blob(self):
        return self.binding

    def claim(self):
        return self.batch

    def acknowledge(self, batch_id, sha256):
        self.ack.append((batch_id, sha256, tuple(self.wire.delivered)))
        return self.accept


class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.wire = Fixture(self)
        self.blob = PrivateBlob(ACCOUNT, "10.67.0.68", connection_factory=self.wire.connection)
        self.reader = AuditReader(self.blob, TARGET, READER)
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.intent = Path(tmp.name)
        self.export = self.exporter()
        self.ledger = Ledger(self.wire)
        self.addCleanup(lambda: self.assertFalse(self.wire.steps, "unconsumed wire calls"))

    def exporter(self, gate=GATE, reader=READER):
        return LockedExport(self.blob, TARGET, gate, writer=WRITER, probe=PROBE, reader=reader,
                            intent_directory=self.intent)

    def test_create_once_and_expect_ack_after_the_whole_pinned_read(self):
        self.wire.add("PUT", OBJECT, WRITER, 201, create=True, body=PAYLOAD, headers={"ETag": ETAG})
        self.wire.blob()
        receipt = self.export.transfer_once(self.ledger)
        self.assertEqual(receipt.outcome, "created")
        self.assertEqual(receipt.blob.etag, ETAG)
        self.assertEqual(self.ledger.ack, [(7, digest(PAYLOAD), (("PUT", OBJECT, WRITER.client_id),
                                                               ("GET", OBJECT, READER.client_id)))])
        self.ledger.batch = None
        self.assertIsNone(self.export.transfer_once(self.ledger))

    def test_lost_create_response_uses_head_then_matched_read_without_put_retry(self):
        self.wire.add("PUT", OBJECT, WRITER, ConnectionResetError("private wire detail"), create=True, body=PAYLOAD)
        self.wire.blob(head=True)
        self.wire.blob()
        receipt = self.export.transfer_once(self.ledger)
        self.assertEqual((receipt.outcome, receipt.blob.etag), ("recovered", ETAG))
        self.assertEqual(self.ledger.ack[0][:2], (7, digest(PAYLOAD)))

    def test_unresolved_create_is_not_acknowledged_and_never_resends_the_put(self):
        self.wire.add("PUT", OBJECT, WRITER, TimeoutError("private wire detail"), create=True, body=PAYLOAD)
        for _ in range(2):
            self.wire.error("HEAD", OBJECT, READER, 404, "BlobNotFound")
            with self.assertRaisesRegex(AuditError, "^blob_pin_failed$"):
                self.export.transfer_once(self.ledger)
        self.assertFalse(self.ledger.ack)

    def test_conflict_requires_exact_bytes_and_no_ack_on_different_bytes(self):
        self.wire.error("PUT", OBJECT, WRITER, 412, "ConditionNotMet", create=True, body=PAYLOAD)
        wrong = PAYLOAD.replace(b'"synthetic"', b'"erroneous"')
        self.wire.blob(head=True)
        self.wire.blob(data=wrong)
        with self.assertRaisesRegex(AuditError, "^pending_blob_mismatch$"):
            self.export.transfer_once(self.ledger)
        self.assertFalse(self.ledger.ack)

    def test_creation_etag_is_transmitted_and_no_ack_on_precondition_failure(self):
        self.wire.add("PUT", OBJECT, WRITER, 201, create=True, body=PAYLOAD, headers={"ETag": ETAG})
        self.wire.error("GET", OBJECT, READER, 412, "ConditionNotMet", if_match=ETAG)
        with self.assertRaisesRegex(AuditError, "^blob_readback_mismatch$"):
            self.export.transfer_once(self.ledger)
        self.assertFalse(self.ledger.ack)

    def test_explicit_recovery_only_can_resume_without_a_create(self):
        with self.assertRaisesRegex(AuditError, "^missing_write_intent$"):
            self.export.transfer_once(self.ledger, recovery_only=True)
        self.wire.add("PUT", OBJECT, WRITER, ConnectionResetError(), create=True, body=PAYLOAD)
        self.wire.error("HEAD", OBJECT, READER, 404, "BlobNotFound")
        with self.assertRaisesRegex(AuditError, "^blob_pin_failed$"):
            self.export.transfer_once(self.ledger)
        self.wire.blob(head=True)
        self.wire.blob()
        self.ledger.accept = False
        with self.assertRaisesRegex(AuditError, "^ledger_transfer_failed$"):
            self.exporter().transfer_once(self.ledger, recovery_only=True)
        self.ledger.accept = True
        self.wire.blob(head=True)
        self.wire.blob()
        self.assertEqual(self.exporter().transfer_once(self.ledger).outcome, "recovered")

    def test_partial_durable_intent_fails_closed_after_restart(self):
        self.wire.add("PUT", OBJECT, WRITER, TimeoutError(), create=True, body=PAYLOAD)
        self.wire.error("HEAD", OBJECT, READER, 404, "BlobNotFound")
        with self.assertRaisesRegex(AuditError, "^blob_pin_failed$"):
            self.export.transfer_once(self.ledger)
        intent, = self.intent.iterdir()
        intent.chmod(0o600)
        intent.write_bytes(b"partial")
        intent.chmod(0o400)
        with self.assertRaisesRegex(AuditError, "^invalid_write_intent$"):
            self.exporter().transfer_once(self.ledger)
        self.assertFalse(self.ledger.ack)

    def test_transport_gate_and_binding_are_checked_before_writes(self):
        with self.assertRaisesRegex(AuditError, "^invalid_private_blob_scope$"):
            PrivateBlob(ACCOUNT, "10.67.0.69")
        for gate in (replace(GATE, state="Unlocked"), replace(GATE, ledger_id="4" * 32),
                     replace(GATE, allow_protected_append_writes_all=True)):
            with self.assertRaisesRegex(AuditError, "^invalid_lock_gate$"):
                self.exporter(gate)
        with self.assertRaisesRegex(AuditError, "^identities_not_distinct$"):
            self.exporter(reader=replace(READER, access_token=WRITER.access_token))
        self.ledger.binding = dict(TARGET, ledgerId="f" * 32)
        with self.assertRaisesRegex(AuditError, "^ledger_target_mismatch$"):
            self.export.transfer_once(self.ledger)

    def test_reconcile_requires_separate_digest_pages_pinned_read_and_final_inventory(self):
        with self.assertRaisesRegex(AuditError, "^checkpoint_digest_mismatch$"):
            self.reader.reconcile(CHECKPOINT, digest(CHECKPOINT + b"x"))
        for before in (True, False):
            self.wire.list(name=None, next_marker="cursor+/=")
            self.wire.list(marker="cursor+/=")
            if before:
                self.wire.blob()
        report, = self.reader.reconcile(CHECKPOINT, PIN)
        self.assertEqual((report.etag, report.sha256), (ETAG, digest(PAYLOAD)))

    def test_reconcile_rejects_out_of_prefix_hidden_and_nonterminating_inventory(self):
        for row in ({"name": "another-ledger/extra.json"}, {"extra": "<Snapshot>fixture</Snapshot>"}):
            self.wire.list(**row)
            with self.assertRaisesRegex(AuditError, "^unexpected_blob$"):
                self.reader.reconcile(CHECKPOINT, PIN)
        for index in range(4):
            self.wire.list(name=None, marker=str(index) if index else None, next_marker=str(index + 1))
        with self.assertRaisesRegex(AuditError, "^inventory_page_limit$"):
            self.reader.reconcile(CHECKPOINT, PIN)

    def test_reconcile_rejects_a_changed_final_etag_even_for_same_size(self):
        self.wire.list()
        self.wire.blob()
        self.wire.list(etag=CHANGED)
        with self.assertRaisesRegex(AuditError, "^inventory_changed$"):
            self.reader.reconcile(CHECKPOINT, PIN)

    def control_proof(self):
        self.wire.observe()
        self.wire.list(CONTROL, PROBE, name=None)
        original, changed = b'{"control":1}\n', b'{"control":2}\n'
        self.wire.add("PUT", COUNTERFACTUAL, PROBE, 201, create=True, body=original, headers={"ETag": ETAG})
        self.wire.blob(COUNTERFACTUAL, PROBE, data=original)
        self.wire.add("PUT", COUNTERFACTUAL, PROBE, 201, if_match=ETAG, body=changed, headers={"ETag": CHANGED})
        self.wire.blob(COUNTERFACTUAL, PROBE, etag=CHANGED, data=changed)
        self.wire.add("DELETE", COUNTERFACTUAL, PROBE, 202, if_match=CHANGED)
        self.wire.list(CONTROL, PROBE, name=None)

    def test_same_probe_can_mutate_control_but_only_policy_rejects_worm_mutations(self):
        self.control_proof()
        self.wire.error("PUT", OBJECT, PROBE, 409, "BlobImmutableDueToPolicy", if_match=ETAG,
                        body=b'{"syntheticRetentionProbe":true}\n')
        self.wire.error("DELETE", OBJECT, PROBE, 409, "BlobImmutableDueToPolicy", if_match=ETAG)
        self.wire.observe()
        self.wire.list(CONTROL, PROBE, name=None)
        result = self.export.prove(CHECKPOINT, PIN, batch_id=7, run_id="synthetic-run")
        self.assertEqual((result.blob.etag, result.inventory_count, result.checkpoint_sha256), (ETAG, 1, PIN))

    def test_worm_probe_rejects_rbac_conflict_and_mismatched_provider_error_body(self):
        for status, code, xml in ((403, "AuthorizationPermissionMismatch", None),
                                  (409, "BlobImmutableDueToLegalHold", None),
                                  (409, "BlobImmutableDueToPolicy", "ConditionNotMet")):
            with self.subTest(status=status, code=code, xml=xml):
                self.control_proof()
                self.wire.error("PUT", OBJECT, PROBE, status, code, xml_code=xml, if_match=ETAG,
                                body=b'{"syntheticRetentionProbe":true}\n')
                with self.assertRaisesRegex(AuditError, "^worm_overwrite_not_immutable$"):
                    self.export.prove(CHECKPOINT, PIN, batch_id=7, run_id="synthetic-run")

    def test_checkpoint_pinned_pledge_is_cross_checked_with_native_observation(self):
        seal = canonical({"schemaVersion": 1, "target": TARGET, "profile": "stock", "batchIds": [7],
                          "sourceEvents": 1})
        observation = {
            "schemaVersion": 1, "targets": [TARGET], "source": [SOURCE],
            "batches": [{"batchId": 7, "verifiedSha256": digest(PAYLOAD), "recordsMatch": True}],
            "memberships": [{key: SOURCE[key] for key in ("tenant_id", "agreement_id", "message_key", "event")}
                            | {"batchId": 7}],
        }
        self.assertEqual(issue_checkpoint(TARGET, seal, digest(seal), canonical(observation)), (CHECKPOINT, PIN))
        with self.assertRaisesRegex(AuditError, "^seal_digest_mismatch$"):
            issue_checkpoint(TARGET, seal, PIN, canonical(observation))
        observation["source"] = [dict(SOURCE, message_sha256="b" * 64)]
        with self.assertRaisesRegex(AuditError, "^verified_digest_mismatch$"):
            issue_checkpoint(TARGET, seal, digest(seal), canonical(observation))
