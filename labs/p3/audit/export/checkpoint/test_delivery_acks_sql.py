"""Native ACK transactions, no-overwrite publication, and separate closed-prefix readback."""

import hashlib
import json
import os
import select
import socket
import subprocess
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

from test_sql import HERE, ROOT, SocketPostgresTest

import delivery_acks
from export_batch import ExportError
from issue import canonical, digest
from reconcile_blob import CheckpointMismatch, ObservationError, load_checkpoint
from test_ack_blob_transport import retention_documents, write_retention
from test_blob_sdk import fixture_response, requests


WRITER = "edi_p3_ack_export_runner"
READER = "edi_p3_ack_checkpoint_reader"
OWNER = "edi_p3_ack_export_owner"
STOCK_WRITER = "edi_p3_export_runner"
CAPTURE = ROOT / "labs/p3/audit/capture"
LEDGER = "edi_p3_audit_ack_export"
OBSERVER = "edi_p3_audit_ack_checkpoint.observe()"
MARK = f"{LEDGER}.mark_verified(uuid, bigint, text)"
MARK_BLOB = f"{LEDGER}.mark_verified(uuid, bigint, text, jsonb)"
RECORD_INTENT = f"{LEDGER}.record_blob_write_intent"
INSTALL = HERE.parent / "db/005_delivery_ack_export.sql"
TENANTS = ("edi_tenant_a", "edi_tenant_b")
BINDING = {
    "account": "syntheticack",
    "container": "audit-ack-worm",
    "writerClientId": "11111111-1111-4111-8111-111111111111",
    "verifyClientId": "22222222-2222-4222-8222-222222222222",
    "reconcileClientId": "33333333-3333-4333-8333-333333333333",
}
PRIVATE_IP = "10.80.0.4"


def blob_error(request, status, code):
    return fixture_response(request, status, f"<Error><Code>{code}</Code><Message>fixture</Message></Error>".encode(),
                            {"Content-Type": "application/xml", "x-ms-error-code": code})


def imds_token(request, token):
    return fixture_response(request, 200, json.dumps({
        "access_token": token, "expires_in": "3600", "token_type": "Bearer",
    }).encode(), {"Content-Type": "application/json"})


class DeliveryAckFixture(SocketPostgresTest):
    def cli(self, mode, *args, input=None, script="delivery_acks.py"):
        return subprocess.run(
            [sys.executable, "-EsB", HERE.parent / script, mode, *args],
            input=input, capture_output=True, timeout=20,
            env={"PATH": str(Path(self.client).resolve().parent) + ":/usr/bin:/bin", "LC_ALL": "C"},
        )

    def export(self, reason="verified", *, sink=None, failure=False):
        result = self.cli("export", "--socket", self.socket, "--sink", sink or self.sink)
        if failure:
            self.assertEqual((result.returncode, result.stdout, result.stderr),
                             (1, b"", f"P3_ACK_EXPORT_FAIL reason={reason}\n".encode()))
        else:
            self.assertEqual((result.returncode, result.stdout, result.stderr),
                             (0, f"P3_ACK_EXPORT_PASS result={reason}\n".encode(), b""))

    def observe(self):
        return self.pg("-f", str(HERE / "observe-delivery-acks.sql"), role=READER)

    def blob_route(self, scope):
        path = self.work / "ack-route.json"
        raw = canonical(scope | {"version": 1, "privateIp": PRIVATE_IP})
        path.write_bytes(raw)
        return {"route": path, "route_sha256": digest(raw)}

    def blob_write_admission(self, scope):
        route = self.blob_route(scope)
        manifest, policy = retention_documents(scope, route["route_sha256"], datetime.now(timezone.utc))
        return route | write_retention(self.work, manifest, policy)

    def blob_export(self, scope, *, admission=None):
        with patch.dict(os.environ, {"PATH": str(Path(self.client).resolve().parent) + ":/usr/bin:/bin"}):
            return delivery_acks.export_blob(self.socket, scope, **(self.blob_write_admission(scope)
                                                                    if admission is None else admission))

    def intercept_sdk(self, send):
        from urllib3 import HTTPSConnectionPool

        original_send = requests.adapters.HTTPAdapter.send
        mock_send = Mock(side_effect=send)

        def intercept(adapter, request, **options):
            if urlsplit(request.url).netloc == "169.254.169.254":
                return mock_send(request, **options)
            self.assertIsNot(type(adapter), requests.adapters.HTTPAdapter)
            return original_send(adapter, request, **options)

        def open_pool(pool, *, method, url, body, headers, **options):
            host = f"{BINDING['account']}.blob.core.windows.net"
            self.assertEqual((pool.host, pool.port, pool.proxy, pool.conn_kw["server_hostname"], headers.get("Host")),
                             (PRIVATE_IP, 443, None, host, host))
            self.assertEqual((options["redirect"], options["retries"].total), (False, 0))
            request = requests.Request(method, f"https://{host}{url}", data=body, headers=headers).prepare()
            timeout = options["timeout"]
            return mock_send(request, proxies=None, timeout=(timeout.connect_timeout, timeout.read_timeout)).raw

        self.enterContext(patch.object(requests.adapters.HTTPAdapter, "send", intercept))
        self.enterContext(patch.object(HTTPSConnectionPool, "urlopen", open_pool))
        self.enterContext(patch.object(socket.socket, "connect", side_effect=AssertionError("unexpected network")))
        self.enterContext(patch.dict(os.environ, {"HTTPS_PROXY": "http://synthetic-proxy.invalid:80"}, clear=True))
        return mock_send

    def install(self, binding=None):
        self.pg("-c", "CREATE DATABASE edi_p2", db="postgres")
        for role in (*TENANTS, WRITER, READER, STOCK_WRITER):
            self.pg("-c", f"CREATE ROLE {role} LOGIN", db="postgres")
        self.pg("-f", str(ROOT / "db/migrations/0001_p2_edi.sql"),
                "-f", str(CAPTURE / "001_capture.sql"))
        self.pg("-f", str(INSTALL), denied="55000")
        self.pg("-f", str(CAPTURE / "002_delivery_ack_capture.sql"))
        self.pg("-c", f"GRANT edi_p3_audit_collector TO {READER}")
        self.pg("-f", str(INSTALL), denied="55000")
        self.pg("-c", f"REVOKE edi_p3_audit_collector FROM {READER}")
        self.pg("-c", f"GRANT SELECT (ack_id) ON edi_p3_audit.delivery_acks TO {WRITER}")
        self.pg("-f", str(INSTALL), denied="55000")
        self.pg("-c", f"REVOKE SELECT (ack_id) ON edi_p3_audit.delivery_acks FROM {WRITER}")
        flags = ()
        if binding is not None:
            for invalid in (
                "null", canonical(binding | {"container": None}).decode("ascii"),
                canonical(binding | {"verifyClientId": binding["writerClientId"]}).decode("ascii"),
                '{"account":"otheraccount",' + canonical(binding).decode("ascii")[1:],
                canonical({key: value for key, value in binding.items() if key != "reconcileClientId"}).decode("ascii"),
            ):
                self.pg("-v", f"ack_blob_binding={invalid}", "-f", str(INSTALL), denied="22023")
                self.assertEqual(self.pg("-c", f"SELECT to_regrole('{OWNER}') IS NULL"), b"t\n")
            flags = ("-v", f"ack_blob_binding={canonical(binding).decode('ascii')}")
        self.pg(*flags, "-f", str(INSTALL))
        self.pg(*flags, "-f", str(INSTALL), denied="55000")
        self.pg("-f", str(HERE.parent / "db/002_export_ledger.sql"),
                "-c", f"GRANT edi_p3_audit_export_executor TO {STOCK_WRITER} WITH INHERIT TRUE, SET FALSE")
        self.ledger_id = self.pg("-c", f"SELECT replace(ledger_id::text, '-', '') FROM {LEDGER}.destination"
                                 ).decode("ascii").strip()
        self.sink = self.work / self.ledger_id
        self.sink.mkdir(mode=0o700)
        self.scope = {"projection": "delivery_acks", "ledgerId": self.ledger_id}
        if binding is not None:
            self.scope["blob"] = binding

    def assert_isolation(self):
        for role, sql in (
            (WRITER, f"SELECT {OBSERVER}"),
            (READER, f"SELECT {LEDGER}.claim_batch('{self.ledger_id}', 1)"),
            (READER, f"SELECT {LEDGER}.mark_verified('{self.ledger_id}', 1, repeat('a',64))"),
            (READER, f"SELECT {LEDGER}.claim_batch('{self.ledger_id}', 1, NULL::jsonb)"),
            (READER, f"SELECT {RECORD_INTENT}('{self.ledger_id}', NULL::jsonb, 1, 1, repeat('a',64))"),
            (WRITER, f"UPDATE {LEDGER}.destination SET blob_binding = NULL"),
            (WRITER, f"UPDATE {LEDGER}.batches SET blob_write_intent = NULL"),
            (STOCK_WRITER, f"SELECT {LEDGER}.claim_batch('{self.ledger_id}', 1)"),
            (WRITER, "SELECT edi_p3_audit_export.claim_batch(1)"),
            (TENANTS[0], f"SELECT {OBSERVER}"),
            (TENANTS[1], f"SELECT {LEDGER}.claim_batch('{self.ledger_id}', 1)"),
            *((role, sql) for role in (WRITER, READER) for sql in (
                "SELECT * FROM edi_p3_audit.delivery_acks",
                "SELECT * FROM edi_p3_audit.ack_capture", "SELECT payload FROM edi.outbox",
                f"SELECT * FROM {LEDGER}.destination", f"SELECT * FROM {LEDGER}.batches",
                f"SELECT * FROM {LEDGER}.claimed_acks", f"SET ROLE {OWNER}",
            )),
        ):
            self.pg("-c", sql, role=role, denied="42501")
        self.assertEqual(json.loads(self.pg("-c", f"SELECT {OBSERVER}", role=READER)),
                         {"error": "invalid_checkpoint_session"})
        self.assertEqual(self.pg("-c", f"""SELECT
            has_table_privilege('{OWNER}', 'edi_p3_audit.delivery_acks', 'SELECT')
            AND NOT has_any_column_privilege('{OWNER}', 'edi.outbox', 'SELECT')
            AND NOT has_any_column_privilege('{OWNER}', 'edi_p3_audit.ack_capture', 'SELECT')
            AND NOT has_any_column_privilege('{OWNER}', 'edi_p3_audit.events', 'SELECT');"""), b"t\n")

    def seed_delivery(self, tenant, key):
        digest = hashlib.sha256(f"{tenant}:{key}".encode()).hexdigest()
        self.pg("-c", f"""
BEGIN;
SET LOCAL edi.tenant_id = '{tenant}';
INSERT INTO edi.inbox (tenant_id, agreement_id, message_key, raw_hash)
VALUES (session_user, 'order-v1', '{key}', '{digest}');
INSERT INTO edi.audit (tenant_id, agreement_id, message_key, event)
VALUES (session_user, 'order-v1', '{key}', 'received');
INSERT INTO edi.orders (tenant_id, agreement_id, message_key, order_id, quantity, unit_price_minor, total_minor, currency)
VALUES (session_user, 'order-v1', '{key}', '{key}', 1, 1, 1, 'USD');
INSERT INTO edi.outbox (tenant_id, agreement_id, message_key, payload)
VALUES (session_user, 'order-v1', '{key}', ''::bytea);
INSERT INTO edi.delivery (tenant_id, agreement_id, message_key, state)
VALUES (session_user, 'order-v1', '{key}', 'sending');
INSERT INTO edi.delivery_attempt (tenant_id, agreement_id, message_key) VALUES (session_user, 'order-v1', '{key}');
COMMIT;""", role=tenant)

    def ack_sql(self, tenant, key, kind, accepted):
        return f"""
BEGIN;
SET LOCAL edi.tenant_id = '{tenant}';
INSERT INTO edi.ack (tenant_id, agreement_id, message_key, kind, accepted)
VALUES (session_user, 'order-v1', '{key}', '{kind}', {str(accepted).lower()})
ON CONFLICT DO NOTHING RETURNING true;
"""

    def native_acks(self):
        return json.loads(self.pg("-c", """
SELECT coalesce(jsonb_agg(to_jsonb(n) ORDER BY tenant_id COLLATE "C", kind COLLATE "C"), '[]'::jsonb)
FROM (
    SELECT a.tenant_id, a.agreement_id, a.message_key, d.delivery_id, p.ack_id, a.kind, a.accepted,
           a.tenant_id AS actor_role, i.raw_hash AS message_sha256,
           to_char(a.received_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS received_at
    FROM edi.ack a JOIN edi.inbox i USING (tenant_id, agreement_id, message_key)
    JOIN edi.delivery_attempt d USING (tenant_id, agreement_id, message_key)
    LEFT JOIN edi_p3_audit.delivery_acks p USING (tenant_id, agreement_id, message_key, kind)
) n;"""))

    def assert_rolled_back_ack_is_never_claimed(self):
        command, env = self.pg_command("-f", "-", role=TENANTS[0], db="edi_p2")
        with subprocess.Popen(command, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as tx:
            try:
                tx.stdin.write(self.ack_sql(TENANTS[0], "rolled-back", "functional", True).encode("ascii"))
                tx.stdin.flush()
                self.assertTrue(select.select([tx.stdout], [], [], 5)[0], "ACK insert did not finish")
                self.assertEqual(tx.stdout.readline(), b"t\n")
                self.export("no_pending_batch")
                self.assertEqual(json.loads(self.observe())["source"], [])
                out, err = tx.communicate(b"ROLLBACK;\n", timeout=8)
                self.assertEqual((tx.returncode, out, err), (0, b"", b""))
            finally:
                if tx.poll() is None:
                    tx.kill()
        self.assertEqual(self.native_acks(), [])
        self.export("no_pending_batch")
        self.assertEqual(list(self.sink.iterdir()), [])

    def issue(self, batch_ids, total, reason=None, *, scope=None):
        seal = canonical((self.scope if scope is None else scope) | {"batchIds": batch_ids, "sourceAcks": total})
        path = self.work / "ack-seal.json"
        path.write_bytes(seal)
        issued = self.cli("issue", "--seal", path, "--seal-sha256", digest(seal), input=self.observe())
        if reason is not None:
            self.assertEqual((issued.returncode, issued.stdout, issued.stderr),
                             (1, b"", f"P3_ACK_ISSUE_FAIL reason={reason}\n".encode()))
        else:
            self.assertEqual(issued.returncode, 0, issued.stderr)
            self.assertEqual(issued.stderr, f"P3_ACK_ISSUE_PASS sha256={digest(issued.stdout)}\n".encode())
            return issued.stdout

    def assert_live_stock_export_unchanged(self):
        other = self.work / "stock-sink"
        other.mkdir(mode=0o700)
        result = self.cli("--socket", self.socket, "--sink", other, script="export_batch.py")
        self.assertEqual((result.returncode, result.stdout, result.stderr),
                         (0, b"P3 audit batch verified and acknowledged\n", b""))
        expected = json.loads(self.pg("-c", """
SELECT jsonb_agg(jsonb_build_object('tenant_id', tenant_id, 'agreement_id', agreement_id,
    'message_key', message_key, 'event', event, 'actor_role', actor_role, 'message_sha256', message_sha256,
    'occurred_at', to_char(occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'))
    ORDER BY tenant_id COLLATE "C", message_key COLLATE "C") FROM edi_p3_audit.events;"""))
        self.assertEqual((other / "batch-0000000000000000001.json").read_bytes(),
                         canonical({"batchId": 1, "records": expected}))
        self.assertEqual(len(expected), 3)


class DeliveryAckExportTests(DeliveryAckFixture):
    def test_native_acks_export_retry_and_closed_prefix(self):
        self.install()
        self.assert_isolation()
        for tenant, key in ((TENANTS[0], "rolled-back"), (TENANTS[0], "shared"), (TENANTS[1], "shared")):
            self.seed_delivery(tenant, key)
        self.assert_rolled_back_ack_is_never_claimed()
        self.assert_live_stock_export_unchanged()
        wrong_sink = self.work / ("1" * 32 if self.ledger_id != "1" * 32 else "2" * 32)
        wrong_sink.mkdir(mode=0o700)
        self.export("audit ledger query failed", sink=wrong_sink, failure=True)
        self.assertEqual(list(wrong_sink.iterdir()), [])

        for kind, accepted in (("transport", True), ("functional", True), ("business", False)):
            self.assertEqual(self.pg("-c", self.ack_sql(TENANTS[0], "shared", kind, accepted) + "COMMIT;",
                                     role=TENANTS[0]), b"t\n")
        first_records = self.native_acks()
        self.assertEqual([(r["tenant_id"], r["kind"], r["accepted"]) for r in first_records],
                         [(TENANTS[0], "business", False), (TENANTS[0], "functional", True),
                          (TENANTS[0], "transport", True)])

        self.pg("-c", f"REVOKE EXECUTE ON FUNCTION {MARK} FROM {WRITER}")
        self.export("audit ledger query failed", failure=True)
        first = self.sink / "batch-0000000000000000001.json"
        raw, inode = first.read_bytes(), first.stat().st_ino
        envelope = {"projection": "delivery_acks", "ledgerId": self.ledger_id}
        self.assertEqual(raw, canonical(envelope | {"batchId": 1, "records": first_records}))
        self.issue([1], 3, "pending_batch")
        with patch.object(delivery_acks, "azure_blob_sink") as sink:
            with self.assertRaisesRegex(ExportError, "^audit ledger query failed$"):
                self.blob_export(self.scope | {"blob": BINDING})
            sink.assert_not_called()

        self.pg("-c", f"GRANT EXECUTE ON FUNCTION {MARK} TO {WRITER}")
        self.assertEqual(self.pg("-c", self.ack_sql(TENANTS[0], "shared", "functional", True) + "COMMIT;",
                                 role=TENANTS[0]), b"")
        self.assertEqual(self.native_acks(), first_records)
        self.assertEqual(self.pg("-c", self.ack_sql(TENANTS[1], "shared", "business", True) + "COMMIT;",
                                 role=TENANTS[1]), b"t\n")
        self.export()
        self.assertEqual((first.read_bytes(), first.stat().st_ino, list(self.sink.iterdir())), (raw, inode, [first]))
        self.issue([1], 3, "source_count_mismatch")
        self.export()
        self.export("no_pending_batch")

        second = self.sink / "batch-0000000000000000002.json"
        records = self.native_acks()
        self.assertEqual(len(records), 4)
        self.assertEqual(records[:3], first_records)
        self.assertEqual((records[3]["tenant_id"], records[3]["kind"], records[3]["accepted"]),
                         (TENANTS[1], "business", True))
        self.assertNotEqual(records[0]["delivery_id"], records[3]["delivery_id"])
        self.assertNotEqual(records[0]["message_sha256"], records[3]["message_sha256"])
        self.assertEqual(len({r["ack_id"] for r in records}), 4)
        self.assertEqual({r["message_key"] for r in records}, {"shared"})
        self.assertEqual(second.read_bytes(), canonical(envelope | {"batchId": 2, "records": records[3:]}))
        self.assertEqual(set(self.sink.iterdir()), {first, second})

        previous_sha, conflicting_sha = digest(raw), digest(raw + b"!")
        self.assertEqual(self.pg("-c", f"""
SELECT {LEDGER}.mark_verified('{self.ledger_id}', 1, '{previous_sha}'),
       {LEDGER}.mark_verified('{self.ledger_id}', 1, '{conflicting_sha}');""", role=WRITER), b"t|f\n")
        altered = [first_records[0] | {"accepted": True}, *first_records[1:]]
        forged = digest(canonical(envelope | {"batchId": 1, "records": altered}))
        for accepted, sha256 in (("true", forged), ("false", previous_sha)):
            self.pg("-c", f"""UPDATE {LEDGER}.batches
SET records = jsonb_set(records, '{{0,accepted}}', '{accepted}'::jsonb), verified_sha256 = '{sha256}'
WHERE batch_id = 1;""")
            if accepted == "true":
                self.issue([1, 2], 4, "ledger_records_mismatch")

        closed = self.issue([1, 2], 4)
        self.assertEqual(json.loads(closed), envelope | {"batches": [
            {"batchId": n, "size": len(path.read_bytes()), "sha256": digest(path.read_bytes())}
            for n, path in enumerate((first, second), 1)
        ]})
        path = self.work / "ack-checkpoint.json"
        path.write_bytes(closed)
        self.stop()
        with self.assertRaisesRegex(delivery_acks.checkpoint.IssuanceError, "^target_mismatch$"):
            delivery_acks.readback_blob(path, digest(closed), **self.blob_route(self.scope))
        readback = ("--checkpoint", path, "--checkpoint-sha256", digest(closed), "--sink", self.sink)
        read = self.cli("readback", *readback)
        self.assertEqual((read.returncode, read.stdout, read.stderr), (0, b"P3_ACK_READBACK_PASS batches=2\n", b""))

        extra = self.sink / "batch-0000000000000000003.json"
        extra.write_bytes(raw)
        read = self.cli("readback", *readback)
        self.assertEqual((read.returncode, read.stderr), (1, b"P3_ACK_READBACK_FAIL reason=unexpected_sink_entry\n"))
        extra.unlink()
        outside = self.work / first.name
        first.rename(outside)
        read = self.cli("readback", *readback)
        self.assertEqual((read.returncode, read.stderr), (1, b"P3_ACK_READBACK_FAIL reason=missing_sink_entry\n"))
        first.symlink_to(outside)
        read = self.cli("readback", *readback)
        self.assertEqual((read.returncode, read.stderr), (1, b"P3_ACK_READBACK_FAIL reason=sink_metadata_mismatch\n"))
        first.unlink()
        outside.rename(first)
        first.write_bytes(raw.replace(b'"accepted":false', b'"accepted":true ', 1))
        read = self.cli("readback", *readback)
        self.assertEqual((read.returncode, read.stderr), (1, b"P3_ACK_READBACK_FAIL reason=sink_bytes_mismatch\n"))
        first.write_bytes(raw)
        print("PG17 ACK export: rollback invisible before and after; 4 committed ACKs, 2 files, retry kept bytes/inode;"
              " readback passed with PostgreSQL stopped, extra/changed file and forged ledger refused")


@unittest.skipIf(requests is None, "optional audit Blob SDK is not installed")
class DeliveryAckBlobTests(DeliveryAckFixture):
    def test_prebound_blob_transfer_and_independent_checkpoint(self):
        self.install(BINDING)
        self.assert_isolation()
        container = "/audit-ack-worm"
        prefix = f"{self.ledger_id}/"
        keys = [f"{prefix}batch-{n:019d}.json" for n in (1, 2)]
        stored, expected, wire = {}, {}, []
        etag = '"0x1234"'
        fault = "timeout"
        listing = 0
        issued_tokens = []
        identities = {BINDING[key]: key for key in ("writerClientId", "verifyClientId", "reconcileClientId")}

        def intent(n):
            payload = expected[keys[n - 1]]
            return self.scope | {"batchId": n, "size": len(payload), "sha256": digest(payload)}

        def send(request, **kwargs):
            nonlocal listing
            self.assertFalse(kwargs["proxies"])
            self.assertEqual(kwargs["timeout"], (4, 4))
            target = urlsplit(request.url)
            query = parse_qs(target.query)
            if target.netloc == "169.254.169.254":
                identity, = query["client_id"]
                self.assertEqual(request.method, "GET")
                self.assertEqual(target.path, "/metadata/identity/oauth2/token")
                self.assertEqual(query["resource"], ["https://storage.azure.com"])
                issued_tokens.append(identities[identity])
                return imds_token(request, identities[identity])

            self.assertEqual((target.scheme, target.netloc), ("https", "syntheticack.blob.core.windows.net"))
            if target.path == container:
                wire.append("LIST")
                self.assertEqual((request.method, request.headers["Authorization"]), ("GET", "Bearer reconcileClientId"))
                self.assertEqual(query, {"restype": ["container"], "comp": ["list"], "prefix": [prefix],
                                         "maxresults": ["33"], "timeout": ["5"]})
                listing += 1
                if fault == "list-denied":
                    return blob_error(request, 403, "AuthorizationFailure")
                names = list(stored)
                if fault == "missing":
                    names.pop()
                if fault == "extra":
                    names.append(f"{prefix}unexpected.json")
                listed_etag = '"0x4321"' if fault == "list-changed" and listing == 2 else etag
                blobs = "".join(f"<Blob><Name>{name}</Name><Properties><Content-Length>{len(stored.get(name, b''))}"
                                f"</Content-Length><Etag>{listed_etag}</Etag><BlobType>BlockBlob</BlobType>"
                                "</Properties></Blob>" for name in names)
                body = f"<EnumerationResults><Blobs>{blobs}</Blobs><NextMarker /></EnumerationResults>"
                return fixture_response(request, 200, body.encode(), {"Content-Type": "application/xml"})

            self.assertEqual(query, {"timeout": ["5"]})
            key = target.path.removeprefix(container + "/")
            self.assertEqual(target.path, f"{container}/{key}")
            self.assertIn(key, keys)
            wire.append(request.method)
            headers = {"ETag": etag, "x-ms-blob-type": "BlockBlob"}
            if request.method == "PUT":
                self.assertEqual(request.headers["Authorization"], "Bearer writerClientId")
                self.assertEqual(request.headers["If-None-Match"], "*")
                self.assertEqual(request.headers["x-ms-blob-type"], "BlockBlob")
                self.assertEqual(request.headers["x-ms-blob-content-type"], "application/json")
                self.assertEqual(request.body, expected[key])
                self.assertNotIn(key, stored)
                n = keys.index(key) + 1
                self.assertEqual(json.loads(self.pg("-c", f"SELECT blob_write_intent FROM {LEDGER}.batches "
                                                         f"WHERE batch_id = {n}")), intent(n))
                stored[key] = request.body
                if fault == "timeout":
                    raise requests.exceptions.ReadTimeout("fixture lost creation receipt")
                return fixture_response(request, 201, b"", headers)

            self.assertEqual(request.method, "GET")
            self.assertEqual(request.headers["Authorization"],
                             "Bearer reconcileClientId" if listing else "Bearer verifyClientId")
            size = len(expected[key])
            self.assertEqual(request.headers["x-ms-range"], f"bytes=0-{size}")
            if fault == "verify-denied":
                return blob_error(request, 403, "AuthorizationFailure")
            if fault == "container-missing":
                return blob_error(request, 404, "ContainerNotFound")
            if fault == "verify-timeout":
                raise requests.exceptions.ReadTimeout("fixture lost verification response")
            if fault == "verify-absent" or key not in stored:
                return blob_error(request, 404, "BlobNotFound")
            if fault == "wrong-etag":
                headers["ETag"] = '"0x4321"'
            headers["Content-Range"] = f"bytes 0-{size - 1}/{size}"
            return fixture_response(request, 206, b"x" * size if fault == "corrupt" else stored[key], headers)

        intercepted = self.intercept_sdk(send)

        def add_ack(n, tenant, kind, accepted):
            self.seed_delivery(tenant, "shared")
            self.pg("-c", self.ack_sql(tenant, "shared", kind, accepted) + "COMMIT;", role=tenant)
            rows = [row for row in self.native_acks() if row["tenant_id"] == tenant]
            expected[keys[n - 1]] = canonical(
                {"projection": "delivery_acks", "ledgerId": self.ledger_id, "batchId": n, "records": rows},
            )

        def transfer(expected_wire, failure=None):
            wire.clear()
            issued_tokens.clear()
            if failure:
                with self.assertRaisesRegex(ExportError, failure):
                    self.blob_export(self.scope)
            else:
                self.assertIs(self.blob_export(self.scope), bool(expected_wire))
            self.assertEqual(wire, expected_wire)
            self.assertEqual(issued_tokens, ["verifyClientId"] * ("GET" in expected_wire)
                             + ["writerClientId"] * ("PUT" in expected_wire))

        add_ack(1, TENANTS[0], "functional", True)
        binding = canonical(BINDING).decode("ascii").strip()
        self.pg("-c", f"SELECT {LEDGER}.claim_batch('{self.ledger_id}', 100, '{binding}'::jsonb)", role=WRITER)

        def mark(digest):
            return self.pg("-c", f"SELECT {LEDGER}.mark_verified('{self.ledger_id}', 1, '{digest}', '{binding}'::jsonb)",
                           role=WRITER)

        self.assertEqual(mark(intent(1)["sha256"]), b"f\n")
        transfer(["GET", "PUT"], "creation outcome unknown")
        for fault, reason in (
            ("verify-absent", "pending ACK Blob is absent after write intent"),
            ("verify-timeout", "independent audit Blob readback failed"),
            ("verify-denied", "independent audit Blob readback failed"),
            ("container-missing", "independent audit Blob readback failed"),
        ):
            transfer(["GET"], reason)
        self.assertEqual(mark("e" * 64), b"f\n")

        def replace_intent(value):
            sql = canonical(value).decode("ascii").strip()
            self.pg("-c", f"UPDATE {LEDGER}.batches SET blob_write_intent = '{sql}'::jsonb WHERE batch_id = 1")

        fault = None
        for change in (
            {"projection": "events"},
            {"ledgerId": "4" * 32},
            {"blob": BINDING | {"verifyClientId": "44444444-4444-4444-8444-444444444444"}},
            {"batchId": 2},
            {"size": intent(1)["size"] + 1},
            {"sha256": "e" * 64},
        ):
            with self.subTest(tampered_intent=next(iter(change))):
                replace_intent(intent(1) | change)
                intercepted.reset_mock()
                transfer([], "^audit ledger query failed$")
                intercepted.assert_not_called()
        replace_intent(intent(1))

        self.issue([1], 1, "pending_batch")
        self.export("audit ledger query failed", failure=True)
        self.assertEqual(list(self.sink.iterdir()), [])
        for scope in (
            self.scope | {"ledgerId": "4" * 32},
            self.scope | {"blob": BINDING | {"account": "syntheticother"}},
            self.scope | {"blob": BINDING | {"reconcileClientId": "44444444-4444-4444-8444-444444444444"}},
        ):
            wire.clear()
            intercepted.reset_mock()
            with self.assertRaisesRegex(ExportError, "^audit ledger query failed$"):
                self.blob_export(scope)
            intercepted.assert_not_called()
        self.pg("-c", f"SELECT {LEDGER}.mark_verified('{self.ledger_id}', 1, '{digest(expected[keys[0]])}');",
                role=WRITER, denied="55000")
        self.pg("-v", "ack_blob_binding=" + canonical(BINDING | {"account": "syntheticother"}).decode("ascii"),
                "-f", str(INSTALL), denied="55000")

        fault = "corrupt"
        transfer(["GET"], "existing audit Blob differs")
        self.issue([1], 1, "pending_batch")
        fault = None
        self.pg("-c", f"REVOKE EXECUTE ON FUNCTION {MARK_BLOB} FROM {WRITER}")
        transfer(["GET"], "audit ledger query failed")
        self.issue([1], 1, "pending_batch")
        self.pg("-c", f"GRANT EXECUTE ON FUNCTION {MARK_BLOB} TO {WRITER}")
        transfer(["GET"])
        self.assertEqual(stored, {keys[0]: expected[keys[0]]})

        add_ack(2, TENANTS[1], "business", False)
        fault = "wrong-etag"
        transfer(["GET", "PUT", "GET"], "existing audit Blob differs")
        self.issue([1, 2], 2, "pending_batch")
        fault = None
        transfer(["GET"])
        transfer([])
        self.assertEqual(stored, expected)

        for scope in (
            {"projection": "delivery_acks", "ledgerId": self.ledger_id},
            self.scope | {"blob": BINDING | {"account": "syntheticother"}},
        ):
            self.issue([1, 2], 2, "target_mismatch", scope=scope)
        closed = self.issue([1, 2], 2)
        self.assertEqual(closed, canonical(self.scope | {"batches": [
            {"batchId": n, "size": len(expected[key]), "sha256": digest(expected[key])}
            for n, key in enumerate(keys, 1)
        ]}))
        path = self.work / "blob-checkpoint.json"
        path.write_bytes(closed)
        trusted = digest(closed)
        self.stop()

        with self.assertRaisesRegex(ObservationError, "^invalid_checkpoint$"):
            load_checkpoint(path, trusted)
        local = self.cli("readback", "--checkpoint", path, "--checkpoint-sha256", trusted, "--sink", self.sink)
        self.assertEqual((local.returncode, local.stderr), (1, b"P3_ACK_READBACK_FAIL reason=target_mismatch\n"))
        intercepted.reset_mock()
        route = self.blob_route(self.scope)
        with self.assertRaisesRegex(delivery_acks.checkpoint.IssuanceError, "^checkpoint_digest_mismatch$"):
            delivery_acks.readback_blob(path, "a" * 64, **route)
        intercepted.assert_not_called()
        for fault, failure, reason, calls in (
            ("missing", CheckpointMismatch, "missing_blob", ["LIST"]),
            ("extra", CheckpointMismatch, "unexpected_blob", ["LIST"]),
            ("corrupt", CheckpointMismatch, "blob_readback_mismatch", ["LIST", "GET"]),
            ("list-changed", CheckpointMismatch, "inventory_changed", ["LIST", "GET", "GET", "LIST"]),
            ("list-denied", ObservationError, "blob_observation_failed", ["LIST"]),
            (None, None, None, ["LIST", "GET", "GET", "LIST"]),
        ):
            with self.subTest(readback=fault):
                wire.clear()
                issued_tokens.clear()
                listing = 0
                if failure:
                    with self.assertRaisesRegex(failure, f"^{reason}$"):
                        delivery_acks.readback_blob(path, trusted, **route)
                else:
                    self.assertEqual(delivery_acks.readback_blob(path, trusted, **route), 2)
                self.assertEqual(wire, calls)
                self.assertEqual(issued_tokens, ["reconcileClientId"])


@unittest.skipIf(requests is None, "optional audit Blob SDK is not installed")
class DeliveryAckBlobCrashTests(DeliveryAckFixture):
    def test_process_exit_after_intent_commit_never_rearms_missing_blob(self):
        self.install(BINDING)
        self.seed_delivery(TENANTS[0], "crash")
        self.pg("-c", self.ack_sql(TENANTS[0], "crash", "transport", True) + "COMMIT;", role=TENANTS[0])
        self.pg("-c", "ALTER DATABASE edi_p2 SET synchronous_commit = off", db="postgres")
        script = """
import json, os, sys
from pathlib import Path
import delivery_acks

def exit_before_blob_io(*args, **kwargs):
    os._exit(37)

delivery_acks.azure_blob_sink = exit_before_blob_io
delivery_acks.export_blob(Path(sys.argv[1]), json.loads(sys.argv[2]), route=Path(sys.argv[3]), route_sha256=sys.argv[4],
                          retention=Path(sys.argv[5]), retention_sha256=sys.argv[6], policy=Path(sys.argv[7]))
"""
        admission = self.blob_write_admission(self.scope)
        crashed = subprocess.run(
            [sys.executable, "-EsB", "-c", script, self.socket, json.dumps(self.scope), admission["route"],
             admission["route_sha256"], admission["retention"], admission["retention_sha256"], admission["policy"]],
            cwd=HERE.parent, capture_output=True, timeout=20,
            env={"PATH": str(Path(self.client).resolve().parent) + ":/usr/bin:/bin", "LC_ALL": "C"},
        )
        self.assertEqual((crashed.returncode, crashed.stdout, crashed.stderr), (37, b"", b""))

        def send(request, **kwargs):
            target = urlsplit(request.url)
            self.assertEqual(request.method, "GET")
            if target.netloc == "169.254.169.254":
                self.assertEqual(parse_qs(target.query)["client_id"], [BINDING["verifyClientId"]])
                return imds_token(request, "verifyClientId")
            key = f"/audit-ack-worm/{self.ledger_id}/batch-0000000000000000001.json"
            self.assertEqual((target.scheme, target.netloc, target.path), ("https", "syntheticack.blob.core.windows.net", key))
            self.assertEqual(request.headers["Authorization"], "Bearer verifyClientId")
            return blob_error(request, 404, "BlobNotFound")

        intercepted = self.intercept_sdk(send)
        with self.assertRaisesRegex(ExportError, "^pending ACK Blob is absent after write intent$"):
            self.blob_export(self.scope)
        self.assertEqual(intercepted.call_count, 2)
        self.issue([1], 1, "pending_batch")


@unittest.skipIf(requests is None, "optional audit Blob SDK is not installed")
class DeliveryAckBlobRetentionTests(DeliveryAckFixture):
    def test_retention_expires_during_writer_token_before_conditional_put(self):
        self.install(BINDING)
        self.seed_delivery(TENANTS[0], "expired")
        self.pg("-c", self.ack_sql(TENANTS[0], "expired", "transport", True) + "COMMIT;", role=TENANTS[0])
        admission = self.blob_write_admission(self.scope)
        manifest = json.loads(admission["retention"].read_bytes())
        now = datetime.fromisoformat(manifest["observedAt"])
        calls = []

        def send(request, **_kwargs):
            nonlocal now
            target = urlsplit(request.url)
            self.assertEqual(request.method, "GET")
            if target.netloc == "169.254.169.254":
                identity, = parse_qs(target.query)["client_id"]
                calls.append(identity)
                if identity == BINDING["writerClientId"]:
                    now = datetime.fromisoformat(manifest["expiresAt"])
                return imds_token(request, "fixture")
            key = f"/audit-ack-worm/{self.ledger_id}/batch-0000000000000000001.json"
            self.assertEqual((target.scheme, target.netloc, target.path), ("https", "syntheticack.blob.core.windows.net", key))
            calls.append("Blob GET")
            return blob_error(request, 404, "BlobNotFound")

        self.intercept_sdk(send)
        with patch.object(delivery_acks, "utc_now", side_effect=lambda: now):
            with self.assertRaisesRegex(delivery_acks.checkpoint.IssuanceError, "^blob_retention_expired$"):
                self.blob_export(self.scope, admission=admission)
        self.assertEqual(calls, [BINDING["verifyClientId"], "Blob GET", BINDING["writerClientId"]])
        calls.clear()
        with self.assertRaisesRegex(ExportError, "^pending ACK Blob is absent after write intent$"):
            self.blob_export(self.scope)
        self.assertEqual(calls, [BINDING["verifyClientId"], "Blob GET"])
        self.issue([1], 1, "pending_batch")
