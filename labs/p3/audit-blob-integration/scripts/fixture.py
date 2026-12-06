#!/usr/bin/env python3
"""Verify one synthetic ledger against the dedicated private Azure Blob lab."""

import argparse
import hashlib
from itertools import islice
import json
import logging
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
from unittest.mock import patch

import azure.identity
import azure.storage.blob
from azure.core.exceptions import AzureError, HttpResponseError, ServiceResponseTimeoutError
from azure.core.pipeline.transport import RequestsTransport
from azure.storage.blob import BlobClient, ContainerClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "audit/export"))
from export_batch import ExportError, LabLedger, azure_blob_sink, encode_batch, managed_identity, transfer_once


def check(condition):
    if not condition:
        raise ValueError("fixture assertion failed")


def storage_error(exc):
    code = getattr(exc, "error_code", None)
    return exc.status_code, getattr(code, "value", code)


def expect_error(error, reason, operation):
    try:
        operation()
    except error as exc:
        if isinstance(exc, HttpResponseError):
            if storage_error(exc) != reason:
                raise
        else:
            check(str(exc) == reason)
        return
    raise ValueError("negative control unexpectedly succeeded")


def main(socket_dir, account, writer_id, reader_id, *prior, phase):
    phase[0] = "target"
    check(os.geteuid() and re.fullmatch(r"stp3exp[a-z0-9]{13}", account))
    check((azure.identity.__version__, azure.storage.blob.__version__) == ("1.27.0", "12.31.1"))
    check(managed_identity(writer_id) != managed_identity(reader_id))
    check(len(prior) <= 2 and len(set(prior)) == len(prior)
          and all(re.fullmatch(r"[a-f0-9]{64}:0x[0-9A-F]{1,32}", item) for item in prior))
    host = f"{account}.blob.core.windows.net"

    def private_addresses():
        return {result[4][0] for result in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)}

    check(private_addresses() == {"10.63.0.68"})
    ledger = LabLedger(socket_dir)
    target = ledger.bind_for_blob()
    check(target["account"] == account)
    prefix = target["ledgerId"]
    psql = shutil.which("psql")
    check(psql is not None)

    def sql(role, statement, *params):
        result = subprocess.run(
            [psql, "-XqAtw", "--host", str(socket_dir), "--port", "5432", "--dbname", "edi_p2",
             "--username", role, "--set", "ON_ERROR_STOP=1",
             *[parameter for param in params for parameter in ("--set", param)], "-f", "-"],
            input=statement, text=True, capture_output=True, timeout=12, check=True,
            env={"LC_ALL": "C", "PGCONNECT_TIMEOUT": "5", "PGOPTIONS": "-c statement_timeout=5000"},
        )
        return result.stdout.strip()

    def admin(statement, *params):
        return sql("edi_bootstrap", statement, *params)

    def receipt(role, key, *, commit=True):
        sql(role, """
BEGIN;
SELECT set_config('edi.tenant_id', session_user, true) AS tenant \\gset
INSERT INTO edi.inbox (tenant_id, agreement_id, message_key, raw_hash)
VALUES (session_user, 'order-v1', :'key', repeat(right(session_user, 1), 64));
INSERT INTO edi.audit (tenant_id, agreement_id, message_key, event)
VALUES (session_user, 'order-v1', :'key', 'received');
""" + ("COMMIT;" if commit else "ROLLBACK;"), f"key={key}")

    def verification(batch):
        return admin("""
SELECT coalesce(verified_sha256, 'pending') FROM edi_p3_audit_export.batches
WHERE batch_id = :'batch'::bigint;
""", f"batch={batch}")

    def key(batch):
        return f"{prefix}/batch-{batch:019d}.json"

    denied = (403, "AuthorizationPermissionMismatch")

    with azure_blob_sink(target, writer_id, reader_id) as sink:
        def objects():
            return list(islice(sink.reader.list_blobs(results_per_page=5, timeout=5), 5))

        def attest_prior(entries):
            check(len(entries) == len(prior))
            fingerprints = []
            for entry in entries:
                check(re.fullmatch(r"[a-f0-9]{32}/batch-[0-9]{19}\.json", entry.name)
                      and not entry.name.startswith(f"{prefix}/") and 0 < entry.size <= 65536)
                data = sink.reader.get_blob_client(entry.name).download_blob(
                    offset=0, length=entry.size + 1, timeout=5,
                ).readall()
                check(len(data) == entry.size)
                fingerprints.append(f"{hashlib.sha256(data).hexdigest()}:{entry.etag}")
            check(sorted(fingerprints) == sorted(prior))

        phase[0] = "initial-inventory"
        baseline = objects()
        attest_prior(baseline)
        prior_names = {entry.name for entry in baseline}
        check(not transfer_once(ledger, sink.publish))
        phase[0] = "source"
        receipt("edi_tenant_a", "first-a")
        receipt("edi_tenant_b", "first-b")
        receipt("edi_tenant_b", "discarded", commit=False)
        source = admin("""
SELECT tenant_id || ':' || message_key || ':' || event
FROM edi_p3_audit.capture ORDER BY tenant_id, message_key, event;
""")
        check(source.splitlines() == ["edi_tenant_a:first-a:received", "edi_tenant_b:first-b:received"])
        pending = ledger.claim()
        batch, payload = encode_batch(pending)
        check([f"{row['tenant_id']}:{row['message_key']}:{row['event']}" for row in pending["records"]]
              == source.splitlines())
        writer = sink.writer.get_blob_client(key(batch))
        reader = sink.reader.get_blob_client(key(batch))

        phase[0] = "lost-response"
        upload = BlobClient.upload_blob
        creates = []

        def lose_receipt(client, *args, **kwargs):
            check(client.blob_name == key(batch) and not creates)
            creates.append(upload(client, *args, **kwargs)["etag"])
            raise ServiceResponseTimeoutError("synthetic: response lost after successful Azure write")

        with patch.object(BlobClient, "upload_blob", new=lose_receipt):
            expect_error(ExportError, "audit Blob creation outcome unknown; retry the same pending batch",
                         lambda: transfer_once(ledger, sink.publish))
        check(len(creates) == 1 and verification(batch) == "pending")
        original = reader.get_blob_properties(timeout=5)
        check(original.etag == creates[0])

        phase[0] = "deny-and-replay"
        role = "edi_p3_audit_export_executor"
        ack_function = "edi_p3_audit_export.mark_verified(bigint, text)"
        admin(f"REVOKE EXECUTE ON FUNCTION {ack_function} FROM {role};")
        with patch.object(BlobClient, "upload_blob", side_effect=ValueError("unexpected retry write")):
            expect_error(ExportError, "audit ledger query failed", lambda: transfer_once(ledger, sink.publish))
            check(verification(batch) == "pending")
            admin(f"GRANT EXECUTE ON FUNCTION {ack_function} TO {role};")
            check(transfer_once(ledger, sink.publish))
            check(not transfer_once(ledger, sink.publish))
        check(verification(batch) == hashlib.sha256(payload).hexdigest())

        phase[0] = "writer-read"
        expect_error(HttpResponseError, denied, lambda: writer.get_blob_properties(timeout=5))
        phase[0] = "writer-overwrite"
        expect_error(HttpResponseError, (403, "UnauthorizedBlobOverwrite"),
                     lambda: writer.upload_blob(b"wrong", overwrite=True, timeout=5))
        phase[0] = "writer-delete"
        expect_error(HttpResponseError, denied, lambda: writer.delete_blob(timeout=5))
        phase[0] = "reader-write"
        expect_error(HttpResponseError, denied,
                     lambda: sink.reader.get_blob_client(f"{prefix}/forbidden").upload_blob(b"wrong", timeout=5))
        phase[0] = "writer-outside-scope"
        with ContainerClient(f"https://{host}", "audit-control", credential=sink.writer.credential,
                             transport=RequestsTransport(use_env_settings=False, connection_timeout=4, read_timeout=4),
                             retry_total=0, permit_redirects=False) as control:
            expect_error(HttpResponseError, denied,
                         lambda: control.get_blob_client(f"{prefix}/forbidden").upload_blob(b"wrong", timeout=5))
        phase[0] = "verified-inventory"
        verified = reader.get_blob_properties(timeout=5)
        check((verified.etag, verified.creation_time, verified.size) == (original.etag, original.creation_time, len(payload)))
        check(reader.download_blob(offset=0, length=len(payload) + 1, timeout=5).readall() == payload)
        check({blob.name for blob in objects()} == prior_names | {key(batch)})

        phase[0] = "conflict"
        receipt("edi_tenant_a", "conflict-a")
        conflict = ledger.claim()["batchId"]
        check(conflict > batch)
        wrong = b'{"fixture":"different-content"}\n'
        receipt_etag = sink.writer.get_blob_client(key(conflict)).upload_blob(wrong, overwrite=False, timeout=5)["etag"]
        with patch.object(BlobClient, "upload_blob", side_effect=ValueError("must not overwrite conflict")):
            expect_error(ExportError, "existing audit Blob differs from the pending batch",
                         lambda: transfer_once(ledger, sink.publish))
        check(verification(conflict) == "pending")
        actual = sink.reader.get_blob_client(key(conflict)).download_blob(
            offset=0, length=len(wrong) + 1, timeout=5,
        )
        check(actual.properties.etag == receipt_etag and actual.readall() == wrong)
        inventory = objects()
        check({blob.name for blob in inventory} == prior_names | {key(batch), key(conflict)})
        attest_prior([entry for entry in inventory if entry.name in prior_names])
        check(private_addresses() == {"10.63.0.68"})

    print("P3_EXPORT_GUEST_OK " + json.dumps({
        "sourceRowsVerified": 2, "verifiedObjects": 1, "conflictObjects": 1, "roleDenials": 5,
        "lostResponseRecovered": True, "deniedAckRecovered": True, "verifiedDigest": verification(batch),
    }, separators=(",", ":"), sort_keys=True))


if __name__ == "__main__":
    phase = ["arguments"]
    for logger in ("azure", "msal"):
        logger = logging.getLogger(logger)
        logger.addHandler(logging.NullHandler())
        logger.propagate = False
    try:
        check(5 <= len(sys.argv) <= 7)
        main(Path(sys.argv[1]), *sys.argv[2:], phase=phase)
    except (argparse.ArgumentTypeError, ValueError, AzureError, OSError, subprocess.SubprocessError) as exc:
        if isinstance(exc, HttpResponseError):
            status, code = storage_error(exc)
            if type(status) is int and re.fullmatch(r"[a-zA-Z0-9]{1,60}", code or ""):
                print(f"P3_EXPORT_GUEST_HTTP status={status} code={code}", file=sys.stderr)
        sys.exit(f"P3_EXPORT_GUEST_FAIL phase={phase[0]}")
