from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from io import BytesIO, StringIO
import hashlib
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from check_readback_results import UNIT, evaluate
from export_batch import ExportError, azure_blob_sink
from reconcile_blob import ObservationError, reconcile_azure
from scheduled_readback import load_approval, main as scheduled_readback


try:
    import requests
    import azure.identity
    import azure.storage.blob
    from urllib3.response import HTTPResponse
except ModuleNotFoundError:
    requests = None


def fixture_response(request, status, body, headers):
    headers["Content-Length"] = str(len(body))
    response = requests.Response()
    response.request = request
    response.url = request.url
    response.status_code = status
    response.headers.update(headers)
    response.raw = HTTPResponse(body=BytesIO(body), status=status, headers=headers, preload_content=False)
    return response


@unittest.skipIf(requests is None, "optional audit Blob SDK is not installed")
class BlobSdkTests(unittest.TestCase):
    def test_wire_contract_recovers_a_lost_write_without_retry_or_overwrite(self):
        self.exercise(("GET", "PUT", "GET"), failure="timeout")

    def test_wire_contract_does_not_follow_redirects(self):
        self.exercise(("GET", "PUT"), failure="redirect")

    def test_wire_contract_handles_concurrent_create(self):
        self.exercise(("GET", "PUT", "GET"), failure="concurrent")

    def test_wire_contract_verifies_creation_etag_and_reads_existing_batch(self):
        self.exercise(("GET", "PUT", "GET", "GET"))

    def test_client_setup_failure_is_not_checkpoint_drift(self):
        from azure.core.exceptions import ServiceRequestError

        with patch("reconcile_blob.azure_blob_container", side_effect=ServiceRequestError("fixture")):
            with self.assertRaisesRegex(ObservationError, "^blob_observation_failed$"):
                reconcile_azure("syntheticaudit", "4267125fac7f4a9495f0d7b40cdc4435", {},
                                "33333333-3333-4333-8333-333333333333")

    def test_external_reconciliation_uses_only_the_read_identity_and_typed_failures(self):
        test = self
        account = "syntheticaudit"
        ledger = "4267125fac7f4a9495f0d7b40cdc4435"
        reader_id = "33333333-3333-4333-8333-333333333333"
        key = f"{ledger}/batch-0000000000000000050.json"
        payload = b'{"batchId":50,"records":[]}\n'
        expected = {key: (len(payload), hashlib.sha256(payload).hexdigest())}
        calls = []

        class FixtureAdapter(requests.adapters.BaseAdapter):
            def send(self, request, **kwargs):
                test.assertFalse(kwargs["proxies"])
                test.assertEqual(request.method, "GET")
                target = urlsplit(request.url)
                query = parse_qs(target.query)
                if target.netloc == "169.254.169.254":
                    test.assertEqual(query["client_id"], [reader_id])
                    calls.append("credential")
                    return fixture_response(request, 200, json.dumps({
                        "access_token": "synthetic-reconciler", "expires_in": "3600", "token_type": "Bearer",
                    }).encode(), {"Content-Type": "application/json"})

                test.assertEqual(target.scheme, "https")
                test.assertEqual(target.netloc, f"{account}.blob.core.windows.net")
                test.assertEqual(request.headers["Authorization"], "Bearer synthetic-reconciler")
                if target.path == "/audit-worm":
                    marker = query.pop("marker", None)
                    test.assertEqual(
                        query, {"restype": ["container"], "comp": ["list"], "prefix": [f"{ledger}/"],
                                "maxresults": ["33"], "timeout": ["5"]},
                    )
                    calls.append("list" if marker is None else "continued-list")
                    if denied:
                        return fixture_response(
                            request, 403,
                            b"<Error><Code>AuthorizationFailure</Code><Message>fixture</Message></Error>",
                            {"Content-Type": "application/xml", "x-ms-error-code": "AuthorizationFailure"},
                        )
                    if marker is None:
                        blobs, next_marker = "", "next-page"
                    else:
                        test.assertEqual(marker, ["next-page"])
                        blobs = f"""<Blob><Name>{key}</Name><Properties><Content-Length>{len(payload)}</Content-Length>
                            <Etag>"0x1234"</Etag><BlobType>BlockBlob</BlobType></Properties></Blob>"""
                        next_marker = ""
                    body = (f"<EnumerationResults><Prefix>{ledger}/</Prefix><MaxResults>33</MaxResults><Blobs>{blobs}</Blobs>"
                            f"<NextMarker>{next_marker}</NextMarker></EnumerationResults>").encode()
                    return fixture_response(request, 200, body, {"Content-Type": "application/xml"})

                calls.append("read")
                test.assertEqual(target.path, f"/audit-worm/{key}")
                test.assertEqual(query, {"timeout": ["5"]})
                test.assertEqual(request.headers["x-ms-range"], f"bytes=0-{len(payload)}")
                return fixture_response(request, 206, b"x" * len(payload) if corrupt else payload, {
                    "ETag": '"0x1234"', "Content-Range": f"bytes 0-{len(payload) - 1}/{len(payload)}",
                    "x-ms-blob-type": "BlockBlob",
                })

            def close(self):
                pass

        with TemporaryDirectory(dir=".") as work, \
                patch.dict(os.environ, {"HTTPS_PROXY": "http://synthetic-proxy.invalid:80"}, clear=True), \
                patch.object(requests.Session, "get_adapter", return_value=FixtureAdapter()):
            denied = False
            corrupt = False
            reconcile_azure(account, ledger, expected, reader_id)
            healthy_calls = ["credential", "list", "continued-list", "read", "list", "continued-list"]
            self.assertEqual(calls, healthy_calls)
            calls.clear()
            denied = True
            with self.assertRaisesRegex(ObservationError, "^blob_observation_failed$"):
                reconcile_azure(account, ledger, expected, reader_id)
            self.assertEqual(calls, ["credential", "list"])

            recorded_at = datetime(2026, 12, 3, 6, tzinfo=timezone.utc)
            with patch("scheduled_readback.utc_now", return_value=recorded_at):
                root = Path(work)
                checkpoint = json.dumps({
                    "schemaVersion": 1,
                    "target": {"account": account, "ledgerId": ledger},
                    "batches": [{"batchId": 50, "size": len(payload), "sha256": expected[key][1]}],
                }).encode()
                checkpoint_pin = hashlib.sha256(checkpoint).hexdigest()
                approval = json.dumps({
                    "schemaVersion": 1,
                    "checkpointSha256": checkpoint_pin,
                    "readerClientId": reader_id,
                    "expiresUtc": "2026-12-03T07:00:00Z",
                }).encode()
                approval_pin = hashlib.sha256(approval).hexdigest()
                (root / "checkpoint.json").write_bytes(checkpoint)
                (root / "approval.json").write_bytes(approval)
                (root / "approval.sha256").write_text(approval_pin, encoding="ascii")
                current = load_approval(root / "approval.json", root / "approval.sha256")
                args = ["--approval", str(root / "approval.json"), "--approval-pin", str(root / "approval.sha256"),
                        "--checkpoint", str(root / "checkpoint.json")]
                for denied, corrupt, code, status, reason, wire in (
                    (False, False, 0, "healthy", "checkpoint_verified", healthy_calls),
                    (False, True, 1, "alert", "checkpoint_drift", healthy_calls[:4]),
                    (True, False, 2, "invalid", "blob_observation_failed", ["credential", "list"]),
                ):
                    with self.subTest(scheduled=status), redirect_stdout(out := StringIO()):
                        calls.clear()
                        self.assertEqual(scheduled_readback(args), code)
                        self.assertEqual(json.loads(out.getvalue()), {
                            "status": status, "reason": reason,
                            "approvalSha256": approval_pin, "checkpointSha256": checkpoint_pin,
                        })
                        machine_id = "1" * 32
                        snapshot = json.dumps({
                            "_MACHINE_ID": machine_id, "_SYSTEMD_UNIT": UNIT, "_TRANSPORT": "stdout",
                            "_SYSTEMD_INVOCATION_ID": "2" * 32,
                            "__REALTIME_TIMESTAMP": str(int(recorded_at.timestamp()) * 1_000_000),
                            "MESSAGE": out.getvalue().removesuffix("\n"),
                        }).encode("ascii") + b"\n"
                        self.assertEqual(
                            evaluate(snapshot, machine_id, current, recorded_at + timedelta(seconds=5),
                                     timedelta(seconds=30)),
                            (status, reason),
                        )
                        self.assertEqual(calls, wire)

    def exercise(self, expected, failure=None):
        test = self
        account = "syntheticaudit"
        ledger = "4267125fac7f4a9495f0d7b40cdc4435"
        writer_id = "11111111-1111-4111-8111-111111111111"
        reader_id = "22222222-2222-4222-8222-222222222222"
        tokens = {writer_id: "synthetic-writer", reader_id: "synthetic-reader"}
        payload = b'{"batchId":50,"records":[]}\n'
        etag = '"0x1234"'
        calls, identities = [], []
        stored = False

        class FixtureAdapter(requests.adapters.BaseAdapter):
            def send(self, request, **kwargs):
                nonlocal stored
                test.assertFalse(kwargs["proxies"])
                test.assertEqual(kwargs["timeout"], (4, 4))
                target = urlsplit(request.url)
                query = parse_qs(target.query)
                if target.netloc == "169.254.169.254":
                    test.assertEqual(target.scheme, "http")
                    test.assertEqual(target.path, "/metadata/identity/oauth2/token")
                    test.assertEqual(request.method, "GET")
                    test.assertEqual(request.headers["Metadata"].lower(), "true")
                    test.assertEqual(query["resource"], ["https://storage.azure.com"])
                    identity, = query["client_id"]
                    identities.append(identity)
                    return fixture_response(request, 200, json.dumps({
                        "access_token": tokens[identity], "expires_in": "3600", "token_type": "Bearer",
                    }).encode(), {"Content-Type": "application/json"})

                test.assertEqual(target.scheme, "https")
                test.assertEqual(target.netloc, f"{account}.blob.core.windows.net")
                test.assertEqual(target.path, f"/audit-worm/{ledger}/batch-0000000000000000050.json")
                test.assertEqual(query, {"timeout": ["5"]})
                calls.append(request.method)
                headers = {
                    "ETag": etag,
                    "Last-Modified": "Sat, 28 Nov 2026 06:35:36 GMT",
                    "x-ms-request-id": "11111111-1111-4111-8111-111111111111",
                    "x-ms-blob-type": "BlockBlob",
                }
                if request.method == "PUT":
                    test.assertEqual(request.headers["Authorization"], "Bearer synthetic-writer")
                    test.assertEqual(request.headers["If-None-Match"], "*")
                    test.assertEqual(request.headers["x-ms-blob-type"], "BlockBlob")
                    test.assertEqual(request.body, payload)
                    test.assertFalse(stored)
                    if failure == "redirect":
                        return fixture_response(request, 307, b"<Error><Code>TemporaryRedirect</Code><Message>fixture</Message></Error>", {
                            "Location": f"https://{account}-secondary.blob.core.windows.net{target.path}",
                            "Content-Type": "application/xml",
                        })
                    stored = True
                    if failure == "timeout":
                        raise requests.exceptions.ReadTimeout("synthetic transport timeout")
                    if failure == "concurrent":
                        return self.error(request, 409, "BlobAlreadyExists")
                    return fixture_response(request, 201, b"", headers)

                test.assertEqual(request.method, "GET")
                test.assertEqual(request.headers["Authorization"], "Bearer synthetic-reader")
                test.assertEqual(request.headers["x-ms-range"], f"bytes=0-{len(payload)}")
                if not stored:
                    return self.error(request, 404, "BlobNotFound")
                headers["Content-Range"] = f"bytes 0-{len(payload) - 1}/{len(payload)}"
                return fixture_response(request, 206, payload, headers)

            def error(self, request, status, code):
                return fixture_response(request, status, f"<Error><Code>{code}</Code><Message>fixture</Message></Error>".encode(),
                                        {"x-ms-error-code": code, "Content-Type": "application/xml"})

            def close(self):
                pass

        with patch.dict(os.environ, {"HTTPS_PROXY": "http://synthetic-proxy.invalid:80"}, clear=True), \
                patch.object(requests.Session, "get_adapter", return_value=FixtureAdapter()), \
                azure_blob_sink({"account": account, "ledgerId": ledger}, writer_id, reader_id) as sink:
            if failure == "redirect":
                with self.assertRaisesRegex(ExportError, "creation was rejected"):
                    sink.publish(50, payload)
            elif failure == "timeout":
                with self.assertRaisesRegex(ExportError, "outcome unknown"):
                    sink.publish(50, payload)
                sink.publish(50, payload)
            else:
                sink.publish(50, payload)
                if not failure:
                    sink.publish(50, payload)
        self.assertEqual(calls, list(expected))
        self.assertEqual(identities, [reader_id, writer_id])
