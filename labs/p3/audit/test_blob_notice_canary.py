from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import socket
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import call, patch, sentinel

try:
    from azure.core import MatchConditions
    from azure.core.exceptions import HttpResponseError, ResourceNotFoundError, ServiceResponseError
    from azure.storage.blob import StorageErrorCode
except ModuleNotFoundError as exc:
    if exc.name not in ("azure", "azure.core", "azure.storage", "azure.storage.blob"):
        raise
    raise unittest.SkipTest("requires the optional audit Blob SDK") from None

import blob_notice_canary as canary
from evaluate_reconciliation import InvalidInput


ACCOUNT = "stp3notice0123456789abc"
PRIVATE_IP = "10.76.16.4"
RUN = "a62bf053-31c6-4f66-8b5a-51c096355ed7"
EXPIRY = "2026-12-01T00:01:00Z"
NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)
EXPIRES_AT = datetime(2026, 12, 1, 0, 1, tzinfo=timezone.utc)
WRITER = "aaaa1111-1111-4111-8111-111111111111"
READBACK = "bbbb2222-2222-4222-8222-222222222222"
MONITOR = "cccc3333-3333-4333-8333-333333333333"
PREFIX = f"_p3-authz-canary/{RUN}/"
KEY = PREFIX + "canary.json"
READBACK_FORBIDDEN = PREFIX + "forbidden-readback.json"
MONITOR_FORBIDDEN = PREFIX + "forbidden-monitor.json"
BODY = f'{{"probeId":"{RUN}","purpose":"blob-authz-canary"}}\n'.encode("ascii")
ETAG = '"0x1234"'
OPERATIONS = (
    ("unused", READBACK, "download", KEY),
    ("create", WRITER, "upload", KEY),
    ("readback", READBACK, "download", KEY),
    ("monitor", MONITOR, "download", KEY),
    ("publisher_read", WRITER, "download", KEY),
    ("publisher_overwrite", WRITER, "upload", KEY),
    ("publisher_delete", WRITER, "delete", KEY),
    ("publisher_list", WRITER, "list", PREFIX),
    ("readback_write", READBACK, "upload", READBACK_FORBIDDEN),
    ("readback_delete", READBACK, "delete", KEY),
    ("readback_list", READBACK, "list", PREFIX),
    ("monitor_write", MONITOR, "upload", MONITOR_FORBIDDEN),
    ("monitor_delete", MONITOR, "delete", KEY),
    ("monitor_list", MONITOR, "list", PREFIX),
    ("final_readback", READBACK, "download", KEY),
)
LABELS = [label for label, *_ in OPERATIONS]
DENIALS = LABELS[4:-1]


def storage_error(status, code):
    error_type = ResourceNotFoundError if status == 404 else HttpResponseError
    error = error_type(message="synthetic storage error")
    error.status_code = status
    error.error_code = code
    return error


class Fixture:
    def __init__(self, test, responses=None):
        self.test = test
        self.responses = responses or {}
        self.calls = []
        self.body_reads = []
        self.page_reads = []
        self.opened = []
        self.closed = []
        self.now = NOW
        self.expire_after = None
        self.expire_on_close = False

    @contextmanager
    def container(self, account, client_id, *, container_name, blob_transport):
        self.test.assertEqual((account, container_name), (ACCOUNT, "p3-audit-notices"))
        self.test.assertIn(client_id, (WRITER, READBACK, MONITOR))
        self.test.assertIs(blob_transport(), sentinel.pinned_transport)
        self.opened.append(client_id)
        try:
            yield SimpleNamespace(
                get_blob_client=lambda name: self.blob(client_id, name),
                list_blobs=lambda **kwargs: self.list_blobs(client_id, **kwargs),
            )
        finally:
            self.closed.append(client_id)
            if self.expire_on_close:
                self.now = EXPIRES_AT

    def blob(self, client_id, name):
        self.test.assertIn(name, (KEY, READBACK_FORBIDDEN, MONITOR_FORBIDDEN))
        return SimpleNamespace(
            download_blob=lambda *_, **__: self.download(client_id, name),
            upload_blob=lambda data, **kwargs: self.upload(client_id, name, data, **kwargs),
            delete_blob=lambda **kwargs: self.delete(client_id, name, **kwargs),
        )

    def record(self, client_id, method, name):
        self.test.assertLess(len(self.calls), len(OPERATIONS), "extra Blob operation")
        label, *expected = OPERATIONS[len(self.calls)]
        self.test.assertEqual([client_id, method, name], expected, label)
        self.calls.append(label)
        if self.expire_after == label:
            self.now = EXPIRES_AT
        return label

    def reply(self, label):
        if label in self.responses:
            response = self.responses[label]
            if isinstance(response, Exception):
                raise response
            return response
        if label == "unused":
            raise storage_error(404, StorageErrorCode.BLOB_NOT_FOUND)
        if label == "publisher_overwrite":
            raise storage_error(403, StorageErrorCode.UNAUTHORIZED_BLOB_OVERWRITE)
        if label in DENIALS:
            raise storage_error(403, "AuthorizationPermissionMismatch")
        return {}

    def download(self, client_id, name):
        label = self.record(client_id, "download", name)
        response = self.reply(label)

        def readall():
            self.body_reads.append(label)
            return response.get("body", BODY)

        return SimpleNamespace(
            size=response.get("size", len(BODY)), readall=readall,
            properties=SimpleNamespace(
                size=len(BODY), blob_type=response.get("blob_type", "BlockBlob"),
                etag=response.get("etag", ETAG),
            ),
        )

    def assert_match(self, kwargs):
        self.test.assertEqual(kwargs.get("etag"), ETAG)
        self.test.assertIs(kwargs.get("match_condition"), MatchConditions.IfNotModified)

    def upload(self, client_id, name, data, *, overwrite, **kwargs):
        label = self.record(client_id, "upload", name)
        self.test.assertIs(overwrite, label == "publisher_overwrite")
        if overwrite:
            self.assert_match(kwargs)
        if label == "create":
            self.test.assertEqual(data, BODY)
        self.reply(label)
        return {"etag": ETAG}

    def delete(self, client_id, name, **kwargs):
        label = self.record(client_id, "delete", name)
        self.assert_match(kwargs)
        self.reply(label)

    def list_blobs(self, client_id, *, name_starts_with, results_per_page, **kwargs):
        label = self.record(client_id, "list", name_starts_with)
        self.test.assertEqual(results_per_page, 1)

        def pages():
            self.page_reads.append(label)
            self.reply(label)
            yield iter(())
            self.test.fail("requested more than the first list page")

        return SimpleNamespace(by_page=pages)


class BlobNoticeCanaryTest(unittest.TestCase):
    def setUp(self):
        for owner, attr in ((socket.socket, "connect"), (socket.socket, "connect_ex"),
                            (socket, "getaddrinfo"), (subprocess, "Popen")):
            self.enterContext(patch.object(owner, attr, side_effect=AssertionError("offline fixture")))
        self.transport = self.enterContext(
            patch.object(canary, "private_blob_transport", return_value=sentinel.pinned_transport)
        )

    def probe(self, fixture, **changes):
        args = dict(account=ACCOUNT, private_ip=PRIVATE_IP, run_id=RUN, expiry=EXPIRY,
                    writer_id=WRITER, readback_id=READBACK, monitor_id=MONITOR, clock=lambda: fixture.now)
        with patch.object(canary, "azure_blob_container", side_effect=fixture.container):
            try:
                return canary.check(**(args | changes))
            finally:
                self.assertEqual(fixture.closed, fixture.opened[::-1])

    def assert_stopped_after(self, fixture, label):
        self.assertEqual(fixture.calls, LABELS[:LABELS.index(label) + 1])

    def test_exact_order_and_result(self):
        fixture = Fixture(self)
        self.assertEqual(self.probe(fixture), {
            "status": "verified",
            "blobHost": ACCOUNT + ".blob.core.windows.net",
            "privateIp": PRIVATE_IP,
            "probeId": RUN,
            "etag": ETAG,
            "sha256": hashlib.sha256(BODY).hexdigest(),
            "denials": DENIALS,
        })
        self.assert_stopped_after(fixture, "final_readback")
        self.assertEqual(fixture.body_reads, ["readback", "monitor", "final_readback"])
        self.assertEqual(fixture.page_reads, ["publisher_list", "readback_list", "monitor_list"])
        self.assertCountEqual(fixture.opened, [WRITER, READBACK, MONITOR])
        self.assertEqual(self.transport.call_args_list, [call(ACCOUNT, PRIVATE_IP)] * 3)

    def test_initial_lookup_requires_exact_blob_not_found_before_any_mutation(self):
        for response, error in (
            ({}, "unexpected_success"),
            (storage_error(404, "ContainerNotFound"), "wrong_status"),
            (storage_error(403, "BlobNotFound"), "wrong_status"),
        ):
            with self.subTest(response=response):
                fixture = Fixture(self, {"unused": response})
                with self.assertRaisesRegex(InvalidInput, f"^notice_canary_{error}:unused$"):
                    self.probe(fixture)
                self.assert_stopped_after(fixture, "unused")

    def test_download_mismatch_stops_before_more_requests_or_a_verdict(self):
        wrong_body = {"body": BODY.replace(b"authz", b"other")}
        for label, response in (
            ("monitor", {"size": len(BODY) + 1}),
            ("monitor", {"blob_type": "AppendBlob"}),
            ("monitor", {"etag": '"0x5678"'}),
            ("monitor", wrong_body),
            ("final_readback", wrong_body),
        ):
            with self.subTest(label=label, response=response):
                fixture = Fixture(self, {label: response})
                with self.assertRaisesRegex(InvalidInput, f"^notice_canary_mismatch:{label}$"):
                    self.probe(fixture)
                self.assert_stopped_after(fixture, label)

    def test_wrong_denial_status_or_code_stops_before_next_operation(self):
        for label, response in (
            ("publisher_overwrite", storage_error(403, "AuthorizationPermissionMismatch")),
            ("publisher_overwrite", storage_error(412, "ConditionNotMet")),
            ("publisher_delete", storage_error(409, "BlobImmutableDueToPolicy")),
            ("publisher_delete", storage_error(403, "AuthorizationFailure")),
        ):
            with self.subTest(label=label):
                fixture = Fixture(self, {label: response})
                with self.assertRaisesRegex(InvalidInput, f"^notice_canary_wrong_status:{label}$"):
                    self.probe(fixture)
                self.assert_stopped_after(fixture, label)

    def test_successful_list_first_page_is_an_unexpected_grant(self):
        fixture = Fixture(self, {"publisher_list": {}})
        with self.assertRaisesRegex(InvalidInput, "^notice_canary_unexpected_success:publisher_list$"):
            self.probe(fixture)
        self.assert_stopped_after(fixture, "publisher_list")
        self.assertEqual(fixture.page_reads, ["publisher_list"])

    def test_transport_failure_does_not_retry_or_continue(self):
        for label in ("create", "readback_list"):
            with self.subTest(label=label):
                fixture = Fixture(self, {label: ServiceResponseError("synthetic transport error")})
                with self.assertRaisesRegex(InvalidInput, f"^notice_canary_request_failed:{label}$"):
                    self.probe(fixture)
                self.assert_stopped_after(fixture, label)
                self.assertEqual(fixture.page_reads, [] if label == "create" else ["publisher_list", "readback_list"])

    def test_unbound_inputs_are_rejected_before_requests(self):
        for changes in (
            {"account": "stp3export0123456789abc"}, {"private_ip": "10.76.16.32"},
            {"run_id": RUN.upper()}, {"run_id": "00000000-0000-0000-0000-000000000000"},
            {"expiry": "2026-12-01T00:01:00+00:00"}, {"monitor_id": READBACK},
        ):
            with self.subTest(changes=changes):
                fixture = Fixture(self)
                with self.assertRaises(InvalidInput):
                    self.probe(fixture, **changes)
                self.assertEqual(fixture.calls, [])

    def test_expiry_stops_requests_and_prevents_a_verdict(self):
        for label in (None, "unused", "final_readback"):
            with self.subTest(label=label):
                fixture = Fixture(self)
                if label is None:
                    fixture.now = EXPIRES_AT
                elif label == "unused":
                    fixture.expire_after = label
                else:
                    fixture.expire_on_close = True
                with self.assertRaisesRegex(InvalidInput, "^notice_canary_expired$"):
                    self.probe(fixture)
                if label is None:
                    self.assertEqual(fixture.calls, [])
                else:
                    self.assert_stopped_after(fixture, label)

    def test_monotonic_budget_stops_even_before_utc_expiry(self):
        fixture = Fixture(self)
        with patch.object(canary, "monotonic", side_effect=lambda: 160 if "create" in fixture.calls else 100):
            with self.assertRaisesRegex(InvalidInput, "^notice_canary_expired$"):
                self.probe(fixture)
        self.assert_stopped_after(fixture, "create")
