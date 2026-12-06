from contextlib import ExitStack, closing, contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import ssl
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

try:
    import azure.identity
    import azure.storage.blob
    import requests
    from azure.core.exceptions import ServiceResponseError
    from azure.core.pipeline.transport import HttpRequest, RequestsTransport
    from urllib3 import HTTPConnectionPool, HTTPSConnectionPool
    from urllib3.response import HTTPResponse
except ModuleNotFoundError as exc:
    if exc.name not in ("azure", "azure.identity", "azure.storage", "azure.storage.blob",
                        "azure.core", "requests", "urllib3"):
        raise
    raise unittest.SkipTest("requires the optional audit Blob SDK") from None

from blob_notice_runtime import run
from blob_notice_transport import private_blob_transport
from blob_reconciliation_notices import publish_blob_once, read_blob_page, receive_blob_once
from evaluate_reconciliation import InvalidInput
from export.export_batch import ExportError
from notice_poll_progress import PUBLISHER_FILE, RECIPIENT_FILE, read_poll_success
from read_local_reconciliation_notices import read_notices
from receive_local_reconciliation_notices import INBOX_FILE
from stage_local_reconciliation import record, state_path


AS_OF = datetime(2026, 12, 1, tzinfo=timezone.utc)
TARGET = {
    "account": "stp3notice0123456789abc",
    "ledgerId": "4267125fac7f4a9495f0d7b40cdc4435",
    "privateIp": "10.76.16.4",
}
BLOB_HOST = f"{TARGET['account']}.blob.core.windows.net"
OTHER_PRIVATE_IP = "10.76.16.30"
WRITER = "aaaa1111-1111-4111-8111-111111111111"
READBACK = "bbbb2222-2222-4222-8222-222222222222"
MONITOR = "cccc3333-3333-4333-8333-333333333333"
TOKENS = {WRITER: "synthetic-writer", READBACK: "synthetic-readback", MONITOR: "synthetic-monitor"}
ZERO_UUID = "00000000-0000-0000-0000-000000000000"


def key(previous=None):
    name = "start.json" if previous is None else f"after-{previous}.json"
    return f"/p3-audit-notices/{TARGET['ledgerId']}/{name}"


def payload(notice):
    return (json.dumps(notice, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


class FixtureAdapter(requests.adapters.BaseAdapter):
    def __init__(self, test):
        self.test = test
        self.blobs = {}
        self.calls = []
        self.identities = []
        self.lose_put_response = False
        self.read_error = None

    def send(self, request, **kwargs):
        test = self.test
        test.assertFalse(kwargs["proxies"])
        test.assertEqual(kwargs["timeout"], (4, 4))
        url = urlsplit(request.url)
        query = parse_qs(url.query)
        if url.netloc == "169.254.169.254":
            test.assertEqual((request.method, url.scheme, url.path),
                             ("GET", "http", "/metadata/identity/oauth2/token"))
            test.assertEqual(request.headers["Metadata"].lower(), "true")
            test.assertEqual(query["resource"], ["https://storage.azure.com"])
            identity, = query["client_id"]
            self.identities.append(identity)
            body = json.dumps({"access_token": TOKENS[identity], "expires_in": "3600", "token_type": "Bearer"})
            return self.response(request, 200, body.encode("ascii"), {"Content-Type": "application/json"})

        test.assertEqual((url.scheme, url.netloc), ("https", BLOB_HOST))
        test.assertTrue(url.path.startswith(f"/p3-audit-notices/{TARGET['ledgerId']}/"), url.path)
        test.assertEqual(query, {"timeout": ["5"]})
        auth = request.headers["Authorization"]
        self.calls.append((request.method, url.path, auth))
        headers = {
            "ETag": '"0x1234"', "Last-Modified": "Tue, 01 Dec 2026 00:00:00 GMT",
            "x-ms-blob-type": "BlockBlob", "Content-Type": "application/json",
        }
        if request.method == "PUT":
            test.assertEqual(auth, f"Bearer {TOKENS[WRITER]}")
            test.assertEqual(request.headers["If-None-Match"], "*")
            test.assertNotIn(url.path, self.blobs)
            self.blobs[url.path] = request.body
            if self.lose_put_response:
                self.lose_put_response = False
                raise requests.exceptions.ReadTimeout("synthetic timeout after storing the Blob")
            return self.response(request, 201, b"", headers)

        test.assertEqual(request.method, "GET")
        test.assertIn(auth, (f"Bearer {TOKENS[READBACK]}", f"Bearer {TOKENS[MONITOR]}"))
        if self.read_error is not None or url.path not in self.blobs:
            status, code = self.read_error or (404, "BlobNotFound")
            body = f"<Error><Code>{code}</Code><Message>fixture</Message></Error>".encode("ascii")
            return self.response(request, status, body,
                                 {"x-ms-error-code": code, "Content-Type": "application/xml"})
        body = self.blobs[url.path]
        if "x-ms-range" in request.headers or "Range" in request.headers:
            headers["Content-Range"] = f"bytes 0-{len(body) - 1}/{len(body)}"
            return self.response(request, 206, body, headers)
        return self.response(request, 200, body, headers)

    @staticmethod
    def response(request, status, body, headers):
        headers["Content-Length"] = str(len(body))
        response = requests.Response()
        response.request = request
        response.url = request.url
        response.status_code = status
        response.headers.update(headers)
        response.raw = HTTPResponse(body=BytesIO(body), status=status, headers=headers, preload_content=False)
        return response

    def close(self):
        pass


class OfflineBlobTest(unittest.TestCase):
    def setUp(self):
        for attr in ("connect", "connect_ex"):
            self.enterContext(patch.object(socket.socket, attr, side_effect=AssertionError("network denied")))
        self.enterContext(patch.object(socket, "getaddrinfo", side_effect=AssertionError("DNS denied")))
        self.enterContext(patch.dict(os.environ, {
            "HTTP_PROXY": "http://synthetic-proxy.invalid:80",
            "HTTPS_PROXY": "http://synthetic-proxy.invalid:80",
        }, clear=True))


class BlobReconciliationNoticesTest(OfflineBlobTest):
    def setUp(self):
        super().setUp()
        self.fixture = FixtureAdapter(self)
        self.session_adapter = self.enterContext(
            patch.object(requests.Session, "get_adapter", return_value=self.fixture)
        )

    def staged_source(self):
        root = Path(f".test-blob-notices-{uuid4().hex}").absolute()
        root.mkdir(mode=0o700)
        self.addCleanup(shutil.rmtree, root)
        source, journal = root / "source", root / "journal"
        for directory in (source, journal):
            directory.mkdir(mode=0o700)
        record(state_path(source), "alert", "backlog_age_exceeded", AS_OF)
        return source, journal

    def assert_reads(self, identity, *paths):
        self.assertEqual(self.fixture.calls, [("GET", path, f"Bearer {TOKENS[identity]}") for path in paths])
        self.fixture.calls.clear()

    @contextmanager
    def deny_sdk_clients(self):
        with ExitStack() as stack:
            for client in (azure.identity.ManagedIdentityCredential, azure.storage.blob.BlobServiceClient):
                stack.enter_context(patch.object(client, "__init__", side_effect=AssertionError("unexpected SDK client")))
            yield

    def run_profile(self, mode, expiry, clock, **fields):
        body = json.dumps({"version": 1, "mode": mode, "target": TARGET,
                           "expiresAt": expiry.strftime("%Y-%m-%dT%H:%M:%SZ"), **fields}).encode("ascii")
        return run(mode, body, hashlib.sha256(body).hexdigest(), clock, {})

    def expire_after(self, method, clock, expiry):
        send = self.fixture.send

        def finish(request, **kwargs):
            response = send(request, **kwargs)
            if request.method == method and urlsplit(request.url).hostname == BLOB_HOST:
                clock[0] = expiry
            return response

        return patch.object(self.fixture, "send", side_effect=finish)

    def test_expired_create_is_not_marked_and_next_approved_poll_only_reads(self):
        source, journal = self.staged_source()
        profile = {"sourceDir": str(source), "journalDir": str(journal),
                   "publisherClientId": WRITER, "readbackClientId": READBACK}
        now = [AS_OF]
        expiry = AS_OF + timedelta(seconds=1)
        with self.expire_after("PUT", now, expiry), self.assertRaisesRegex(InvalidInput, "^notice_runtime_expired$"):
            self.run_profile("publish", expiry, lambda: now[0], **profile)
        self.assertEqual(self.fixture.calls, [
            ("GET", key(), f"Bearer {TOKENS[READBACK]}"), ("PUT", key(), f"Bearer {TOKENS[WRITER]}"),
        ])
        self.assertEqual(read_poll_success(journal, PUBLISHER_FILE), None)
        self.fixture.calls.clear()
        self.assertEqual(self.run_profile("publish", expiry + timedelta(seconds=1), lambda: now[0], **profile),
                         {"published": 1, "hasMore": False})
        self.assert_reads(READBACK, key())
        self.assertEqual(read_poll_success(journal, PUBLISHER_FILE), expiry)

    def test_expiry_mid_page_stops_reads_and_aborts_machine_receipt(self):
        source, _ = self.staged_source()
        destination = source.parent / "inbox"
        destination.mkdir(mode=0o700)
        profile = {"monitorClientId": MONITOR, "inboxDir": str(destination)}
        notice_id = str(uuid4())
        self.fixture.blobs[key()] = payload({"notificationId": notice_id, "reason": "backlog_age_exceeded"})
        now = [AS_OF]
        expiry = AS_OF + timedelta(seconds=1)
        with self.expire_after("GET", now, expiry), self.assertRaisesRegex(InvalidInput, "^notice_runtime_expired$"):
            self.run_profile("receive", expiry, lambda: now[0], **profile)
        self.assert_reads(MONITOR, key())
        self.assertEqual(read_poll_success(destination, RECIPIENT_FILE), None)
        self.assertEqual(self.run_profile("receive", expiry + timedelta(seconds=1), lambda: now[0], **profile),
                         {"received": 1, "hasMore": False})
        self.assert_reads(MONITOR, key(), key(notice_id))
        with closing(sqlite3.connect(destination / INBOX_FILE)) as db:
            self.assertEqual(db.execute("SELECT notification_id FROM received").fetchall(), [(notice_id,)])

    def test_timeout_after_conditional_put_recovers_same_bytes_without_a_second_put(self):
        source, journal = self.staged_source()
        notice, = read_notices(source, None, AS_OF)["notices"]
        expected = payload({"notificationId": notice["notificationId"], "reason": "backlog_age_exceeded"})
        self.fixture.lose_put_response = True

        with self.assertRaisesRegex(ExportError, "outcome unknown"):
            publish_blob_once(source, journal, TARGET, WRITER, READBACK, AS_OF)
        self.assertEqual(self.fixture.calls, [
            ("GET", key(), f"Bearer {TOKENS[READBACK]}"), ("PUT", key(), f"Bearer {TOKENS[WRITER]}"),
        ])
        self.assertEqual(self.fixture.identities, [READBACK, WRITER])
        self.assertEqual(self.fixture.blobs, {key(): expected})
        self.fixture.calls.clear()
        self.fixture.identities.clear()

        # A valid notice of the same size is not proof that the pending notice was published.
        self.fixture.blobs[key()] = payload({"notificationId": MONITOR, "reason": "backlog_age_exceeded"})
        with self.assertRaises((InvalidInput, ExportError)):
            publish_blob_once(source, journal, TARGET, WRITER, READBACK, AS_OF)
        self.assert_reads(READBACK, key())
        self.fixture.blobs[key()] = expected

        self.assertEqual(publish_blob_once(source, journal, TARGET, WRITER, READBACK, AS_OF),
                         {"published": 1, "hasMore": False})
        self.assert_reads(READBACK, key())
        self.assertEqual(publish_blob_once(source, journal, TARGET, WRITER, READBACK, AS_OF),
                         {"published": 0, "hasMore": False})
        self.assert_reads(READBACK)
        self.assertEqual(self.fixture.identities, [READBACK, READBACK])
        self.assertEqual(self.fixture.blobs, {key(): expected})

    def test_publisher_journal_refuses_changed_private_ip_or_identity(self):
        source, journal = self.staged_source()
        self.assertEqual(publish_blob_once(source, journal, TARGET, WRITER, READBACK, AS_OF),
                         {"published": 1, "hasMore": False})
        checkpoint = journal / PUBLISHER_FILE
        original = checkpoint.read_bytes()
        first, = read_notices(source, None, AS_OF)["notices"]
        later = AS_OF + timedelta(seconds=1)
        record(state_path(source), "alert", "reconciliation_anomaly", later)

        self.session_adapter.reset_mock()
        for target, writer, readback in (
            (TARGET | {"privateIp": OTHER_PRIVATE_IP}, WRITER, READBACK),
            (TARGET, MONITOR, READBACK),
            (TARGET, WRITER, MONITOR),
        ):
            with self.subTest(target=target, writer=writer, readback=readback), self.deny_sdk_clients():
                with self.assertRaisesRegex(InvalidInput, "^publisher_binding_mismatch$"):
                    publish_blob_once(source, journal, target, writer, readback, later)
        self.session_adapter.assert_not_called()
        self.assertEqual(checkpoint.read_bytes(), original)
        self.assertEqual(read_poll_success(journal, PUBLISHER_FILE), AS_OF)

        self.assertEqual(publish_blob_once(source, journal, TARGET, WRITER, READBACK, later),
                         {"published": 1, "hasMore": False})
        self.assertIn(key(first["notificationId"]), self.fixture.blobs)

    def test_monitor_pages_using_only_anchored_gets(self):
        ids = [f"00000000-0000-4000-8000-{index:012x}" for index in range(1, 18)]
        notices = [{"notificationId": identity, "reason": "reconciliation_anomaly"} for identity in ids]
        for previous, notice in zip([None, *ids], notices):
            self.fixture.blobs[key(previous)] = payload(notice)
        original = self.fixture.blobs.copy()

        first = read_blob_page(TARGET, MONITOR)
        self.assertEqual(first, {"notices": notices[:16], "after": ids[14:16], "hasMore": True})
        self.assert_reads(MONITOR, key(), *(key(identity) for identity in ids[:16]))

        tail = read_blob_page(TARGET, MONITOR, first["after"])
        self.assertEqual(tail, {"notices": notices[16:], "after": ids[15:], "hasMore": False})
        self.assert_reads(MONITOR, *(key(identity) for identity in ids[14:]))

        self.assertEqual(read_blob_page(TARGET, MONITOR, tail["after"]),
                         {"notices": [], "after": tail["after"], "hasMore": False})
        self.assert_reads(MONITOR, key(ids[15]), key(ids[16]))

        with self.assertRaisesRegex(InvalidInput, "^unknown_notice_feed_cursor$"):
            read_blob_page(TARGET, MONITOR, [ids[13], ids[15]])
        self.assert_reads(MONITOR, key(ids[13]))
        self.assertEqual(self.fixture.identities, [MONITOR] * 4)
        self.assertEqual(self.fixture.blobs, original)

    def test_monitor_does_not_treat_authorization_or_container_errors_as_end_of_feed(self):
        for error in ((403, "AuthorizationFailure"), (404, "ContainerNotFound")):
            with self.subTest(error=error):
                self.fixture.read_error = error
                with self.assertRaisesRegex(InvalidInput, "^notice_blob_read_failed$"):
                    read_blob_page(TARGET, MONITOR)
                self.assert_reads(MONITOR, key())

    def test_monitor_inbox_rolls_back_a_failed_page_and_resumes_from_the_last_receipt(self):
        source, _ = self.staged_source()
        destination = source.parent / "inbox"
        destination.mkdir(mode=0o700)
        inbox = destination / INBOX_FILE
        ids = [str(uuid4()) for _ in range(3)]
        reasons = ("backlog_age_exceeded", "reconciliation_anomaly", "collector_unavailable")
        query = "SELECT notification_id, reason, received_utc FROM received ORDER BY sequence"
        self.fixture.blobs[key()] = payload({"notificationId": ids[0], "reason": reasons[0]})
        self.assertEqual(receive_blob_once(TARGET, MONITOR, destination, lambda: AS_OF),
                         {"received": 1, "hasMore": False})
        self.assert_reads(MONITOR, key(), key(ids[0]))

        for previous, identity, reason in zip(ids[:-1], ids[1:], reasons[1:], strict=True):
            self.fixture.blobs[key(previous)] = payload({"notificationId": identity, "reason": reason})
        original_feed = self.fixture.blobs.copy()
        with closing(sqlite3.connect(inbox)) as db, db:
            db.execute("""CREATE TRIGGER fail_second BEFORE INSERT ON received
                WHEN NEW.reason = 'collector_unavailable'
                BEGIN SELECT RAISE(ABORT, 'fixture failed receipt'); END""")
        later = AS_OF + timedelta(seconds=1)
        with self.assertRaisesRegex(InvalidInput, "inbox_state_unavailable"):
            receive_blob_once(TARGET, MONITOR, destination, lambda: later)
        self.assert_reads(MONITOR, key(), *(key(identity) for identity in ids))
        self.assertEqual(read_poll_success(destination, RECIPIENT_FILE), AS_OF)
        first = (ids[0], reasons[0], "2026-12-01T00:00:00.000000Z")
        with closing(sqlite3.connect(inbox)) as db, db:
            self.assertEqual(db.execute(query).fetchall(), [first])
            db.execute("DROP TRIGGER fail_second")

        original_inbox = inbox.read_bytes()
        self.session_adapter.reset_mock()
        for target, monitor in (
            (TARGET | {"ledgerId": uuid4().hex}, MONITOR),
            (TARGET | {"privateIp": OTHER_PRIVATE_IP}, MONITOR),
            (TARGET, READBACK),
        ):
            with self.subTest(target=target, monitor=monitor), self.deny_sdk_clients():
                with self.assertRaisesRegex(InvalidInput, "^inbox_source_mismatch$"):
                    receive_blob_once(target, monitor, destination, lambda: later)
        self.session_adapter.assert_not_called()
        self.assertEqual(inbox.read_bytes(), original_inbox)
        self.assertEqual(read_poll_success(destination, RECIPIENT_FILE), AS_OF)

        self.assertEqual(receive_blob_once(TARGET, MONITOR, destination, lambda: later),
                         {"received": 2, "hasMore": False})
        self.assert_reads(MONITOR, key(), *(key(identity) for identity in ids))
        self.assertEqual(read_poll_success(destination, RECIPIENT_FILE), later)
        self.assertEqual(receive_blob_once(TARGET, MONITOR, destination, lambda: later + timedelta(seconds=1)),
                         {"received": 0, "hasMore": False})
        self.assert_reads(MONITOR, key(ids[1]), key(ids[2]))
        with closing(sqlite3.connect(inbox.as_uri() + "?mode=ro", uri=True)) as db:
            self.assertEqual(db.execute(query).fetchall(), [
                first, (ids[1], reasons[1], "2026-12-01T00:00:01.000000Z"),
                (ids[2], reasons[2], "2026-12-01T00:00:01.000000Z"),
            ])
        self.assertEqual(self.fixture.blobs, original_feed)

    def test_invalid_identities_and_targets_are_rejected_before_any_sdk_request(self):
        source, journal = self.staged_source()
        destination = source.parent / "inbox"
        destination.mkdir(mode=0o700)
        for writer, readback in ((WRITER, WRITER), (WRITER.upper(), READBACK), (WRITER, ZERO_UUID)):
            with self.subTest(writer=writer, readback=readback):
                with self.assertRaisesRegex(InvalidInput, "^invalid_notice_blob_identity$"):
                    publish_blob_once(source, journal, TARGET, writer, readback, AS_OF)
        with self.assertRaisesRegex(InvalidInput, "^invalid_notice_blob_identity$"):
            read_blob_page(TARGET, MONITOR.replace("-", ""))

        for bad_target in (
            {**TARGET, "container": "audit-worm"},
            {**TARGET, "account": BLOB_HOST},
            {**TARGET, "ledgerId": "0" * 32},
            {**TARGET, "ledgerId": TARGET["ledgerId"].upper()},
            {key: value for key, value in TARGET.items() if key != "privateIp"},
            *(TARGET | {"privateIp": ip} for ip in (
                "10.76.16.0", "10.76.16.1", "10.76.16.2", "10.76.16.3", "10.76.16.31",
                "10.76.16.32", "10.76.17.4", "10.76.16.04", "10.76.16.4 ", "::ffff:10.76.16.4", None,
            )),
        ):
            with self.subTest(target=bad_target):
                with self.assertRaises(InvalidInput):
                    publish_blob_once(source, journal, bad_target, WRITER, READBACK, AS_OF)
                with self.assertRaises(InvalidInput):
                    read_blob_page(bad_target, MONITOR)
                with self.assertRaises(InvalidInput):
                    receive_blob_once(bad_target, MONITOR, destination, lambda: AS_OF)
        self.session_adapter.assert_not_called()


class PrivateBlobTransportTest(OfflineBlobTest):
    def test_https_pool_dials_only_the_private_ip_with_canonical_tls_and_host(self):
        path = f"{key()}?timeout=5"
        authorization = f"Bearer {TOKENS[MONITOR]}"
        previous_pool = None
        for ip in (TARGET["privateIp"], OTHER_PRIVATE_IP):
            with self.subTest(ip=ip), private_blob_transport(TARGET["account"], ip) as transport:
                self.assertIsInstance(transport, RequestsTransport)
                request = HttpRequest("GET", f"https://{BLOB_HOST}{path}", headers={"Authorization": authorization})
                raw = HTTPResponse(body=BytesIO(b""), status=204, preload_content=False)
                with patch.object(HTTPSConnectionPool, "urlopen", autospec=True, return_value=raw) as urlopen:
                    response = transport.send(request, stream=True)
                self.assertEqual(response.status_code, 204)
                urlopen.assert_called_once()
                pool, = urlopen.call_args.args
                self.assertIsNot(pool, previous_pool)
                previous_pool = pool
                sent = urlopen.call_args.kwargs
                self.assertEqual((pool.host, pool.port, pool.proxy), (ip, 443, None))
                self.assertEqual(pool.assert_hostname, BLOB_HOST)
                self.assertEqual(pool.conn_kw["server_hostname"], BLOB_HOST)
                context = pool.conn_kw.get("ssl_context")
                minimum = pool.ssl_minimum_version
                if context is not None:
                    self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
                    minimum = context.minimum_version
                self.assertIsNotNone(minimum)
                self.assertGreaterEqual(minimum, ssl.TLSVersion.TLSv1_2)
                self.assertIn(pool.cert_reqs, (ssl.CERT_REQUIRED, "CERT_REQUIRED"))
                self.assertEqual((sent["method"], sent["url"]), ("GET", path))
                self.assertEqual(sent["headers"]["Host"], BLOB_HOST)
                self.assertEqual(sent["headers"]["Authorization"], authorization)
                self.assertFalse(sent["redirect"])
                self.assertFalse(sent["preload_content"])
                self.assertEqual(sent["retries"].total, 0)
                self.assertEqual((sent["timeout"].connect_timeout, sent["timeout"].read_timeout), (4, 4))

    def assert_refused_without_connection(self, url, *, headers=None, error=ServiceResponseError, **options):
        with (
            private_blob_transport(TARGET["account"], TARGET["privateIp"]) as transport,
            patch.object(HTTPConnectionPool, "urlopen", side_effect=AssertionError("unexpected pool request")) as urlopen,
            self.assertRaises(error),
        ):
            transport.send(HttpRequest("GET", url, headers=headers), **options)
        urlopen.assert_not_called()

    def test_refuses_wrong_origins_and_non_https_before_connecting(self):
        for url in (
            f"http://{BLOB_HOST}{key()}",
            f"https://{BLOB_HOST}:444{key()}",
            f"https://{TARGET['privateIp']}{key()}",
            f"https://stp3notice0123456789abd.blob.core.windows.net{key()}",
            f"https://{BLOB_HOST}.invalid{key()}",
            f"https://{BLOB_HOST}{key()}#fragment",
        ):
            with self.subTest(url=url):
                self.assert_refused_without_connection(url)
        self.assert_refused_without_connection(f"https://{BLOB_HOST}{key()}", headers={"Host": "wrong.invalid"})

    def test_refuses_proxy_and_tls_overrides_before_connecting(self):
        for options in (
            {"proxies": {"https": "http://synthetic-proxy.invalid:80"}},
            {"connection_verify": False},
            {"connection_verify": "unreviewed-ca.pem"},
            {"connection_cert": "unreviewed-client.pem"},
        ):
            with self.subTest(options=options):
                self.assert_refused_without_connection(f"https://{BLOB_HOST}{key()}", **options)

        for options in ({"server_hostname": "wrong.invalid"}, {"allow_redirects": True}):
            with self.subTest(options=options):
                self.assert_refused_without_connection(f"https://{BLOB_HOST}{key()}",
                                                       error=(TypeError, ServiceResponseError), **options)
