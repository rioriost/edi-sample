from contextlib import closing, redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import socket
import sqlite3
import stat
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import blob_notice_runtime as runtime
from blob_reconciliation_notices import monitor_binding, publish_blob_once
from evaluate_reconciliation import InvalidInput
from notice_poll_progress import begin_poll, record_poll_success
from pull_reconciliation_notices import receive_linked_page
from stage_local_reconciliation import STATE_FILE, record, state_path


START = datetime(2026, 12, 1, tzinfo=timezone.utc)
EXPIRY = START + timedelta(minutes=1)
TARGET = {
    "account": "stp3notice0123456789abc",
    "ledgerId": "4267125fac7f4a9495f0d7b40cdc4435",
    "privateIp": "10.76.16.4",
}
PUBLISHER = "aaaa1111-1111-4111-8111-111111111111"
READBACK = "bbbb2222-2222-4222-8222-222222222222"
MONITOR = "cccc3333-3333-4333-8333-333333333333"
SOURCE = str(Path.cwd() / "synthetic-source")
JOURNAL = str(Path.cwd() / "synthetic-journal")
INBOX = str(Path.cwd() / "synthetic-inbox")
IDENTITY_OVERRIDES = (
    "IDENTITY_ENDPOINT", "IDENTITY_HEADER", "IDENTITY_SERVER_THUMBPRINT", "MSI_ENDPOINT", "MSI_SECRET",
    "IMDS_ENDPOINT", "AZURE_POD_IDENTITY_AUTHORITY_HOST", "AZURE_AUTHORITY_HOST", "AZURE_FEDERATED_TOKEN_FILE",
)


def profile(mode):
    common = {"version": 1, "mode": mode, "target": TARGET.copy(), "expiresAt": "2026-12-01T00:01:00Z"}
    if mode == "publish":
        return common | {
            "publisherClientId": PUBLISHER, "readbackClientId": READBACK,
            "sourceDir": SOURCE, "journalDir": JOURNAL,
        }
    return common | {"monitorClientId": MONITOR, "inboxDir": INBOX}


def encode(value):
    return json.dumps(value, separators=(",", ":")).encode("utf-8")


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


class BlobNoticeRuntimeTest(unittest.TestCase):
    def setUp(self):
        for owner, attr in ((socket.socket, "connect"), (socket.socket, "connect_ex"), (socket, "getaddrinfo")):
            self.enterContext(patch.object(owner, attr, side_effect=AssertionError("network denied")))
        self.publish = self.enterContext(patch.object(runtime, "publish_blob_once"))
        self.receive = self.enterContext(patch.object(runtime, "receive_blob_once"))
        self.now = START

    def invoke(self, mode, raw=None, digest=None, env=None):
        raw = encode(profile(mode)) if raw is None else raw
        return runtime.run(mode, raw, sha256(raw) if digest is None else digest,
                           lambda: self.now, {} if env is None else env)

    def assert_rejected(self, *args, **kwargs):
        with self.assertRaises(InvalidInput):
            self.invoke(*args, **kwargs)
        self.publish.assert_not_called()
        self.receive.assert_not_called()

    def test_publish_passes_distinct_roles_and_exact_target(self):
        expected = {"published": 1, "hasMore": False}
        self.publish.return_value = expected
        self.assertEqual(self.invoke("publish"), expected)
        self.publish.assert_called_once()
        source, journal, target, publisher, readback, started_at = self.publish.call_args.args
        self.assertEqual((os.fspath(source), os.fspath(journal), target, publisher, readback, started_at),
                         (SOURCE, JOURNAL, TARGET, PUBLISHER, READBACK, START))
        self.assertEqual(set(self.publish.call_args.kwargs), {"guard"})
        self.assertTrue(callable(self.publish.call_args.kwargs["guard"]))
        self.receive.assert_not_called()

    def test_receive_passes_only_monitor_role_and_checked_clock(self):
        expected = {"received": 16, "hasMore": True}

        def receive(target, monitor, inbox, checked_clock):
            self.assertEqual((target, monitor, os.fspath(inbox)), (TARGET, MONITOR, INBOX))
            self.assertEqual(checked_clock(), START)
            self.now += timedelta(seconds=1)
            self.assertEqual(checked_clock(), self.now)
            return expected

        self.receive.side_effect = receive
        self.assertEqual(self.invoke("receive"), expected)
        self.receive.assert_called_once()
        self.publish.assert_not_called()

    def test_digest_binds_exact_bytes_and_length(self):
        raw = encode(profile("publish"))
        padded = raw.ljust(4096, b" ")
        for label, data, digest in (
            ("wrong digest", raw, "0" * 64),
            ("stale digest", padded, sha256(raw)),
            ("malformed digest", raw, sha256(raw)[:-1]),
            ("oversized", padded + b" ", sha256(padded + b" ")),
            ("not bytes", raw.decode("utf-8"), sha256(raw)),
        ):
            with self.subTest(label=label):
                self.assert_rejected("publish", data, digest)
        self.publish.return_value = {"published": 0, "hasMore": False}
        self.assertEqual(self.invoke("publish", padded), {"published": 0, "hasMore": False})

    def test_profile_requires_exact_version_mode_scope_and_role_fields(self):
        publisher = profile("publish")
        for mode, value in (
            ("other", publisher),
            ("receive", publisher),
            ("publish", publisher | {"version": True}),
            ("publish", publisher | {"version": 2}),
            ("publish", publisher | {"monitorClientId": MONITOR}),
            ("publish", {key: value for key, value in publisher.items() if key != "readbackClientId"}),
            ("publish", publisher | {"readbackClientId": PUBLISHER}),
            ("publish", publisher | {"target": TARGET | {"container": "foreign"}}),
            ("publish", publisher | {"target": TARGET | {"account": "foreign0123456789abc"}}),
            ("publish", publisher | {"target": TARGET | {"privateIp": "10.76.17.4"}}),
            ("publish", publisher | {"target": TARGET | {"ledgerId": "0" * 32}}),
            ("publish", publisher | {"sourceDir": "relative/source"}),
            ("publish", publisher | {"journalDir": "relative/journal"}),
            ("receive", profile("receive") | {"publisherClientId": PUBLISHER}),
            ("receive", profile("receive") | {"monitorClientId": "not-a-client-id"}),
            ("receive", profile("receive") | {"inboxDir": "relative/inbox"}),
        ):
            with self.subTest(mode=mode, value=value):
                self.assert_rejected(mode, encode(value))
        self.assert_rejected("publish", b'{"version":1,' + encode(publisher)[1:])

    def test_rejects_all_identity_overrides(self):
        for mode in ("publish", "receive"):
            for name in IDENTITY_OVERRIDES:
                with self.subTest(mode=mode, name=name):
                    self.assert_rejected(mode, env={name: "synthetic-override"})

    def test_requires_exact_utc_expiry_and_valid_clock_before_dispatch(self):
        for value in ("2026-12-01T00:01:00+00:00", "2026-12-01T00:01:00.0Z", "2026-12-01T00:00:00Z"):
            with self.subTest(expiresAt=value):
                self.assert_rejected("publish", encode(profile("publish") | {"expiresAt": value}))
        for value in (EXPIRY, START.replace(tzinfo=None), START.astimezone(timezone(timedelta(hours=1)))):
            with self.subTest(clock=value):
                self.now = value
                self.assert_rejected("receive")

    def test_callbacks_recheck_deadline_utc_and_last_observed_time(self):
        for mode, operation in (("publish", self.publish), ("receive", self.receive)):
            for value in (EXPIRY, START, START.replace(tzinfo=None)):
                with self.subTest(mode=mode, next_clock=value):
                    self.now = START
                    operation.reset_mock()

                    def check(*args, **kwargs):
                        guard = kwargs["guard"] if mode == "publish" else args[3]
                        self.now = START + timedelta(seconds=1)
                        guard()
                        self.now = value
                        guard()
                        self.fail("callback accepted an invalid clock")

                    operation.side_effect = check
                    with self.assertRaises(InvalidInput):
                        self.invoke(mode)
                    operation.assert_called_once()

    def cli(self, argv):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err), patch.dict(os.environ, {}, clear=True), \
                patch.object(runtime, "utc_now", return_value=self.now):
            code = runtime.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_cli_prints_only_compact_result_and_does_not_echo_stale_profile(self):
        self.publish.return_value = {"published": 0, "hasMore": False}
        self.receive.return_value = {"received": 16, "hasMore": True}
        with TemporaryDirectory(dir=Path.cwd()) as dirname:
            path = Path(dirname) / "synthetic-profile.json"
            for mode, expected in (("publish", '{"published":0,"hasMore":false}\n'),
                                   ("receive", '{"received":16,"hasMore":true}\n')):
                with self.subTest(mode=mode):
                    raw = encode(profile(mode))
                    path.write_bytes(raw)
                    path.chmod(0o600)
                    self.assertEqual(self.cli([mode, str(path), sha256(raw)]), (0, expected, ""))
            self.receive.reset_mock()
            invalid_outputs = []
            for marker in (b"secret-notice-a", b"secret-notice-b"):
                path.write_bytes(raw.replace(b"synthetic-inbox", marker))
                code, out, err = self.cli(["receive", str(path), sha256(raw)])
                self.assertEqual(code, 2)
                self.assertTrue(out or err)
                for sensitive in (str(path), marker.decode("ascii"), sha256(raw), MONITOR, TARGET["ledgerId"]):
                    self.assertNotIn(sensitive, out + err)
                invalid_outputs.append((out, err))
            self.assertEqual(invalid_outputs[0], invalid_outputs[1])
            self.receive.assert_not_called()

    def test_cli_rejects_unsafe_profile_paths_and_wrong_arity_before_run(self):
        with TemporaryDirectory(dir=Path.cwd()) as dirname, patch.object(runtime, "run") as run:
            path = Path(dirname) / "profile.json"
            raw = encode(profile("publish"))
            path.write_bytes(raw)
            digest = sha256(raw)
            argv = ["publish", str(path), digest]

            def reject(args):
                code, out, err = self.cli(args)
                self.assertEqual(code, 2)
                self.assertTrue(out or err)
                self.assertNotIn(dirname, out + err)
                run.assert_not_called()

            for flags in (0o644, 0o400):
                with self.subTest(file_mode=oct(flags)):
                    path.chmod(flags)
                    reject(argv)
            path.chmod(0o600)
            symlink = path.with_name("symlink.json")
            symlink.symlink_to(path)
            for unsafe in (path.relative_to(Path.cwd()), path.parent, symlink):
                with self.subTest(path=unsafe):
                    reject(["publish", str(unsafe), digest])
            os.link(path, path.with_name("hardlink.json"))
            reject(argv)
            path.with_name("hardlink.json").unlink()
            foreign = list(path.stat())
            foreign[stat.ST_UID] += 1
            with patch.object(os, "fstat", return_value=os.stat_result(foreign)):
                reject(argv)
            reject(argv[:-1])
            reject([*argv, "unexpected-argument"])

    def health_fixture(self):
        root = Path(self.enterContext(TemporaryDirectory(dir=Path.cwd())))
        source, journal, inbox = (root / name for name in ("source", "journal", "inbox"))
        for directory in (source, journal, inbox):
            directory.mkdir(mode=0o700)
        record(state_path(source), "healthy", None, START)
        expiry = "2026-12-01T00:05:00Z"
        publish = profile("publish") | {"sourceDir": str(source), "journalDir": str(journal), "expiresAt": expiry}
        receive = profile("receive") | {"inboxDir": str(inbox), "expiresAt": expiry}
        return root, publish, receive

    def heartbeat(self, value):
        raw = encode(value)
        return runtime.health(value["mode"], raw, sha256(raw), lambda: self.now)

    def test_role_heartbeats_report_only_their_own_latest_success(self):
        _, publish, receive = self.health_fixture()
        self.assertEqual(self.heartbeat(publish), ("alert", "heartbeat_missing"))
        self.assertEqual(list(Path(publish["journalDir"]).iterdir()), [])
        self.assertEqual(self.heartbeat(receive), ("alert", "heartbeat_missing"))
        self.assertEqual(list(Path(receive["inboxDir"]).iterdir()), [])

        target = runtime.notice_blob_target(TARGET)
        binding = monitor_binding(target, MONITOR)
        never_send = self.enterContext(patch("blob_reconciliation_notices.azure_blob_sink", side_effect=AssertionError))
        poll = publish_blob_once(publish["sourceDir"], publish["journalDir"], TARGET, PUBLISHER, READBACK, START)
        self.assertEqual(poll, {"published": 0, "hasMore": False})
        receive_linked_page(receive["inboxDir"], binding, lambda: START + timedelta(seconds=10),
                            lambda _: {"notices": [], "hasMore": False})
        never_send.assert_not_called()
        self.now = START + timedelta(seconds=60)
        self.assertEqual(self.heartbeat(publish), ("healthy", "heartbeat_current"))
        self.now += timedelta(microseconds=1)
        self.assertEqual(self.heartbeat(publish), ("alert", "heartbeat_overdue"))
        self.assertEqual(self.heartbeat(receive), ("healthy", "heartbeat_current"))
        self.now = START + timedelta(seconds=71)
        publish_blob_once(publish["sourceDir"], publish["journalDir"], TARGET, PUBLISHER, READBACK, self.now)
        self.assertEqual(self.heartbeat(publish), ("healthy", "heartbeat_current"))
        self.assertEqual(self.heartbeat(receive), ("alert", "heartbeat_overdue"))

    def test_heartbeat_refuses_fresh_state_from_another_route_or_replaced_source(self):
        _, publish, receive = self.health_fixture()
        publish_blob_once(publish["sourceDir"], publish["journalDir"], TARGET, PUBLISHER, READBACK, START)
        receive_linked_page(receive["inboxDir"], monitor_binding(runtime.notice_blob_target(TARGET), MONITOR),
                            lambda: START, lambda _: {"notices": [], "hasMore": False})
        for wrong in (
            publish | {"publisherClientId": MONITOR},
            receive | {"monitorClientId": READBACK},
            receive | {"target": TARGET | {"privateIp": "10.76.16.5"}},
        ):
            with self.subTest(role=wrong["mode"]), self.assertRaisesRegex(InvalidInput, "heartbeat_binding_mismatch"):
                self.heartbeat(wrong)
        source = Path(publish["sourceDir"])
        (source / STATE_FILE).rename(source / "archived")
        record(state_path(source), "healthy", None, START)
        with self.assertRaisesRegex(InvalidInput, "heartbeat_binding_mismatch"):
            self.heartbeat(publish)

    def test_health_cli_refuses_unapproved_or_expired_profile_and_does_not_change_inbox(self):
        root, _, receive = self.health_fixture()
        path = root / "profile.json"
        raw = encode(receive)
        path.write_bytes(raw)
        path.chmod(0o600)
        binding = monitor_binding(runtime.notice_blob_target(TARGET), MONITOR)
        receive_linked_page(receive["inboxDir"], binding, lambda: START, lambda _: {"notices": [], "hasMore": False})
        state = Path(receive["inboxDir"]) / runtime.RECIPIENT_FILE
        before = state.read_bytes()
        args = ["health", "receive", str(path)]
        for now, digest, expected in (
            (START, sha256(raw), (0, "healthy", "heartbeat_current")),
            (START + timedelta(seconds=61), sha256(raw), (1, "alert", "heartbeat_overdue")),
            (START, "0" * 64, (2, "invalid", "notice_runtime_profile_mismatch")),
            (START + timedelta(minutes=5), sha256(raw), (2, "invalid", "notice_runtime_expired")),
        ):
            with self.subTest(now=now, expected=expected):
                self.now = now
                code, out, error = self.cli([*args, digest])
                self.assertEqual((code, json.loads(out), error),
                                 (expected[0], {"status": expected[1], "reason": expected[2]}, ""))
                self.assertEqual(state.read_bytes(), before)
        self.publish.assert_not_called()
        self.receive.assert_not_called()

    def test_health_rechecks_profile_deadline_after_the_read(self):
        _, _, receive = self.health_fixture()
        raw = encode(receive)
        end = START + timedelta(minutes=5)
        times = iter((end - timedelta(microseconds=1), end))
        with self.assertRaisesRegex(InvalidInput, "notice_runtime_expired"):
            runtime.health("receive", raw, sha256(raw), times.__next__)

    def test_incomplete_worker_poll_does_not_hide_an_overdue_receipt(self):
        _, _, receive = self.health_fixture()
        binding = monitor_binding(runtime.notice_blob_target(TARGET), MONITOR)
        receive_linked_page(receive["inboxDir"], binding, lambda: START, lambda _: {"notices": [], "hasMore": False})
        path = Path(receive["inboxDir"]) / runtime.RECIPIENT_FILE
        self.now = START + timedelta(seconds=61)
        with closing(sqlite3.connect(path)) as worker:
            worker.execute("BEGIN IMMEDIATE")
            record_poll_success(worker, begin_poll(worker, self.now))
            self.assertEqual(self.heartbeat(receive), ("alert", "heartbeat_overdue"))
            worker.commit()
        self.assertEqual(self.heartbeat(receive), ("healthy", "heartbeat_current"))


if __name__ == "__main__":
    unittest.main()
