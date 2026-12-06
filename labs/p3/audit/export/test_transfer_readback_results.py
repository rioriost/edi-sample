from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout, suppress
from datetime import timedelta
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import shutil
from signal import SIGKILL
import socket
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event
import time
import unittest
from unittest.mock import patch

from check_readback_results import MAX_SNAPSHOT_BYTES
from scheduled_readback import GateError, load_approval, utc_now
from test_check_readback_results import MACHINE, READER, event, jsonl, message
from transfer_readback_results import (
    LOOPBACK, TRANSFER_SECONDS, load_config, main, read_unit_journal, receive_exact, serve_one, tls_context,
)


OPENSSL = shutil.which("openssl")
SCRIPT = Path(__file__).with_name("transfer_readback_results.py")
EMIT = "import sys; sys.stdout.buffer.write(bytes.fromhex(sys.argv[1])); sys.stdout.flush()"


def new_identity(config, name):
    cert, key = config.with_name(f"{name}.pem"), config.with_name(f"{name}.key")
    subprocess.run(
        [OPENSSL, "req", "-new", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
         "-config", str(config), "-out", str(cert), "-keyout", str(key)],
        env={"OPENSSL_CONF": os.devnull, "LC_ALL": "C"}, check=True, capture_output=True, timeout=10,
    )
    return cert, key


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def cert_pin(cert):
    return sha256(ssl.PEM_cert_to_DER_cert(cert.read_text(encoding="ascii")))


def journal_fixture(program, *args, children=None):
    def spawn(_argv, **options):
        child = subprocess.Popen([sys.executable, "-EsB", "-c", program, *args], **options)
        if children is not None:
            children.append(child)
        return child

    return patch("transfer_readback_results.Popen", side_effect=spawn)


class JournalDeadlineTest(unittest.TestCase):
    def test_collection_deadline_covers_dripping_stdout_and_hang_after_both_pipes_close(self):
        for program in (
            "import os, time\nfor _ in range(80):\n os.write(1, b'x'); time.sleep(0.1)",
            "import os, time; os.close(1); os.close(2); time.sleep(8)",
        ):
            with self.subTest(program=program):
                children = []
                with journal_fixture(program, children=children):
                    start = time.monotonic()
                    with self.assertRaisesRegex(GateError, "^readback_transfer_timeout$"):
                        read_unit_journal(MACHINE, utc_now(), start + 0.5)
                self.assertLess(time.monotonic() - start, 2)
                self.assertEqual(children[0].wait(timeout=1), -SIGKILL)


@unittest.skipUnless(OPENSSL and ssl.HAS_TLSv1_3, "requires local OpenSSL certificates and TLS 1.3")
class ReadbackTransferTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        private = cls.enterClassContext(TemporaryDirectory(prefix="p3-worm-pull-tls-", dir="."))
        config = Path(private) / "openssl.cnf"
        config.write_text(
            "[req]\nprompt = no\ndistinguished_name = dn\nx509_extensions = leaf\n"
            "[dn]\nCN = p3-worm-readback-test\n"
            f"[leaf]\nbasicConstraints = critical,CA:FALSE\nsubjectAltName = IP:{LOOPBACK}\n",
            encoding="ascii",
        )
        cls.reader_key, cls.evaluator_key, cls.other_key = (
            new_identity(config, name) for name in ("reader", "evaluator", "other")
        )

    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory(prefix="p3-worm-pull-test-", dir=".")))
        self.reader, self.evaluator = root / "reader", root / "evaluator"
        self.now = utc_now()
        approval = json.dumps({
            "schemaVersion": 1, "checkpointSha256": "b" * 64, "readerClientId": READER,
            "expiresUtc": (self.now + timedelta(minutes=2)).isoformat(timespec="seconds").replace("+00:00", "Z"),
        }).encode("ascii")
        for bundle, own, remote in (
            (self.reader, self.reader_key, self.evaluator_key),
            (self.evaluator, self.evaluator_key, self.reader_key),
        ):
            bundle.mkdir(mode=0o700)
            shutil.copyfile(own[0], bundle / "identity.pem")
            shutil.copyfile(own[1], bundle / "identity.key")
            (bundle / "identity.key").chmod(0o600)
            shutil.copyfile(remote[0], bundle / "peer.pem")
            (bundle / "approval.json").write_bytes(approval)
            (bundle / "approval.sha256").write_text(sha256(approval) + "\n", encoding="ascii")
        self.approval = load_approval(self.reader / "approval.json", self.reader / "approval.sha256")
        self.listener = self.enterContext(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        self.listener.bind((LOOPBACK, 0))
        self.listener.listen(1)
        self.pool = self.enterContext(ThreadPoolExecutor(max_workers=1))
        self.config = {
            "schemaVersion": 1, "port": self.listener.getsockname()[1], "readerMachineId": MACHINE,
            "approvalSha256": self.approval.sha256, "checkpointSha256": self.approval.checkpoint_sha256,
            "readerCertSha256": cert_pin(self.reader_key[0]), "evaluatorCertSha256": cert_pin(self.evaluator_key[0]),
            "maxAgeSeconds": 30, "notBeforeUtc": None,
        }
        self.configure()

    def configure(self):
        data = json.dumps(self.config).encode("ascii")
        self.state = self.evaluator / f"observed-{sha256(data)}.jsonl"
        for bundle in (self.reader, self.evaluator):
            (bundle / "enrollment.json").write_bytes(data)
            (bundle / "enrollment.sha256").write_text(sha256(data) + "\n", encoding="ascii")

    def record(self, invocation="2" * 32, age=5, *, verdict=None, now=None):
        return event(timedelta(seconds=age), invocation,
                     message(approval=self.approval) if verdict is None else verdict, now=now or self.now)

    def stage(self, *records):
        (self.reader / "journal.jsonl").write_bytes(jsonl(*records))

    def start_reader(self, *, live_journal=False):
        config, approval = load_config(self.reader)
        context, peer = tls_context(self.reader, config, server=True)
        return self.pool.submit(serve_one, self.listener, self.reader, config, approval, context, peer,
                                time.monotonic() + TRANSFER_SECONDS, live_journal=live_journal)

    def start_serve_command(self, *options):
        self.listener.close()
        ready = Event()

        def serve(listener, *args, **kwargs):
            self.assertEqual(listener.getsockname(), (LOOPBACK, self.config["port"]))
            ready.set()
            return serve_one(listener, *args, **kwargs)

        self.enterContext(patch("transfer_readback_results.serve_one", side_effect=serve))
        result = self.pool.submit(main, ["serve", str(self.reader), *options])
        self.assertTrue(ready.wait(TRANSFER_SECONDS))
        return result

    def pull(self):
        result = subprocess.run(
            [sys.executable, "-EsB", str(SCRIPT), "pull", str(self.evaluator)],
            capture_output=True, timeout=TRANSFER_SECONDS + 2,
        )
        self.assertEqual(result.stderr, b"")
        report = json.loads(result.stdout)
        self.assertEqual(report["status"], {0: "healthy", 1: "alert", 2: "invalid"}[result.returncode])
        return result.returncode, report["reason"]

    def pull_records(self, *records):
        self.stage(*records)
        served = self.start_reader()
        result = self.pull()
        served.result(timeout=TRANSFER_SECONDS + 1)
        return result

    def saved(self):
        return self.state.read_bytes(), self.state.stat().st_ino, self.state.stat().st_mtime_ns

    def fixture_context(self, identity, peer, *, server):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_cert_chain(*identity)
        context.load_verify_locations(cafile=peer[0])
        return context

    def fake_reader(self, context, reply):
        self.listener.settimeout(TRANSFER_SECONDS)
        connection, _ = self.listener.accept()
        with connection:
            connection.settimeout(TRANSFER_SECONDS)
            with context.wrap_socket(connection, server_side=True) as tls:
                config, _ = load_config(self.reader)
                self.assertEqual(receive_exact(tls, len(config.request()), time.monotonic() + TRANSFER_SECONDS),
                                 config.request())
                tls.sendall(reply)
                tls.unwrap().close()

    def test_pins_both_peers_and_preserves_original_journal_fields(self):
        original = self.record()
        self.assertEqual(self.pull_records(original | {"unneededField": "not transferred"}),
                         (0, "checkpoint_verified"))
        self.assertEqual([json.loads(line) for line in self.state.read_bytes().splitlines()], [original])
        saved = self.saved()

        rejected = self.start_reader()
        context = self.fixture_context(self.other_key, self.reader_key, server=False)
        with socket.create_connection(self.listener.getsockname(), timeout=TRANSFER_SECONDS) as connection:
            with suppress(ssl.SSLError, ConnectionError):
                with context.wrap_socket(connection, server_hostname=LOOPBACK) as tls:
                    self.assertEqual(tls.recv(1), b"")
        with self.assertRaises(ssl.SSLCertVerificationError):
            rejected.result(timeout=TRANSFER_SECONDS + 1)
        self.assertEqual(self.saved(), saved)

        context = self.fixture_context(self.other_key, self.evaluator_key, server=True)
        rejected = self.pool.submit(self.fake_reader, context, b"")
        self.assertEqual(self.pull(), (2, "readback_transfer_failed"))
        with self.assertRaises((ssl.SSLError, ConnectionError)):
            rejected.result(timeout=TRANSFER_SECONDS + 1)
        self.assertEqual(self.saved(), saved)

    def test_explicit_serve_command_is_one_shot(self):
        self.stage(self.record())
        result = self.start_serve_command()
        self.assertEqual(self.pull(), (0, "checkpoint_verified"))
        self.assertEqual(result.result(timeout=TRANSFER_SECONDS + 1), 0)
        saved = self.saved()
        self.assertEqual(self.pull(), (2, "readback_transfer_failed"))
        self.assertEqual(self.saved(), saved)

    def test_live_serve_pins_the_query_and_preserves_a_record_at_the_exact_lower_bound(self):
        start = (self.now - timedelta(seconds=5)).replace(microsecond=123456)
        self.config["notBeforeUtc"] = start.isoformat().replace("+00:00", "Z")
        self.configure()
        self.stage(self.record("4" * 32, age=1))
        original = self.record(age=0, now=start)
        output = jsonl(original | {"__CURSOR": "fixture-cursor"})
        with journal_fixture(EMIT, output.hex()) as journal:
            served = self.start_serve_command("--live-journal")
            journal.assert_not_called()
            self.assertEqual(self.pull(), (0, "checkpoint_verified"))
            self.assertEqual(served.result(timeout=TRANSFER_SECONDS + 1), 0)
        journal.assert_called_once()
        self.assertEqual(journal.call_args.args[0], (
            "/usr/bin/journalctl", "--system", "--no-pager", "--output=json",
            "--output-fields=_MACHINE_ID,_SYSTEMD_UNIT,_TRANSPORT,_SYSTEMD_INVOCATION_ID,MESSAGE",
            f"--since=@{int(start.timestamp())}.123456", "--", f"_MACHINE_ID={MACHINE}",
            "_SYSTEMD_UNIT=edi-p3-audit-readback.service", "_TRANSPORT=stdout",
        ))
        self.assertEqual([json.loads(line) for line in self.state.read_bytes().splitlines()], [original])

    def test_live_mode_rejects_bad_queries_before_acquiring_a_journal(self):
        with patch("transfer_readback_results.Popen") as journal:
            for role, start, reason in (
                ("pull", None, "invalid_arguments"),
                ("serve", None, "invalid_readback_window"),
                ("serve", "1969-12-31T23:59:59Z", "invalid_readback_window"),
                ("serve", (self.now + timedelta(minutes=1)).isoformat().replace("+00:00", "Z"),
                 "invalid_readback_window"),
            ):
                with self.subTest(role=role, start=start):
                    self.config["notBeforeUtc"] = start
                    self.configure()
                    out = StringIO()
                    with redirect_stdout(out):
                        self.assertEqual(main([role, str(self.reader), "--live-journal"]), 2)
                    self.assertEqual(json.loads(out.getvalue()), {"status": "invalid", "reason": reason})

            self.config["notBeforeUtc"] = (self.now - timedelta(seconds=6)).isoformat().replace("+00:00", "Z")
            self.configure()
            enrollment, _ = load_config(self.reader)
            served = self.start_reader(live_journal=True)
            context, _ = tls_context(self.evaluator, enrollment, server=False)
            with socket.create_connection(self.listener.getsockname(), timeout=TRANSFER_SECONDS) as connection:
                with context.wrap_socket(connection, server_hostname=LOOPBACK) as tls:
                    request = enrollment.request()
                    tls.sendall(b"X" + request[1:])
            with self.assertRaisesRegex(GateError, "^invalid_readback_transfer_request$"):
                served.result(timeout=TRANSFER_SECONDS + 1)
            journal.assert_not_called()

    def test_live_journal_errors_and_empty_output_never_fall_back_to_staged_or_cached_health(self):
        start = self.now - timedelta(seconds=6)
        self.config["notBeforeUtc"] = start.isoformat().replace("+00:00", "Z")
        self.configure()
        self.assertEqual(self.pull_records(self.record()), (0, "checkpoint_verified"))
        saved = self.saved()
        fresh = self.record("3" * 32, age=1)
        self.stage(fresh)
        for program, arg, reason in (
            (EMIT + "; sys.exit(1)", jsonl(fresh).hex(), "readback_journal_failed"),
            (EMIT + "; sys.stderr.write('Permission denied\\n')", jsonl(fresh).hex(), "readback_journal_failed"),
            ("import sys, time; sys.stdout.buffer.write(b'x' * int(sys.argv[1])); "
             "sys.stdout.flush(); time.sleep(8)", str(MAX_SNAPSHOT_BYTES + 1), "invalid_readback_snapshot"),
            (EMIT, jsonl(fresh | {"_TRANSPORT": "syslog"}).hex(), "readback_source_mismatch"),
            (EMIT, jsonl(self.record(age=0, now=start - timedelta(microseconds=1))).hex(),
             "readback_journal_outside_window"),
        ):
            with self.subTest(program=program, reason=reason), journal_fixture(program, arg):
                served = self.start_reader(live_journal=True)
                self.assertEqual(self.pull()[0], 2)
                with self.assertRaisesRegex(GateError, f"^{reason}$"):
                    served.result(timeout=TRANSFER_SECONDS + 1)
                self.assertEqual(self.saved(), saved)
        with journal_fixture("pass"):
            served = self.start_reader(live_journal=True)
            self.assertEqual(self.pull(), (1, "readback_result_missing"))
            served.result(timeout=TRANSFER_SECONDS + 1)
        self.assertEqual(self.saved(), saved)

    def test_newer_failures_win_and_rollback_or_conflicting_replay_cannot_replace_observations(self):
        healthy = self.record()
        self.assertEqual(self.pull_records(healthy), (0, "checkpoint_verified"))
        saved = self.saved()
        self.assertEqual(self.pull_records(healthy, healthy), (0, "checkpoint_verified"))
        self.assertEqual(self.saved(), saved)

        failure = self.record("3" * 32, 4, verdict=message("invalid", "blob_observation_failed", self.approval))
        self.assertEqual(self.pull_records(failure, healthy), (2, "blob_observation_failed"))
        saved = self.saved()
        self.assertEqual({json.loads(line)["_SYSTEMD_INVOCATION_ID"] for line in saved[0].splitlines()},
                         {"2" * 32, "3" * 32})
        self.assertEqual(self.pull_records(healthy), (1, "readback_result_rollback"))
        self.assertEqual(self.pull_records(self.record(age=1)), (2, "conflicting_readback_replay"))
        self.assertEqual(self.pull_records(self.record("4" * 32, 4)), (2, "ambiguous_readback_result"))
        self.assertEqual(self.pull_records(), (1, "readback_result_missing"))
        self.assertEqual(self.saved(), saved)

    def test_wrong_binding_or_unbound_latest_never_qualifies_and_cannot_be_hidden_by_replaying_healthy(self):
        self.assertEqual(self.pull_records(self.record()), (0, "checkpoint_verified"))
        for offset, field in enumerate(("approvalSha256", "checkpointSha256")):
            wrong = self.record(str(3 + offset) * 32, 4 - offset,
                                verdict=message(approval=self.approval) | {field: "c" * 64})
            self.assertEqual(self.pull_records(self.record(), wrong), (1, "readback_result_binding_mismatch"))
            self.assertEqual(self.pull_records(self.record()), (1, "readback_result_rollback"))
        unbound = self.record("5" * 32, 2, verdict=message("invalid", "approval_unverifiable", None))
        self.assertEqual(self.pull_records(self.record(), unbound), (2, "readback_result_unbound"))
        self.assertEqual(self.pull_records(self.record()), (1, "readback_result_rollback"))

    def test_failed_or_incomplete_fetch_never_replaces_observation_or_returns_cached_health(self):
        self.assertEqual(self.pull_records(self.record()), (0, "checkpoint_verified"))
        saved = self.saved()
        context, _ = tls_context(self.reader, load_config(self.reader)[0], server=True)
        for reply, reason in (
            (b"\x00\x00\x00\x05{}\n", "readback_transfer_truncated"),
            ((MAX_SNAPSHOT_BYTES + 1).to_bytes(4, "big"), "invalid_readback_transfer_frame"),
            (b"\x00\x00\x00\x03{}\n", "readback_source_mismatch"),
        ):
            with self.subTest(reason=reason):
                sent = self.pool.submit(self.fake_reader, context, reply)
                self.assertEqual(self.pull(), (2, reason))
                with suppress(ssl.SSLError, ConnectionError):
                    sent.result(timeout=TRANSFER_SECONDS + 1)
                self.assertEqual(self.saved(), saved)

    def test_wall_time_not_transfer_time_expires_an_identical_replay(self):
        self.config["maxAgeSeconds"] = 2
        self.configure()
        observed = utc_now()
        original = self.record(age=0, now=observed)
        self.assertEqual(self.pull_records(original), (0, "checkpoint_verified"))
        saved = self.saved()
        limit = observed + timedelta(seconds=self.config["maxAgeSeconds"])
        time.sleep(max(0, (limit - utc_now()).total_seconds()) + 0.02)
        self.assertEqual(self.pull_records(original), (1, "readback_result_overdue"))
        self.assertEqual(self.saved(), saved)

    def test_unpinned_or_open_configuration_never_dials_reader(self):
        self.config["host"] = LOOPBACK
        self.configure()
        self.assertEqual(self.pull(), (2, "invalid_readback_transfer_config"))
        del self.config["host"]
        self.configure()
        approval = self.evaluator / "approval.json"
        approval.write_bytes(approval.read_bytes() + b"\n")
        self.assertEqual(self.pull(), (2, "invalid_readback_transfer_config"))
        self.assertFalse(self.state.exists())
        self.listener.setblocking(False)
        with self.assertRaises(BlockingIOError):
            self.listener.accept()
