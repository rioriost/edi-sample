from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from datetime import datetime, timedelta, timezone
import io
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import unittest

from check_sql_watchdog_results import UNIT, evaluate
from evaluate_reconciliation import MAX_BYTES, InvalidInput
from notice_host_probe import SQL_PUBLISH_ROLE


NOW = datetime(2026, 12, 3, 0, tzinfo=timezone.utc)
LIMIT = timedelta(seconds=30)
MACHINE = "1" * 32
HEALTHY = {"status": "healthy", "roles": {
    SQL_PUBLISH_ROLE: {"status": "healthy", "reason": "health_sample_current"},
}}
ALERT = {"status": "alert", "roles": {
    SQL_PUBLISH_ROLE: {"status": "unknown", "reason": "probe_unavailable"},
}}
OPENSSL = shutil.which("openssl")
LOOPBACK = "127.0.0.1"
IO_TIMEOUT = 5


def event(age=timedelta(seconds=5), invocation="2" * 32, result=HEALTHY, *, now=NOW):
    observed = now - age
    return {
        "_MACHINE_ID": MACHINE,
        "_SYSTEMD_UNIT": UNIT,
        "_TRANSPORT": "stdout",
        "_SYSTEMD_INVOCATION_ID": invocation,
        "__REALTIME_TIMESTAMP": str(int(observed.timestamp()) * 1_000_000 + observed.microsecond),
        "MESSAGE": json.dumps(result),
    }


def jsonl(*records):
    return b"".join((json.dumps(item) + "\n").encode("ascii") for item in records)


def check_snapshot(path, as_of, age_seconds):
    result = subprocess.run(
        [sys.executable, "-EsB", str(Path(__file__).with_name("check_sql_watchdog_results.py")),
         str(path), MACHINE, as_of.isoformat().replace("+00:00", "Z"), str(age_seconds)],
        capture_output=True, timeout=IO_TIMEOUT,
    )
    return result.returncode, result.stderr, json.loads(result.stdout)


def new_identity(config, name):
    cert, key = config.with_name(f"{name}.pem"), config.with_name(f"{name}.key")
    subprocess.run(
        [OPENSSL, "req", "-new", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
         "-config", str(config), "-out", str(cert), "-keyout", str(key)],
        env={"OPENSSL_CONF": os.devnull, "LC_ALL": "C"}, check=True, capture_output=True, timeout=IO_TIMEOUT,
    )
    return cert, key


def tls_context(protocol, identity, trusted_cert):
    context = ssl.SSLContext(protocol)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_cert_chain(*identity)
    context.load_verify_locations(cafile=trusted_cert)
    return context


def receive_record(listener, context, snapshot):
    peer, _ = listener.accept()
    with peer:
        peer.settimeout(IO_TIMEOUT)
        with context.wrap_socket(peer, server_side=True) as tls, tls.makefile("rb") as stream:
            line = stream.readline(MAX_BYTES + 2)
            if not line.endswith(b"\n") or len(line) > MAX_BYTES + 1:
                raise ValueError("invalid rehearsal frame")
            snapshot.write_bytes(line)
            tls.sendall(b"\x01")


def send_record(address, context, record):
    with socket.create_connection(address, timeout=IO_TIMEOUT) as peer:
        with context.wrap_socket(peer, server_hostname=LOOPBACK) as tls:
            tls.sendall(record)
            return tls.recv(1)


class SqlWatchdogResultsTest(unittest.TestCase):
    def verdict(self, *records):
        return evaluate(io.BytesIO(jsonl(*records)), MACHINE, NOW, LIMIT)

    def test_exact_freshness_boundary_and_replays_cannot_extend_it(self):
        recent = event(age=LIMIT)
        old = event(age=LIMIT + timedelta(microseconds=1))
        self.assertEqual(self.verdict(recent), ("healthy", "watchdog_result_current"))
        self.assertEqual(self.verdict(old, old), ("alert", "watchdog_result_overdue"))
        self.assertEqual(self.verdict(), ("alert", "watchdog_result_missing"))
        with self.assertRaisesRegex(InvalidInput, "conflicting_watchdog_replay"):
            self.verdict(old, recent)

    def test_last_distinct_run_wins_by_origin_time_not_by_arrival_order(self):
        old = event(age=LIMIT)
        for result in (ALERT, {"status": "invalid", "reason": "notice_watchdog_approval_mismatch"}):
            with self.subTest(result=result):
                current = event(invocation="3" * 32, result=result)
                self.assertEqual(self.verdict(current, old, old), ("alert", "watchdog_result_unhealthy"))
        recovered = event(age=timedelta(seconds=1), invocation="4" * 32)
        self.assertEqual(self.verdict(recovered, event(result=ALERT)), ("healthy", "watchdog_result_current"))

    def test_identity_time_and_result_shape_are_checked(self):
        for change, reason in (
            ({"_MACHINE_ID": "f" * 32}, "watchdog_source_mismatch"),
            ({"_SYSTEMD_UNIT": "another.service"}, "watchdog_source_mismatch"),
            ({"_TRANSPORT": "syslog"}, "watchdog_source_mismatch"),
            ({"_SYSTEMD_INVOCATION_ID": None}, "invalid_watchdog_record"),
            ({"__REALTIME_TIMESTAMP": event(age=-timedelta(microseconds=1))["__REALTIME_TIMESTAMP"]},
             "future_watchdog_record"),
            ({"MESSAGE": json.dumps({"status": "healthy", "roles": {"publish": HEALTHY["roles"][SQL_PUBLISH_ROLE]}})},
             "invalid_watchdog_message"),
            ({"MESSAGE": '{"status":"healthy","status":"alert"}'}, "duplicate_json_key"),
        ):
            with self.subTest(change=change), self.assertRaisesRegex(InvalidInput, reason):
                self.verdict(event() | change)
        with self.assertRaisesRegex(InvalidInput, "ambiguous_watchdog_result"):
            self.verdict(event(), event(invocation="3" * 32))

    def test_cli_distinguishes_empty_snapshot_from_unreadable_or_truncated_evidence(self):
        with TemporaryDirectory(dir=".") as work:
            path = Path(work) / "results.jsonl"
            for content, code, reason in (
                (None, 2, "unreadable_watchdog_snapshot"),
                (b"", 1, "watchdog_result_missing"),
                (jsonl(event()).rstrip(b"\n"), 2, "invalid_watchdog_snapshot"),
                (jsonl(event()), 0, "watchdog_result_current"),
            ):
                if content is not None:
                    path.write_bytes(content)
                self.assertEqual(check_snapshot(path, NOW, 30), (
                    code, b"", {"status": {0: "healthy", 1: "alert", 2: "invalid"}[code], "reason": reason},
                ))


class SqlWatchdogDeliveryTest(unittest.TestCase):
    @unittest.skipUnless(OPENSSL, "openssl is required for fresh rehearsal identities")
    def test_authenticated_loopback_delivery_rejects_wrong_peers_and_expires(self):
        def now():
            return datetime.now(timezone.utc)

        with TemporaryDirectory(prefix="p3-sql-watchdog-test-", dir=".") as work, \
                socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener, \
                ThreadPoolExecutor(max_workers=1) as sink:
            work = Path(work)
            config = work / "openssl.cnf"
            config.write_text(
                "[req]\nprompt = no\ndistinguished_name = dn\nx509_extensions = leaf\n"
                "[dn]\nCN = p3-sql-watchdog-test\n"
                f"[leaf]\nbasicConstraints = critical,CA:FALSE\nsubjectAltName = IP:{LOOPBACK}\n",
                encoding="ascii",
            )
            observer, collector, other = (new_identity(config, name) for name in ("observer", "sink", "other"))
            receiver = tls_context(ssl.PROTOCOL_TLS_SERVER, collector, observer[0])
            sender = tls_context(ssl.PROTOCOL_TLS_CLIENT, observer, collector[0])
            wrong_sender = tls_context(ssl.PROTOCOL_TLS_CLIENT, other, collector[0])
            wrong_receiver = tls_context(ssl.PROTOCOL_TLS_SERVER, other, observer[0])
            snapshot = work / "results.jsonl"
            snapshot.touch(mode=0o600)
            listener.bind((LOOPBACK, 0))
            listener.listen(1)
            listener.settimeout(IO_TIMEOUT)
            address = listener.getsockname()
            max_age = 3

            observed = now()
            record = jsonl(event(timedelta(0), now=observed))
            accepted = sink.submit(receive_record, listener, receiver, snapshot)
            self.assertEqual(send_record(address, sender, record), b"\x01")
            accepted.result(timeout=IO_TIMEOUT)
            self.assertEqual(snapshot.read_bytes(), record)
            self.assertEqual(check_snapshot(snapshot, now(), max_age),
                             (0, b"", {"status": "healthy", "reason": "watchdog_result_current"}))

            forged = jsonl(event(timedelta(0), invocation="3" * 32, now=now()))
            rejected = sink.submit(receive_record, listener, receiver, snapshot)
            with suppress(ssl.SSLError, ConnectionError):
                self.assertEqual(send_record(address, wrong_sender, forged), b"")
            with self.assertRaises(ssl.SSLCertVerificationError):
                rejected.result(timeout=IO_TIMEOUT)
            self.assertEqual(snapshot.read_bytes(), record)

            rejected = sink.submit(receive_record, listener, wrong_receiver, snapshot)
            with self.assertRaises(ssl.SSLCertVerificationError):
                send_record(address, sender, forged)
            with self.assertRaises((ssl.SSLError, ConnectionError)):
                rejected.result(timeout=IO_TIMEOUT)
            self.assertEqual(snapshot.read_bytes(), record)

            expires = observed + timedelta(seconds=max_age)
            time.sleep(max(0, (expires - now()).total_seconds()) + 0.02)
            self.assertEqual(check_snapshot(snapshot, now(), max_age),
                             (1, b"", {"status": "alert", "reason": "watchdog_result_overdue"}))
