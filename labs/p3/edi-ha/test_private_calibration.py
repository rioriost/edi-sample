import contextlib
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
import hashlib
import io
import json
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4

import private_calibration as cal


START = cal.timestamp("2026-11-28T12:00:00.000000Z")
RUN_ID = "f31f25af-7e66-4a46-955f-3f050d4dadda"
PIN = "a" * 64
US = timedelta(microseconds=1)


class ObservationTests(unittest.TestCase):
    def setUp(self):
        self.obs = cal.Observation(RUN_ID, START)

    def feed(self, phase, seconds=0, *, age=timedelta(0), mono=None):
        stamp = START + timedelta(seconds=seconds)
        self.obs.feed(cal.encode(RUN_ID, phase, stamp), stamp + age,
                      seconds + age.total_seconds() if mono is None else mono)

    def test_exact_freshness_boundary_and_full_terminal_spacing(self):
        for i in range(3):
            self.feed(str(i + 1), i * 16, age=cal.MAX_AGE)
        with self.assertRaisesRegex(cal.Rejected, "^unfinished-stream$"):
            self.obs.receipt()
        with self.assertRaisesRegex(cal.Rejected, "^frame-window$"):
            self.feed("end", 48 - 0.000001)
        self.feed("end", 48)
        receipt = self.obs.receipt()
        self.assertEqual(receipt["status"], "qualified")
        self.assertEqual([r["age_us"] for r in receipt["samples"]], [4_000_000] * 3)
        with self.assertRaisesRegex(cal.Rejected, "^extra-frame$"):
            self.feed("end", 48)

    def test_slightly_future_and_slightly_over_four_seconds_are_rejected(self):
        for age in (-US, cal.MAX_AGE + US):
            with self.subTest(age=age), self.assertRaisesRegex(cal.Rejected, "^frame-age$"):
                self.feed("1", age=age)

    def test_wrong_order_replay_window_and_run(self):
        with self.assertRaisesRegex(cal.Rejected, "^frame-window$"):
            self.feed("1", -1)
        with self.assertRaisesRegex(cal.Rejected, "^frame-order$"):
            self.feed("2")
        with self.assertRaisesRegex(cal.Rejected, "^frame-run$"):
            self.obs.feed(cal.encode(str(uuid4()), "1", START), START, 0)
        self.feed("1")
        with self.assertRaisesRegex(cal.Rejected, "^frame-order$"):
            self.feed("1", 16)
        with self.assertRaisesRegex(cal.Rejected, "^receipt-spacing$"):
            self.feed("2", 16, mono=11.999999)

    def test_wire_shape_is_fixed_ascii(self):
        raw = cal.encode(RUN_ID, "1", START)
        for bad in (raw[:-1], raw[:-1] + b"\r\n", raw + b"x", raw + raw, b"\xff" + raw,
                    raw.replace(b" 1 ", b" 01 ")):
            with self.subTest(bad=bad), self.assertRaisesRegex(cal.Rejected, "^frame$"):
                self.obs.feed(bad, START, 0)
        with self.assertRaisesRegex(cal.Rejected, "^timestamp$"):
            self.obs.feed(raw.replace(b"-11-", b"-99-"), START, 0)

    def test_cli_cannot_redirect_traffic_or_expose_bad_inputs(self):
        for source, dest, port in (("127.0.0.1", cal.OBSERVER_IP, 8443),
                                   (cal.SENDER_IP, "8.8.8.8", 8443),
                                   (cal.SENDER_IP, cal.OBSERVER_IP, 443),
                                   (cal.OBSERVER_IP, cal.SENDER_IP, 8443)):
            with self.subTest(dest=dest, port=port), self.assertRaisesRegex(cal.Rejected, "^private-endpoints$"):
                cal.validate_scope(source, dest, port, RUN_ID, PIN)
        for run in (RUN_ID.upper(), "00000000-0000-0000-0000-000000000000"):
            with self.subTest(run=run), self.assertRaisesRegex(cal.Rejected, "^run-id$"):
                cal.validate_scope(cal.SENDER_IP, cal.OBSERVER_IP, 8443, run, PIN)
        with contextlib.redirect_stdout(io.StringIO()) as output:
            status = cal.main(["--not-a-parameter", "do-not-print-me"])
        self.assertEqual(status, 1)
        self.assertEqual(json.loads(output.getvalue()),
                         {"version": 1, "scope": cal.SCOPE, "status": "rejected", "step": "arguments"})

    def test_utc_clock_jump_cannot_extend_monotonic_deadline(self):
        with patch.object(cal, "utc_now", side_effect=[START, START + timedelta(seconds=1)]), \
             patch.object(cal.time, "monotonic", side_effect=[10, 12]):
            clock = cal.Clock(START + timedelta(seconds=1))
            with self.assertRaisesRegex(cal.Rejected, "^clock-step$"):
                clock.sample(START + timedelta(seconds=2))


@unittest.skipUnless(shutil.which("openssl"), "requires OpenSSL to generate nonproduction fixtures")
class PrivateSocketTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory(prefix=".private-calibration-test-", dir=".")
        self.addCleanup(temp.cleanup)
        self.fixtures = Path(temp.name).resolve()
        self.openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                     "-nodes", "-days", "1", "-subj", "/CN=Disposable Calibration Fixture CA",
                     "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign",
                     "-keyout", "ca.key", "-out", "ca.pem")
        self.server_pin = self.issue("observer", cal.OBSERVER_NAME, "serverAuth", serial="1")
        self.client_pin = self.issue("sender", cal.SENDER_NAME, "clientAuth", serial="2")
        self.ip = "127.0.0.1"
        self.run_id = str(uuid4())

    def local_port(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reserve:
            reserve.bind((self.ip, 0))
            return reserve.getsockname()[1]

    def openssl(self, *args):
        subprocess.run(["openssl", *args], cwd=self.fixtures, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, check=True, timeout=10)

    def issue(self, role, san, eku, *, serial):
        self.openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                     "-nodes", "-subj", f"/CN={san}", "-keyout", f"{role}.key", "-out", f"{role}.csr")
        (self.fixtures / f"{role}.ext").write_text(
            f"subjectAltName=DNS:{san}\nextendedKeyUsage={eku}\nbasicConstraints=critical,CA:FALSE\n",
            encoding="ascii",
        )
        self.openssl("x509", "-req", "-in", f"{role}.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                     "-set_serial", serial, "-days", "1", "-extfile", f"{role}.ext", "-out", f"{role}.pem")
        (self.fixtures / f"{role}.key").chmod(0o600)
        pem = (self.fixtures / f"{role}.pem").read_text(encoding="ascii")
        return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()

    def context(self, server, pin, identity=None):
        role = identity or ("observer" if server else "sender")
        return cal.tls_context(server, self.fixtures / "ca.pem", self.fixtures / f"{role}.pem",
                               self.fixtures / f"{role}.key", pin)

    def test_socket_receives_three_fresh_samples_then_authenticated_close(self):
        server = self.context(True, self.client_pin)
        client = self.context(False, self.server_pin)
        port = self.local_port()
        start = cal.utc_now() + timedelta(seconds=0.4)
        with patch.object(cal, "SPACING", timedelta(seconds=0.25)), ThreadPoolExecutor(1) as pool:
            observed = pool.submit(cal.observe, server, cal.Clock(start), self.run_id, start,
                                   self.ip, self.ip, port, self.client_pin)
            sent = cal.send(client, cal.Clock(start), self.run_id, start,
                            self.ip, self.ip, port, self.server_pin)
            receipt = observed.result(timeout=5)
        self.assertEqual(sent["status"], "sent")
        self.assertEqual(receipt["status"], "qualified")
        self.assertEqual([s["seq"] for s in receipt["samples"]], [1, 2, 3])
        terminal = cal.timestamp(receipt["terminal"]["emitted_utc"])
        self.assertTrue(all(cal.timestamp(s["received_utc"]) < terminal for s in receipt["samples"]))
        self.assertGreaterEqual(terminal - cal.timestamp(receipt["samples"][-1]["emitted_utc"]),
                                timedelta(seconds=0.25))

    def test_socket_rejects_mismatched_pin_and_client_role_san(self):
        wrong_name_pin = self.issue("wrong-sender", "wrong.private-calibration.test", "clientAuth", serial="3")
        for server_expects, identity in ((PIN, None), (wrong_name_pin, "wrong-sender")):
            with self.subTest(identity=identity):
                server = self.context(True, server_expects)
                client = self.context(False, self.server_pin, identity)
                port = self.local_port()
                start = cal.utc_now() + timedelta(seconds=0.35)
                clock = cal.Clock(start)
                with ThreadPoolExecutor(1) as pool:
                    observed = pool.submit(cal.observe, server, cal.Clock(start), self.run_id, start,
                                           self.ip, self.ip, port, server_expects)
                    clock.wait(start, clock.monotonic_at(start))
                    with socket.create_connection((self.ip, port), timeout=2) as raw:
                        with client.wrap_socket(raw, server_hostname=cal.OBSERVER_NAME):
                            with self.assertRaisesRegex(cal.Rejected, "^tls-peer$"):
                                observed.result(timeout=2)

    def test_socket_requires_terminal_and_clean_close_and_rejects_trailing_data(self):
        for last in ("3", "end", "extra"):
            with self.subTest(last=last):
                server = self.context(True, self.client_pin)
                client = self.context(False, self.server_pin)
                port = self.local_port()
                start = cal.utc_now() + timedelta(seconds=0.35)
                clock = cal.Clock(start)
                with patch.object(cal, "SPACING", timedelta(seconds=0.15)), ThreadPoolExecutor(1) as pool:
                    observed = pool.submit(cal.observe, server, cal.Clock(start), self.run_id, start,
                                           self.ip, self.ip, port, self.client_pin)
                    stamp, mono = clock.wait(start, clock.monotonic_at(start))
                    with socket.create_connection((self.ip, port), timeout=2) as raw:
                        with client.wrap_socket(raw, server_hostname=cal.OBSERVER_NAME) as tls:
                            for phase in cal.PHASES:
                                tls.sendall(cal.encode(self.run_id, phase, stamp))
                                if phase == last:
                                    break
                                if phase != "end":
                                    stamp, mono = clock.wait(stamp + cal.SPACING,
                                                             mono + cal.SPACING.total_seconds())
                            if last == "extra":
                                tls.sendall(b"x")
                                with self.assertRaisesRegex(cal.Rejected, "^extra-frame$"):
                                    observed.result(timeout=2)
                    if last != "extra":
                        with self.assertRaises((ssl.SSLEOFError, ConnectionResetError)):
                            observed.result(timeout=2)
