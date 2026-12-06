from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
from datetime import timedelta
import hashlib
import io
import json
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
from threading import Event
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4

import private_progress as pp
from private_calibration import utc_now


START = pp.timestamp("2026-11-28T12:00:00.000000Z")
RUN = "f31f25af-7e66-4a46-955f-3f050d4dadda"
ACK_SHA, BEGIN_SHA = "b" * 64, "c" * 64
US = timedelta(microseconds=1)
LOOPBACK = "127.0.0.1"


def plan_data(start=START, **overrides):
    return {
        "version": 1, "run_id": RUN,
        "cluster_id": f"/subscriptions/{RUN}/resourceGroups/rg-edi-horizondb-p3-edi-ha"
                      "/providers/Microsoft.HorizonDb/clusters/azhdp3edihaabcdefghijklm",
        "config_sha256": "a" * 64, "start_utc": pp.wall_text(start),
        "request_by_utc": pp.wall_text(start + timedelta(seconds=8)),
        "finish_by_utc": pp.wall_text(start + timedelta(seconds=10)),
        "sample_limit_s": 6, **overrides,
    }


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def marker(plan, *, run=RUN, pin=None, ack=None, begin=None, expiry=None, attempt="2",
           ack_sha=ACK_SHA, begin_sha=BEGIN_SHA):
    ack = ack or plan.start + timedelta(milliseconds=10)
    begin = begin or plan.start + timedelta(milliseconds=20)
    expiry = expiry or ack + timedelta(seconds=5)
    return (f"edi-p3-edi-ha-guest/v1 run_id={run} plan_sha256={pin or plan.sha256} "
            f"ack_utc={pp.wall_text(ack)} ack_sha256={ack_sha} attempt={attempt} "
            f"begin_utc={pp.wall_text(begin)} begin_sha256={begin_sha} "
            f"valid_before_utc={pp.wall_text(expiry)}")


def frame(line, emitted):
    return f"private-progress/v1 emitted_utc={pp.wall_text(emitted)} {line}\n".encode("ascii")


class SemanticsTests(unittest.TestCase):
    def setUp(self):
        raw = json.dumps(plan_data()).encode("ascii")
        self.plan = pp._plan(raw, digest(raw))
        self.emitted = START + timedelta(milliseconds=30)

    def test_receipt_age_uses_complete_frame_utc_and_exclusive_expiry(self):
        line = marker(self.plan)
        raw = frame(line, self.emitted)
        self.assertEqual(pp._verify(raw, self.plan, self.emitted)[1], 0)
        self.assertEqual(pp._verify(raw, self.plan, self.emitted + timedelta(seconds=4))[1], 4_000_000)
        for age in (-US, timedelta(seconds=4) + US):
            with self.subTest(age=age), self.assertRaisesRegex(pp.Rejected, "^frame-age$"):
                pp._verify(raw, self.plan, self.emitted + age)
        expiry = self.emitted + timedelta(seconds=1)
        raw = frame(marker(self.plan, expiry=expiry), self.emitted)
        pp._verify(raw, self.plan, expiry - US)
        with self.assertRaisesRegex(pp.Rejected, "^frame-expired$"):
            pp._verify(raw, self.plan, expiry)

    def test_marker_binds_exact_current_plan_and_rejects_noncanonical_values(self):
        for inputs, reason in (
            ({"run": str(uuid4())}, "frame-binding"), ({"pin": "f" * 64}, "frame-binding"),
            ({"ack_sha": BEGIN_SHA}, "marker-fields"), ({"begin_sha": "0" * 64}, "marker-fields"),
            ({"attempt": "1"}, "marker-fields"), ({"attempt": "33"}, "marker-fields"),
            ({"attempt": "02"}, "frame"), ({"attempt": "2.0"}, "frame"),
        ):
            with self.subTest(inputs=inputs), self.assertRaisesRegex(pp.Rejected, f"^{reason}$"):
                pp._verify(frame(marker(self.plan, **inputs), self.emitted), self.plan, self.emitted)

        valid = frame(marker(self.plan), self.emitted)
        for raw in (valid[:-1], valid + b"\xff", valid + valid, valid.replace(b"\n", b"\r\n"),
                    valid.replace(b" ack_utc=", b"  ack_utc="), b"x" * (pp._MAX_FRAME + 1)):
            with self.subTest(raw=raw[:45]), self.assertRaisesRegex(pp.Rejected, "^frame$"):
                pp._verify(raw, self.plan, self.emitted)

    def test_marker_cannot_extend_guest_or_plan_window(self):
        for inputs in ({"ack": START - US}, {"begin": self.emitted + US},
                       {"begin": START + timedelta(milliseconds=10)},
                       {"expiry": self.emitted},
                       {"expiry": START + timedelta(seconds=5, milliseconds=10) + US}):
            with self.subTest(inputs=inputs), self.assertRaisesRegex(pp.Rejected, "^marker-window$"):
                pp._verify(frame(marker(self.plan, **inputs), self.emitted), self.plan, self.emitted)
        for changes, boundary in (
            ({"sample_limit_s": 1}, START + timedelta(seconds=1, milliseconds=20)),
            ({"request_by_utc": pp.wall_text(START + timedelta(seconds=1))}, START + timedelta(seconds=1)),
        ):
            raw = json.dumps(plan_data(**changes)).encode("ascii")
            plan = pp._plan(raw, digest(raw))
            pp._verify(frame(marker(plan, expiry=boundary), self.emitted), plan, boundary - US)
            with self.assertRaisesRegex(pp.Rejected, "^marker-window$"):
                pp._verify(frame(marker(plan, expiry=boundary + US), self.emitted), plan, self.emitted)

    def test_v2_marker_uses_the_same_wire_format_with_an_exact_plan_pin(self):
        observer = {"client_id": str(uuid4()), "object_id": str(uuid4())}
        providers = {kind: {"client_id": str(uuid4()), "object_id": str(uuid4())} for kind in ("blob", "bus")}
        raw = json.dumps(plan_data(version=2, sql_observer=observer, data_observers=providers)).encode("ascii")
        plan = pp._plan(raw, digest(raw))
        pp._verify(frame(marker(plan), self.emitted), plan, self.emitted)
        with self.assertRaisesRegex(pp.Rejected, "^frame-binding$"):
            pp._verify(frame(marker(self.plan), self.emitted), plan, self.emitted)
        for data in (plan_data(sql_observer=observer), plan_data(version=2),
                     plan_data(version=2, sql_observer=observer, data_observers={"blob": observer, "bus": observer}),
                     plan_data(version=2, sql_observer={**observer, "client_id": observer["object_id"]})):
            raw = json.dumps(data).encode("ascii")
            with self.subTest(data=data), self.assertRaisesRegex(pp.Rejected, "^plan-fields$"):
                pp._plan(raw, digest(raw))

    def test_plan_and_endpoint_guards_precede_any_network(self):
        raw = json.dumps(plan_data()).encode("ascii")
        with self.assertRaisesRegex(pp.Rejected, "^plan-pin$"):
            pp._plan(raw + b" ", digest(raw))
        for changed in (
            json.dumps(plan_data(version=True)).encode(),
            json.dumps(plan_data(sample_limit_s=True)).encode(),
            json.dumps(plan_data(run_id=RUN.upper())).encode(),
            json.dumps(plan_data(finish_by_utc=pp.wall_text(START + timedelta(seconds=301)))).encode(),
            raw.replace(b'"version": 1', b'"version": 1, "version": 1'),
        ):
            with self.subTest(changed=changed), self.assertRaises(pp.Rejected):
                pp._plan(changed, digest(changed))

        pp._addresses("10.66.0.4", "10.66.0.62")
        with patch.object(pp.socket, "socket") as unopened:
            for sender, observer in (("10.66.0.0", "10.66.0.5"), ("10.66.0.3", "10.66.0.5"),
                                     ("10.66.0.4", "10.66.0.63"), ("10.66.0.4", "10.66.0.64"),
                                     ("10.66.0.4", "10.66.0.4"), ("::ffff:10.66.0.4", "10.66.0.5"),
                                     (LOOPBACK, "10.66.0.5"), ("10.66.0.4", "8.8.8.8")):
                with self.subTest(sender=sender, observer=observer):
                    with self.assertRaisesRegex(pp.Rejected, "^private-endpoints$"):
                        pp.observe(raw, plan_sha256=digest(raw), sender_ip=sender, observer_ip=observer,
                                   ca=None, cert=None, key=None, peer_sha256="b" * 64)
            unopened.assert_not_called()
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(pp.main(["--port", "443", "do-not-echo"]), 1)
        self.assertEqual(json.loads(output.getvalue()),
                         {"version": 1, "scope": pp.SCOPE, "status": "rejected", "step": "arguments"})

    def test_past_start_cannot_reopen_session_for_current_marker(self):
        raw = json.dumps(plan_data(utc_now() - timedelta(seconds=1))).encode("ascii")
        with patch.object(pp.socket, "socket") as unopened:
            with self.assertRaisesRegex(pp.Rejected, "^start-window$"):
                with pp.connect_progress(raw, plan_sha256=digest(raw), sender_ip="10.66.0.4",
                                         observer_ip="10.66.0.5", ca=None, cert=None, key=None,
                                         peer_sha256="b" * 64):
                    self.fail("connection opened after plan start")
            unopened.assert_not_called()

    def test_held_sender_rejects_early_or_expired_setup_without_opening_a_socket(self):
        mono = SimpleNamespace(monotonic=lambda: 10.0)
        policy = pp.HeldProgressPolicy(Path("ca"), Path("cert"), Path("key"), "b" * 64)
        for now, request_by, lease, reason in (
            (START - US, START + timedelta(seconds=2), 11.0, "start-window"),
            (START + timedelta(seconds=1), START + timedelta(seconds=2), 11.0, "deadline"),
            (START + timedelta(milliseconds=300), START + timedelta(milliseconds=300), 11.0, "deadline"),
            (START, START + timedelta(seconds=2), 10.0, "deadline"),
        ):
            raw = json.dumps(plan_data(request_by_utc=pp.wall_text(request_by))).encode("ascii")
            with (self.subTest(now=now, request_by=request_by, lease=lease),
                  patch.object(pp, "utc_now", return_value=now), patch.object(pp, "time", mono),
                  patch("private_calibration.utc_now", return_value=now), patch("private_calibration.time", mono),
                  patch.object(pp, "tls_context") as tls, patch.object(pp.socket, "socket") as unopened):
                with self.assertRaisesRegex(pp.Rejected, f"^{reason}$"):
                    with pp.connect_held_progress(raw, plan_sha256=digest(raw), policy=policy, deadline_monotonic=lease):
                        self.fail("connection opened outside the held handshake window")
                tls.assert_not_called()
                unopened.assert_not_called()

    def test_held_observer_only_accepts_the_fixed_direction_even_with_other_private_ips(self):
        raw = json.dumps(plan_data()).encode("ascii")
        with patch.object(pp.socket, "socket") as unopened:
            for sender, observer in (("10.66.0.5", "10.66.0.4"), ("10.66.0.4", "10.66.0.6")):
                with self.subTest(sender=sender, observer=observer):
                    with self.assertRaisesRegex(pp.Rejected, "^private-endpoints$"):
                        pp.observe(raw, plan_sha256=digest(raw), sender_ip=sender, observer_ip=observer,
                                   ca=None, cert=None, key=None, peer_sha256="b" * 64, held=True)
            unopened.assert_not_called()


def mutual_tls_fixtures(files, client_name, server_name):
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=files, capture_output=True, check=True, timeout=5)

    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-days", "1", "-subj", "/CN=Disposable Mutual TLS Test CA", "-keyout", "ca.key",
            "-out", "ca.pem", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign")
    pins = {}
    for role, name, eku, serial in (("sender", client_name, "clientAuth", "1"),
                                     ("observer", server_name, "serverAuth", "2")):
        openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-nodes", "-subj", f"/CN={name}", "-keyout", f"{role}.key", "-out", f"{role}.csr")
        (files / f"{role}.ext").write_text(
            f"subjectAltName=DNS:{name}\nextendedKeyUsage={eku}\nbasicConstraints=critical,CA:FALSE\n",
            encoding="ascii",
        )
        openssl("x509", "-req", "-in", f"{role}.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                "-set_serial", serial, "-days", "1", "-extfile", f"{role}.ext", "-out", f"{role}.pem")
        (files / f"{role}.key").chmod(0o600)
        pem = (files / f"{role}.pem").read_text(encoding="ascii")
        pins[role] = digest(ssl.PEM_cert_to_DER_cert(pem))
    return pins


@unittest.skipUnless(shutil.which("openssl") and ssl.HAS_TLSv1_3, "requires local OpenSSL TLS 1.3")
class TransportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = Path(f".private-progress-test-{uuid4().hex}")
        cls.files.mkdir(mode=0o700)
        cls.addClassCleanup(shutil.rmtree, cls.files)
        cls.pins = mutual_tls_fixtures(cls.files, pp.SENDER_NAME, pp.OBSERVER_NAME)

    def setUp(self):
        self.ready = Event()
        listen = socket.socket.listen

        def signal_listen(sock, count):
            listen(sock, count)
            # Use an ephemeral local port, not a configurable production endpoint.
            pp.PORT = sock.getsockname()[1]
            self.ready.set()

        self.enterContext(patch.object(pp, "PORT", 0))
        self.enterContext(patch.object(pp, "_addresses"))
        self.enterContext(patch.object(socket.socket, "listen", signal_listen))

    def inputs(self, role, raw, *, peer_pin=None):
        other = "observer" if role == "sender" else "sender"
        return {"plan_sha256": digest(raw), "sender_ip": LOOPBACK, "observer_ip": LOOPBACK,
                "ca": self.files / "ca.pem", "cert": self.files / f"{role}.pem",
                "key": self.files / f"{role}.key", "peer_sha256": peer_pin or self.pins[other]}

    def start_observer(self, pool, peer_pin=None, *, held=False):
        pp.PORT = 0
        self.ready.clear()
        start = utc_now() + timedelta(seconds=0.6)
        raw = json.dumps(plan_data(start, request_by_utc=pp.wall_text(start + timedelta(seconds=2)))).encode()
        plan = pp._plan(raw, digest(raw))
        future = pool.submit(pp.observe, raw, **self.inputs("observer", raw, peer_pin=peer_pin), held=held)
        self.assertTrue(self.ready.wait(timeout=1))
        return raw, plan, future

    def wait_for_marker(self, plan):
        ready_at = plan.start + timedelta(milliseconds=40)
        time.sleep(max(0, (ready_at - utc_now()).total_seconds()))
        return marker(plan, expiry=plan.request_by)

    def test_observer_receives_before_guest_exits_and_callback_cannot_replay(self):
        with ThreadPoolExecutor(1) as pool:
            raw, plan, future = self.start_observer(pool)
            with pp.connect_progress(raw, **self.inputs("sender", raw)) as progress:
                self.assertFalse(future.done())
                line = self.wait_for_marker(plan)
                progress(line)
                receipt = future.result(timeout=1)
                self.assertEqual(receipt, {
                    "version": 1, "scope": pp.SCOPE, "status": "observed", "tls": "TLSv1.3",
                    "run_id": RUN, "plan_sha256": digest(raw), "received_utc": receipt["received_utc"],
                    "validated_utc": receipt["validated_utc"],
                    "age_us": receipt["age_us"], "emitted_utc": receipt["emitted_utc"],
                    "ack_utc": pp.wall_text(plan.start + timedelta(milliseconds=10)), "ack_sha256": ACK_SHA,
                    "begin_utc": pp.wall_text(plan.start + timedelta(milliseconds=20)), "begin_sha256": BEGIN_SHA,
                    "attempt": 2, "valid_before_utc": pp.wall_text(plan.request_by),
                })
                self.assertLessEqual(0, receipt["age_us"])
                self.assertLessEqual(receipt["age_us"], 4_000_000)
                self.assertEqual(pp.timestamp(receipt["received_utc"]) - pp.timestamp(receipt["emitted_utc"]),
                                 timedelta(microseconds=receipt["age_us"]))
                self.assertEqual(pp.verify_observation(receipt, raw, digest(raw)),
                                 pp.timestamp(receipt["validated_utc"]))
                self.assertLess(pp.timestamp(receipt["received_utc"]), plan.request_by)
                with self.assertRaisesRegex(pp.Rejected, "^progress-spent$"):
                    progress(line)

    def test_listener_checks_client_pin_independently(self):
        with ThreadPoolExecutor(1) as pool:
            raw, _, future = self.start_observer(pool, peer_pin="f" * 64)
            with pp.connect_progress(raw, **self.inputs("sender", raw)):
                with self.assertRaisesRegex(pp.Rejected, "^tls-peer$"):
                    future.result(timeout=1)

    def test_held_listener_rejects_a_prestart_connect(self):
        with ThreadPoolExecutor(1) as pool, patch.multiple(pp, HELD_SENDER_IP=LOOPBACK, HELD_OBSERVER_IP=LOOPBACK):
            _, _, future = self.start_observer(pool, held=True)
            with socket.create_connection((LOOPBACK, pp.PORT), timeout=1):
                with self.assertRaisesRegex(pp.Rejected, "^start-window$"):
                    future.result(timeout=1)

    def test_held_listener_cannot_continue_tls_past_the_handshake_slot(self):
        with ThreadPoolExecutor(1) as pool, patch.multiple(pp, HELD_SENDER_IP=LOOPBACK, HELD_OBSERVER_IP=LOOPBACK):
            _, plan, future = self.start_observer(pool, held=True)
            self.wait_for_marker(plan)
            # TCP connects in time but never starts TLS and cannot hold the full marker window.
            with socket.create_connection((LOOPBACK, pp.PORT), timeout=1):
                exc = future.exception(timeout=1.5)
                self.assertIsInstance(exc, TimeoutError)

    def test_held_sender_cannot_wait_past_preflight_for_authenticated_confirmation(self):
        reached, release = Event(), Event()
        sendall = ssl.SSLSocket.sendall

        def delay_confirmation(tls, data, flags=0):
            reached.set()
            self.assertTrue(release.wait(timeout=2))
            return sendall(tls, data, flags)

        with (ThreadPoolExecutor(1) as pool, patch.multiple(pp, HELD_SENDER_IP=LOOPBACK, HELD_OBSERVER_IP=LOOPBACK),
              patch.object(ssl.SSLSocket, "sendall", delay_confirmation)):
            raw, plan, future = self.start_observer(pool, held=True)
            policy = pp.HeldProgressPolicy(self.files / "ca.pem", self.files / "sender.pem",
                                           self.files / "sender.key", self.pins["observer"])
            self.wait_for_marker(plan)
            lease = time.monotonic() + 0.2
            try:
                with self.assertRaises(TimeoutError):
                    with pp.connect_held_progress(raw, plan_sha256=digest(raw), policy=policy, deadline_monotonic=lease):
                        self.fail("admitted before observer confirmation")
                self.assertTrue(reached.is_set())
                self.assertLess(utc_now(), plan.start + timedelta(seconds=1))
            finally:
                release.set()
            self.assertIsNotNone(future.exception(timeout=1))

    def test_listener_rejects_extra_authenticated_frame_and_ragged_close(self):
        for extra in (True, False):
            with self.subTest(extra=extra), ThreadPoolExecutor(1) as pool:
                raw, plan, future = self.start_observer(pool)
                inputs = self.inputs("sender", raw)
                ctx = pp.tls_context(False, inputs["ca"], inputs["cert"], inputs["key"], inputs["peer_sha256"])
                with socket.create_connection((LOOPBACK, pp.PORT), timeout=1) as tcp:
                    with ctx.wrap_socket(tcp, server_hostname=pp.OBSERVER_NAME) as tls:
                        line = self.wait_for_marker(plan)
                        sent = frame(line, utc_now())
                        tls.sendall(sent)
                        if extra:
                            tls.sendall(sent)
                            with self.assertRaisesRegex(pp.Rejected, "^extra-frame$"):
                                future.result(timeout=1)
                if not extra:
                    with self.assertRaises((ssl.SSLEOFError, ConnectionResetError)):
                        future.result(timeout=1)


if __name__ == "__main__":
    unittest.main()
