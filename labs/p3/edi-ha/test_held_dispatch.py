"""Verify the held dispatch grant against broker and independent partner evidence."""

from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
import signal
import unittest
from unittest.mock import Mock, patch

import egress
import held_dispatch as dispatch
import held_writer_leaf as held
from held_credentials import LoopbackCredentials
from test_guest_preflight import NOW
from test_held_apply import CA, Fixture
from test_watch import sealed, uid, workspace
from watch import P2, Rejected, decode


BINARY = Path("/opt/edi/edi-p2-dispatch")
PYTHON = Path("/usr/bin/python3")


class DeliveryFixture(Fixture):
    def __init__(self, path):
        super().__init__(path)
        self.key = self.plan.key(1)
        self.record = self.plan.ack(1)
        self.loopback = LoopbackCredentials(
            path / "tls-ca.pem", path / "tls.pem", path / "tls-key.pem", path / "credentials.json",
            "a" * 64, "b" * 64, "c" * 64, (self.preflight.run_id, self.sha, self.preflight.invocation_id),
        )
        self.partner = Mock(pid=123)
        self.partner.poll.return_value = None
        self.partner_capture = Mock()
        self.partner_capture.ready_port.side_effect = self.partner_ready
        self.partner_capture.finish.return_value = (-signal.SIGKILL, b"", b"")
        delivery = self.record["dispatch"][0]
        self.intent = (f"edi-p3-edi-ha/v1 dispatch-started key={self.key} "
                       f"delivery_id={delivery['delivery_id']} sha256={delivery['sha256']}\n").encode()
        self.durable_intent = self.intent
        self.capture.finish.return_value = (0, b"dispatch=confirmed\n", self.intent)
        self.partner_rows = self.record["partner"]
        self.partner_file = None
        self.child.side_effect = self.children
        self.reservation = self.path / f"{self.key}-dispatch"

    def partner_ready(self, *_args, **_kwargs):
        self.writer.assert_not_called()
        return 23456

    def broker(self):
        events = self.record["broker"]
        for action, rows in (("publish", events[:2]), ("consume", events[2:])):
            path = self.path / f"{self.key}-{action}"
            path.mkdir(mode=0o700)
            P2.private_write(path / f"{self.key}-{action}.jsonl",
                             b"".join(P2.json_bytes(row) + b"\n" for row in rows))

    @contextmanager
    def children(self, args, *, work, **kwargs):
        if args[0] == PYTHON:
            path = args[-2]
            self.partner_file = path
            yield self.partner
            return
        if self.durable_intent is not None:
            sealed(work / "dispatch-intent.raw", self.durable_intent)
        if self.partner_file is not None:
            P2.private_write(self.partner_file, b"".join(P2.json_bytes(row) + b"\n" for row in self.partner_rows))
        yield self.proc

    @contextmanager
    def delivery_env(self):
        with self.environment(), patch.object(dispatch, "_verified_partner", return_value=PYTHON), \
                patch.object(egress, "_Capture", return_value=self.partner_capture), patch("ingest_apply.time", held.time), \
                patch.object(egress.os, "killpg") as kill:
            self.kill = kill
            yield

    def launcher(self, **overrides):
        return dispatch.HeldDispatch(self.plan.raw(), self.plan.cfg, **({
            "scope": self.writer_scope, "preflight": self.preflight, "acquire_writer": self.writer,
            "loopback": self.loopback, "partner_sha256": "d" * 64, "uid": self.binding.worker_uid,
            "cgroup": self.binding.cgroup, "binary": BINARY, "binary_sha256": "a" * 64,
            "ca": CA, "work": self.path,
        } | overrides))


class HeldDispatchTests(unittest.TestCase):
    def test_external_partner_is_exclusive_and_writer_caches_only_the_result(self):
        for confirmed in (True, False):
            with self.subTest(confirmed=confirmed), workspace() as path:
                f = DeliveryFixture(path)
                f.broker()
                peer = dispatch.HeldPartnerEndpoint(
                    "https://127.0.0.1:23456/deliveries", uid(991), path / "partner-ca.pem", "a" * 64,
                    path / "partner-client.pem", "b" * 64,
                )
                stage = path / "staged-client.pem"

                @contextmanager
                def material(*_args, **_kwargs):
                    f.writer.assert_not_called()
                    stage.touch()
                    try:
                        yield stage
                    finally:
                        stage.unlink()

                if not confirmed:
                    f.capture.finish.return_value = (1, b"dispatch=unknown\n", f.intent)
                with f.delivery_env(), patch.object(dispatch, "stage_partner_credentials", side_effect=material) as bind:
                    worker = f.launcher(partner=peer)
                    if confirmed:
                        self.assertEqual(worker.deliver(1, 1, deadline=3),
                                         {kind: f.record[kind] for kind in ("dispatch", "partner")})
                        self.assertEqual(decode((f.reservation / dispatch.PARTNER_RESULT).read_bytes()),
                                         f.record["partner"][0])
                    else:
                        with self.assertRaisesRegex(Rejected, "^dispatch-outcome-unknown$"):
                            worker.deliver(1, 1, deadline=3)
                        self.assertFalse((f.reservation / dispatch.PARTNER_RESULT).exists())
                    f.child.assert_called_once()
                    self.assertEqual(f.child.call_args.args[0][-6:], (
                        peer.url, peer.trust, "--partner-mtls", stage, peer.client_sha256, peer.trust_sha256,
                    ))
                    bind.assert_called_once_with(peer, unit=f.binding.cgroup.rsplit("/", 1)[-1],
                                                 uid=f.binding.worker_uid, invocation_id=f.preflight.invocation_id)
                    self.assertFalse(stage.exists())
                    f.kill.assert_not_called()
                    self.assertFalse((f.reservation / "partner.jsonl").exists())

    def test_partner_credential_rejection_prevents_grant_child_and_reservation(self):
        with workspace() as path:
            f = DeliveryFixture(path)
            f.broker()
            peer = dispatch.HeldPartnerEndpoint(
                "https://127.0.0.1:23456/deliveries", uid(991), path / "partner-ca.pem", "a" * 64,
                path / "partner-client.pem", "b" * 64,
            )
            with f.delivery_env(), patch.object(dispatch, "stage_partner_credentials",
                                                side_effect=Rejected("partner-credential-pin")):
                worker = f.launcher(partner=peer)
                with self.assertRaisesRegex(Rejected, "^partner-credential-pin$"):
                    worker.deliver(1, 1, deadline=3)
                f.writer.assert_not_called()
                f.child.assert_not_called()
                self.assertFalse(f.reservation.exists())

    def test_settled_sequence_and_bound_db_grant_to_exact_partner_receipt(self):
        with workspace() as path:
            f = DeliveryFixture(path)
            f.broker()
            with f.delivery_env():
                worker = f.launcher()
                f.child.assert_not_called()
                self.assertEqual(worker.deliver(1, 1, deadline=3),
                                 {k: f.record[k] for k in ("dispatch", "partner")})
                self.assertEqual((f.reservation / "dispatch-intent.raw").read_bytes(), f.intent)
                f.writer.assert_called_once_with("db_client_id", preflight=f.preflight, deadline=2)
                self.assertEqual(f.child.call_count, 2)
                cfg = f.plan.cfg
                call = f.child.call_args
                self.assertEqual(call.args[0], (
                    BINARY, "--p3-held-credentials-stdin", "a", cfg["db_host"], cfg["db_ip"], CA, cfg["db_client_id"],
                    f.key, "--send", "https://127.0.0.1:23456/deliveries", f.loopback.trust,
                ))
                self.assertEqual(call.kwargs, {
                    "stdin": True, "work": f.reservation,
                    "env": {**P2.CLEAN_ENV, "EDI_DEPLOYMENT_PROFILE": "production-like",
                            "EDI_P3_HA_RUN_ID": f.plan.run_id},
                })
                self.assertEqual([c[0] for c in f.capture.method_calls], ["expect_line", "send_input", "finish"])
                f.capture.expect_line.assert_called_once_with(b"held-credentials-ready\n", 2)
                envelope, limit = f.capture.send_input.call_args.args
                self.assertEqual(limit, 2)
                self.assertTrue(decode(envelope) == {
                    "version": 1, "deadline_unix_ms": NOW * 1000 + 1500, "deadline_monotonic_ns": 2_000_000_000,
                    "db": {"token": f.token(f.writer_scope.request("db_client_id", 2)), "expires_on": NOW + 1800},
                })
                f.kill.assert_called_once_with(f.partner.pid, signal.SIGKILL)

    def test_foreign_loopback_or_wrong_sequence_never_spawns_or_requests_credentials(self):
        with workspace() as path:
            f = DeliveryFixture(path)
            f.broker()
            with f.delivery_env():
                with self.assertRaisesRegex(Rejected, "^held-dispatch-loopback$"):
                    f.launcher(loopback=replace(f.loopback, _binding=(f.plan.run_id, f.sha, uid(999))))
                with self.assertRaisesRegex(Rejected, "^held-dispatch-broker-evidence$"):
                    f.launcher().deliver(1, 2, deadline=3)
                f.writer.assert_not_called()
                f.child.assert_not_called()
                self.assertFalse(f.reservation.exists())

    def test_uncertain_transport_or_wrong_partner_receipt_prevents_retry(self):
        for reason in ("send-unknown", "wrong-receipt"):
            with self.subTest(reason=reason), workspace() as path:
                f = DeliveryFixture(path)
                f.broker()
                if reason == "send-unknown":
                    f.capture.finish.return_value = (1, b"dispatch=unknown\n", f.intent)
                else:
                    f.partner_rows = [f.record["partner"][0] | {"delivery_id": uid(999)}]
                with f.delivery_env():
                    worker = f.launcher()
                    message = "dispatch-outcome-unknown" if reason == "send-unknown" else "partner-receipt"
                    with self.assertRaisesRegex(Rejected, f"^{message}$"):
                        worker.deliver(1, 1, deadline=3)
                    self.assertEqual((f.reservation / "dispatch-intent.raw").read_bytes(), f.intent)
                    with self.assertRaisesRegex(Rejected, "^held-dispatch-reserved$"):
                        worker.deliver(1, 1, deadline=3)
                    f.writer.assert_called_once()
                    self.assertEqual(f.child.call_count, 2)

    def test_confirmed_result_requires_the_exact_pre_send_original(self):
        for case in ("missing", "changed"):
            with self.subTest(case=case), workspace() as path:
                f = DeliveryFixture(path)
                f.durable_intent = None if case == "missing" else f.intent.replace(b"sha256=", b"wrong=")
                f.broker()
                with f.delivery_env():
                    step = "held-dispatch-outcome-unknown" if case == "missing" else "dispatch-intent-original"
                    with self.assertRaisesRegex(Rejected, f"^{step}$"):
                        f.launcher().deliver(1, 1, deadline=3)
                    self.assertFalse((f.reservation / "dispatch.jsonl").exists())

    def test_slow_reservation_sync_prevents_starting_either_leaf(self):
        with workspace() as path:
            f = DeliveryFixture(path)
            f.broker()
            with f.delivery_env(), patch.object(egress.os, "fsync", side_effect=lambda _: f.host.clock.advance(2)):
                with self.assertRaisesRegex(Rejected, "^deadline$"):
                    f.launcher().deliver(1, 1, deadline=3)
                self.assertTrue(f.reservation.is_dir())
                f.child.assert_not_called()
                f.writer.assert_not_called()

    def test_forward_wall_step_after_partner_ready_keeps_db_grant_unrequested(self):
        with workspace() as path:
            f = DeliveryFixture(path)
            f.broker()
            with f.delivery_env(), patch.object(held.time, "time_ns", return_value=NOW * 10**9) as wall:
                def stepped(*args, **kwargs):
                    wall.return_value += 3 * 10**9
                    return f.partner_ready(*args, **kwargs)

                f.partner_capture.ready_port.side_effect = stepped
                with self.assertRaisesRegex(Rejected, "^held-dispatch-deadline$"):
                    f.launcher().deliver(1, 1, deadline=3)
                f.writer.assert_not_called()
                f.capture.send_input.assert_not_called()
                self.assertEqual(f.child.call_count, 1)
