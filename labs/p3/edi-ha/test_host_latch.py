from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
import math
from pathlib import Path
import socket
import subprocess
import sys
from threading import Event, Thread
import unittest
from unittest.mock import Mock, patch

from host_latch import HostLatch
from systemd_binding import ServiceBinding
from test_guest_driver import Clock
from test_process_fence import A, B, HOST_A, Proof
from test_watch import uid, workspace
from watch import P2, Rejected, decode, load_sealed, wall_text
from worker_release import release_frame


class Fixture:
    credential_cookie = 9010

    def __init__(self, path):
        self.path = path
        self.clock = Clock()
        self.clock.advance(-1)
        proof = Proof()
        # A second local entry point is not exercised by all runs.
        proof.scope["paths"]["tenant-a/probe"]["alternate.service"] = {
            "host_id": HOST_A, "cgroup": "/edi.slice/alternate.service",
        }
        self.run = path / proof.scope["run_id"]
        self.plan_sha256 = proof.scope["plan_sha256"]
        self.raw = P2.json_bytes(proof.scope)
        self.pin = P2.digest(self.raw)
        self.host = {"host_id": HOST_A, **proof.scope["hosts"][HOST_A]}
        self.args = {"guest_head_sha256": proof.gate["ack_sha256"], "fence_epoch": proof.gate["fence_epoch"],
                     "aborted": False, "deadline": 5}
        self.alt = "alternate.service"
        self.calls = []
        self.launchers = {unit: self.factory(unit, uid(i)) for unit, i in ((A, 900), (self.alt, 901))}

    def factory(self, unit, invocation):
        def launch(deadline):
            self.calls.append((unit, deadline))
            return self.binding(unit, invocation)
        return launch

    def binding(self, unit, invocation):
        return ServiceBinding(self.host["boot_id"], unit, "/edi.slice/" + unit, invocation,
                              2**35 + (1 if unit == A else 2), 644, 8700, wall_text(self.clock.utc()), 222, 8900)

    def arm(self, **overrides):
        return HostLatch(self.path, self.raw, self.pin, **{
            **self.host, "launchers": self.launchers, "clock": self.clock.utc, "monotonic": self.clock.monotonic,
            **overrides,
        })

    def files(self):
        return {p.name: decode(load_sealed(p)) for p in self.run.iterdir()}

    @contextmanager
    def protected_release(self, host, binding):
        peer = Mock(family=socket.AF_UNIX, type=socket.SOCK_SEQPACKET)
        peer.send.side_effect = lambda frame, _: len(frame)
        monitor = Mock(receive_by=2.5, socket_cookie=9000)
        with patch("host_latch.StopMonitor", return_value=monitor), \
                patch("host_latch.verify_watchdog", return_value={}), \
                patch("host_latch.bind_activating_peer", return_value=binding):
            host.arm_stop(binding.unit, Mock(), receive_by=2.5, stop_by=3.5, fence_epoch=self.args["fence_epoch"],
                          watchdog=Mock())
            yield peer, monitor

    def release_writer(self, host, binding, *, claim=True):
        with self.protected_release(host, binding) as (peer, monitor):
            if claim:
                host.bind_writer_credential_socket(binding, self.credential_cookie, bind_by=1, wait_until=2.5)
            host.release(binding.unit, peer, deadline=3)
        monitor.mark_released.assert_called_once()

    def admit(self, host, binding, **override):
        return host.admit_writer_credential(binding, **{
            "socket_cookie": self.credential_cookie, "run_id": self.run.name, "plan_sha256": self.plan_sha256,
            "deadline": 2, **override,
        })


class HostLatchTests(unittest.TestCase):
    def test_scoped_unit_must_be_in_window_and_journal_is_written_before_start(self):
        with workspace() as path:
            f = Fixture(path)
            saved = f.launchers[A]

            def running(deadline):
                docs = f.files()
                self.assertEqual(docs[A + ".intent.json"]["scope_sha256"], f.pin)
                self.assertEqual(docs[A + ".intent.json"]["cgroup"], "/edi.slice/" + A)
                self.assertNotIn(A + ".started.json", docs)
                return saved(deadline)

            f.launchers[A] = running
            with f.arm() as host:
                with self.assertRaisesRegex(Rejected, "latch-admission"):
                    host.launch(A, deadline=3)
                f.clock.advance(1)
                with self.assertRaisesRegex(Rejected, "latch-unit"):
                    host.launch(B, deadline=3)
                self.assertEqual(host.launch(A, deadline=3), uid(900))
                with self.assertRaisesRegex(Rejected, "latch-admission"):
                    host.launch(A, deadline=3)
                f.clock.advance(1)
                close = host.close_admission(**f.args)
                self.assertEqual(close["status"], "closed-admission-only")
                with self.assertRaisesRegex(Rejected, "latch-admission"):
                    host.launch(f.alt, deadline=3)
                with self.assertRaisesRegex(Rejected, "latch-close-spent"):
                    host.close_admission(**{**f.args, "fence_epoch": uid(710)})
            self.assertEqual(f.calls, [(A, 3)])
            docs = f.files()
            self.assertEqual(docs[A + ".started.json"]["invocation_id"], uid(900))
            self.assertEqual((docs[A + ".started.json"]["kernel_id"], docs[A + ".started.json"]["main_process"]),
                             (2**35 + 1, "644:8700"))
            self.assertEqual(docs["closed.json"]["guest_head_sha256"], f.args["guest_head_sha256"])
            self.assertNotIn(f.alt + ".intent.json", docs)

    def test_uncertain_factory_keeps_intent_and_disables_other_units(self):
        with workspace() as path:
            f = Fixture(path)
            f.launchers[A] = lambda _: uid(900)  # A bare invocation ID is not a live binding.
            with f.arm() as host:
                f.clock.advance(1)
                with self.assertRaisesRegex(Rejected, "latch-launch-result"):
                    host.launch(A, deadline=3)
                with self.assertRaisesRegex(Rejected, "latch-admission"):
                    host.launch(f.alt, deadline=3)
                self.assertEqual(host.close_admission(**f.args)["status"], "closed-aborted")
            self.assertIn(A + ".intent.json", f.files())
            self.assertNotIn(A + ".started.json", f.files())
            self.assertEqual(f.calls, [])

    def test_refuses_stale_or_out_of_scope_live_binding(self):
        for field in ("boot_id", "cgroup", "invocation_id", "at"):
            with self.subTest(field=field), workspace() as path:
                f = Fixture(path)
                replacement = {"boot_id": uid(999), "cgroup": "/other.slice/" + A,
                               "invocation_id": f.host["supervisor_invocation_id"], "at": wall_text(f.clock.utc())}
                f.launchers[A] = lambda _: replace(f.binding(A, uid(900)), **{field: replacement[field]})
                with f.arm() as host:
                    f.clock.advance(1)
                    with self.assertRaisesRegex(Rejected, "latch-launch-result"):
                        host.launch(A, deadline=3)
                    self.assertEqual(host.close_admission(**f.args)["status"], "closed-aborted")
                self.assertNotIn(A + ".started.json", f.files())

    def test_one_kernel_object_cannot_confirm_two_units_on_the_same_host(self):
        with workspace() as path:
            f = Fixture(path)
            f.launchers[f.alt] = lambda _: replace(f.binding(f.alt, uid(901)), kernel_id=2**35 + 1)
            with f.arm() as host:
                f.clock.advance(1)
                host.launch(A, deadline=3)
                with self.assertRaisesRegex(Rejected, "latch-launch-result"):
                    host.launch(f.alt, deadline=3)
                self.assertEqual(host.close_admission(**f.args)["status"], "closed-aborted")
            self.assertNotIn(f.alt + ".started.json", f.files())

    def test_release_queues_exactly_once_and_after_durable_start_and_release_intent(self):
        with workspace() as path:
            f = Fixture(path)
            peer = Mock(family=socket.AF_UNIX, type=socket.SOCK_SEQPACKET)

            def send(payload, flags):
                docs = f.files()
                self.assertEqual(docs[A + ".started.json"]["invocation_id"], uid(900))
                self.assertEqual(docs[A + ".release-intent.json"]["socket_cookie"], 8900)
                self.assertNotIn(A + ".release-queued.json", docs)
                self.assertEqual(flags, socket.MSG_DONTWAIT)
                self.assertEqual(payload, release_frame(run_id=f.run.name, plan_sha256=f.plan_sha256,
                                                       invocation_id=uid(900), deadline=3))
                return len(payload)

            peer.send.side_effect = send
            with f.arm() as host:
                f.clock.advance(1)
                with self.assertRaisesRegex(Rejected, "latch-release-admission"):
                    host.release(A, peer, deadline=4, calibration_only=True)
                host.launch(A, deadline=3)
                with patch("host_latch.bind_activating_peer", return_value=f.binding(A, uid(900))) as rebind:
                    with self.assertRaisesRegex(Rejected, "^latch-release-stop-monitor$"):
                        host.release(A, peer, deadline=4)
                    rebind.assert_not_called()
                    self.assertNotIn(A + ".release-intent.json", f.files())
                    host.release(A, peer, deadline=4, calibration_only=True)
                    rebind.assert_called_once_with(peer, boot_id=f.host["boot_id"], unit=A, cgroup="/edi.slice/" + A,
                                                   worker_uid=222, deadline=3)
                with self.assertRaisesRegex(Rejected, "latch-release-admission"):
                    host.release(A, peer, deadline=4, calibration_only=True)
                self.assertEqual(host.close_admission(**f.args)["status"], "closed-admission-only")
            peer.send.assert_called_once()
            self.assertIn(A + ".release-queued.json", f.files())

    def test_wrong_socket_or_ambiguous_send_prevents_retry_and_clean_close(self):
        for outcome in ("another-socket", "send-error"):
            with self.subTest(outcome=outcome), workspace() as path:
                f = Fixture(path)
                peer = Mock(family=socket.AF_UNIX, type=socket.SOCK_SEQPACKET)
                peer.send.side_effect = BrokenPipeError("test disconnect")
                with f.arm() as host:
                    f.clock.advance(1)
                    host.launch(A, deadline=3)
                    fresh = f.binding(A, uid(900))
                    if outcome == "another-socket":
                        fresh = replace(fresh, socket_cookie=9000)
                    with patch("host_latch.bind_activating_peer", return_value=fresh):
                        if outcome == "another-socket":
                            with self.assertRaisesRegex(Rejected, "latch-release-binding"):
                                host.release(A, peer, deadline=3, calibration_only=True)
                            peer.send.assert_not_called()
                        else:
                            with self.assertRaises(BrokenPipeError):
                                host.release(A, peer, deadline=3, calibration_only=True)
                    with self.assertRaisesRegex(Rejected, "latch-release-admission"):
                        host.release(A, peer, deadline=3, calibration_only=True)
                    self.assertEqual(host.close_admission(**f.args)["status"], "closed-aborted")
                self.assertIn(A + ".release-intent.json", f.files())
                self.assertNotIn(A + ".release-queued.json", f.files())

    def test_writer_credential_requires_protected_release_exact_binding_and_lease(self):
        for calibration in (False, True):
            with self.subTest(calibration=calibration), workspace() as path:
                f = Fixture(path)
                with f.arm() as host:
                    f.clock.advance(1)
                    host.launch(A, deadline=3)
                    binding = f.binding(A, uid(900))
                    with self.assertRaisesRegex(Rejected, "latch-credential-admission"), f.admit(host, binding):
                        self.fail("admitted before release")
                    if calibration:
                        peer = Mock(family=socket.AF_UNIX, type=socket.SOCK_SEQPACKET)
                        peer.send.side_effect = lambda frame, _: len(frame)
                        with patch("host_latch.bind_activating_peer", return_value=binding):
                            host.release(A, peer, deadline=3, calibration_only=True)
                        with self.assertRaisesRegex(Rejected, "latch-credential-admission"), f.admit(host, binding):
                            self.fail("admitted after calibration")
                        continue
                    f.release_writer(host, binding)
                    for other, args, reason in (
                        (replace(binding, invocation_id=uid(999)), {}, "admission"),
                        (binding, {"deadline": math.nextafter(2.5, math.inf)}, "admission"),
                        (binding, {"socket_cookie": f.credential_cookie + 1}, "admission"),
                        (binding, {"plan_sha256": "a" * 64}, "scope"),
                    ):
                        with self.assertRaisesRegex(Rejected, "latch-credential-" + reason), f.admit(host, other, **args):
                            self.fail("admitted outside credential scope")
                    with f.admit(host, binding, deadline=2.5):
                        self.assertIn(A + ".release-queued.json", f.files())
                    f.clock.advance(2)
                    with self.assertRaisesRegex(Rejected, "latch-credential-admission"), f.admit(host, binding, deadline=2.5):
                        self.fail("admitted after release lease expired")

    def test_close_waits_for_admitted_delivery_and_rejects_late_delivery_immediately(self):
        with workspace() as path:
            f = Fixture(path)
            entered, finish = Event(), Event()
            with f.arm() as host, ThreadPoolExecutor(max_workers=2) as threads:
                f.clock.advance(1)
                host.launch(A, deadline=3)
                binding = f.binding(A, uid(900))
                f.release_writer(host, binding)

                def deliver():
                    with f.admit(host, binding):
                        entered.set()
                        self.assertTrue(finish.wait(2))
                        self.assertNotIn("closed.json", f.files())

                release = threads.submit(deliver)
                try:
                    self.assertTrue(entered.wait(1))
                    close = threads.submit(host.close_admission, **f.args)
                    self.assertTrue(host._stopping.wait(1))
                    self.assertNotIn("closed.json", f.files())
                    with self.assertRaisesRegex(Rejected, "latch-credential-admission"), f.admit(host, binding):
                        self.fail("admitted during closure")
                finally:
                    finish.set()
                release.result(timeout=2)
                self.assertEqual(close.result(timeout=2)["status"], "closed-admission-only")
                with self.assertRaisesRegex(Rejected, "latch-credential-admission"), f.admit(host, binding):
                    self.fail("admitted after closure")

    def test_task_gate_requires_protected_release_distinct_socket_and_wire_lease(self):
        with workspace() as path:
            f = Fixture(path)
            task_cookie = 9011
            with f.arm() as host:
                f.clock.advance(1)
                host.launch(A, deadline=3)
                binding = f.binding(A, uid(900))
                timing = {"bind_by": 1, "wait_until": 2.5}

                def admit(**overrides):
                    return host.admit_task_confirmation(binding, **{
                        "socket_cookie": task_cookie, "run_id": f.run.name, "plan_sha256": f.plan_sha256,
                        "deadline": 2, "request_ns": 2_500_000_000, **overrides,
                    })

                with self.assertRaisesRegex(Rejected, "^latch-task-gate-bind$"):
                    host.bind_task_socket(binding, task_cookie, **timing)
                with f.protected_release(host, binding) as (peer, monitor):
                    host.bind_writer_credential_socket(binding, f.credential_cookie, **timing)
                    for wrong in (binding.socket_cookie, monitor.socket_cookie, f.credential_cookie):
                        with self.assertRaisesRegex(Rejected, "^latch-task-gate-bind$"):
                            host.bind_task_socket(binding, wrong, **timing)
                    host.bind_task_socket(binding, task_cookie, **timing)
                    with self.assertRaisesRegex(Rejected, "^latch-credential-bind$"):
                        host.bind_blob_reader_credential_socket(binding, task_cookie, **timing)
                    with self.assertRaisesRegex(Rejected, "^latch-task-gate-admission$"), admit():
                        self.fail("admitted before release")
                    host.release(A, peer, deadline=2.25)
                with self.assertRaisesRegex(Rejected, "^latch-task-gate-admission$"), admit():
                    self.fail("short local wait masked an overlong request lease")
                with admit(request_ns=2_250_000_000):
                    self.assertIn(A + ".release-queued.json", f.files())
                with self.assertRaisesRegex(Rejected, "^latch-credential-admission$"), f.admit(
                    host, binding, socket_cookie=task_cookie,
                ):
                    self.fail("task socket could deliver credentials")
                host.close_admission(**f.args)
                with self.assertRaisesRegex(Rejected, "^latch-task-gate-admission$"), admit(request_ns=2_250_000_000):
                    self.fail("admitted after closure")

    def test_delivery_that_outlives_the_lease_forces_aborted_closure(self):
        with workspace() as path:
            f = Fixture(path)
            with f.arm() as host:
                f.clock.advance(1)
                host.launch(A, deadline=3)
                binding = f.binding(A, uid(900))
                f.release_writer(host, binding)
                with self.assertRaisesRegex(Rejected, "latch-credential-deadline"):
                    with f.admit(host, binding, deadline=1):
                        f.clock.advance(0.5)
                with self.assertRaisesRegex(Rejected, "latch-credential-admission"), f.admit(host, binding):
                    self.fail("admitted after uncertain delivery")
                self.assertEqual(host.close_admission(**f.args)["status"], "closed-aborted")

    def test_close_while_release_is_rebinding_prevents_queuing(self):
        with workspace() as path:
            f = Fixture(path)
            peer = Mock(family=socket.AF_UNIX, type=socket.SOCK_SEQPACKET)
            entered, proceed = Event(), Event()
            failures = []

            def rebind(*_, **__):
                entered.set()
                if not proceed.wait(2):
                    raise TimeoutError("test release")
                return f.binding(A, uid(900))

            def release():
                try:
                    host.release(A, peer, deadline=3, calibration_only=True)
                except Rejected as error:
                    failures.append(str(error))

            with f.arm() as host, patch("host_latch.bind_activating_peer", side_effect=rebind):
                f.clock.advance(1)
                host.launch(A, deadline=3)
                thread = Thread(target=release)
                thread.start()
                try:
                    self.assertTrue(entered.wait(1))
                    with self.assertRaisesRegex(Rejected, "latch-close-timeout"):
                        host.close_admission(**{**f.args, "deadline": f.clock.monotonic()})
                finally:
                    proceed.set()
                    thread.join(2)
            self.assertFalse(thread.is_alive())
            self.assertEqual(failures, ["latch-release-deadline"])
            peer.send.assert_not_called()

    def test_release_sync_failure_leaves_the_run_aborted_without_retry(self):
        for fail_before_send in (True, False):
            with self.subTest(fail_before_send=fail_before_send), workspace() as path:
                f = Fixture(path)
                peer = Mock(family=socket.AF_UNIX, type=socket.SOCK_SEQPACKET)
                peer.send.side_effect = lambda frame, _: len(frame)
                with f.arm() as host:
                    f.clock.advance(1)
                    host.launch(A, deadline=3)
                    syncs = [OSError("test sync")] if fail_before_send else [None, None, OSError("test sync")]
                    with patch("host_latch.bind_activating_peer", return_value=f.binding(A, uid(900))), \
                            patch("host_latch.os.fsync", side_effect=syncs):
                        with self.assertRaises(OSError):
                            host.release(A, peer, deadline=3, calibration_only=True)
                    with self.assertRaisesRegex(Rejected, "latch-release-admission"):
                        host.release(A, peer, deadline=3, calibration_only=True)
                    self.assertEqual(host.close_admission(**f.args)["status"], "closed-aborted")
                self.assertEqual(peer.send.call_count, int(not fail_before_send))

    def test_close_rejects_late_arrival_even_while_an_admitted_factory_is_running(self):
        with workspace() as path:
            f = Fixture(path)
            entered, release = Event(), Event()
            results, errors = [], []

            def running(deadline):
                entered.set()
                if not release.wait(2):
                    raise TimeoutError("test release")
                return f.binding(A, uid(900))

            def launch():
                try:
                    results.append(host.launch(A, deadline=3))
                except Exception as error:
                    errors.append(error)

            f.launchers[A] = running
            with f.arm() as host:
                f.clock.advance(1)
                worker = Thread(target=launch)
                worker.start()
                try:
                    self.assertTrue(entered.wait(1))
                    with self.assertRaisesRegex(Rejected, "latch-close-timeout"):
                        host.close_admission(**{**f.args, "deadline": f.clock.monotonic()})
                    with self.assertRaisesRegex(Rejected, "latch-admission"):
                        host.launch(f.alt, deadline=3)
                finally:
                    release.set()
                    worker.join(2)
                self.assertFalse(worker.is_alive())
                self.assertEqual((results, errors), ([uid(900)], []))
                self.assertNotIn("closed.json", f.files())
                with self.assertRaisesRegex(Rejected, "latch-close-spent"):
                    host.close_admission(**f.args)

    def test_process_exit_after_durable_launch_intent_cannot_rearm_or_recover_as_zero_launch(self):
        with workspace() as path:
            f = Fixture(path)
            child_code = """
import os, sys
from pathlib import Path
from test_host_latch import A, Fixture
f = Fixture(Path(sys.argv[1]))
f.launchers[A] = lambda deadline: os._exit(43)
with f.arm() as host:
    f.clock.advance(1)
    host.launch(A, deadline=3)
"""
            child = subprocess.run([sys.executable, "-B", "-c", child_code, str(path)],
                                   cwd=Path(__file__).resolve().parent, check=False, capture_output=True, timeout=5)
            self.assertEqual(child.returncode, 43, child.stderr)
            self.assertEqual(set(f.files()), {"armed.json", A + ".intent.json"})
            with self.assertRaisesRegex(Rejected, "latch-already-armed"):
                with f.arm():
                    self.fail("rearmed")

    def test_failed_intent_sync_never_calls_factory_and_cannot_rearm(self):
        with workspace() as path:
            f = Fixture(path)
            with f.arm() as host:
                f.clock.advance(1)
                with patch("host_latch.os.fsync", side_effect=OSError("test failure")):
                    with self.assertRaises(OSError):
                        host.launch(A, deadline=3)
                self.assertEqual(f.calls, [])
                self.assertEqual(host.close_admission(**f.args)["status"], "closed-aborted")
            f = Fixture(path)
            with self.assertRaisesRegex(Rejected, "latch-already-armed"):
                with f.arm():
                    self.fail("rearmed")
