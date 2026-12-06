"""Exercise the held entry against the real guest lifecycle with synthetic adapters."""

import asyncio
from contextlib import asynccontextmanager, contextmanager, nullcontext
from datetime import timedelta
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
from threading import Event
import time
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, MagicMock, Mock, patch

import guest_bundle
import held_writer
import private_progress as pp
from guest_driver import HeldPreflight, produce, run_held_guest
from p2_evidence import P2
from test_guest_driver import Session
from test_inventory import DATA_OBSERVERS, SQL_OBSERVER
from test_private_progress import LOOPBACK, mutual_tls_fixtures
from test_watch import Fixture, sealed, uid, workspace
from watch import Rejected, decode, evidence_directory, load_sealed, time_utc, utc_now, wall_text
from worker_release import _UCred, release_frame


POLICY = pp.HeldProgressPolicy(Path("/run/ca"), Path("/run/cert"), Path("/run/key"), "a" * 64)


class LiveFixture(Fixture):
    def __init__(self, start):
        self.start = start
        super().__init__()
        self.plan.update(start_utc=self.at(0), request_by_utc=self.at(2), version=2,
                         sql_observer=SQL_OBSERVER, data_observers=DATA_OBSERVERS)

    def at(self, offset):
        return wall_text(self.start + timedelta(seconds=offset))


@contextmanager
def local_activation_files():
    def supervisor_stat(fd):
        info = os.fstat(fd)
        return SimpleNamespace(st_uid=0, **{name: getattr(info, name) for name in (
            "st_mode", "st_nlink", "st_size", "st_ctime_ns",
        )})

    local_os = Mock(wraps=os, fstat=supervisor_stat, environ=os.environ,
                    O_RDONLY=os.O_RDONLY, O_NONBLOCK=os.O_NONBLOCK, O_NOFOLLOW=os.O_NOFOLLOW)
    with patch.object(held_writer, "os", local_os), patch.object(held_writer, "root_directory", evidence_directory):
        yield


class HeldGuestTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.invocation_id = uid(111)
        self.enterContext(patch.dict(os.environ, {"INVOCATION_ID": self.invocation_id.replace("-", "")}))
        self.peer = MagicMock(family=socket.AF_UNIX, type=socket.SOCK_SEQPACKET)
        self.peer.getsockopt.return_value = _UCred.pack(100, 0, 0)
        self.peer.close.return_value = None
        self.peer.__exit__.side_effect = lambda *_: self.peer.close()
        self.enterContext(patch("worker_release.sys", SimpleNamespace(platform="linux")))
        self.enterContext(patch("worker_release.time", SimpleNamespace(monotonic_ns=lambda: 2_000_000_000)))
        self.enterContext(patch.object(socket, "SO_PEERCRED", 17, create=True))

    def prepare(self, work, *, sample_limit=5, observer=False, fixture=None):
        fixture = fixture or Fixture()
        if observer:
            fixture.plan.update(version=2, sql_observer=SQL_OBSERVER.copy())
        s = self.session = Session(work, [(i, "ingress", "ack") for i in range(1, 4)], marker_at=2,
                                   sample_limit=sample_limit, fixture=fixture)
        self.plan_raw, self.cfg_raw = load_sealed(s.plan), load_sealed(s.config)
        self.identity = {"run_id": s.fixture.run_id, "plan_sha256": P2.digest(self.plan_raw)}
        self.ready_pin = s.pin
        s.attempt.egress.config_raw = self.cfg_raw
        self.acquire = AsyncMock(return_value=s.attempt)
        self.released = []

        @asynccontextmanager
        async def assets(*args):
            try:
                yield await self.acquire(*args)
            finally:
                self.released.append(len(s.fences))

        self.factory = Mock(side_effect=assets)
        self.request_stop = AsyncMock(side_effect=s.fences.append)
        self.peer.recvmsg.return_value = self.packet()
        return s

    def activation(self, path, **options):
        data = {
            **dict.fromkeys(held_writer.PIN_NAMES, "a" * 64), **self.identity,
            "version": 1, "uid": 1234, "supervisor_pid": 100, "cgroup": "/system.slice/test.service",
            "release_deadline_monotonic_ns": time.monotonic_ns() + 5_000_000_000,
            "ready_manifest_sha256": self.ready_pin, "fence_at": wall_text(self.session.fence_at),
            "ack_goal": 3, "binary_dir": str(path.parent), "sha256": dict.fromkeys(held_writer._ASSETS, "b" * 64),
            "results": {role: {"observer_invocation": uid(200 + i), "peer_sha256": str(i) * 64,
                               **{name: str(path.parent / f"{role}-{name}") for name in ("ca", "cert", "key")}}
                        for i, role in enumerate(held_writer.ROLES, 1)},
            **options,
        }
        raw = P2.json_bytes(data)
        sealed(path, raw)
        path.chmod(0o644)
        return P2.digest(raw)

    def packet(self, **overrides):
        identity = {**self.identity, "invocation_id": self.invocation_id, "deadline": 3, **overrides}
        return release_frame(**identity), [], 0, None

    def run_held(self, **overrides):
        s = self.session
        return run_held_guest(
            s.plan, s.config, s.ready, self.ready_pin, s.receipts, release_peer=self.peer, release_deadline=4,
            attempt_factory=self.factory, request_stop=self.request_stop, fence_at=s.fence_at, ack_goal=3,
            progress=s.emit, clock=s.clock.utc, monotonic=s.clock.monotonic, **{**self.identity, **overrides},
        )

    def hold_packet(self):
        entered, send = asyncio.Event(), Event()
        loop = asyncio.get_running_loop()

        def receive(_size):
            loop.call_soon_threadsafe(entered.set)
            if not send.wait(5):
                raise AssertionError("test never released receiver")
            return self.peer.recvmsg.return_value

        self.peer.recvmsg.side_effect = receive
        return entered, send

    def assert_no_guest_work(self):
        s = self.session
        self.assertEqual((s.rows(), s.observed, s.driven, s.admissions, s.progress, s.fences),
                         ([], [], [], [], [], []))

    def test_progress_activation_is_exact_opt_in_and_pin_protected(self):
        with workspace() as work, local_activation_files():
            self.prepare(work)
            path = work / "activation.json"
            self.assertNotIn("progress", held_writer.read_activation(path, self.activation(path)))
            path = work / "progress.json"
            progress = {"ca": str(POLICY.ca), "cert": str(POLICY.cert), "key": str(POLICY.key),
                        "peer_sha256": POLICY.peer_sha256}
            pin = self.activation(path, progress=progress)
            self.assertEqual(held_writer.read_activation(path, pin)["progress"], progress)
            with self.assertRaisesRegex(Rejected, "^writer-activation-pin$"):
                held_writer.read_activation(path, "f" * 64)
            for i, row in enumerate((None, {**progress, "observer_ip": LOOPBACK},
                                     {**progress, "key": "../key"}, {**progress, "peer_sha256": "0" * 64})):
                with self.subTest(row=row):
                    path = work / f"bad-progress-{i}.json"
                    with self.assertRaises(Rejected):
                        held_writer.read_activation(path, self.activation(path, progress=row))

    @unittest.skipUnless(shutil.which("openssl") and ssl.HAS_TLSv1_3, "requires local OpenSSL TLS 1.3")
    async def test_real_held_writer_progress_waits_for_release_baseline_and_both_leaf_pins(self):
        with workspace() as tls:
            pins = mutual_tls_fixtures(tls, pp.SENDER_NAME, pp.OBSERVER_NAME)
            for valid in (True, False):
                with self.subTest(valid_client_pin=valid), workspace() as work:
                    await self.exercise_live_progress(work, tls, pins, valid)

    async def exercise_live_progress(self, work, tls, pins, valid):
        loop = asyncio.get_running_loop()
        listener_ready = asyncio.Event()
        listen = socket.socket.listen

        def listen_on_loopback(sock, count):
            listen(sock, count)
            pp.PORT = sock.getsockname()[1]
            loop.call_soon_threadsafe(listener_ready.set)

        def observe():
            receipt = pp.observe(
                self.plan_raw, plan_sha256=self.identity["plan_sha256"], held=True,
                sender_ip=LOOPBACK, observer_ip=LOOPBACK, ca=tls / "ca.pem",
                cert=tls / "observer.pem", key=tls / "observer.key",
                peer_sha256=pins["sender"] if valid else "f" * 64,
            )
            loop.call_soon_threadsafe(s.marker_seen.set)
            return receipt

        def bind(plan_raw, cfg_raw, launch, **_):
            baseline.assert_called_once()
            connect.assert_called_once()
            self.peer.close.assert_called_once()
            self.assertEqual((plan_raw, cfg_raw, s.rows()), (self.plan_raw, self.cfg_raw, []))
            self.assertEqual(connect.call_args.kwargs["deadline_monotonic"], launch.deadline_monotonic)
            return self.factory(plan_raw, cfg_raw, launch)

        def notify():
            self.assertEqual([decode(raw)["type"] for raw in s.rows()], ["open"])
            self.assertEqual(s.driven, [])

        inputs = work / "inputs"
        inputs.mkdir(mode=0o700)
        start = utc_now() + timedelta(seconds=0.7)
        s = self.prepare(inputs, fixture=LiveFixture(start))
        s.receipts = s.receipts.rename(inputs / "receipts")
        s.clock = SimpleNamespace(utc=utc_now, monotonic=time.monotonic, advance=lambda _: None)
        s.attempt.sql.start = start
        for name in ("writer_ids", "blob_reader_ids"):
            sealed(inputs / name, b"synthetic identity")
        path = work / "activation.json"
        pin = self.activation(path, progress={"ca": str(tls / "ca.pem"), "cert": str(tls / "sender.pem"),
                                              "key": str(tls / "sender.key"), "peer_sha256": pins["observer"]})
        packet_limit = time.monotonic() + (start - utc_now()).total_seconds() + 0.8
        self.peer.recvmsg.return_value = self.packet(deadline=packet_limit)
        entered, send = self.hold_packet()

        with (local_activation_files(), patch.dict(os.environ, {
                  "NOTIFY_SOCKET": held_writer.NOTIFY_PATH, "EDI_DEPLOYMENT_PROFILE": "production-like",
              }),
              patch("worker_release.time", time), patch.object(held_writer, "protected_runtime"),
              patch.object(held_writer, "connect_supervisor", side_effect=lambda path, *_args, **_kw:
                           nullcontext(self.peer if path.name == "release" else object())),
              patch.object(held_writer, "StopSender", return_value=self.request_stop),
              patch.object(held_writer, "bind_held_attempt", side_effect=bind),
              patch.object(held_writer, "_notify_ready", side_effect=notify) as ready,
              patch.object(held_writer, "print", create=True) as stdout,
              patch("guest_driver.produce", wraps=produce) as baseline,
              patch("guest_driver.connect_held_progress", wraps=pp.connect_held_progress) as connect,
              patch.multiple(pp, PORT=0, HELD_SENDER_IP=LOOPBACK, HELD_OBSERVER_IP=LOOPBACK),
              patch.object(pp, "_addresses"), patch.object(socket.socket, "listen", listen_on_loopback)):
            observation = loop.run_in_executor(None, observe)
            await asyncio.wait_for(listener_ready.wait(), 1)
            writer = asyncio.create_task(held_writer.run(path, pin))
            try:
                await asyncio.wait_for(entered.wait(), 1)
                await asyncio.sleep(max(0, (start - utc_now()).total_seconds()) + 0.025)
                baseline.assert_not_called()
                connect.assert_not_called()
                ready.assert_not_called()
                self.assert_no_guest_work()
            finally:
                send.set()

            if valid:
                result = await asyncio.wait_for(writer, 2)
                receipt = await asyncio.wait_for(observation, 1)
                ready.assert_called_once_with()
                self.assertEqual(result["status"], "guest-stop-requested")
                self.request_stop.assert_awaited_once()
                self.assertFalse(s.fences[0].aborted)
                self.assertEqual(self.released, [1])
                rows = s.rows()
                self.assertEqual((receipt["ack_sha256"], receipt["begin_sha256"], receipt["attempt"]),
                                 (P2.digest(rows[2]), P2.digest(rows[3]), 2))
                validated = pp.verify_observation(receipt, self.plan_raw, self.identity["plan_sha256"])
                self.assertLess(validated, time_utc(decode(rows[4])["at"]))
            else:
                with self.assertRaisesRegex(Rejected, "^guest-progress-preflight$"):
                    await asyncio.wait_for(writer, 2)
                with self.assertRaisesRegex(pp.Rejected, "^tls-peer$"):
                    await asyncio.wait_for(observation, 1)
                ready.assert_not_called()
                self.factory.assert_not_called()
                self.assert_no_guest_work()
            stdout.assert_not_called()
            self.assertLessEqual(connect.call_args.kwargs["deadline_monotonic"], packet_limit)

    async def test_real_guest_runs_only_after_release_from_original_snapshots(self):
        with workspace() as work:
            self.prepare(work)
            entered, send = self.hold_packet()
            s = self.session

            async def preflight(plan_raw, cfg_raw, launch):
                self.peer.__exit__.assert_called_once()
                self.peer.close.assert_called_once()
                self.assertEqual((plan_raw, cfg_raw), (self.plan_raw, self.cfg_raw))
                self.assertEqual(launch, HeldPreflight(
                    **self.identity, invocation_id=self.invocation_id, deadline_monotonic=3,
                ))
                return s.attempt

            self.acquire.side_effect = preflight

            def notify_ready():
                self.assertEqual([decode(raw)["type"] for raw in s.rows()], ["open"])
                self.assertEqual((s.observed, s.admissions, s.fences), ([], [], []))

            notify = Mock(side_effect=notify_ready)
            task = asyncio.create_task(self.run_held(notify_ready=notify))
            try:
                await asyncio.wait_for(entered.wait(), 2)
                self.factory.assert_not_called()
                notify.assert_not_called()
                self.assert_no_guest_work()
                s.plan.unlink()
                sealed(s.plan, P2.json_bytes({**s.fixture.plan, "run_id": uid(99)}))
                s.config.unlink()
                sealed(s.config, P2.json_bytes({**s.fixture.cfg, "tenant": "b"}))
            finally:
                send.set()

            stop = await task
            self.factory.assert_called_once()
            self.acquire.assert_awaited_once()
            notify.assert_called_once_with()
            self.assertEqual(self.released, [1])
            self.peer.recvmsg.assert_called_once()
            rows = s.rows()
            self.assertEqual([decode(raw)["type"] for raw in rows], ["open", "begin", "ack", "begin", "ack", "begin", "ack"])
            self.assertEqual(stop, {
                "version": 1, "status": "guest-stop-requested", **self.identity,
                "ack_sha256": P2.digest(rows[-1]), "ack_at": decode(rows[-1])["at"],
                "inventory_before": s.fixture.at(7.3),
            })
            self.assertEqual((len(s.admissions), len(s.progress), len(s.fences)), (3, 1, 1))
            self.assertEqual(s.fences[0].guest_head_sha256, stop["ack_sha256"])
            self.assertFalse(s.fences[0].aborted)

    async def test_unresolved_write_requests_abort_and_never_completes_cleanly(self):
        with workspace() as work:
            self.prepare(work)
            s = self.session
            s.script[-1] = (3, "ingress", "unknown")
            with self.assertRaisesRegex(Rejected, "^guest-attempt-stopped$"):
                await self.run_held()
            self.request_stop.assert_awaited_once()
            self.assertEqual(self.released, [1])
            rows = s.rows()
            self.assertEqual([decode(raw)["type"] for raw in rows], ["open", "begin", "ack", "begin", "ack", "begin"])
            self.assertTrue(s.fences[0].aborted)
            self.assertEqual(s.fences[0].guest_head_sha256, P2.digest(rows[-1]))

    async def test_held_worker_cannot_accept_a_handoff_proof_in_place_of_submission(self):
        with workspace() as work:
            self.prepare(work)
            s = self.session
            self.request_stop.side_effect = s.fence
            with self.assertRaisesRegex(Rejected, "^guest-stop-unconfirmed$"):
                await self.run_held()
            self.request_stop.assert_awaited_once()
            self.assertEqual(decode(s.rows()[-1])["type"], "ack")

    async def test_signal_cannot_supply_a_replacement_pin(self):
        for field, wrong in (("run_id", uid(99)), ("plan_sha256", "9" * 64)):
            with self.subTest(field=field), workspace() as work:
                self.prepare(work)
                self.peer.recvmsg.return_value = self.packet(**{field: wrong})
                with self.assertRaisesRegex(Rejected, "^guest-plan-pin$"):
                    await self.run_held(**{field: wrong})
                self.peer.recvmsg.assert_not_called()
                self.factory.assert_not_called()
                self.assert_no_guest_work()

    async def test_signal_must_match_systemd_invocation(self):
        with workspace() as work, patch("guest_driver.connect_held_progress") as connect:
            self.prepare(work)
            self.peer.recvmsg.return_value = self.packet(invocation_id=uid(99))
            with self.assertRaisesRegex(Rejected, "^worker-release-frame$"):
                await self.run_held(held_progress=POLICY)
            self.peer.close.assert_called_once()
            connect.assert_not_called()
            self.factory.assert_not_called()
            self.assert_no_guest_work()

    async def test_missing_invocation_does_not_use_packet_identity(self):
        with workspace() as work:
            self.prepare(work)
            del os.environ["INVOCATION_ID"]
            with self.assertRaisesRegex(Rejected, "^guest-invocation$"):
                await self.run_held()
            self.peer.recvmsg.assert_not_called()
            self.peer.close.assert_called_once()
            self.factory.assert_not_called()
            self.assert_no_guest_work()

    async def test_factory_cannot_bind_different_config_bytes(self):
        with workspace() as work:
            self.prepare(work)
            self.session.attempt.egress.config_raw += b"\n"
            with self.assertRaisesRegex(Rejected, "^guest-attempt-config$"):
                await self.run_held()
            self.assert_no_guest_work()
            self.assertEqual(self.released, [0])

    async def test_v2_requires_a_matching_observer_adapter_before_guest_work(self):
        for observer in (None, {**SQL_OBSERVER, "object_id": uid(132)}):
            with self.subTest(observer=observer), workspace() as work:
                self.prepare(work, observer=True)
                self.session.attempt.sql.observer = observer
                with self.assertRaisesRegex(Rejected, "^guest-setup$"):
                    await self.run_held()
                self.assert_no_guest_work()
                self.assertEqual(self.released, [0])

    async def test_valid_release_cannot_acquire_assets_without_pinned_ready_baseline(self):
        with workspace() as work, patch("guest_driver.connect_held_progress") as connect:
            self.prepare(work)
            self.ready_pin = "d" * 64
            notify = Mock()
            with self.assertRaisesRegex(Rejected, "^guest-setup$"):
                await self.run_held(notify_ready=notify, held_progress=POLICY)
            self.peer.recvmsg.assert_called_once()
            connect.assert_not_called()
            self.factory.assert_not_called()
            notify.assert_not_called()
            self.assert_no_guest_work()

    async def test_notify_failure_aborts_before_first_attempt_and_requests_independent_stop(self):
        with workspace() as work:
            self.prepare(work)
            s = self.session
            with self.assertRaisesRegex(Rejected, "^guest-attempt-stopped$"):
                await self.run_held(notify_ready=Mock(side_effect=OSError))
            self.request_stop.assert_awaited_once()
            self.assertEqual(self.released, [1])
            self.assertEqual((s.observed, s.driven, s.admissions), ([], [], []))
            row, = s.rows()
            self.assertEqual(decode(row)["type"], "open")
            self.assertTrue(s.fences[0].aborted)
            self.assertEqual(s.fences[0].guest_head_sha256, P2.digest(row))

    async def test_progress_send_failure_aborts_without_stdout_and_closes_after_stop(self):
        with workspace() as work:
            self.prepare(work)
            s = self.session
            emitted = Mock(side_effect=OSError("test TLS disconnect"))

            @contextmanager
            def progress_session():
                try:
                    yield emitted
                finally:
                    self.request_stop.assert_awaited_once()
                    self.assertTrue(s.fences[0].aborted)

            with patch("guest_driver.connect_held_progress", return_value=progress_session()):
                with self.assertRaisesRegex(Rejected, "^guest-attempt-stopped$"):
                    await self.run_held(held_progress=POLICY)
            emitted.assert_called_once()
            self.assertEqual(s.progress, [])
            rows = s.rows()
            self.assertEqual([decode(raw)["type"] for raw in rows], ["open", "begin", "ack", "begin"])
            self.assertEqual(s.fences[0].guest_head_sha256, P2.digest(rows[-1]))

    async def test_release_received_after_local_deadline_never_calls_factory(self):
        with workspace() as work:
            self.prepare(work)
            entered, send = self.hold_packet()
            task = asyncio.create_task(self.run_held())
            try:
                await asyncio.wait_for(entered.wait(), 2)
                self.session.clock.advance(4)
            finally:
                send.set()
            with self.assertRaisesRegex(Rejected, "^guest-cutoff$"):
                await task
            self.factory.assert_not_called()
            self.assert_no_guest_work()

    async def test_packet_expiry_while_checking_baseline_prevents_asset_acquisition(self):
        with workspace() as work, patch("guest_driver.connect_held_progress") as connect:
            self.prepare(work)

            def slow_baseline(*args):
                result = produce(*args)
                self.session.clock.advance(2.5)  # Packet expires; the local deadline is still 4.
                return result

            with patch("guest_driver.produce", side_effect=slow_baseline):
                with self.assertRaisesRegex(Rejected, "^guest-cutoff$"):
                    await self.run_held(held_progress=POLICY)
            self.peer.recvmsg.assert_called_once()
            connect.assert_not_called()
            self.factory.assert_not_called()
            self.assert_no_guest_work()

    async def test_factory_returning_after_packet_expiry_never_starts_edi(self):
        with workspace() as work:
            self.prepare(work)

            async def late_factory(*_):
                self.session.clock.advance(2.5)
                return self.session.attempt

            self.acquire.side_effect = late_factory
            with self.assertRaisesRegex(Rejected, "^guest-cutoff$"):
                await self.run_held()
            self.acquire.assert_awaited_once()
            self.assert_no_guest_work()
            self.assertEqual(self.released, [0])

    async def test_context_returned_by_late_factory_is_never_entered(self):
        with workspace() as work:
            self.prepare(work)
            create_context = self.factory.side_effect

            def late_factory(*args):
                self.session.clock.advance(2.5)
                return create_context(*args)

            self.factory.side_effect = late_factory
            with self.assertRaisesRegex(Rejected, "^guest-cutoff$"):
                await self.run_held()
            self.acquire.assert_not_called()
            self.assert_no_guest_work()
            self.assertEqual(self.released, [])

    async def test_slow_factory_cannot_run_past_the_ready_window(self):
        with workspace() as work:
            self.prepare(work, sample_limit=1)
            s = self.session
            ready = decode(load_sealed(s.ready / "manifest.json"))
            cutoff = time_utc(ready["fence"]["to"]) + timedelta(seconds=1)
            s.clock.advance((cutoff - s.clock.utc()).total_seconds() - 0.05)

            async def no_completion(*_):
                await asyncio.Event().wait()

            self.acquire.side_effect = no_completion
            with self.assertRaisesRegex(Rejected, "^guest-preflight-timeout$"):
                await asyncio.wait_for(self.run_held(), 2)
            self.acquire.assert_awaited_once()
            self.assert_no_guest_work()
            self.assertEqual(self.released, [0])

    async def test_cancelled_execution_submits_abort_before_releasing_assets(self):
        with workspace() as work:
            self.prepare(work)
            active = asyncio.Event()

            async def block(*args, **kwargs):
                active.set()
                await asyncio.Event().wait()

            self.session.attempt.drive = block
            task = asyncio.create_task(self.run_held())
            try:
                await asyncio.wait_for(active.wait(), 2)
            finally:
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
            self.assertEqual(self.released, [1])
            self.assertTrue(self.session.fences[0].aborted)

    async def test_cancellation_during_cleanup_waits_before_propagating(self):
        with workspace() as work:
            self.prepare(work)
            started, release, finished = (asyncio.Event() for _ in range(3))

            @asynccontextmanager
            async def assets(*_):
                try:
                    yield self.session.attempt
                finally:
                    started.set()
                    await release.wait()
                    finished.set()

            self.factory.side_effect = assets
            task = asyncio.create_task(self.run_held())
            try:
                await asyncio.wait_for(started.wait(), 2)
                self.request_stop.assert_awaited_once()
                task.cancel()
                await asyncio.sleep(0)
                task.cancel()
                await asyncio.sleep(0)
                self.assertFalse(task.done())
            finally:
                release.set()
                with self.assertRaises(asyncio.CancelledError):
                    await task
            self.assertTrue(finished.is_set())

    async def test_context_exit_cannot_suppress_rejection_or_receive_its_details(self):
        with workspace() as work:
            self.prepare(work)
            self.session.attempt.egress.config_raw += b"\n"
            context = MagicMock()
            context.__aenter__.return_value = self.session.attempt
            context.__aexit__.return_value = True
            self.factory.side_effect = None
            self.factory.return_value = context
            with self.assertRaisesRegex(Rejected, "^guest-attempt-config$"):
                await self.run_held()
            context.__aexit__.assert_awaited_once_with(None, None, None)
            self.assert_no_guest_work()

    async def test_cleanup_returning_after_timeout_cannot_report_success(self):
        with workspace() as work:
            self.prepare(work)
            context = MagicMock()
            context.__aenter__.return_value = self.session.attempt

            async def close(*_):
                try:
                    await asyncio.Event().wait()
                except asyncio.CancelledError:
                    return

            context.__aexit__.side_effect = close
            self.factory.side_effect = None
            self.factory.return_value = context
            with patch("guest_driver._ASSET_CLEANUP_SECONDS", 0.02):
                with self.assertRaisesRegex(Rejected, "^guest-attempt-cleanup-timeout$"):
                    await asyncio.wait_for(self.run_held(), 2)
            self.request_stop.assert_awaited_once()
            self.assertEqual(decode(self.session.rows()[-1])["type"], "ack")

    async def test_cancelled_wait_does_not_reach_factory_even_if_frame_arrives(self):
        with workspace() as work:
            self.prepare(work)
            entered, send = self.hold_packet()
            self.peer.shutdown.side_effect = lambda _: send.set()
            closed = asyncio.Event()
            loop = asyncio.get_running_loop()
            self.peer.close.side_effect = lambda: loop.call_soon_threadsafe(closed.set)
            task = asyncio.create_task(self.run_held())
            try:
                await asyncio.wait_for(entered.wait(), 2)
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
                self.peer.shutdown.assert_called_once_with(socket.SHUT_RDWR)
                await asyncio.wait_for(closed.wait(), 2)
                self.peer.close.assert_called_once()
                self.factory.assert_not_called()
                self.assert_no_guest_work()
            finally:
                send.set()


class HeldGuestBundleTest(unittest.TestCase):
    def test_explicit_guest_bundle_imports_held_entry_in_isolated_python(self):
        with workspace() as work:
            output, staged = work / "output", work / "staged"
            plan = guest_bundle.build(output)
            archive = (output / plan["archive"]["name"]).read_bytes()
            scripts = guest_bundle.P2_BUNDLE["render_scripts"](
                archive, staged, source_files=guest_bundle.SOURCE_FILES,
            )
            for name, script in scripts.items():
                with self.subTest(script=name):
                    result = subprocess.run(["/bin/bash"], input=script, capture_output=True, timeout=15)
                    self.assertEqual(result.returncode, 0, result.stderr)
            root = staged / plan["archive"]["sha256"] / "workspace"
            for name in ("held_writer.py", "native_runtime.py", "prepare-sdk.sh", "requirements-noble-amd64.lock",
                         "sdk_runtime.py", "worker_task_gate.py"):
                with self.subTest(runtime_asset=name):
                    relative = f"labs/p3/edi-ha/{name}"
                    self.assertEqual((root / relative).read_bytes(), (guest_bundle.ROOT / relative).read_bytes())
            for name in ("host_task_gate.py", "host_task_inventory.py", "child_reap.py"):
                with self.subTest(supervisor_only=name):
                    self.assertFalse((root / "labs" / "p3" / "edi-ha" / name).exists())
            result = subprocess.run(
                [sys.executable, "-I", "-B", "-c",
                 "import sys; sys.path.insert(0, sys.argv[1]); from guest_driver import run_held_guest; "
                 "from worker_stop import StopSender; from held_credentials import bind_loopback, gateway_credentials; "
                 "from sql_observer_reads import ObserverSqlReads; from sql_observer_results import SqlResultReads; "
                 "from blob_observer_reads import BlobObserverReads; from blob_observer_results import BlobResultReads; "
                 "from bus_observer_reads import BusObserverReads; "
                 "from bus_observer_results import BusResultReads; "
                 "from held_attempt import bind_held_attempt; from held_writer import run as run_held_writer; "
                 "from held_data_observer import serve_held_blob_observer, serve_held_bus_observer; "
                 "from held_apply import HeldApply; from held_dispatch import HeldDispatch; "
                 "from held_egress import HeldEgress; from worker_task_gate import TaskGate; "
                 "from held_sql_observer import serve_held_sql_observer; "
                 "from writer_credential_channel import blob_reader_token_client, writer_token_client; "
                 "from observer_credential_channel import observer_token_client; from inventory import sql_statement; "
                 "assert 'payload_sha256' in sql_statement(observer=True)",
                 str(root / "labs/p3/edi-ha")], capture_output=True, timeout=15,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
