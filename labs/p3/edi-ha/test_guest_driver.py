"""Synthetic guest timelines and independent bundles; no live adapters."""

import asyncio
import base64
from copy import deepcopy
from datetime import timedelta
from threading import Event
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from guest_driver import FenceProof, run_guest
from p2_evidence import P2
from test_inventory import Bundle
from test_watch import Fixture, START, sealed, uid, workspace
from watch import Rejected, decode, load_sealed, record_name, time_utc, wall_text


class Clock:
    def __init__(self):
        self.wall = self.mono = 0.5

    def advance(self, seconds):
        self.wall += seconds
        self.mono += seconds

    def utc(self):
        return START + timedelta(seconds=self.wall)

    def monotonic(self):
        return self.mono


class Session:
    def __init__(self, work, case, *, sample_limit=5, marker_at=None, fixture=None):
        fixture = self.fixture = Fixture() if fixture is None else fixture
        fixture.plan["sample_limit_s"] = sample_limit
        self.clock = Clock()
        self.plan, self.config, self.ready, self.receipts = (work / name for name in (
            "plan.json", "p2-config.json", "ready", "guest",
        ))
        sealed(self.plan, fixture.raw())
        sealed(self.config, P2.json_bytes(fixture.cfg))
        self.pin = Bundle(fixture, "ready").seal(self.ready)
        self.receipts.mkdir(mode=0o700)
        self.fence_at = time_utc(fixture.at(21))
        self.script = list(case)
        self.observed, self.driven, self.progress, self.fences = [], [], [], []
        self.admissions = []
        self.marker_at, self.marker_seen = marker_at, asyncio.Event()
        self.sql = {}
        self.active = None
        self.route_delay = 0.2
        self.fence_epoch = uid(865)
        self.attempt = SimpleNamespace(
            run_id=fixture.run_id, p2=fixture.p2,
            egress=SimpleNamespace(plan_raw=fixture.raw(), cfg=fixture.cfg),
            sql=SimpleNamespace(writer=fixture.route["writer"], start=START, observer=fixture.plan.get("sql_observer"),
                                finish=time_utc(fixture.at(25)), limit=sample_limit, observe=self.observe),
            drive=self.drive,
        )

    def observe(self, count, *, current, deadline):
        self.observed.append((count, current))
        self.clock.advance(self.route_delay)
        return deepcopy(self.fixture.route), deepcopy(self.sql)

    async def drive(self, ordinal, resume, *, deadline, mutate):
        self.driven.append((ordinal, resume, deadline))
        self.active = (ordinal, resume)
        expected_ordinal, expected_resume, outcome = self.script.pop(0)
        if (ordinal, resume) != (expected_ordinal, expected_resume):
            raise AssertionError("incorrect transition")
        try:
            began = self.clock.utc()
            if outcome != "read-only":
                def mutation(*, deadline):
                    self.admissions.append((ordinal, resume))

                mutate(mutation, deadline=self.clock.monotonic() + 1)
            if (ordinal, resume) == (self.marker_at, "ingress"):
                await asyncio.wait_for(self.marker_seen.wait(), 1)
            elif outcome != "immediate":
                await asyncio.sleep(0.01)
            self.clock.advance(0.4)
            if outcome == "unknown":
                raise RuntimeError("raw provider detail")
            if outcome == "clock-skew":
                self.clock.wall += 2
            if outcome == "late":
                self.clock.advance(self.attempt.sql.limit)
            if outcome in ("ingress", "apply"):
                row = self.fixture.transient(ordinal)
                row.update(at_stage=outcome, sql=self.fixture.snapshot(
                    self.fixture.key(ordinal), state="pending" if outcome == "ingress" else "applied",
                ))
                self.sql[row["key"]] = row["sql"]
                return "transient", row, None
            ack = self.fixture.ack(ordinal)
            self.sql[ack["key"]] = ack["sql"]
            name, body = self.fixture.p2.broker_event(ack["key"])
            peek = {"message_id": name, "body_b64": base64.b64encode(body).decode(), "body_type": "DATA",
                    "sequence": ordinal + int(outcome == "wrong-provider"),
                    "enqueued_at": wall_text(began), "peeked_at": wall_text(self.clock.utc())}
            return "ack", ack, peek
        finally:
            self.active = None

    async def fence(self, request):
        self.fences.append(request)
        if self.active is not None:
            raise AssertionError("fence invoked while driver task still active")
        self.clock.advance(0.1)
        return FenceProof(request.run_id, request.plan_sha256, request.guest_head_sha256,
                          self.fence_epoch, self.clock.utc())

    def rows(self):
        return [load_sealed(path) for path in sorted(self.receipts.iterdir())]

    def emit(self, line):
        self.progress.append((line, self.active, self.rows()))
        if self.active not in self.admissions:
            raise AssertionError("marker emitted before write admission")
        self.marker_seen.set()

    async def run(self):
        return await run_guest(
            self.plan, self.config, self.ready, self.pin, self.receipts, attempt=self.attempt,
            fence_writes=self.fence, fence_at=self.fence_at, ack_goal=3, progress=self.emit,
            clock=self.clock.utc, monotonic=self.clock.monotonic,
        )


class GuestTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        for target in ("socket.getaddrinfo", "socket.create_connection", "subprocess.Popen"):
            self.enterContext(patch(target, side_effect=AssertionError("unexpected external action")))

    async def test_forward_only_attempts_seal_provider_and_bind_live_progress_before_fence(self):
        attempts = [(1, "ingress", "ack"), (2, "ingress", "ingress"), (2, "apply", "apply"),
                    (2, "publish", "ack"), (3, "ingress", "ack")]
        with workspace() as work:
            s = Session(work, attempts, marker_at=2)
            handoff = await s.run()
            self.assertEqual([(i, stage) for i, stage, _ in s.driven], [(i, stage) for i, stage, _ in attempts])
            self.assertEqual(s.observed, [(count, (s.fixture.key(i), state)) for count, i, state in (
                (0, 1, "absent"), (1, 2, "absent"), (2, 2, "pending"), (2, 2, "applied"), (2, 3, "absent"),
            )])
            self.assertTrue(all(deadline <= s.fence_at for _, _, deadline in s.driven))
            raw = s.rows()
            self.assertEqual(sorted(path.name for path in s.receipts.iterdir()),
                             [record_name(n) for n in range(1, len(raw) + 1)])
            rows = list(map(decode, raw))
            kinds = [row["type"] for row in rows]
            self.assertEqual(kinds, ["open", "begin", "ack", "begin", "transient", "begin", "transient",
                                     "begin", "ack", "begin", "ack", "handoff"])
            plan = P2.digest(s.fixture.raw())
            self.assertEqual([row["previous_sha256"] for row in rows], [plan] + list(map(P2.digest, raw[:-1])))
            self.assertEqual([row["data"]["attempt"] for row in rows if row["type"] == "begin"], [1, 2, 3, 4, 5])
            self.assertEqual([row["provider"]["sequence"] for row in rows if row["type"] == "ack"], [1, 2, 3])
            self.assertEqual(len(s.progress), 1)
            line, active, sealed_at_emission = s.progress[0]
            self.assertEqual((active, sealed_at_emission), ((2, "ingress"), raw[:4]))
            self.assertEqual(line, (
                f"edi-p3-edi-ha-guest/v1 run_id={s.fixture.run_id} plan_sha256={plan} "
                f"ack_utc={rows[2]['at']} ack_sha256={P2.digest(raw[2])} attempt=2 "
                f"begin_utc={rows[3]['at']} begin_sha256={P2.digest(raw[3])} "
                f"valid_before_utc={wall_text(time_utc(rows[2]['at']) + timedelta(seconds=5))}"
            ))
            self.assertLess(len(line), 512)
            self.assertEqual(len(s.fences), 1)
            self.assertFalse(s.fences[0].aborted)
            self.assertEqual(s.fences[0].guest_head_sha256, P2.digest(raw[-2]))
            self.assertEqual(handoff["guest_head_sha256"], P2.digest(raw[-1]))
            self.assertEqual(handoff["fence_epoch"], s.fence_epoch)
            self.assertLess(time_utc(handoff["fenced_at"]), time_utc(handoff["inventory_before"]))
            with self.assertRaisesRegex(Rejected, "guest-receipts-not-empty"):
                await s.run()

    async def test_refuses_unpinned_baseline_without_touching_guest_or_fence(self):
        with workspace() as work:
            s = Session(work, [])
            s.pin = "0" * 64
            with self.assertRaisesRegex(Rejected, "^guest-setup$"):
                await s.run()
            self.assertEqual((s.rows(), s.observed, s.driven, s.fences), ([], [], [], []))

    async def test_invalid_or_uncertain_attempt_preserves_begin_and_fences_without_retry(self):
        for outcome in ("unknown", "wrong-provider", "late", "clock-skew"):
            with self.subTest(outcome=outcome), workspace() as work:
                s = Session(work, [(1, "ingress", outcome)])
                with self.assertRaisesRegex(Rejected, "^guest-attempt-stopped$"):
                    await s.run()
                self.assertEqual([decode(raw)["type"] for raw in s.rows()], ["open", "begin"])
                self.assertEqual((len(s.driven), len(s.fences), s.progress), (1, 1, []))
                self.assertTrue(s.fences[0].aborted)

    async def test_transient_cannot_repeat_an_earlier_stage(self):
        with workspace() as work:
            s = Session(work, [(1, "ingress", "ingress"), (1, "apply", "ingress")])
            with self.assertRaisesRegex(Rejected, "^guest-attempt-stopped$"):
                await s.run()
            self.assertEqual([decode(raw)["type"] for raw in s.rows()], ["open", "begin", "transient", "begin"])
            self.assertEqual(len(s.driven), 2)
            self.assertTrue(s.fences[0].aborted)

    async def test_resume_requires_same_independently_read_snapshot_before_drive(self):
        with workspace() as work:
            s = Session(work, [(1, "ingress", "ingress")])
            original = s.attempt.sql.observe

            def changed(*args, **kwargs):
                route, snapshots = original(*args, **kwargs)
                if snapshots:
                    snapshots[s.fixture.key(1)]["inbox"][1] = "applied"
                return route, snapshots

            s.attempt.sql.observe = changed
            with self.assertRaisesRegex(Rejected, "^guest-attempt-stopped$"):
                await s.run()
            self.assertEqual([decode(raw)["type"] for raw in s.rows()], ["open", "begin", "transient"])
            self.assertEqual(len(s.driven), 1)
            self.assertTrue(s.fences[0].aborted)

    async def test_stale_ack_completed_attempt_or_read_only_begin_cannot_emit_a_marker(self):
        scenarios = (("immediate", False), ("read-only", False), ("ack", True))
        for outcome, stale in scenarios:
            with self.subTest(outcome=outcome, stale=stale), workspace() as work:
                s = Session(work, [(i, "ingress", outcome) for i in range(1, 4)], sample_limit=8)
                if stale:
                    original = s.attempt.sql.observe

                    def delayed(*args, **kwargs):
                        if s.driven:
                            s.clock.advance(5.1)
                        return original(*args, **kwargs)

                    s.attempt.sql.observe = delayed
                with self.assertRaisesRegex(Rejected, "^guest-attempt-stopped$"):
                    await s.run()
                self.assertEqual(s.progress, [])
                self.assertTrue(s.fences[0].aborted)

    async def test_unconfirmed_fence_never_emits_a_handoff(self):
        with workspace() as work:
            s = Session(work, [(i, "ingress", "ack") for i in range(1, 4)], marker_at=2)
            s.fence_epoch = uid(808)  # Cannot reuse the baseline fence.
            with self.assertRaisesRegex(Rejected, "^guest-fence-unconfirmed$"):
                await s.run()
            self.assertEqual(decode(s.rows()[-1])["type"], "ack")
            self.assertEqual(len(s.fences), 1)

    async def test_cancellation_closes_admission_before_fence_even_with_active_executor_thread(self):
        with workspace() as work:
            s = Session(work, [])
            loop = asyncio.get_running_loop()
            started, finished = asyncio.Event(), asyncio.Event()
            release = Event()
            admissions = []
            saved_mutate = []
            original_fence = s.fence

            def running(*, deadline):
                admissions.append(("running", deadline))
                loop.call_soon_threadsafe(started.set)
                try:
                    if not release.wait(3):
                        raise AssertionError("executor not released by fence")
                finally:
                    loop.call_soon_threadsafe(finished.set)

            def late(*, deadline):
                admissions.append(("late", deadline))

            async def drive(*_, deadline, mutate):
                saved_mutate.append(mutate)
                return await asyncio.to_thread(mutate, running, deadline=99)

            async def fence(request):
                self.assertFalse(finished.is_set())
                with self.assertRaisesRegex(Rejected, "guest-write-admission"):
                    await asyncio.to_thread(saved_mutate[0], late, deadline=99)
                release.set()
                await asyncio.wait_for(finished.wait(), 1)
                return await original_fence(request)

            s.attempt.drive, s.fence = drive, fence
            task = asyncio.create_task(s.run())
            try:
                await asyncio.wait_for(started.wait(), 1)
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await asyncio.wait_for(task, 2)
            finally:
                release.set()
            self.assertEqual(admissions, [("running", 5.7)])
            self.assertEqual([decode(raw)["type"] for raw in s.rows()], ["open", "begin"])
            self.assertEqual(len(s.fences), 1)
            self.assertTrue(s.fences[0].aborted)

    async def test_cancellation_during_fence_does_not_skip_it_or_publish_handoff(self):
        with workspace() as work:
            s = Session(work, [(i, "ingress", "ack") for i in range(1, 4)], marker_at=2)
            original = s.fence
            entered, release = asyncio.Event(), asyncio.Event()

            async def fence(request):
                entered.set()
                await release.wait()
                return await original(request)

            s.fence = fence
            task = asyncio.create_task(s.run())
            await asyncio.wait_for(entered.wait(), 1)
            task.cancel()
            await asyncio.sleep(0)
            self.assertFalse(task.done())
            release.set()
            with self.assertRaises(asyncio.CancelledError):
                await task
            self.assertEqual(len(s.fences), 1)
            self.assertEqual(decode(s.rows()[-1])["type"], "ack")


if __name__ == "__main__":
    unittest.main()
