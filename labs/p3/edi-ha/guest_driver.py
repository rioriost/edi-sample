"""Serial P3 guest adapter and held-worker entry. No CLI or ARM actions."""

import asyncio
from contextlib import AbstractAsyncContextManager, AsyncExitStack, ExitStack, suppress
from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import partial
import math
import os
import re
import socket
from threading import Lock
import time
import uuid

from inventory import broker_inventory, produce
from p2_evidence import P2, fixture_key
from private_progress import HeldProgressPolicy, Rejected as ProgressRejected, connect_held_progress
from watch import (EMPTY, MAX_ATTEMPTS, MAX_INPUT, Rejected, Watch, check, decode,
                   evidence_directory, load_sealed, record_name, same, seal_record, time_utc, utc_now, wall_text)
from worker_release import wait_for_release


_FRESH = timedelta(seconds=5)
_ABORT_FENCE_SECONDS = 5
_ASSET_CLEANUP_SECONDS = 5


@dataclass(frozen=True)
class FenceRequest:
    run_id: str
    plan_sha256: str
    guest_head_sha256: str
    aborted: bool
    deadline_monotonic: float


@dataclass(frozen=True)
class FenceProof:
    """Trusted adapter's observation after all writes/in-flight work are fenced."""

    run_id: str
    plan_sha256: str
    guest_head_sha256: str
    epoch: str
    at: datetime


@dataclass(frozen=True)
class HeldPreflight:
    """Identity and deadline of a validated launch, not a credential."""

    run_id: str
    plan_sha256: str
    invocation_id: str
    deadline_monotonic: float


def _utc(value):
    return isinstance(value, datetime) and value.utcoffset() == timedelta(0)


class _Clock:
    def __init__(self, clock, monotonic):
        self.wall, self.mono = clock, monotonic
        self.origin = self.last = (clock(), monotonic())
        check(_utc(self.origin[0]) and math.isfinite(self.origin[1]), "guest-clock")

    def now(self):
        wall, mono = self.wall(), self.mono()
        check(_utc(wall) and wall >= self.last[0] and self.last[1] <= mono < math.inf
              and abs((wall - self.origin[0]).total_seconds() - (mono - self.origin[1])) <= 1,
              "guest-clock")
        self.last = wall, mono
        return self.last

    def project(self, wall):
        return self.origin[1] + (wall - self.origin[0]).total_seconds()

    def remaining(self, wall_limit, mono_limit):
        wall, mono = self.now()
        seconds = min((wall_limit - wall).total_seconds(), mono_limit - mono)
        check(seconds > 0, "guest-cutoff")
        return seconds


class _Receipts:
    def __init__(self, fd, watch):
        self.fd = fd
        self.run_id = watch.run_id
        self.plan = self.head = watch.hashes[0]
        self.number = 0
        self.at = None

    def append(self, kind, at, data, *, provider=None):
        check(self.number < 2 * MAX_ATTEMPTS + 2 and (self.at is None or self.at < at), "guest-receipt-order")
        row = {"version": 1, "type": kind, "at": wall_text(at), "run_id": self.run_id,
               "plan_sha256": self.plan, "previous_sha256": self.head, "data": data}
        if provider is not None:
            row["provider"] = provider
        raw = P2.json_bytes(row)
        check(len(raw) <= MAX_INPUT, "guest-receipt-size")
        seal_record(self.fd, record_name(self.number + 1), raw)
        self.at, self.head, self.number = at, P2.digest(raw), self.number + 1
        return self.head


class _WriteDrain:
    """Local admission barrier; never substitutes for the independent host fence."""

    def __init__(self, monotonic):
        self.monotonic = monotonic
        self.lock = Lock()
        self.closed = self.active = False
        self.pending = None

    def reserve(self, cutoff, on_admit):
        with self.lock:
            check(not self.closed and self.pending is None, "guest-write-admission")
            self.pending = object()
            return partial(self._execute, self.pending, cutoff, on_admit)

    def _execute(self, ticket, cutoff, on_admit, operation, *args, deadline):
        # Check in the executor thread, not before submitting to its queue.
        deadline = min(deadline, cutoff)
        with self.lock:
            check(not self.closed and not self.active and self.pending is ticket
                  and self.monotonic() < deadline, "guest-write-admission")
            self.active = True
        try:
            if on_admit is not None:
                on_admit()
            return operation(*args, deadline=deadline)
        finally:
            with self.lock:
                self.active = False

    def resolve(self):
        with self.lock:
            check(not self.closed and not self.active and self.pending is not None, "guest-write-unresolved")
            self.pending = None

    def close(self):
        with self.lock:
            self.closed = True
            return self.pending is None and not self.active


async def _sample(watch, attempt, receipts, clock, fence_at, ack_goal, progress, writes):
    last_ack = None
    resume_sql = None
    marked = False
    activity_mono = clock.project(watch.activity)
    while len(watch.samples) < ack_goal:
        # A route observation is read-only and independently uses the same SQL
        # scope. Attempt.drive rechecks the full progression before any write.
        check(watch.attempts < MAX_ATTEMPTS, "guest-attempt-bound")
        ordinal = len(watch.samples) + 1
        key = fixture_key(watch.run_id, ordinal)
        resume = watch.resume
        state = {"ingress": "absent", "apply": "pending", "publish": "applied"}[resume]
        start_by = min(watch.activity + watch.limit, fence_at)
        if not marked:
            start_by = min(start_by, watch.request_by)
        start_mono = min(clock.project(start_by), activity_mono + watch.limit.total_seconds())
        async with asyncio.timeout(clock.remaining(start_by, start_mono)):
            observed, snapshots = await asyncio.to_thread(
                attempt.sql.observe, ordinal - int(state == "absent"),
                current=(key, state), deadline=start_mono,
            )
        watch.check_route(observed)
        expected = watch.inventory["sql"].copy()
        if resume_sql is not None:
            expected[key] = resume_sql
        check(same(snapshots, expected), "guest-sql-drift")
        clock.remaining(start_by, start_mono)
        began, began_mono = clock.last
        begin = {"key": key, "attempt": watch.attempts + 1, "resume": resume,
                 "writer": observed["writer"], "db_tls": observed["db_tls"]}
        watch.begin(begin, began)
        begin_sha = receipts.append("begin", began, begin)
        clock.remaining(start_by, start_mono)
        until = min(began + watch.limit, fence_at)
        until_mono = min(clock.project(until), began_mono + watch.limit.total_seconds())
        awaiting_admission = not marked and last_ack is not None and resume == "ingress"
        admitted = asyncio.Event() if awaiting_admission else None
        loop = asyncio.get_running_loop()
        mutate = writes.reserve(until_mono, partial(loop.call_soon_threadsafe, admitted.set) if admitted else None)

        async with asyncio.timeout(clock.remaining(until, until_mono)), asyncio.TaskGroup() as group:
            task = group.create_task(attempt.drive(ordinal, resume, deadline=until, mutate=mutate))
            if admitted is not None:
                waiting = group.create_task(admitted.wait())
                await asyncio.wait((waiting, task), return_when=asyncio.FIRST_COMPLETED)
                waiting.cancel()
            if admitted is not None and admitted.is_set() and not task.done():
                ack_at, ack_mono, ack_sha = last_ack
                valid_before = min(ack_at + _FRESH, until, watch.request_by)
                now, mono = clock.now()
                fresh_mono = min(ack_mono + _FRESH.total_seconds(), until_mono, clock.project(watch.request_by))
                if now < valid_before and mono < fresh_mono:
                    valid_before = min(valid_before, now + timedelta(seconds=fresh_mono - mono))
                    progress(
                        f"edi-p3-edi-ha-guest/v1 run_id={watch.run_id} plan_sha256={receipts.plan} "
                        f"ack_utc={wall_text(ack_at)} ack_sha256={ack_sha} attempt={watch.attempts} "
                        f"begin_utc={wall_text(began)} begin_sha256={begin_sha} "
                        f"valid_before_utc={wall_text(valid_before)}"
                    )
                    marked = True
        kind, data, provider = task.result()
        clock.remaining(until, until_mono)
        at, activity_mono = clock.last
        check(kind in ("ack", "transient"), "guest-attempt-result")
        watch.result(kind, data, at)
        if kind == "ack":
            peek, = broker_inventory([provider], watch.p2, [key], began, at)
            check(peek == watch.inventory["broker"][-1], "guest-provider-binding")
        else:
            check(provider is None, "guest-transient-egress")
        sha = receipts.append(kind, at, data, provider=provider)
        clock.remaining(until, until_mono)
        writes.resolve()
        last_ack = (at, activity_mono, sha) if kind == "ack" and resume == "ingress" else None
        resume_sql = data["sql"] if kind == "transient" else None
    check(marked, "guest-no-progress")
    return min(watch.finish, watch.activity + watch.limit), activity_mono + watch.limit.total_seconds()


async def _finish_critical(operation, cancelled_error):
    task = asyncio.create_task(operation)
    interrupted = False
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            interrupted = True
    check(not task.cancelled(), cancelled_error)
    return task.result(), interrupted


async def _stop_once(stop, request, monotonic):
    async def bounded():
        async with asyncio.timeout(max(0, request.deadline_monotonic - monotonic())):
            return await stop(request)

    return await _finish_critical(bounded(), "guest-fence-unconfirmed")


async def _release_attempt(exit_context):
    async def bounded():
        clock = asyncio.get_running_loop().time
        deadline = clock() + _ASSET_CLEANUP_SECONDS
        async with asyncio.timeout_at(deadline):
            await exit_context(None, None, None)
        check(clock() < deadline, "guest-attempt-cleanup-timeout")

    try:
        _, interrupted = await _finish_critical(bounded(), "guest-attempt-cleanup-unconfirmed")
    except TimeoutError:
        raise Rejected("guest-attempt-cleanup-timeout") from None
    if interrupted:
        raise asyncio.CancelledError


def _load_inputs(plan_path, config_path):
    try:
        raw = load_sealed(plan_path, limit=8192)
        cfg_raw = load_sealed(config_path, limit=8192)
        cfg = P2.config(config_path)
        check(cfg == decode(cfg_raw) and cfg_raw == load_sealed(config_path, limit=8192), "guest-config")
        return raw, cfg_raw, cfg, Watch(raw, cfg)
    except (Rejected, OSError, P2.Failure, ValueError, TypeError, RecursionError):
        raise Rejected("guest-setup") from None


def _systemd_invocation():
    value = os.environ.get("INVOCATION_ID", "")
    check(re.fullmatch(r"[a-f0-9]{32}", value), "guest-invocation")
    invocation = uuid.UUID(hex=value)
    check(invocation.int != 0, "guest-invocation")
    return str(invocation)


async def run_held_guest(plan_path, config_path, ready_dir, ready_manifest_sha256, receipt_dir, *,
                         run_id, plan_sha256, release_peer, release_deadline, attempt_factory,
                         request_stop, fence_at, ack_goal, progress, notify_ready=None,
                         held_progress: HeldProgressPolicy | None = None,
                         clock=utc_now, monotonic=time.monotonic):
    """Run the guest from an audited, still-held systemd ExecStart.

    Get the expected run ID, exact plan SHA-256 and ready pin independently of
    the release packet and the inputs being checked. Take ownership of the
    original connected supervisor seqpacket socket and use its host monotonic
    clock for ``release_deadline``. Read the manager's ``INVOCATION_ID`` from
    the trusted ExecStart environment; its presence is not proof of systemd.

    Before the packet is consumed and the socket closed, the caller must not
    acquire data-plane assets, start children or signal readiness. After the
    signal and the fresh independent baseline have passed, the runner enters
    the async context returned by ``attempt_factory(plan_bytes, config_bytes,
    preflight)``. The factory itself must not block or acquire assets. Entry
    uses the bound invocation and the earlier of the authenticated expiry and
    baseline/plan cutoff. It yields the Attempt built from the same snapshots
    (use sealed private copies for path-based adapters), and must unwind
    partial acquisition on failure or cancellation. Entry must not start
    EDI writes, including in background tasks.

    If ``held_progress`` is supplied, establish its fixed, one-shot private
    session after verification of the release and baseline, under the same
    preflight deadline and before attempt setup. It replaces ``progress``
    without fallback. Setup failure does not admit work; a failed emission
    after admission takes the existing abort/stop path.

    After entry succeeds, the runner always calls context exit as a cleanup
    only, even after rejection or cancellation. Exit runs in a separate
    task, must not require task-local state, gets no outcome details, and
    cannot suppress the outcome. After admission, the independent stop
    request always precedes cleanup. Cleanup is cooperatively bounded and
    does not prove child/thread termination or revoke credentials.
    The handshake does not establish OS/credential isolation or authorize a
    production launch.

    ``await request_stop(FenceRequest)`` only submits a one-way request to
    the independent supervisor and returns None. It must not wait for the
    enclosing cgroup to disappear. The audited ExecStart must wait for the
    supervisor to stop it after a clean request; it must not exit early and
    create a removal before latch closure. The supervisor needs an
    independent stop deadline even if submission fails or no request arrives.
    If supplied, ``notify_ready`` runs after successful setup and the durable
    open receipt, before the first attempt. It must not block.
    This worker never emits a fence proof or inventory handoff.
    """
    with ExitStack() as before_wait:
        before_wait.callback(release_peer.close)
        invocation_id = _systemd_invocation()
        raw, cfg_raw, cfg, watch = _load_inputs(plan_path, config_path)
        check((run_id, plan_sha256) == (watch.run_id, watch.hashes[0]), "guest-plan-pin")
        clocks = _Clock(clock, monotonic)
        check(type(release_deadline) in (float, int) and 0 < release_deadline < math.inf, "guest-release-deadline")
        release_limit = min(release_deadline, clocks.project(watch.request_by))
        clocks.remaining(watch.request_by, release_limit)
        receiver = asyncio.get_running_loop().run_in_executor(
            None, partial(wait_for_release, release_peer, run_id=run_id, plan_sha256=plan_sha256,
                          invocation_id=invocation_id, deadline=release_limit),
        )
        before_wait.pop_all()  # The receiver owns the socket until it exits.
    try:
        cutoff_ns = await asyncio.shield(receiver)
    except asyncio.CancelledError:
        with suppress(OSError):
            release_peer.shutdown(socket.SHUT_RDWR)
        receiver.add_done_callback(lambda done: None if done.cancelled() else done.exception())
        raise

    # Round down when projecting an authenticated integer cutoff on the float clock.
    packet_limit = cutoff_ns / 1_000_000_000
    numerator, denominator = packet_limit.as_integer_ratio()
    if numerator * 1_000_000_000 > cutoff_ns * denominator:
        packet_limit = math.nextafter(packet_limit, -math.inf)
    clocks.remaining(watch.request_by, packet_limit)

    async def prepare(assets):
        cutoff = min(watch.request_by, watch.activity + watch.limit)
        deadline = min(packet_limit, clocks.project(cutoff))
        preflight = HeldPreflight(run_id, plan_sha256, invocation_id, deadline)
        clocks.remaining(cutoff, deadline)
        sink = progress
        if held_progress is not None:
            try:
                sink = assets.enter_context(connect_held_progress(
                    raw, plan_sha256=preflight.plan_sha256, policy=held_progress,
                    deadline_monotonic=preflight.deadline_monotonic,
                ))
            except (ProgressRejected, OSError, ValueError):
                raise Rejected("guest-progress-preflight") from None
            clocks.remaining(cutoff, deadline)
        context = attempt_factory(raw, cfg_raw, preflight)
        check(isinstance(context, AbstractAsyncContextManager), "guest-attempt-context")
        exit_context = context.__aexit__
        try:
            async with asyncio.timeout(clocks.remaining(cutoff, deadline)):
                attempt = await context.__aenter__()
                assets.push_async_callback(_release_attempt, exit_context)
        except TimeoutError:
            raise Rejected("guest-preflight-timeout") from None
        clocks.remaining(cutoff, deadline)
        check(getattr(getattr(attempt, "egress", None), "config_raw", None) == cfg_raw, "guest-attempt-config")
        return attempt, sink

    def admitted():
        clocks.remaining(min(watch.request_by, watch.activity + watch.limit), packet_limit)
        if notify_ready is not None:
            notify_ready()

    return await _run_guest(raw, cfg, watch, ready_dir, ready_manifest_sha256, receipt_dir, prepare=prepare,
                            stop=request_stop, held=True, fence_at=fence_at, ack_goal=ack_goal, clocks=clocks,
                            admitted=admitted if notify_ready is not None or held_progress is not None else None)


async def run_guest(plan_path, config_path, ready_dir, ready_manifest_sha256, receipt_dir, *,
                    attempt, fence_writes, fence_at, ack_goal, progress,
                    clock=utc_now, monotonic=time.monotonic):
    """Run exactly one guest session from a separately pinned zero inventory.

    Pass sealed plan/P2 config files, the independent `inventory` ready
    bundle and its out-of-band pin, and an empty owner-only 0700 receipt dir.
    `attempt` is an already preflighted `Attempt` (including its read-only
    SQL adapter); this lower-level runner does not bind or acquire live
    assets and is not authorization for a writable production launch.
    `ack_goal` is a planned count (3–32), not a claim about role reversal.
    `fence_at` is an absolute UTC write/fence cutoff strictly between
    request-by and finish. Stop all writes by then and budget for independent
    final inventory. Run on a trusted local filesystem with exclusive
    coordinator ownership and pre-synchronized UTC. UTC/monotonic drift
    exceeding one second stops the run, but does not test synchronization
    with a remote observer. There is no cross-guest lock or crash recovery.

    `progress(line)` is a trusted fast sink (e.g. print with flush). At most
    one line, without a trailing newline, binds a recent complete fresh ACK
    to the next sealed ingress begin after write admission. It is not
    approval to POST, evidence a DB write reached the server, or evidence
    the attempt is still in flight when retrieved. No ARM data is read.

    `await fence_writes(FenceRequest)` must independently block all writers,
    including child/thread work surviving coroutine cancellation, and leave
    the fence in force. Return a matching `FenceProof` with a new epoch.
    The collector must independently bind that epoch and read the complete
    final inventory during `[fenced_at, inventory_before)`. On error the
    fence is still requested (bounded emergency budget), with no handoff
    and no restart/replay. Adapters must honor deadlines and cancellation;
    hard process termination requires the independent external fence.
    Guest write admission closes before requesting it. An admitted attempt
    stays unresolved until the checked ACK or forward-only transition has
    been durably sealed, including on cancellation of an executor await.

    Receipts are numbered 0400 JSON files, chained from the exact plan hash:
    `open`, then `begin` and `ack` (with the original synthetic `provider`
    peek) or `transient`, then `handoff` only on clean completion. Begin
    and terminal `data` match Watch v1; the envelope is guest-only. A later
    trusted collector verifies the pins and joins sources on a new timeline.
    """
    raw, _, cfg, watch = _load_inputs(plan_path, config_path)

    async def prepare(_assets):
        return attempt, progress

    return await _run_guest(raw, cfg, watch, ready_dir, ready_manifest_sha256, receipt_dir, prepare=prepare,
                            stop=fence_writes, held=False, fence_at=fence_at, ack_goal=ack_goal,
                            clocks=_Clock(clock, monotonic))


def _baseline_now(watch, clocks):
    now, _ = clocks.now()
    check(watch.start <= watch.activity <= now < watch.request_by
          and now - watch.activity < watch.limit, "guest-baseline-time")
    return now


async def _run_guest(raw, cfg, watch, ready_dir, ready_manifest_sha256, receipt_dir, *,
                     prepare, stop, held, fence_at, ack_goal, clocks, admitted=None):
    monotonic = clocks.mono
    try:
        check(callable(stop) and type(ack_goal) is int and 3 <= ack_goal <= MAX_ATTEMPTS
              and _utc(fence_at) and watch.request_by < fence_at < watch.finish, "guest-budget")
        with evidence_directory(ready_dir) as fd:
            ready = produce(raw, cfg, fd, ready_manifest_sha256)
        check(ready["type"] == "ready" and same(ready["data"]["inventory"], EMPTY), "guest-baseline")
        watch.check_route(ready["data"])
        watch.activity = time_utc(ready["at"])
        _baseline_now(watch, clocks)
    except Exception:
        raise Rejected("guest-setup") from None

    async with AsyncExitStack() as assets:
        fd = assets.enter_context(evidence_directory(receipt_dir))
        with os.scandir(fd) as entries:
            check(next(entries, None) is None, "guest-receipts-not-empty")
        attempt, progress = await prepare(assets)
        try:
            check(attempt.run_id == watch.run_id and attempt.p2.role == watch.p2.role
                  and attempt.egress.plan_raw == raw and attempt.egress.cfg == cfg
                  and attempt.sql.writer == watch.writer and attempt.sql.start == watch.start
                  and attempt.sql.finish == watch.finish and attempt.sql.limit == watch.limit.total_seconds(),
                  "guest-attempt-scope")
            check(same(getattr(attempt.sql, "observer", None), watch.plan.get("sql_observer")),
                  "guest-sql-observer")
            now = _baseline_now(watch, clocks)
        except (Rejected, AttributeError, TypeError):
            raise Rejected("guest-setup") from None
        receipts = _Receipts(fd, watch)
        receipts.append("open", now, {"baseline_utc": ready["at"], "ready_manifest_sha256": ready_manifest_sha256})
        writes = _WriteDrain(monotonic)
        clean = False
        try:
            if admitted is not None:
                admitted()
            final_by, final_mono = await _sample(watch, attempt, receipts, clocks, fence_at, ack_goal, progress, writes)
            final_mono = min(final_mono, clocks.project(final_by))
            stop_by = min(fence_at, final_by)
            stop_mono = min(clocks.project(stop_by), final_mono)
            clocks.remaining(stop_by, stop_mono)
            fence_requested_at, _ = clocks.last
            clean = True
        except Exception:
            raise Rejected("guest-attempt-stopped") from None
        finally:
            drained = writes.close()
            clean = clean and drained
            limit = stop_mono if clean else monotonic() + _ABORT_FENCE_SECONDS
            request = FenceRequest(watch.run_id, receipts.plan, receipts.head, not clean, limit)
            stop_error = "guest-stop-unconfirmed" if held else "guest-fence-unconfirmed"
            try:
                proof, interrupted = await _stop_once(stop, request, monotonic)
                check(monotonic() < limit, stop_error)
                if held:
                    check(proof is None, stop_error)
                else:
                    check(isinstance(proof, FenceProof)
                          and (proof.run_id, proof.plan_sha256, proof.guest_head_sha256)
                          == (request.run_id, request.plan_sha256, request.guest_head_sha256)
                          and P2.uuid_is_canonical(proof.epoch) and proof.epoch != ready["provenance"]["fence"]["epoch"]
                          and _utc(proof.at), stop_error)
            except Exception:
                raise Rejected(stop_error) from None
            if interrupted:
                raise asyncio.CancelledError

        check(drained, "guest-write-unresolved")
        clocks.remaining(stop_by, stop_mono)
        if held:
            return {"version": 1, "status": "guest-stop-requested", "run_id": watch.run_id,
                    "plan_sha256": receipts.plan, "ack_sha256": receipts.head, "ack_at": wall_text(receipts.at),
                    "inventory_before": wall_text(final_by)}
        at, _ = clocks.last
        check(fence_requested_at <= proof.at <= at, "guest-fence-unconfirmed")
        handoff = {"fence_epoch": proof.epoch, "fenced_at": wall_text(proof.at), "inventory_before": wall_text(final_by),
                   "acknowledged_orders": len(watch.samples), "attempts": watch.attempts}
        head = receipts.append("handoff", at, handoff)
        clocks.remaining(final_by, final_mono)
        return {"version": 1, "status": "guest-inventory-handoff", "run_id": watch.run_id,
                "plan_sha256": receipts.plan, "guest_head_sha256": head, **handoff}
