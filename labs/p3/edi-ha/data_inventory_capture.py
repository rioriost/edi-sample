"""Observer-side capture of scoped v2 Blob and Bus inventory under a caller's fence."""

import asyncio
from contextlib import asynccontextmanager
from copy import deepcopy
from datetime import timedelta
import os
import stat

from azure_reads import AzureReads, ReadError, utc, validate_config
from blob_observer_reads import BlobObserverReads
from bus_observer_reads import BusObserverReads
from data_observer_access import DataObserverTokenRequest
from guest_preflight import BLOB, BUS
import inventory
from inventory_source import CapturedInventory
from observer_result_wire import ResultClock, cutoff
from p2_evidence import Evidence, P2, fixture_key
from watch import (MAX_ATTEMPTS, MAX_INPUT, Rejected, check, decode, load_sealed, object_fields,
                   plan_for, same, seal_record, time_utc, wall_text)


_NO_FENCE = object()


class _Capture:
    def __init__(self, plan_raw, cfg, reader, approved, reader_type, kind, audience):
        try:
            validate_config(cfg)
            check(type(plan_raw) is bytes and 0 < len(plan_raw) <= 8192, "capture-plan")
            plan, (self._start, _, self._finish), writer = plan_for(plan_raw, cfg)
            check(plan["version"] == 2 and cfg["tenant"] == "a" and "data_observers" in plan, "capture-plan")
            check(isinstance(reader, reader_type) and isinstance(approved, DataObserverTokenRequest)
                  and approved.audience == audience and approved.run_id == plan["run_id"]
                  and approved.plan_sha256 == P2.digest(plan_raw)
                  and plan["data_observers"][kind] == {"client_id": approved.client_id, "object_id": approved.object_id}
                  and reader.matches_approval(approved), "capture-observer")
        except (ReadError, ValueError, TypeError, RecursionError, P2.Failure):
            raise Rejected("capture-input") from None
        self._reader, self._owner = reader, os.getpid()
        self.plan_sha256, self.identity_sha256, self.invocation_id = (
            reader.plan_sha256, reader.identity_sha256, reader.invocation_id,
        )
        self.lease_deadline = reader.lease_deadline
        self._run_id, self._limit, self._p2 = plan["run_id"], plan["sample_limit_s"], Evidence(cfg["tenant"])
        self._scopes = inventory.scopes(cfg, writer, self._run_id, sql_observer=plan["sql_observer"],
                                        data_observers=plan["data_observers"])

    def _keys(self, orders):
        check(type(orders) is int and 0 <= orders <= MAX_ATTEMPTS, "capture-selector")
        return [fixture_key(self._run_id, i) for i in range(1, orders + 1)]

    def _sample(self, clock, end):
        check(os.getpid() == self._owner, "capture-observer")
        at, mono = clock.sample(end)
        check(clock.wall <= at < end and clock.mono <= mono < clock.monotonic_at(end), "capture-deadline")
        return at, mono

    def _at(self, clock, end):
        return self._sample(clock, end)[0]

    @asynccontextmanager
    async def _window(self, deadline, *, opened=_NO_FENCE):
        clock = ResultClock()
        opened = clock.wall if opened is _NO_FENCE else opened
        check(utc(opened) and utc(deadline) and self._start <= opened <= clock.wall < deadline <= self._finish,
              "capture-deadline")
        end = min(deadline, opened + timedelta(seconds=self._limit),
                  cutoff(clock, self._finish, self.lease_deadline, label="capture", limit=self._limit))
        try:
            at, mono = self._sample(clock, end)
            async with asyncio.timeout(min((end - at).total_seconds(), clock.monotonic_at(end) - mono)):
                yield clock, end
                self._at(clock, end)
        except TimeoutError:
            raise Rejected("capture-deadline") from None
        except (ReadError, OSError, ValueError, TypeError, RecursionError, P2.Failure):
            raise Rejected("capture-read") from None

    def _artifact(self, kind, value, at, observer_id):
        raw = P2.json_bytes(value)
        check(0 < len(raw) <= MAX_INPUT, "capture-size")
        return CapturedInventory(kind, self.plan_sha256, raw, {
            "observer_id": observer_id, "scope": deepcopy(self._scopes[kind]), "captured_at": wall_text(at),
            "sha256": P2.digest(raw),
        })


class BlobInventoryCapture(_Capture):
    def __init__(self, plan_raw, cfg, reader: BlobObserverReads, *, approved: DataObserverTokenRequest):
        super().__init__(plan_raw, cfg, reader, approved, BlobObserverReads, "blob", BLOB)

    async def capture(self, orders, *, opened, deadline):
        """Return the original list/range/list with its manifest source entry."""
        keys = self._keys(orders)
        async with self._window(deadline, opened=opened) as (clock, end):
            observed = await self._reader.blob_inventory(orders, deadline=end)
            at = self._at(clock, end)
            inventory.blob_inventory(observed, self._p2, keys, clock.wall, at)
            return self._artifact("blob", observed, at, self.invocation_id)


class BusInventoryCapture(_Capture):
    """Keep immutable provider peek rows in a private, initially empty collector directory.

    The collector owns the directory FD for this capture's lifetime. Pass this
    adapter as the reader of the observer-side Bus result channel, never as the
    writer-side result client. A failed provider capture invalidates the archive.
    """

    def __init__(self, plan_raw, cfg, reader: BusObserverReads, *, approved: DataObserverTokenRequest, archive_fd):
        super().__init__(plan_raw, cfg, reader, approved, BusObserverReads, "bus", BUS)
        self._fd, self._pins, self._healthy = archive_fd, [], True
        try:
            check(type(archive_fd) is int and archive_fd >= 0 and not os.get_inheritable(archive_fd), "capture-archive")
            self._archive = self._directory()
            with os.scandir(archive_fd) as entries:
                check(next(entries, None) is None, "capture-archive")
        except OSError:
            raise Rejected("capture-archive") from None
        # The explicit inert SDK permits the pure ARM projection for scoped v2.
        self._arm = AzureReads(plan_raw, cfg, sdk=object())

    def _directory(self):
        info = os.fstat(self._fd)
        check(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
              and stat.S_IMODE(info.st_mode) == 0o700, "capture-archive")
        return info.st_dev, info.st_ino

    @staticmethod
    def _name(ordinal):
        return f"provider-{ordinal:04}.json"

    async def provider_peek(self, ordinal, *, deadline):
        check(self._healthy and type(ordinal) is int and 1 <= ordinal == len(self._pins) + 1 <= MAX_ATTEMPTS,
              "capture-provider-sequence")
        self._healthy = False
        async with self._window(deadline) as (clock, end):
            check(self._directory() == self._archive, "capture-archive")
            row = await self._reader.provider_peek(ordinal, deadline=end)
            receipt, = inventory.broker_inventory([row], self._p2, [fixture_key(self._run_id, ordinal)],
                                                   self._start, self._at(clock, end))
            sequence = receipt["sequence"]
            check(clock.wall <= time_utc(row["peeked_at"]) and all(seq != sequence for _, seq in self._pins),
                  "capture-provider-provenance")
            raw = P2.json_bytes(row)
            check(0 < len(raw) <= MAX_INPUT, "capture-size")
            check(self._directory() == self._archive, "capture-archive")
            seal_record(self._fd, self._name(ordinal), raw)
        self._pins.append((P2.digest(raw), sequence))
        self._healthy = True
        return row

    async def closed_peeks(self, *, deadline):
        return await self._reader.closed_peeks(deadline=deadline)

    async def provider_inventory(self, orders, *, opened, deadline):
        """Validate and project the whole archive against the independent expected count."""
        keys = self._keys(orders)
        async with self._window(deadline, opened=opened) as (clock, end):
            check(self._healthy and orders == len(self._pins) and self._directory() == self._archive,
                  "capture-archive")
            names = {self._name(i) for i in range(1, orders + 1)}
            with os.scandir(self._fd) as entries:
                for entry in entries:
                    check(entry.name in names, "capture-archive")
                    names.remove(entry.name)
            check(not names, "capture-archive")
            rows = []
            for i, (sha256, _) in enumerate(self._pins, 1):
                self._at(clock, end)
                raw = load_sealed(self._name(i), dir_fd=self._fd)
                check(P2.digest(raw) == sha256, "capture-archive")
                rows.append(decode(raw))
            at = self._at(clock, end)
            inventory.broker_inventory(rows, self._p2, keys, self._start, at)
            return self._artifact("provider", rows, at, self.invocation_id)

    async def queue_inventory(self, *, opened, deadline, arm_observer_id, observe_arm):
        """Require two fresh explicit ARM GET observations and two data-plane peeks.

        The caller vouches for the separate ARM collector invocation and supplies
        its bounded JSON observations as bytes via an async callback, one
        per phase; this adapter has no ARM client.
        """
        check(P2.uuid_is_canonical(arm_observer_id) and arm_observer_id != self.invocation_id
              and callable(observe_arm), "capture-arm-observer")
        async with self._window(deadline, opened=opened) as (clock, end):
            phases = {}
            last_arm = None
            for phase in ("before", "after"):
                begin = self._at(clock, end)
                raw = await observe_arm(self._arm.queue_get_url, deadline=end)
                check(type(raw) is bytes and 0 < len(raw) <= MAX_INPUT, "capture-arm-observation")
                projected = self._arm.project_queue_get(decode(raw))
                arm_at = time_utc(projected["at"])
                check(begin <= arm_at <= self._at(clock, end) and (last_arm is None or last_arm < arm_at)
                      and same(projected["metrics"], inventory.METRICS),
                      "capture-arm-observation")
                last_arm = arm_at
                peek_begin = self._at(clock, end)
                peek = await self.closed_peeks(deadline=end)
                object_fields(peek, "at", "peek")
                check(same(peek["peek"], {"active": [], "dead_letter": []})
                      and peek_begin <= time_utc(peek["at"]) <= self._at(clock, end), "capture-queue-peek")
                phases[phase] = {**peek, "metrics": projected["metrics"]}
            at = self._at(clock, end)
            check(time_utc(phases["before"]["at"]) < time_utc(phases["after"]["at"]), "capture-queue-peek")
            inventory.queue_inventory(phases, opened, at)
            return self._artifact("queue", phases, at, arm_observer_id)
