"""Peek-only Service Bus evidence producer for a separate Tenant A observer."""

from contextlib import asynccontextmanager

from bus_peek import _BusPeek, _SDK_VERSION
from data_observer_access import DataObserverAccess
from guest_preflight import BUS
from watch import MAX_ATTEMPTS, Rejected, check


class BusObserverReads(DataObserverAccess):
    """Use a separate queue-scoped grant; never give it to the writer."""

    def __init__(self, plan_raw, cfg, identity_raw, *, identity_sha256, blob_identity_raw, blob_identity_sha256,
                 invocation_id, lease_deadline, uid, cgroup, acquire_token):
        super().__init__(
            plan_raw, cfg, identity_raw, identity_sha256=identity_sha256, invocation_id=invocation_id,
            lease_deadline=lease_deadline, uid=uid, cgroup=cgroup, acquire_token=acquire_token,
            audience=BUS, independent_blob=(blob_identity_raw, blob_identity_sha256),
        )
        self._cfg = cfg.copy()

    async def provider_peek(self, ordinal, *, deadline):
        check(type(ordinal) is int and 1 <= ordinal <= MAX_ATTEMPTS, "bus-observer-selector")
        async with self._provider(deadline) as (reads, cutoff):
            return await reads.provider_peek(ordinal, deadline=cutoff)

    async def closed_peeks(self, *, deadline):
        async with self._provider(deadline) as (reads, cutoff):
            return await reads.closed_peeks(deadline=cutoff)

    @asynccontextmanager
    async def _provider(self, deadline):
        try:
            from aiohttp import ClientError
            from azure.servicebus import __version__
            from azure.servicebus._pyamqp.error import AMQPException
        except ImportError:
            raise Rejected("bus-observer-sdk") from None
        check(__version__ == _SDK_VERSION, "bus-observer-sdk")
        try:
            async with self.operation(deadline) as (credential, cutoff):
                yield _BusPeek(self._cfg, self._plan, self._start, self._finish, credential), cutoff
        except (AMQPException, ClientError, OSError, ValueError, RecursionError):
            raise Rejected("bus-observer-read") from None
