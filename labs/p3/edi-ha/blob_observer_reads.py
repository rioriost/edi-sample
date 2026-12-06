"""Blob evidence producer for a separate, supervised Tenant A observer."""

from azure_reads import AzureReads, _BoundBlobSdk
from data_observer_access import DataObserverAccess
from guest_preflight import BLOB
from watch import MAX_ATTEMPTS, check


class BlobObserverReads(DataObserverAccess):
    """Only list/range/list with an explicitly granted container-scoped reader."""

    def __init__(self, plan_raw, cfg, identity_raw, *, identity_sha256, invocation_id,
                 lease_deadline, uid, cgroup, acquire_token):
        super().__init__(plan_raw, cfg, identity_raw, identity_sha256=identity_sha256, invocation_id=invocation_id,
                         lease_deadline=lease_deadline, uid=uid, cgroup=cgroup,
                         acquire_token=acquire_token, audience=BLOB)
        self._plan_raw, self._cfg = plan_raw, cfg.copy()

    async def blob_inventory(self, orders, *, deadline):
        check(type(orders) is int and 0 <= orders <= MAX_ATTEMPTS, "blob-observer-selector")
        async with self.operation(deadline) as (credential, cutoff):
            reads = AzureReads(self._plan_raw, self._cfg, sdk=_BoundBlobSdk(credential))
            return await reads.blob_inventory(orders, deadline=cutoff)
