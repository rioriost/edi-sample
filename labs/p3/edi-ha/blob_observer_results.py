"""Transfer checked synthetic Blob digests and ETags, not storage credentials or bodies."""

import asyncio

from data_observer_results import DataResultReads, DataResultRoute, accept_data_results
from inventory import ETAG, blob_inventory, string_matches
from observer_result_wire import ResultChannelBinding
from p2_evidence import fixture_key
from watch import MAX_ATTEMPTS, check, object_fields, time_utc


WRITER_IP = "10.66.0.4"
OBSERVER_IP = "10.66.0.9"
PORT = 8445
WRITER_NAME = "writer.blob-results.test"
OBSERVER_NAME = "observer.blob-results.test"
MAX_REQUEST = 1024
MAX_RESULT = 8192
MAX_OBSERVATIONS = 3 * MAX_ATTEMPTS
_LABEL = "blob-results"


def _route():
    return DataResultRoute(_LABEL, WRITER_IP, WRITER_NAME, OBSERVER_IP, OBSERVER_NAME, PORT, "orders",
                           MAX_REQUEST, MAX_RESULT, MAX_OBSERVATIONS)


def _select(scope, orders):
    check(type(orders) is int and 0 <= orders <= MAX_ATTEMPTS, "blob-results-selector")
    return [fixture_key(scope.request["run_id"], i) for i in range(1, orders + 1)]


def _check_summary(result, scope, keys, opened, captured):
    object_fields(result, "before_at", "after_at", "reads")
    first, last = time_utc(result["before_at"]), time_utc(result["after_at"])
    check(opened <= first <= last <= captured, "blob-results-time")
    expected = [scope.p2.raw_sha256(key) for key in keys]
    rows = result["reads"]
    check(type(rows) is list and len(rows) == len(expected), "blob-results-count")
    for row, name in zip(rows, expected):
        object_fields(row, "name", "etag")
        check(row["name"] == name and string_matches(ETAG, row["etag"]), "blob-results-inventory")


def _observe(reader, scope, keys, opened, end, clock):
    raw = asyncio.run(reader.blob_inventory(len(keys), deadline=end))
    names = blob_inventory(raw, scope.p2, keys, opened, clock.sample(end)[0])
    tags = {row["name"]: row["etag"] for row in raw["after"]["items"]}
    return {"before_at": raw["before"]["at"], "after_at": raw["after"]["at"],
            "reads": [{"name": name, "etag": tags[name]} for name in names]}


class BlobResultReads(DataResultReads):
    """Writer-side evidence reader; contains only its own mTLS credentials."""

    def __init__(self, plan_raw, cfg, *, binding: ResultChannelBinding, identity_sha256, lease_deadline,
                 ca, cert, key, peer_sha256):
        super().__init__(plan_raw, cfg, route=_route(), select=_select, validate=_check_summary, binding=binding,
                         identity_sha256=identity_sha256, lease_deadline=lease_deadline,
                         ca=ca, cert=cert, key=key, peer_sha256=peer_sha256)

    async def blob_inventory(self, orders, *, deadline):
        return await self._read_observation(orders, deadline)


def accept_blob_results(plan_raw, cfg, *, binding: ResultChannelBinding, identity_sha256, reader,
                        ca, cert, key, peer_sha256):
    return accept_data_results(plan_raw, cfg, route=_route(), select=_select, observe=_observe, validate=_check_summary,
                               binding=binding, identity_sha256=identity_sha256, reader=reader,
                               ca=ca, cert=cert, key=key, peer_sha256=peer_sha256)
