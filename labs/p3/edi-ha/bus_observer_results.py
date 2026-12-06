"""Transfer checked Service Bus metadata without its token, lock or message body."""

import asyncio
from base64 import b64encode

from data_observer_results import DataResultReads, DataResultRoute, accept_data_results
from inventory import broker_inventory
from observer_result_wire import ResultChannelBinding
from p2_evidence import P2, fixture_key
from watch import MAX_ATTEMPTS, check, object_fields, same, time_utc


WRITER_IP = "10.66.0.4"
OBSERVER_IP = "10.66.0.10"
PORT = 8446
WRITER_NAME = "writer.bus-results.test"
OBSERVER_NAME = "observer.bus-results.test"
MAX_REQUEST = 1024
MAX_RESULT = 1024
_LABEL = "bus-results"


def _route():
    return DataResultRoute(_LABEL, WRITER_IP, WRITER_NAME, OBSERVER_IP, OBSERVER_NAME, PORT, "ordinal",
                           MAX_REQUEST, MAX_RESULT, 2 * MAX_ATTEMPTS)


def _select(_scope, ordinal):
    check(type(ordinal) is int and 0 <= ordinal <= MAX_ATTEMPTS, "bus-results-selector")
    return ordinal


def _check_summary(result, scope, ordinal, opened, captured):
    if ordinal == 0:
        object_fields(result, "at", "peek")
        check(same(result["peek"], {"active": [], "dead_letter": []})
              and opened <= time_utc(result["at"]) <= captured, "bus-results-queue")
        return
    object_fields(result, "message_id", "sequence", "sha256", "enqueued_at", "peeked_at")
    message_id, body = scope.p2.broker_event(fixture_key(scope.request["run_id"], ordinal))
    enqueued, peeked = time_utc(result["enqueued_at"]), time_utc(result["peeked_at"])
    check(result["message_id"] == message_id and type(result["sequence"]) is int and 1 <= result["sequence"] < 2**63 - 1
          and result["sha256"] == P2.digest(body) and scope.start <= enqueued <= peeked
          and opened <= peeked <= captured, "bus-results-receipt")


def _observe(reader, scope, ordinal, _opened, end, clock):
    if ordinal == 0:
        return asyncio.run(reader.closed_peeks(deadline=end))
    row = asyncio.run(reader.provider_peek(ordinal, deadline=end))
    key = fixture_key(scope.request["run_id"], ordinal)
    receipt, = broker_inventory([row], scope.p2, [key], scope.start, clock.sample(end)[0])
    return {**receipt, "enqueued_at": row["enqueued_at"], "peeked_at": row["peeked_at"]}


class BusResultReads(DataResultReads):
    """Restore the known fixture body locally for the existing receipt contract."""

    def __init__(self, plan_raw, cfg, *, binding: ResultChannelBinding, identity_sha256, lease_deadline,
                 ca, cert, key, peer_sha256):
        super().__init__(plan_raw, cfg, route=_route(), select=_select, validate=_check_summary, binding=binding,
                         identity_sha256=identity_sha256, lease_deadline=lease_deadline,
                         ca=ca, cert=cert, key=key, peer_sha256=peer_sha256)

    async def provider_peek(self, ordinal, *, deadline):
        check(type(ordinal) is int and 1 <= ordinal <= MAX_ATTEMPTS, "bus-results-selector")
        result = await self._read_observation(ordinal, deadline)
        _, body = self._scope.p2.broker_event(fixture_key(self._scope.request["run_id"], ordinal))
        del result["sha256"]
        return {**result, "body_type": "DATA", "body_b64": b64encode(body).decode("ascii")}

    async def closed_peeks(self, *, deadline):
        return await self._read_observation(0, deadline)


def accept_bus_results(plan_raw, cfg, *, binding: ResultChannelBinding, identity_sha256, reader,
                       ca, cert, key, peer_sha256):
    return accept_data_results(plan_raw, cfg, route=_route(), select=_select, observe=_observe, validate=_check_summary,
                               binding=binding, identity_sha256=identity_sha256, reader=reader,
                               ca=ca, cert=cert, key=key, peer_sha256=peer_sha256)
