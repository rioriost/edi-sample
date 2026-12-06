"""Verify P2-shaped observations without invoking the P2 data plane."""

from pathlib import Path
import runpy
from types import SimpleNamespace


_PATH = Path(__file__).resolve().parents[2] / "p2-e2e/scripts/tenant-flow.py"
P2 = SimpleNamespace(**runpy.run_path(str(_PATH)))


def fixture_key(run_id, ordinal):
    P2.require(P2.uuid_is_canonical(run_id) and type(ordinal) is int and 1 <= ordinal <= 32)
    return f"p3ha-{run_id.replace('-', '')}-{ordinal:02d}"


def config_fingerprint(cfg):
    return P2.digest(P2.json_bytes(sorted(cfg.items())))


class _Snapshot:
    def __init__(self, value):
        self.value = value

    def snapshot(self, _key):
        return self.value


class Evidence:
    """Only deterministic Flow helpers; never construct or run the live Flow."""

    order = P2.Flow.order
    outbox_hash = P2.Flow.outbox_hash
    broker_event = P2.Flow.broker_event
    verify_snapshot = P2.Flow.verify_snapshot
    verify_completed = P2.Flow.verify_completed
    receipt_evidence = P2.Flow.receipt_evidence

    def __init__(self, tenant):
        P2.require(tenant in ("a", "b"))
        self.tenant = tenant
        self.role = f"edi_tenant_{tenant}"

    def snapshot(self, key, got, *, state, delivery_id=None):
        # Flow compares JSON values using Python equality, which equates bools
        # with integers. Check types in the scalar positions before delegating.
        P2.require(isinstance(got, dict) and type(got.get("conflicts")) is int)
        if not (inbox := got.get("inbox")) or not (isinstance(inbox, list) and len(inbox) == 5):
            raise P2.Failure
        P2.require(type(inbox[3]) is int and inbox[4] is True)
        if state != "pending":
            order, outbox = got.get("order"), got.get("outbox")
            P2.require(isinstance(order, list) and len(order) == 6 and all(type(v) is int for v in order[2:5]))
            P2.require(isinstance(outbox, list) and len(outbox) == 3 and type(outbox[1]) is bool)
        self.sql = _Snapshot(got)
        if delivery_id is not None:
            P2.require(got.get("attempt") == [self.role, delivery_id])
            self.verify_completed(key, "confirm")
            P2.require(got["acks"]["functional"] is True and got["acks"]["transport"] is True)
        elif state == "pending":
            self.verify_snapshot(key, state="pending")
        else:
            self.verify_snapshot(key, state="applied", published=False)

    def raw_sha256(self, key):
        return P2.digest(P2.json_bytes(self.order(key)))

    def verify_broker(self, key, events, sequence):
        message_id, body = self.broker_event(key)
        sha256 = P2.digest(body)
        P2.require(isinstance(events, list) and len(events) == 4 and all(isinstance(e, dict) for e in events))
        started, sent, received, completed = events
        P2.require(type(sequence) is int and 1 <= sequence < 2**63)
        P2.require(started == {"stage": "send-started", "message_id": message_id, "sha256": sha256})
        P2.require(sent == {"stage": "sent", "message_id": message_id, "sha256": sha256})
        P2.require(received.get("stage") == "received")
        self.receipt_evidence(received, key, sequence)
        P2.require(type(received["sequence"]) is int and received["count"] == 0)
        P2.require(0 < received["locked_until"] < 10**11)
        P2.require(completed == {"stage": "completed"})
        return {"message_id": message_id, "sha256": sha256, "sequence": sequence}
