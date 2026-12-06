"""One-shot private Rust broker and mock partner adapters. No retries or repair."""

import base64
import os
from pathlib import Path
import re
import signal

from arm_observer import SUBSCRIPTION
from azure_reads import validate_config
from ingest_apply import IngestApply, _Capture, _remaining
from inventory import journal
from p2_evidence import Evidence, P2, fixture_key
from watch import SCOPE, check, decode, evidence_directory, load_sealed, object_fields, plan_for, time_utc, utc_now


BRIDGE = Path(__file__).with_name("evidence_bridge.py").resolve()
PARTNER_RESULT = "partner-result.jsonl"
DISPATCH = re.compile(rb"edi-p3-edi-ha/v1 dispatch-started key=(p3ha-[a-f0-9]{32}-[0-9]{2}) "
                      rb"delivery_id=([a-f0-9-]{36}) sha256=([a-f0-9]{64})\n")


def dispatch_record(stderr, p2, key):
    match = DISPATCH.fullmatch(stderr)
    check(match, "dispatch-intent")
    emitted_key, delivery_id, digest = (field.decode("ascii") for field in match.groups())
    check(emitted_key == key and P2.uuid_is_canonical(delivery_id) and digest == p2.outbox_hash(key),
          "dispatch-intent-binding")
    return {"stage": "dispatch-started", "delivery_id": delivery_id, "sha256": digest}


def broker_journal(root, key, action):
    path = root / f"{key}-{action}" / f"{key}-{action}.jsonl"
    return journal(P2.limited_read(path, 8192, private=True))


def verify_publication(p2, key, events):
    message_id, body = p2.broker_event(key)
    check(events == [{"stage": stage, "message_id": message_id, "sha256": P2.digest(body)}
                     for stage in ("send-started", "sent")], "broker-publication")


def provider_sequence(p2, key, start, provider):
    message_id, body = p2.broker_event(key)
    object_fields(provider, "message_id", "body_b64", "body_type", "sequence", "enqueued_at", "peeked_at")
    sequence = provider["sequence"]
    check(provider["message_id"] == message_id and provider["body_type"] == "DATA"
          and provider["body_b64"] == base64.b64encode(body).decode("ascii")
          and type(sequence) is int and 1 <= sequence < 2**63
          and start <= time_utc(provider["enqueued_at"]) <= time_utc(provider["peeked_at"]) <= utc_now(),
          "provider-peek")
    return sequence


def reserve_delivery(key, root, deadline, *, require_durable_intent):
    _remaining(deadline)
    work = root / f"{key}-dispatch"
    work.mkdir(mode=0o700)
    if require_durable_intent:
        with evidence_directory(root) as fd:
            os.fsync(fd)
        _remaining(deadline)
    return work


def confirmed_intent(code, out, err, *, key, p2, work, require_durable_intent):
    check(code == 0 and out == b"dispatch=confirmed\n", "dispatch-outcome-unknown")
    intent = dispatch_record(err, p2, key)
    if require_durable_intent:
        with evidence_directory(work) as fd:
            check(load_sealed("dispatch-intent.raw", dir_fd=fd, limit=256) == err, "dispatch-intent-original")
    P2.private_write(work / "dispatch.jsonl", P2.json_bytes(intent) + b"\n")
    return intent


def confirm_delivery(key, p2, root, *, python, certificate, tls_key, dispatch, deadline, require_durable_intent=False):
    work = reserve_delivery(key, root, deadline, require_durable_intent=require_durable_intent)
    partner_file = work / "partner.jsonl"
    args = [python, "-I", "-B", P2.PARTNER, certificate, tls_key, partner_file, "confirm"]
    with P2.child(args, work=work) as proc:
        capture = _Capture(proc)
        port = capture.ready_port(deadline, partner=True)
        code, out, err = dispatch(f"https://127.0.0.1:{port}/deliveries", work, deadline)
        check(proc.poll() is None, "dispatch-outcome-unknown")
        intent = confirmed_intent(code, out, err, key=key, p2=p2, work=work,
                                  require_durable_intent=require_durable_intent)
        os.killpg(proc.pid, signal.SIGKILL)
        code, _, err = capture.finish(deadline)
        check(code == -signal.SIGKILL and not err, "partner-exit")
    receipts = journal(P2.limited_read(partner_file, 8192, private=True))
    check(receipts == [{"delivery_id": intent["delivery_id"], "sha256": intent["sha256"]}], "partner-receipt")
    return {"dispatch": [intent], "partner": receipts}


class Egress:
    def __init__(self, plan_path, config_path, flow):
        """Bind preflighted private assets; callers enforce SQL/Blob/queue guards."""
        self.gateway = IngestApply(plan_path, config_path, flow)
        self.plan_raw = load_sealed(plan_path, limit=8192)
        self.config_raw = load_sealed(config_path, limit=8192)
        self.cfg = decode(self.config_raw)
        validate_config(self.cfg)
        self.plan, (self.start, _, _), _ = plan_for(self.plan_raw, self.cfg)
        check(SCOPE.fullmatch(self.plan["cluster_id"])[2] == SUBSCRIPTION and self.cfg == flow.cfg, "egress-scope")
        self.run_id = self.plan["run_id"]
        self.p2 = Evidence(self.cfg["tenant"])
        self.flow = flow
        self.root = Path(flow.work)
        self.env = {**P2.edi_child_env(), "EDI_P3_HA_RUN_ID": self.run_id}

    def _invoke(self, args, work, deadline):
        _remaining(deadline)
        with P2.child(args, work=work, env=self.env) as proc:
            return _Capture(proc).finish(deadline)

    def _journal(self, key, action):
        return broker_journal(self.root, key, action)

    def _broker(self, action, ordinal, key, sequence, deadline):
        limit = self.gateway._deadline(key, deadline)
        _remaining(limit)
        work = self.root / f"{key}-{action}"
        work.mkdir(mode=0o700)
        attempt = {"action": action, "plan_sha256": P2.digest(self.plan_raw),
                   "ordinal": ordinal, "key": key, "sequence": sequence}
        for name, raw in (("plan.json", self.plan_raw), ("p2-config.json", self.config_raw),
                          ("broker-attempt.json", P2.json_bytes(attempt))):
            P2.private_write(work / name, raw)
            (work / name).chmod(0o400)
        args = self.flow.worker(action)
        check(args[-1] == P2.BRIDGE, "broker-bridge")
        result = self._invoke([*args[:-1], BRIDGE], work, limit)
        expected = b"published=1\n" if action == "publish" else b"broker=created\n"
        check(result == (0, expected, b""), "broker-outcome-unknown")
        return self._journal(key, action)

    def publish(self, ordinal, *, deadline):
        key = fixture_key(self.run_id, ordinal)
        got = self._broker("publish", ordinal, key, None, deadline)
        verify_publication(self.p2, key, got)
        return got

    def consume(self, ordinal, provider, *, deadline):
        key = fixture_key(self.run_id, ordinal)
        sequence = provider_sequence(self.p2, key, self.start, provider)
        sent = self._journal(key, "publish")
        verify_publication(self.p2, key, sent)
        got = self._broker("consume", ordinal, key, sequence, deadline)
        events = sent + got
        self.p2.verify_broker(key, events, sequence)
        return events

    def deliver(self, ordinal, sequence, *, deadline):
        """Require one broker settlement, dispatch intent and mock receipt."""
        key = fixture_key(self.run_id, ordinal)
        limit = self.gateway._deadline(key, deadline)
        self.p2.verify_broker(key, self._journal(key, "publish") + self._journal(key, "consume"), sequence)
        return confirm_delivery(
            key, self.p2, self.root, python=self.flow.python, certificate=self.flow.certificate,
            tls_key=self.flow.tls_key, deadline=limit,
            dispatch=lambda url, work, until: self._invoke(self.flow.dispatch(key, url), work, until),
        )
