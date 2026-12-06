"""Use one protected loopback worker for synthetic ingress or functional ACK."""

import os
import signal

from egress import PARTNER_RESULT
from held_credentials import LoopbackCredentials, gateway_credentials
from held_writer_leaf import HeldWriterLeaf
from ingest_apply import Outcome, Result, _GATEWAY_ERROR, _READY, _https_order, _typed
from inventory import journal
from p2_evidence import Evidence, P2
from watch import Rejected, check


class HeldGateway(HeldWriterLeaf):
    def __init__(self, plan_raw, cfg, *, scope, preflight, acquire_writer, loopback,
                 uid, cgroup, binary, binary_sha256, ca, work, independent_partner=False, enroll_leaf=None):
        check(isinstance(loopback, LoopbackCredentials) and loopback.matches(preflight), "held-gateway-loopback")
        super().__init__(plan_raw, cfg, kind="gateway", name="edi-local-gateway", scope=scope, preflight=preflight,
                         acquire_writer=acquire_writer, uid=uid, cgroup=cgroup,
                         binary=binary, binary_sha256=binary_sha256, ca=ca, work=work, enroll_leaf=enroll_leaf)
        self._loopback, self._fixture = loopback, Evidence(cfg["tenant"])
        self._partner_result = PARTNER_RESULT if independent_partner else "partner.jsonl"
        self._gateway_args = (cfg["storage_account"], cfg["raw_writer_client_id"], loopback.certificate, loopback.key)

    def _post(self, key, lease, body, *, delivery_id=None):
        env = {**self._env, "EDI_P3_HA_MESSAGE_KEY": key}
        grants = {"db": self._writer_grant("db_client_id", lease)}
        if delivery_id is None:
            token, path = self._loopback.tenant_token, "/orders"
            grants["blob"] = self._writer_grant("raw_writer_client_id", lease)
        else:
            token, path = self._loopback.partner_token, "/acks"
            env["EDI_P3_HA_DELIVERY_ID"] = delivery_id
        max_frame = 33792 if delivery_id is None else 17408
        try:
            with gateway_credentials(self._loopback) as credentials, self._piped(
                (*self._gateway_args, credentials), self._work, lease, grants, max_frame=max_frame, env=env,
            ) as (proc, capture, limit):
                port = capture.ready_port(limit)
                lease.check()
                status, empty = _https_order(port, self._loopback.trust, token, body, limit, path=path)
                check(empty and proc.poll() is None, "held-gateway-http")
                os.killpg(proc.pid, signal.SIGKILL)
                code, out, err = capture.finish(limit)
                check(code == -signal.SIGKILL and _READY.fullmatch(out), "held-gateway-exit")
        except OSError:
            raise Rejected("held-gateway-outcome-unknown") from None
        return status, err

    def ingress(self, key, *, deadline):
        lease = self._lease(key, deadline)
        status, err = self._post(key, lease, P2.json_bytes(self._fixture.order(key)))
        if status == 201 and not err:
            return Result("ingress", key, Outcome.REPORTED_SUCCESS, status)
        state = _typed("ingress", key, err, (_GATEWAY_ERROR,)) if status == 500 else None
        check(state is not None, "held-gateway-outcome-unknown")
        return Result("ingress", key, Outcome.TYPED_ERROR, status, state)

    def functional_ack(self, key, delivery_id, *, deadline):
        lease = self._lease(key, deadline)
        check(P2.uuid_is_canonical(delivery_id), "held-gateway-ack-id")
        work = self._work / f"{key}-dispatch"
        receipt = {"delivery_id": delivery_id, "sha256": self._fixture.outbox_hash(key)}
        try:
            check(journal(P2.limited_read(work / "dispatch.jsonl", 8192, private=True))
                  == [{"stage": "dispatch-started", **receipt}]
                  and journal(P2.limited_read(work / self._partner_result, 8192, private=True)) == [receipt],
                  "held-gateway-ack-evidence")
        except (OSError, P2.Failure):
            raise Rejected("held-gateway-ack-evidence") from None
        body = P2.json_bytes({"delivery_id": delivery_id, "kind": "functional", "accepted": True})
        status, err = self._post(key, lease, body, delivery_id=delivery_id)
        check(status == 204 and not err, "held-gateway-outcome-unknown")
        return {"delivery_id": delivery_id, "auth": "partner", "http_status": status}
