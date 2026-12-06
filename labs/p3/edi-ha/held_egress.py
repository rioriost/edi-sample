"""Assemble the v2 mutation adapters without constructing the legacy P2 Flow."""

from pathlib import Path

from azure_reads import ReadError, validate_config
from guest_driver import HeldPreflight
from held_apply import HeldApply
from held_broker import HeldBroker
from held_dispatch import HeldDispatch
from held_gateway import HeldGateway
from p2_evidence import Evidence, P2
from watch import Rejected, check, decode, object_fields


_BINARIES = ("edi-local-gateway", "edi-p2-apply", "edi-p2-broker", "edi-p2-dispatch")
_SCRIPTS = ("partner", "evidence-bridge", "servicebus-bridge")
_ASSETS = (*_BINARIES, *_SCRIPTS, "servicebus-ca")


class HeldEgress:
    """Mutation side of Attempt; obtain independent SQL and provider reads separately.

    Construct only in the held attempt context, from its exact input snapshots
    and already-bound IPC clients and loopback material. Construction requests
    no grants and starts no leaves. The caller still owns write admission and stop.
    """

    def __init__(self, plan_raw, config_raw, preflight, *, scope, blob_scope, acquire_writer, acquire_blob_read,
                 loopback, uid, cgroup, work, binary_dir, ca, bus_ca, python, sha256, partner=None, enroll_leaf=None):
        check(isinstance(preflight, HeldPreflight) and type(config_raw) is bytes
              and 0 < len(config_raw) <= 8192, "held-egress-config")
        object_fields(sha256, *_ASSETS)
        try:
            cfg = decode(config_raw)
            validate_config(cfg)
            self.root, binary_dir = Path(work), Path(binary_dir)
        except (ReadError, P2.Failure, ValueError, TypeError, RecursionError):
            raise Rejected("held-egress-config") from None
        self.plan_raw, self.config_raw, self.cfg = plan_raw, config_raw, cfg
        self.run_id = preflight.run_id
        self.p2 = Evidence(cfg["tenant"])
        bound = dict(scope=scope, preflight=preflight, acquire_writer=acquire_writer, uid=uid, cgroup=cgroup,
                     ca=ca, work=self.root, enroll_leaf=enroll_leaf)

        def leaf(factory, binary, **kwargs):
            return factory(plan_raw, cfg, binary=binary_dir / binary, binary_sha256=sha256[binary], **bound, **kwargs)

        self._gateway = leaf(HeldGateway, "edi-local-gateway", loopback=loopback, independent_partner=partner is not None)
        self._apply = leaf(HeldApply, "edi-p2-apply", blob_scope=blob_scope, acquire_blob_read=acquire_blob_read)
        self._broker = leaf(HeldBroker, "edi-p2-broker", config_raw=config_raw, python=python,
                            bridge_sha256=sha256["evidence-bridge"], sdk_bridge_sha256=sha256["servicebus-bridge"],
                            bus_ca=bus_ca, bus_ca_sha256=sha256["servicebus-ca"])
        self._dispatch = leaf(HeldDispatch, "edi-p2-dispatch", loopback=loopback, partner_sha256=sha256["partner"],
                              partner=partner)

    @property
    def gateway(self):
        return self

    def ingress(self, key, *, deadline):
        return self._gateway.ingress(key, deadline=deadline)

    def apply(self, key, *, deadline):
        return self._apply.apply(key, deadline=deadline)

    def publish(self, ordinal, *, deadline):
        return self._broker.publish(ordinal, deadline=deadline)

    def consume(self, ordinal, provider, *, deadline):
        return self._broker.consume(ordinal, provider, deadline=deadline)

    def deliver(self, ordinal, sequence, *, deadline):
        return self._dispatch.deliver(ordinal, sequence, deadline=deadline)

    def functional_ack(self, key, delivery_id, *, deadline):
        return self._gateway.functional_ack(key, delivery_id, deadline=deadline)
