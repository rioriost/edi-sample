"""Publish or settle one pinned message with distinct held DB and Bus grants."""

import os
from pathlib import Path
import stat

from azure_reads import PLATFORM_CA_MAX_BYTES
from egress import BRIDGE, broker_journal, provider_sequence, verify_publication
from guest_preflight import root_directory
from held_writer_leaf import HeldWriterLeaf, _SHA, _immutable_file
from p2_evidence import Evidence, P2, fixture_key
from watch import MAX_ATTEMPTS, Rejected, check, decode


def _verified_sidecar(python, bridge_sha256, sdk_bridge_sha256):
    python = Path(python)
    check(python.is_absolute(), "held-broker-python")
    with root_directory(python.parent):
        check(python.lstat().st_uid == 0, "held-broker-python")
        _immutable_file(python.resolve(strict=True))
    for path, digest in ((BRIDGE, bridge_sha256), (P2.BRIDGE, sdk_bridge_sha256)):
        _immutable_file(path)
        check(isinstance(digest, str) and _SHA.fullmatch(digest)
              and P2.digest(P2.limited_read(path, 64 * 1024)) == digest, "held-broker-sidecar-pin")
    return python


def _verified_bus_ca(path, pin):
    path = Path(path)
    limit = PLATFORM_CA_MAX_BYTES
    check(isinstance(pin, str) and _SHA.fullmatch(pin), "held-broker-ca")
    with root_directory(path.parent) as root:
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
        with os.fdopen(os.open(path.name, flags, dir_fd=root), "rb") as stream:
            info = os.fstat(stream.fileno())
            check(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022
                  and 0 < info.st_size <= limit, "held-broker-ca")
            raw = stream.read(limit + 1)
            check(len(raw) == info.st_size and P2.digest(raw) == pin, "held-broker-ca")
            return raw


class HeldBroker(HeldWriterLeaf):
    def __init__(self, plan_raw, cfg, *, config_raw, scope, preflight, acquire_writer, python, bridge_sha256,
                 sdk_bridge_sha256, uid, cgroup, binary, binary_sha256, ca, bus_ca, bus_ca_sha256, work, enroll_leaf=None):
        super().__init__(plan_raw, cfg, kind="broker", name="edi-p2-broker", scope=scope, preflight=preflight,
                         acquire_writer=acquire_writer, uid=uid, cgroup=cgroup,
                         binary=binary, binary_sha256=binary_sha256, ca=ca, work=work, enroll_leaf=enroll_leaf)
        try:
            check(type(config_raw) is bytes and 0 < len(config_raw) <= 8192
                  and decode(config_raw) == cfg, "held-broker-config")
            self._python = _verified_sidecar(python, bridge_sha256, sdk_bridge_sha256)
            self._bus_ca = _verified_bus_ca(bus_ca, bus_ca_sha256)
        except (OSError, P2.Failure, TypeError, ValueError, RuntimeError):
            raise Rejected("held-broker-sidecar-assets") from None
        self._bus_ca_sha256 = bus_ca_sha256
        self._plan_raw, self._config_raw = plan_raw, config_raw
        self._host, self._p2 = cfg["bus_host"], Evidence(cfg["tenant"])

    def _key(self, ordinal):
        check(type(ordinal) is int and 1 <= ordinal <= MAX_ATTEMPTS, "held-broker-ordinal")
        return fixture_key(self._preflight.run_id, ordinal)

    def _broker(self, action, ordinal, key, sequence, lease):
        role = "sender_client_id" if action == "publish" else "receiver_client_id"
        request = self._scope.request(role, lease.until)
        work = self._work / f"{key}-{action}"
        try:
            work.mkdir(mode=0o700)
        except FileExistsError:
            raise Rejected("held-broker-reserved") from None
        except OSError:
            raise Rejected("held-broker-reservation") from None
        attempt = {
            "action": action, "plan_sha256": request.plan_sha256, "ordinal": ordinal, "key": key,
            "sequence": sequence, "uid": self._uid, "cgroup": self._cgroup,
            "invocation_id": request.invocation_id, "tenant_id": request.entra_tenant_id,
            "bus_object_id": request.object_id,
            "bus_ca_sha256": self._bus_ca_sha256,
        }
        try:
            for name, raw in (("plan.json", self._plan_raw), ("p2-config.json", self._config_raw),
                              ("bus-ca.pem", self._bus_ca),
                              ("broker-attempt.json", P2.json_bytes(attempt))):
                P2.private_write(work / name, raw)
                (work / name).chmod(0o400)
            args = (self._host, request.client_id, self._python, BRIDGE)
            grants = {"db": self._writer_grant("db_client_id", lease), "bus": self._writer_grant(role, lease)}
            with self._piped(args, work, lease, grants, max_frame=33792, prefix=(action,)) as (_, capture, limit):
                result = capture.finish(limit)
            expected = b"published=1\n" if action == "publish" else b"broker=created\n"
            check(result == (0, expected, b""), "held-broker-outcome-unknown")
            return broker_journal(self._work, key, action)
        except (OSError, P2.Failure):
            raise Rejected("held-broker-outcome-unknown") from None

    def publish(self, ordinal, *, deadline):
        key = self._key(ordinal)
        events = self._broker("publish", ordinal, key, None, self._lease(key, deadline))
        verify_publication(self._p2, key, events)
        return events

    def consume(self, ordinal, provider, *, deadline):
        key = self._key(ordinal)
        lease = self._lease(key, deadline)
        sequence = provider_sequence(self._p2, key, self._start, provider)
        try:
            sent = broker_journal(self._work, key, "publish")
            verify_publication(self._p2, key, sent)
            events = sent + self._broker("consume", ordinal, key, sequence, lease)
            self._p2.verify_broker(key, events, sequence)
        except (OSError, P2.Failure):
            raise Rejected("held-broker-evidence") from None
        return events
