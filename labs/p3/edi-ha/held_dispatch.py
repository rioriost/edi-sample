"""Dispatch once after broker settlement, with no ambient credential fallback."""

from dataclasses import dataclass
from pathlib import Path
import re
import subprocess

from egress import PARTNER_RESULT, broker_journal, confirm_delivery, confirmed_intent, reserve_delivery
from held_credentials import LoopbackCredentials, stage_partner_credentials
from held_writer_leaf import HeldWriterLeaf, _SHA, _immutable_file
from p2_evidence import Evidence, P2, fixture_key
from watch import MAX_ATTEMPTS, Rejected, check
from writer_credential_channel import _seconds


_PYTHON = Path("/usr/bin/python3")
_PARTNER_URL = re.compile(r"https://127\.0\.0\.1:([1-9][0-9]{0,4})/deliveries")


@dataclass(frozen=True)
class HeldPartnerEndpoint:
    url: str
    observer_invocation: str
    trust: Path
    trust_sha256: str
    client_identity: Path
    client_sha256: str

    def __post_init__(self):
        match = _PARTNER_URL.fullmatch(self.url) if isinstance(self.url, str) else None
        check(match is not None and int(match[1]) <= 65535
              and P2.uuid_is_canonical(self.observer_invocation)
              and all(isinstance(path, Path) and path.is_absolute() and ".." not in path.parts
                      for path in (self.trust, self.client_identity)) and self.trust != self.client_identity
              and all(isinstance(pin, str) and _SHA.fullmatch(pin) and pin != "0" * 64
                      for pin in (self.trust_sha256, self.client_sha256)), "held-dispatch-partner-endpoint")


def _verified_partner(script_sha256):
    python = _PYTHON.resolve(strict=True)
    _immutable_file(python)
    check(isinstance(script_sha256, str) and _SHA.fullmatch(script_sha256), "held-dispatch-partner-pin")
    _immutable_file(P2.PARTNER)
    check(P2.digest(P2.limited_read(P2.PARTNER, 32 * 1024)) == script_sha256, "held-dispatch-partner-pin")
    return python


class HeldDispatch(HeldWriterLeaf):
    """Same dispatch/partner evidence as Egress.deliver, using only the held DB grant."""

    def __init__(self, plan_raw, cfg, *, scope, preflight, acquire_writer, loopback, partner_sha256,
                 uid, cgroup, binary, binary_sha256, ca, work, partner=None, enroll_leaf=None):
        check(isinstance(loopback, LoopbackCredentials) and loopback.matches(preflight), "held-dispatch-loopback")
        super().__init__(plan_raw, cfg, kind="dispatch", name="edi-p2-dispatch", scope=scope, preflight=preflight,
                         acquire_writer=acquire_writer, uid=uid, cgroup=cgroup,
                         binary=binary, binary_sha256=binary_sha256, ca=ca, work=work, enroll_leaf=enroll_leaf)
        if partner is None:
            try:
                self._python = _verified_partner(partner_sha256)
            except (OSError, P2.Failure, RuntimeError):
                raise Rejected("held-dispatch-partner-assets") from None
        else:
            check(isinstance(partner, HeldPartnerEndpoint) and partner.observer_invocation != preflight.invocation_id,
                  "held-dispatch-partner-scope")
        self._partner = partner
        self._loopback, self._p2 = loopback, Evidence(cfg["tenant"])

    def deliver(self, ordinal, sequence, *, deadline):
        check(type(ordinal) is int and 1 <= ordinal <= MAX_ATTEMPTS
              and type(sequence) is int and 1 <= sequence < 2**63, "held-dispatch-order")
        key = fixture_key(self._preflight.run_id, ordinal)
        lease = self._lease(key, deadline)
        try:
            events = broker_journal(self._work, key, "publish") + broker_journal(self._work, key, "consume")
            self._p2.verify_broker(key, events, sequence)
        except (OSError, P2.Failure):
            raise Rejected("held-dispatch-broker-evidence") from None
        lease.check()

        def dispatch(url, work, _deadline, *, identity=None):
            db = self._writer_grant("db_client_id", lease)
            peer = self._partner
            args = (key, "--send", url, self._loopback.trust if peer is None else peer.trust)
            if peer is not None:
                args += ("--partner-mtls", identity, peer.client_sha256, peer.trust_sha256)
            with self._piped(args, work, lease, {"db": db}, max_frame=17408) as (_, capture, limit):
                return capture.finish(limit)

        try:
            deadline = _seconds(lease.cutoff)
            if self._partner is None:
                evidence = confirm_delivery(
                    key, self._p2, self._work, python=self._python, certificate=self._loopback.certificate,
                    tls_key=self._loopback.key, dispatch=dispatch, deadline=deadline, require_durable_intent=True,
                )
            else:
                unit = self._cgroup.rsplit("/", 1)[-1]
                with stage_partner_credentials(self._partner, unit=unit, uid=self._uid,
                                               invocation_id=self._preflight.invocation_id) as identity:
                    lease.check()
                    work = reserve_delivery(key, self._work, deadline, require_durable_intent=True)
                    code, out, err = dispatch(self._partner.url, work, deadline, identity=identity)
                lease.check()
                intent = confirmed_intent(code, out, err, key=key, p2=self._p2, work=work, require_durable_intent=True)
                reply = {"delivery_id": intent["delivery_id"], "sha256": intent["sha256"]}
                P2.private_write(work / PARTNER_RESULT, P2.json_bytes(reply) + b"\n")
                evidence = {"dispatch": [intent], "partner": [reply]}
        except FileExistsError:
            raise Rejected("held-dispatch-reserved") from None
        except (OSError, P2.Failure, subprocess.SubprocessError):
            raise Rejected("held-dispatch-outcome-unknown") from None
        lease.check()
        return evidence
