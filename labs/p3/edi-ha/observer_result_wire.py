"""Shared plan binding, clocks and bounded frames for observer result channels."""

from dataclasses import dataclass
from datetime import timedelta
import math
import os
import time

from arm_observer import SUBSCRIPTION
from azure_reads import ReadError, validate_config
from inventory import DIGEST, string_matches
from p2_evidence import P2
from private_calibration import Clock, Rejected as TlsRejected, tls_context
from watch import MAX_WINDOW, SCOPE, Rejected, check, decode, plan_for, utc_now


@dataclass(frozen=True)
class ResultChannelBinding:
    """Out-of-band supervisor pins; provision distinct leaves for each invocation."""

    plan_sha256: str
    writer_invocation: str
    observer_invocation: str


class ResultClock(Clock):
    def __init__(self):
        self.wall, self.mono = utc_now(), time.monotonic()


def setup(plan_raw, cfg, binding, lease, ca, cert, key, peer, *, server, label):
    try:
        own = binding.observer_invocation if server else binding.writer_invocation
        check(P2.uuid_is_canonical(binding.writer_invocation) and P2.uuid_is_canonical(binding.observer_invocation)
              and binding.writer_invocation != binding.observer_invocation
              and os.environ.get("INVOCATION_ID") == own.replace("-", ""), f"{label}-invocation")
        check(type(lease) in (float, int) and math.isfinite(lease)
              and 0 < lease - time.monotonic() <= MAX_WINDOW, f"{label}-lease")
        check(type(plan_raw) is bytes and 0 < len(plan_raw) <= 8192
              and P2.digest(plan_raw) == binding.plan_sha256, f"{label}-plan-pin")
        validate_config(cfg)
        plan, times, writer = plan_for(plan_raw, cfg)
        check(plan["version"] == 2 and cfg["tenant"] == "a"
              and SCOPE.fullmatch(plan["cluster_id"])[2] == SUBSCRIPTION, f"{label}-scope")
        check(string_matches(DIGEST, peer) and peer != "0" * 64, f"{label}-peer-pin")
        return plan, times, writer, tls_context(server, ca, cert, key, peer)
    except (TlsRejected, ReadError, P2.Failure, OSError, TypeError, ValueError, RecursionError):
        raise Rejected(f"{label}-config") from None


def cutoff(clock, finish, lease, *, label, limit=MAX_WINDOW):
    remaining = min(lease - clock.mono, limit, (finish - clock.wall).total_seconds())
    check(remaining >= 0.000001, f"{label}-deadline")
    return clock.wall + timedelta(microseconds=math.floor(remaining * 1_000_000))


def _read_exact(sock, clock, deadline, length, label):
    raw = bytearray()
    while len(raw) < length:
        clock.bound(sock, deadline)
        chunk = sock.recv(length - len(raw))
        check(chunk, f"{label}-truncated")
        raw.extend(chunk)
    clock.sample(deadline)
    return bytes(raw)


def read(sock, clock, deadline, cap, *, label):
    size = int.from_bytes(_read_exact(sock, clock, deadline, 4, label), "big")
    check(0 < size <= cap, f"{label}-frame")
    raw = _read_exact(sock, clock, deadline, size, label)
    row = decode(raw)
    check(raw == P2.json_bytes(row), f"{label}-encoding")
    return row


def send(sock, clock, deadline, cap, row, *, label):
    raw = P2.json_bytes(row)
    check(0 < len(raw) <= cap, f"{label}-frame")
    clock.bound(sock, deadline)
    sock.sendall(len(raw).to_bytes(4, "big") + raw)
    clock.sample(deadline)
