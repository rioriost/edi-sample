"""Lab-only, one-shot transport for a guest driver's progress callback.

On each independently approved host, pass the same exact plan bytes and
out-of-band plan pin and IPs. Supply the local CA/leaf/key files and the OTHER
host's approved DER SHA-256 leaf pin. Use dedicated leaves with a single DNS
SAN (SENDER_NAME or OBSERVER_NAME) and the corresponding client/server EKU.
Start observe first, then enter connect_progress before the plan starts:

    with connect_progress(plan_bytes, **sender_inputs) as progress:
        # With the baseline ready and the plan's start reached:
        await run_guest(..., progress=progress)

For a held writer, start observe with held=True before plan start. After the
verified release and baseline, connect_held_progress uses only the fixed held
route. The observer confirms its sender pin and exact plan before writer
admission; both sides finish setup in the first second of the plan.

The independent observer returns its fixed receipt immediately after the
marker and authenticated TLS close, without waiting for guest termination.
Use one invocation per role per fresh plan and independently synchronized
UTC clocks. No restart, discovery, retry, or persistent replay journal. This
authenticates a marker, not its referenced evidence, current guest liveness,
attempt overlap, the operating fence, or authorization for any action.
"""

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
import hashlib
import hmac
from ipaddress import IPv4Address, IPv4Network
import json
import math
from pathlib import Path
import re
import socket
import ssl
from threading import Lock
import time
import uuid

from private_calibration import (OBSERVER_IP as HELD_OBSERVER_IP, PORT, SENDER_IP as HELD_SENDER_IP,
                                 Clock, Parser, Rejected, UTC, check, close_tls, emit, fixture,
                                 handshake, timestamp, tls_context, utc_now, wall_text)


SENDER_NAME = "tenant-a.private-progress.test"
OBSERVER_NAME = "observer.private-progress.test"
SCOPE = "private-edi-progress-observation-only"
_NET = IPv4Network("10.66.0.0/26")
_MAX_PLAN = 8192
_MAX_FRAME = 512
_MAX_AGE = timedelta(seconds=4)
_ACK_FRESH = timedelta(seconds=5)
_IO_BUDGET = timedelta(milliseconds=100)
_HELD_HANDSHAKE = timedelta(seconds=1)
_HELD_READY = b"private-progress-held/v1 plan_sha256="
_DIGEST = r"[0-9a-f]{64}"
_UUID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
_CLUSTER = re.compile(rf"/subscriptions/({_UUID})/resourceGroups/rg-edi-horizondb-p3-edi-ha"
                      r"/providers/Microsoft\.HorizonDb/clusters/azhdp3ediha[a-z0-9]{13}")
_PREFIX = b"private-progress/v1 emitted_utc="
_MARKER = re.compile((
    rf"edi-p3-edi-ha-guest/v1 run_id=({_UUID}) plan_sha256=({_DIGEST}) "
    rf"ack_utc=({UTC.pattern}) ack_sha256=({_DIGEST}) attempt=([1-9][0-9]?) "
    rf"begin_utc=({UTC.pattern}) begin_sha256=({_DIGEST}) valid_before_utc=({UTC.pattern})"
).encode("ascii"))
_FRAME = re.compile(re.escape(_PREFIX) + b"(" + UTC.pattern.encode("ascii") + b") "
                    + _MARKER.pattern + b"\n")
_PLAN_FIELDS = {"version", "run_id", "cluster_id", "config_sha256", "start_utc",
                "request_by_utc", "finish_by_utc", "sample_limit_s"}
_MARKER_FIELDS = ("run_id", "plan_sha256", "ack_utc", "ack_sha256", "attempt",
                  "begin_utc", "begin_sha256", "valid_before_utc")


def _pin(value):
    return type(value) is str and re.fullmatch(_DIGEST, value) is not None and value != "0" * 64


def _run_id(value):
    return type(value) is str and re.fullmatch(_UUID, value) is not None and uuid.UUID(value).int != 0


def _unique_fields(pairs):
    fields = dict(pairs)
    check(len(fields) == len(pairs), "plan-fields")
    return fields


@dataclass(frozen=True)
class HeldProgressPolicy:
    """Local progress credentials and the independently approved observer DER pin."""

    ca: Path
    cert: Path
    key: Path
    peer_sha256: str


@dataclass(frozen=True)
class _Plan:
    run_id: str
    sha256: str
    start: datetime
    request_by: datetime
    limit: timedelta


def _plan(raw, pin):
    check(type(raw) is bytes and 0 < len(raw) <= _MAX_PLAN and _pin(pin)
          and hmac.compare_digest(hashlib.sha256(raw).hexdigest(), pin), "plan-pin")
    try:
        data = json.loads(raw.decode("ascii"), object_pairs_hook=_unique_fields)
    except (ValueError, RecursionError):
        raise Rejected("plan-fields") from None
    check(type(data) is dict and type(data.get("version")) is int and data["version"] in (1, 2), "plan-fields")
    fields = _PLAN_FIELDS | {"sql_observer"} if data["version"] == 2 else _PLAN_FIELDS
    if data["version"] == 2 and "data_observers" in data:
        fields |= {"data_observers"}
    check(data.keys() == fields and _run_id(data["run_id"]) and _pin(data["config_sha256"]), "plan-fields")
    if data["version"] == 2:
        observer = data["sql_observer"]
        check(type(observer) is dict and observer.keys() == {"client_id", "object_id"}
              and all(_run_id(value) for value in observer.values())
              and observer["client_id"] != observer["object_id"], "plan-fields")
        if "data_observers" in data:
            observers = data["data_observers"]
            check(type(observers) is dict and observers.keys() == {"blob", "bus"}, "plan-fields")
            ids = list(observer.values())
            for identity in observers.values():
                check(type(identity) is dict and identity.keys() == {"client_id", "object_id"}
                      and all(_run_id(value) for value in identity.values()), "plan-fields")
                ids.extend(identity.values())
            check(len(set(ids)) == 6, "plan-fields")
    cluster = _CLUSTER.fullmatch(data["cluster_id"]) if type(data["cluster_id"]) is str else None
    check(cluster is not None and _run_id(cluster[1]), "plan-scope")
    times = (data[key] for key in ("start_utc", "request_by_utc", "finish_by_utc"))
    start, request_by, finish = (_timestamp(value) for value in times)
    check(start < request_by < finish and finish - start <= timedelta(seconds=300), "plan-window")
    limit = data["sample_limit_s"]
    check(type(limit) is int and 1 <= limit <= 45, "plan-limit")
    return _Plan(data["run_id"], pin, start, request_by, timedelta(seconds=limit))


def _timestamp(value):
    check(type(value) is str, "timestamp")
    return timestamp(value)


def _addresses(sender, observer):
    check(type(sender) is str and type(observer) is str and sender != observer, "private-endpoints")
    for value in (sender, observer):
        try:
            ip = IPv4Address(value)
        except ValueError:
            raise Rejected("private-endpoints") from None
        # Azure reserves the first four and last addresses of this subnet.
        check(str(ip) == value and _NET.network_address + 4 <= ip < _NET.broadcast_address,
              "private-endpoints")


class _Clock(Clock):
    def __init__(self, start, *, preflight_deadline=None):
        self.preflight_deadline = math.inf if preflight_deadline is None else preflight_deadline
        if preflight_deadline is None:
            super().__init__(start)
        else:
            self.wall, self.mono = utc_now(), time.monotonic()
            check(start <= self.wall, "start-window")
        self.last = self.wall, self.mono

    def sample(self, deadline):
        wall, mono = super().sample(deadline)
        check(self.last[0] <= wall and self.last[1] <= mono, "clock-step")
        check(wall < deadline and mono < min(self.monotonic_at(deadline), self.preflight_deadline), "deadline")
        self.last = wall, mono
        return self.last

    def bound(self, sock, deadline):
        wall, mono = self.sample(deadline)
        remaining = min((deadline - wall).total_seconds(),
                        min(self.monotonic_at(deadline), self.preflight_deadline) - mono)
        check(remaining > 0, "deadline")
        sock.settimeout(remaining)

    def started(self, start, deadline):
        wall, mono = self.sample(deadline)
        check(start <= wall and self.monotonic_at(start) <= mono, "start-window")


def _validate_marker(plan, emitted, row):
    run, pin, ack, ack_sha, attempt, began, begin_sha, expiry = (row[key] for key in _MARKER_FIELDS)
    check((run, pin) == (plan.run_id, plan.sha256), "frame-binding")
    check(type(attempt) is int and 2 <= attempt <= 32 and _pin(ack_sha) and _pin(begin_sha)
          and len({pin, ack_sha, begin_sha}) == 3, "marker-fields")
    ack, began, expiry = (_timestamp(field) for field in (ack, began, expiry))
    check(plan.start <= ack < began <= emitted < expiry <= plan.request_by
          and began - ack < plan.limit and expiry - began <= plan.limit
          and expiry - ack <= _ACK_FRESH, "marker-window")
    return expiry


def _marker(fields, plan, emitted):
    marker = dict(zip(_MARKER_FIELDS, (field.decode("ascii") for field in fields), strict=True))
    marker["attempt"] = int(marker["attempt"])
    expiry = _validate_marker(plan, emitted, marker)
    del marker["run_id"], marker["plan_sha256"]
    return expiry, marker


def _observation_age(emitted, received, expiry):
    age = received - emitted
    check(timedelta(0) <= age <= _MAX_AGE, "frame-age")
    check(received < expiry, "frame-expired")
    return age // timedelta(microseconds=1)


def verify_observation(row, plan_raw, plan_sha256):
    """Recheck a pinned observer receipt offline; it conveys no operator authority."""
    plan = _plan(plan_raw, plan_sha256)
    check(type(row) is dict and row.keys() == {
        *_MARKER_FIELDS, "version", "scope", "status", "tls", "emitted_utc", "received_utc", "validated_utc", "age_us",
    }, "receipt-fields")
    check(type(row["version"]) is int and row["version"] == 1
          and (row["scope"], row["status"], row["tls"]) == (SCOPE, "observed", "TLSv1.3"),
          "receipt-scope")
    emitted, received, validated = (
        _timestamp(row[key]) for key in ("emitted_utc", "received_utc", "validated_utc")
    )
    expiry = _validate_marker(plan, emitted, row)
    check(type(row["age_us"]) is int and row["age_us"] == _observation_age(emitted, received, expiry), "receipt-age")
    check(received <= validated < min(expiry, received + _IO_BUDGET), "receipt-validation-window")
    return validated


def _verify(raw, plan, received):
    frame = _FRAME.fullmatch(raw) if len(raw) <= _MAX_FRAME else None
    check(frame is not None, "frame")
    emitted = timestamp(frame[1].decode("ascii"))
    expiry, marker = _marker(frame.groups()[1:], plan, emitted)
    return expiry, _observation_age(emitted, received, expiry), {**marker, "emitted_utc": wall_text(emitted)}


def _read_frame(tls, clock, deadline):
    raw = bytearray()
    while len(raw) < _MAX_FRAME:
        clock.bound(tls, deadline)
        chunk = tls.recv(_MAX_FRAME - len(raw))
        received, _ = clock.sample(deadline)
        check(chunk, "unfinished-frame")
        raw.extend(chunk)
        if b"\n" in chunk:
            return bytes(raw), received
    raise Rejected("frame-size")


def _setup(plan_raw, plan_sha256, sender_ip, observer_ip, ca, cert, key, peer_sha256, *,
           server, held=False, preflight_deadline=None):
    _addresses(sender_ip, observer_ip)
    if held:
        check((sender_ip, observer_ip) == (HELD_SENDER_IP, HELD_OBSERVER_IP), "private-endpoints")
    check(_pin(peer_sha256), "peer-pin")
    plan = _plan(plan_raw, plan_sha256)
    clock = _Clock(plan.start, preflight_deadline=preflight_deadline)
    deadline = min(plan.start + _HELD_HANDSHAKE, plan.request_by) if held else plan.start
    setup_by = deadline if held and not server else plan.start
    if held and not server:
        clock.started(plan.start, setup_by)
    ctx = tls_context(server, ca, cert, key, peer_sha256)
    clock.sample(setup_by)
    return plan, clock, ctx, deadline


def connect_progress(plan_raw, *, plan_sha256, sender_ip, observer_ip, ca, cert, key, peer_sha256):
    """Open and pin one pre-start session; yield a synchronous, single-use sink.

    The callback does no setup and allows at most 100 ms of socket I/O,
    further tightened by the marker expiry. A failed call also spends it.
    """
    return _connect_progress(plan_raw, plan_sha256, sender_ip, observer_ip, ca, cert, key, peer_sha256)


def connect_held_progress(plan_raw, *, plan_sha256, policy, deadline_monotonic):
    """Open a held session after release/baseline, with an exclusive local preflight cutoff."""
    check(type(policy) is HeldProgressPolicy and type(deadline_monotonic) in (float, int)
          and 0 < deadline_monotonic < math.inf, "held-progress-policy")
    return _connect_progress(plan_raw, plan_sha256, HELD_SENDER_IP, HELD_OBSERVER_IP, policy.ca, policy.cert,
                             policy.key, policy.peer_sha256, held=True, preflight_deadline=deadline_monotonic)


def _ready_frame(plan):
    return _HELD_READY + plan.sha256.encode("ascii") + b"\n"


@contextmanager
def _connect_progress(plan_raw, plan_sha256, sender_ip, observer_ip, ca, cert, key, peer_sha256, *,
                      held=False, preflight_deadline=None):
    plan, clock, ctx, establish_by = _setup(plan_raw, plan_sha256, sender_ip, observer_ip, ca, cert, key,
                                           peer_sha256, server=False, held=held, preflight_deadline=preflight_deadline)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as conn:
        conn.bind((sender_ip, 0))
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        clock.bound(conn, establish_by)
        conn.connect((observer_ip, PORT))
        with ctx.wrap_socket(conn, server_hostname=OBSERVER_NAME, do_handshake_on_connect=False,
                             suppress_ragged_eofs=False) as tls:
            handshake(tls, clock, establish_by, OBSERVER_NAME, peer_sha256)
            if held:
                # TLS 1.3 client completion alone doesn't confirm the server checked our leaf pin.
                confirmed, _ = _read_frame(tls, clock, establish_by)
                check(confirmed == _ready_frame(plan), "held-progress-confirmation")
            clock.sample(establish_by)
            clock.preflight_deadline = math.inf
            spent = Lock()

            def progress(line):
                check(spent.acquire(blocking=False), "progress-spent")
                try:
                    emitted, _ = clock.sample(plan.request_by)
                    check(type(line) is str and len(line) <= _MAX_FRAME and line.isascii(), "marker")
                    line = line.encode("ascii")
                    marker = _MARKER.fullmatch(line)
                    check(marker is not None, "marker")
                    expiry, _ = _marker(marker.groups(), plan, emitted)
                    deadline = min(expiry, emitted + _IO_BUDGET)
                    clock.bound(tls, deadline)
                    tls.sendall(_PREFIX + wall_text(emitted).encode("ascii") + b" " + line + b"\n")
                    close_tls(tls, clock, deadline)
                finally:
                    tls.close()

            try:
                yield progress
            finally:
                spent.acquire(blocking=False)


def observe(plan_raw, *, plan_sha256, sender_ip, observer_ip, ca, cert, key, peer_sha256, held=False):
    """Accept once and return only approved identifiers and local timing metadata."""
    check(type(held) is bool, "held-progress-policy")
    plan, clock, ctx, establish_by = _setup(plan_raw, plan_sha256, sender_ip, observer_ip, ca, cert, key,
                                           peer_sha256, server=True, held=held)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind((observer_ip, PORT))
        listener.listen(1)
        if held:
            clock.sample(plan.start)
        clock.bound(listener, establish_by)
        conn, peer = listener.accept()
        with conn:
            check(peer[0] == sender_ip, "peer-address")
            if held:
                clock.started(plan.start, establish_by)
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            with ctx.wrap_socket(conn, server_side=True, do_handshake_on_connect=False,
                                 suppress_ragged_eofs=False) as tls:
                handshake(tls, clock, establish_by, SENDER_NAME, peer_sha256)
                if held:
                    clock.bound(tls, establish_by)
                    tls.sendall(_ready_frame(plan))
                clock.sample(establish_by)
                raw, received = _read_frame(tls, clock, plan.request_by)
                expiry, age_us, marker = _verify(raw, plan, received)
                # Require immediate authenticated EOF, not guest termination or a second app frame.
                deadline = min(expiry, received + _IO_BUDGET)
                clock.bound(tls, deadline)
                check(tls.recv(1) == b"", "extra-frame")
                close_tls(tls, clock, deadline)
                validated, _ = clock.sample(deadline)
    return {"version": 1, "scope": SCOPE, "status": "observed", "tls": "TLSv1.3",
            "run_id": plan.run_id, "plan_sha256": plan.sha256,
            "received_utc": wall_text(received), "validated_utc": wall_text(validated), "age_us": age_us, **marker}


def main(argv=None):
    parser = Parser(description="Observe one authenticated P3 EDI progress marker.", allow_abbrev=False)
    parser.add_argument("--held", action="store_true", help="use the fixed held route and post-start TLS window")
    parser.add_argument("--plan", type=Path, required=True)
    for name in ("ca", "cert", "key"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    for name in ("plan-sha256", "sender-ip", "observer-ip", "peer-sha256"):
        parser.add_argument(f"--{name}", required=True)
    try:
        args = vars(parser.parse_args(argv))
        with fixture(args.pop("plan")) as source:
            raw = source.read(_MAX_PLAN + 1)
        emit(observe(raw, **args))
        return 0
    except Rejected as error:
        step = str(error)
    except TimeoutError:
        step = "deadline"
    except ssl.SSLError:
        step = "tls"
    except (OSError, ValueError, OverflowError, KeyboardInterrupt):
        step = "input-or-io"
    emit({"version": 1, "scope": SCOPE, "status": "rejected", "step": step})
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
