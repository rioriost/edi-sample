#!/usr/bin/env python3
"""One-shot private mTLS observation calibration; no EDI or failover activity."""

import argparse
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import time
import uuid


SENDER_IP, OBSERVER_IP, PORT = "10.66.0.4", "10.66.0.5", 8443
SENDER_NAME = "sender.private-calibration.test"
OBSERVER_NAME = "observer.private-calibration.test"
SCOPE = "private-one-way-observation-only"
SPACING = timedelta(seconds=16)
SLOP = timedelta(seconds=1)
MAX_AGE = timedelta(seconds=4)
CLOSE_GRACE = timedelta(seconds=2)
MAX_LEAD = timedelta(seconds=120)
MAX_CLOCK_STEP = 0.250
PHASES = ("1", "2", "3", "end")
PREFIX = "private-calibration/v1"
MAX_FRAME = len(PREFIX) + 1 + 36 + 1 + len("end") + 1 + 27 + 1
FRAME = re.compile(re.escape(PREFIX.encode("ascii")) + rb" ([0-9a-f-]{36}) (1|2|3|end) ([0-9TZ:.-]{27})\n")
UTC = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z")
MAX_PEM = 16 * 1024


class Rejected(Exception):
    pass


class Parser(argparse.ArgumentParser):
    def error(self, _):
        raise Rejected("arguments")


def check(condition, step):
    if not condition:
        raise Rejected(step)


def timestamp(text):
    check(UTC.fullmatch(text), "timestamp")
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        raise Rejected("timestamp") from None


def utc_now():
    return datetime.now(timezone.utc)


def wall_text(value):
    return value.isoformat(timespec="microseconds").replace("+00:00", "Z")


def emit(receipt):
    print(json.dumps(receipt, separators=(",", ":"), allow_nan=False), flush=True)


def validate_scope(sender, observer, port, run_id, peer_pin):
    check((sender, observer, port) == (SENDER_IP, OBSERVER_IP, PORT), "private-endpoints")
    try:
        parsed = uuid.UUID(run_id)
    except ValueError:
        raise Rejected("run-id") from None
    check(parsed.version == 4 and str(parsed) == run_id, "run-id")
    check(re.fullmatch(r"[a-f0-9]{64}", peer_pin) and peer_pin != "0" * 64, "peer-pin")


class Clock:
    """Track absolute UTC slots without allowing wall-clock changes to extend I/O."""

    def __init__(self, start):
        self.wall, self.mono = utc_now(), time.monotonic()
        check(timedelta(0) < start - self.wall <= MAX_LEAD, "start-window")

    def monotonic_at(self, wall):
        return self.mono + (wall - self.wall).total_seconds()

    def sample(self, deadline):
        wall, mono = utc_now(), time.monotonic()
        check(abs(mono - self.monotonic_at(wall)) <= MAX_CLOCK_STEP, "clock-step")
        check(wall <= deadline and mono <= self.monotonic_at(deadline), "deadline")
        return wall, mono

    def bound(self, sock, deadline):
        wall, mono = self.sample(deadline)
        remaining = min((deadline - wall).total_seconds(), self.monotonic_at(deadline) - mono)
        check(remaining > 0, "deadline")
        sock.settimeout(remaining)

    def wait(self, target, min_mono):
        threshold = max(self.monotonic_at(target), min_mono)
        while True:
            wall, mono = self.sample(target + SLOP)
            remaining = max((target - wall).total_seconds(), threshold - mono)
            if remaining <= 0:
                return wall, mono
            time.sleep(remaining)


def encode(run_id, phase, emitted):
    return f"{PREFIX} {run_id} {phase} {wall_text(emitted)}\n".encode("ascii")


class Observation:
    def __init__(self, run_id, start):
        self.run_id = run_id
        self.start = self.earliest = start
        self.samples = []
        self.terminal = None
        self.last_mono = None
        self.last_received = None

    @property
    def deadline(self):
        return self.earliest + SLOP + MAX_AGE

    def feed(self, raw, received, mono):
        check(self.terminal is None, "extra-frame")
        frame = FRAME.fullmatch(raw) if len(raw) <= MAX_FRAME else None
        check(frame is not None, "frame")
        run_id, phase, text = (part.decode("ascii") for part in frame.groups())
        check(run_id == self.run_id, "frame-run")
        check(phase == PHASES[len(self.samples)], "frame-order")
        stamp = timestamp(text)
        check(self.earliest <= stamp <= self.earliest + SLOP, "frame-window")
        age = received - stamp
        check(timedelta(0) <= age <= MAX_AGE, "frame-age")
        if self.last_mono is not None:
            # Inter-receipt spacing may shrink by previous transit time.
            check(mono - self.last_mono >= (SPACING - MAX_AGE).total_seconds(), "receipt-spacing")
        sample = {"emitted_utc": wall_text(stamp), "received_utc": wall_text(received),
                  "age_us": age // timedelta(microseconds=1)}
        if phase == "end":
            check(self.last_received < stamp, "preterminal")
            self.terminal = sample
        else:
            self.samples.append({"seq": int(phase), **sample})
            self.earliest = stamp + SPACING
            self.last_received, self.last_mono = received, mono

    def receipt(self):
        check(self.terminal is not None, "unfinished-stream")
        return {"version": 1, "scope": SCOPE, "role": "observe", "status": "qualified",
                "run_id": self.run_id, "start_utc": wall_text(self.start),
                "max_age_us": MAX_AGE // timedelta(microseconds=1), "tls": "TLSv1.3",
                "samples": self.samples, "terminal": self.terminal}


@contextmanager
def fixture(path, *, key=False):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        mode = stat.S_IMODE(info.st_mode)
        check(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
              and 0 < info.st_size <= MAX_PEM and (mode in (0o400, 0o600) if key else not mode & 0o022),
              "fixture-file")
        yield stream


def certificate(stream):
    pem = stream.read(MAX_PEM + 1).strip()
    begin, end = b"-----BEGIN CERTIFICATE-----", b"-----END CERTIFICATE-----"
    check(len(pem) <= MAX_PEM and pem.startswith(begin) and pem.endswith(end)
          and pem.count(begin) == pem.count(end) == 1, "fixture-certificate")
    text = pem.decode("ascii")
    return text, hashlib.sha256(ssl.PEM_cert_to_DER_cert(text)).hexdigest()


def tls_context(server, ca_path, cert_path, key_path, peer_pin, *, open_fixture=fixture):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.options |= ssl.OP_NO_TICKET
    if server:
        ctx.num_tickets = 0
    else:
        ctx.hostname_checks_common_name = False
    with open_fixture(ca_path) as source:
        ca, ca_pin = certificate(source)
    ctx.load_verify_locations(cadata=ca)
    with open_fixture(cert_path) as own_cert, open_fixture(key_path, key=True) as own_key:
        _, local_pin = certificate(own_cert)
        check(len({local_pin, ca_pin, peer_pin}) == 3, "distinct-fixtures")
        os.lseek(own_cert.fileno(), 0, os.SEEK_SET)
        # SSL needs paths; open the already checked files through their descriptors.
        ctx.load_cert_chain(f"/dev/fd/{own_cert.fileno()}", f"/dev/fd/{own_key.fileno()}", password="")
    return ctx


def handshake(tls, clock, deadline, expected_name, peer_pin):
    clock.bound(tls, deadline)
    tls.do_handshake()
    clock.sample(deadline)
    der = tls.getpeercert(binary_form=True)
    check(tls.version() == "TLSv1.3" and not tls.session_reused and der
          and len(der) <= MAX_PEM
          and hmac.compare_digest(hashlib.sha256(der).hexdigest(), peer_pin)
          and tls.getpeercert().get("subjectAltName") == (("DNS", expected_name),), "tls-peer")


def read_frame(tls, clock, deadline):
    raw = bytearray()
    while len(raw) < MAX_FRAME:
        clock.bound(tls, deadline)
        chunk = tls.recv(MAX_FRAME - len(raw))
        received, mono = clock.sample(deadline)
        check(chunk, "unfinished-stream")
        raw.extend(chunk)
        if b"\n" in chunk:
            check(raw.find(b"\n") == len(raw) - 1, "extra-frame")
            return bytes(raw), received, mono
    raise Rejected("frame-size")


def close_tls(tls, clock, deadline):
    clock.bound(tls, deadline)
    with tls.unwrap():
        clock.sample(deadline)


def observe(ctx, clock, run_id, start, sender, observer, port, peer_pin):
    track = Observation(run_id, start)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind((observer, port))
        listener.listen(1)
        clock.sample(start)
        clock.bound(listener, track.deadline)
        conn, peer = listener.accept()
    with conn:
        check(peer[0] == sender, "peer-address")
        with ctx.wrap_socket(conn, server_side=True, do_handshake_on_connect=False,
                             suppress_ragged_eofs=False) as tls:
            handshake(tls, clock, track.deadline, SENDER_NAME, peer_pin)
            for _ in PHASES:
                track.feed(*read_frame(tls, clock, track.deadline))
            deadline = track.deadline + CLOSE_GRACE
            clock.bound(tls, deadline)
            check(tls.recv(1) == b"", "extra-frame")
            close_tls(tls, clock, deadline)
    return track.receipt()


def send(ctx, clock, run_id, start, sender, observer, port, peer_pin):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as conn:
        conn.bind((sender, 0))
        stamp, mono = clock.wait(start, clock.monotonic_at(start))
        deadline = stamp + MAX_AGE
        # The first sample includes connecting and establishing mTLS, not just application I/O.
        clock.bound(conn, deadline)
        conn.connect((observer, port))
        with ctx.wrap_socket(conn, server_hostname=OBSERVER_NAME, do_handshake_on_connect=False,
                             suppress_ragged_eofs=False) as tls:
            handshake(tls, clock, deadline, OBSERVER_NAME, peer_pin)
            for phase in PHASES:
                deadline = stamp + MAX_AGE
                clock.bound(tls, deadline)
                tls.sendall(encode(run_id, phase, stamp))
                _, sent_mono = clock.sample(deadline)
                if phase != "end":
                    last = sent_mono if phase == "3" else mono
                    stamp, mono = clock.wait(stamp + SPACING, last + SPACING.total_seconds())
            close_tls(tls, clock, deadline + CLOSE_GRACE)
    return {"version": 1, "scope": SCOPE, "role": "send", "status": "sent", "run_id": run_id}


def main(argv=None):
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("role", choices=("observe", "send"))
    parser.add_argument("--sender-ip", required=True)
    parser.add_argument("--observer-ip", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--start-utc", required=True)
    parser.add_argument("--ca", type=Path, required=True)
    parser.add_argument("--cert", type=Path, required=True)
    parser.add_argument("--key", type=Path, required=True)
    parser.add_argument("--peer-sha256", required=True)
    try:
        args = parser.parse_args(argv)
        validate_scope(args.sender_ip, args.observer_ip, args.port, args.run_id, args.peer_sha256)
        start = timestamp(args.start_utc)
        clock = Clock(start)
        server = args.role == "observe"
        ctx = tls_context(server, args.ca, args.cert, args.key, args.peer_sha256)
        clock.sample(start)
        receipt = (observe if server else send)(ctx, clock, args.run_id, start, args.sender_ip,
                                                args.observer_ip, args.port, args.peer_sha256)
        emit(receipt)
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
