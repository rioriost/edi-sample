#!/usr/bin/env python3
"""Rehearse a one-shot authenticated readback result pull on IPv4 loopback."""

from contextlib import suppress
from dataclasses import dataclass
from datetime import datetime, timedelta
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
from selectors import DefaultSelector, EVENT_READ
import socket
import ssl
import stat
from subprocess import DEVNULL, PIPE, Popen, TimeoutExpired
import sys
from time import monotonic

from check_readback_results import (
    EPOCH, JOURNAL_FIELDS, MAX_RECORDS, MAX_SNAPSHOT_BYTES, UNIT, check_window, decode_object, evaluate_records,
    parse_window, require, snapshot_records, valid_id,
)
from export_batch import SHA256, matches, require_private_directory
from scheduled_readback import GateError, Parser, load_approval, read_regular, utc_now


LOOPBACK = "127.0.0.1"
TRANSFER_SECONDS = 5
MAX_CONFIG_BYTES = 4096
MAX_PEM_BYTES = 8192
ENROLLMENT_FIELDS = {
    "schemaVersion", "port", "readerMachineId", "approvalSha256", "checkpointSha256",
    "readerCertSha256", "evaluatorCertSha256", "maxAgeSeconds", "notBeforeUtc",
}
DIGEST_FIELDS = {"approvalSha256", "checkpointSha256", "readerCertSha256", "evaluatorCertSha256"}
LEAF_PEM = re.compile(rb"-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----\n?")
CONFIG_ERROR = "invalid_readback_transfer_config"
EXPIRED = "readback_approval_expired"
TIMEOUT = "readback_transfer_timeout"
JOURNAL_ERROR = "readback_journal_failed"
JOURNAL_OUTPUT_FIELDS = ",".join(field for field in JOURNAL_FIELDS if field != "__REALTIME_TIMESTAMP")


@dataclass(frozen=True)
class Enrollment:
    sha256: str
    port: int
    machine_id: str
    reader_cert: str
    evaluator_cert: str
    max_age: timedelta
    not_before: datetime | None

    def request(self):
        return b"EDI-WORM-READBACK/1 " + self.sha256.encode("ascii") + b"\n"


def load_config(root):
    try:
        require_private_directory(root.lstat())
        raw = read_regular(root / "enrollment.json", MAX_CONFIG_BYTES)
        pin = read_regular(root / "enrollment.sha256", 65).decode("ascii").removesuffix("\n")
        require(matches(SHA256, pin) and len(raw) <= MAX_CONFIG_BYTES
                and hashlib.sha256(raw).hexdigest() == pin, CONFIG_ERROR)
        doc = decode_object(raw, CONFIG_ERROR)
        require(doc.keys() == ENROLLMENT_FIELDS and type(doc["schemaVersion"]) is int and doc["schemaVersion"] == 1
                and type(doc["port"]) is int and 1024 <= doc["port"] <= 65535
                and valid_id(doc["readerMachineId"])
                and all(matches(SHA256, doc[key]) for key in DIGEST_FIELDS)
                and doc["readerCertSha256"] != doc["evaluatorCertSha256"]
                and type(doc["maxAgeSeconds"]) is int and 1 <= doc["maxAgeSeconds"] <= 3600, CONFIG_ERROR)
        age, lower_bound = parse_window(str(doc["maxAgeSeconds"]), doc["notBeforeUtc"])
        approval = load_approval(root / "approval.json", root / "approval.sha256")
        require((approval.sha256, approval.checkpoint_sha256) == (doc["approvalSha256"], doc["checkpointSha256"]),
                CONFIG_ERROR)
        return Enrollment(pin, doc["port"], doc["readerMachineId"], doc["readerCertSha256"],
                          doc["evaluatorCertSha256"], age, lower_bound), approval
    except (OSError, ValueError):
        raise GateError(CONFIG_ERROR) from None


def pinned_leaf(path, pin):
    pem = read_regular(path, MAX_PEM_BYTES)
    require(len(pem) <= MAX_PEM_BYTES and LEAF_PEM.fullmatch(pem), CONFIG_ERROR)
    text = pem.decode("ascii")
    require(hashlib.sha256(ssl.PEM_cert_to_DER_cert(text)).hexdigest() == pin, CONFIG_ERROR)
    return text


def tls_context(root, enrollment, *, server):
    own, peer = enrollment.reader_cert, enrollment.evaluator_cert
    if not server:
        own, peer = peer, own
    cert, key = root / "identity.pem", root / "identity.key"
    try:
        pinned_leaf(cert, own)
        trust = pinned_leaf(root / "peer.pem", peer)
        mode = key.lstat()
        require(stat.S_ISREG(mode.st_mode) and mode.st_uid == os.geteuid()
                and not mode.st_mode & 0o077 and 0 < mode.st_size <= MAX_PEM_BYTES, CONFIG_ERROR)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
        context.verify_mode = ssl.CERT_REQUIRED
        context.options |= ssl.OP_NO_TICKET
        if server:
            context.num_tickets = 0
        context.load_verify_locations(cadata=trust)
        context.load_cert_chain(cert, key, password=b"")
        return context, peer
    except (OSError, ValueError):
        raise GateError(CONFIG_ERROR) from None


def remaining(deadline):
    seconds = deadline - monotonic()
    require(seconds > 0, TIMEOUT)
    return seconds


def active(approval, deadline):
    now = utc_now()
    require(now < approval.expires, EXPIRED)
    remaining(deadline)
    return now


def authenticate(tls, pin, deadline):
    tls.settimeout(remaining(deadline))
    tls.do_handshake()
    cert = tls.getpeercert(binary_form=True)
    require(cert and hashlib.sha256(cert).hexdigest() == pin, "readback_transfer_peer_mismatch")


def receive_exact(tls, size, deadline):
    data = bytearray()
    while len(data) < size:
        tls.settimeout(remaining(deadline))
        chunk = tls.recv(size - len(data))
        require(chunk, "readback_transfer_truncated")
        data.extend(chunk)
    return bytes(data)


def encode_records(records):
    data = b"".join((json.dumps(record.event, separators=(",", ":")) + "\n").encode("ascii")
                    for record in records)
    require(len(data) <= MAX_SNAPSHOT_BYTES, "invalid_readback_snapshot")
    return data


def journal_start(enrollment, now):
    require(enrollment.not_before is not None, "invalid_readback_window")
    check_window(now, enrollment.max_age, enrollment.not_before)
    return enrollment.not_before


def read_unit_journal(machine_id, since, deadline):
    offset = since - EPOCH
    seconds = offset.days * 86400 + offset.seconds
    argv = (
        "/usr/bin/journalctl", "--system", "--no-pager", "--output=json",
        f"--output-fields={JOURNAL_OUTPUT_FIELDS}", f"--since=@{seconds}.{offset.microseconds:06d}",
        "--", f"_MACHINE_ID={machine_id}", f"_SYSTEMD_UNIT={UNIT}", "_TRANSPORT=stdout",
    )
    remaining(deadline)
    try:
        child = Popen(argv, stdin=DEVNULL, stdout=PIPE, stderr=PIPE, bufsize=0,
                      env={"LC_ALL": "C", "SYSTEMD_LOG_TARGET": "console"})
        try:
            data = bytearray()
            with child.stdout, child.stderr, DefaultSelector() as ready:
                for pipe in (child.stdout, child.stderr):
                    os.set_blocking(pipe.fileno(), False)
                    ready.register(pipe, EVENT_READ)
                while ready.get_map():
                    for key, _ in ready.select(remaining(deadline)):
                        diagnostic = key.fileobj is child.stderr
                        size = 1 if diagnostic else min(65536, MAX_SNAPSHOT_BYTES + 1 - len(data))
                        try:
                            chunk = os.read(key.fd, size)
                        except BlockingIOError:
                            continue
                        if not chunk:
                            ready.unregister(key.fileobj)
                        else:
                            require(not diagnostic, JOURNAL_ERROR)
                            data.extend(chunk)
                            require(len(data) <= MAX_SNAPSHOT_BYTES, "invalid_readback_snapshot")
            require(child.wait(timeout=remaining(deadline)) == 0, JOURNAL_ERROR)
            remaining(deadline)
            return bytes(data)
        finally:
            if child.poll() is None:
                child.kill()
                # Reaping must not extend the collection deadline.
                with suppress(TimeoutExpired):
                    child.wait(timeout=max(0, deadline - monotonic()))
    except TimeoutExpired:
        raise GateError(TIMEOUT) from None
    except OSError:
        raise GateError(JOURNAL_ERROR) from None


def serve_one(listener, root, enrollment, approval, context, peer, deadline, *, live_journal=False):
    listener.settimeout(remaining(deadline))
    connection, _ = listener.accept()
    with connection, context.wrap_socket(connection, server_side=True, do_handshake_on_connect=False,
                                         suppress_ragged_eofs=False) as tls:
        authenticate(tls, peer, deadline)
        request = enrollment.request()
        require(receive_exact(tls, len(request), deadline) == request, "invalid_readback_transfer_request")
        now = active(approval, deadline)
        if live_journal:
            since = journal_start(enrollment, now)
            raw = read_unit_journal(enrollment.machine_id, since, deadline)
            now = active(approval, deadline)
        else:
            raw = read_regular(root / "journal.jsonl", MAX_SNAPSHOT_BYTES)
        records = snapshot_records(raw, enrollment.machine_id, now)
        if live_journal:
            require(all(record.recorded_at >= since for record in records.values()), "readback_journal_outside_window")
        data = encode_records(records.values())
        active(approval, deadline)
        tls.settimeout(remaining(deadline))
        tls.sendall(len(data).to_bytes(4, "big") + data)
        tls.settimeout(remaining(deadline))
        tls.unwrap().close()


def fetch(enrollment, context, peer, deadline):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
        connection.settimeout(remaining(deadline))
        connection.connect((LOOPBACK, enrollment.port))
        with context.wrap_socket(connection, server_hostname=LOOPBACK, do_handshake_on_connect=False,
                                 suppress_ragged_eofs=False) as tls:
            authenticate(tls, peer, deadline)
            tls.settimeout(remaining(deadline))
            tls.sendall(enrollment.request())
            size = int.from_bytes(receive_exact(tls, 4, deadline), "big")
            require(size <= MAX_SNAPSHOT_BYTES, "invalid_readback_transfer_frame")
            data = receive_exact(tls, size, deadline)
            tls.settimeout(remaining(deadline))
            require(not tls.recv(1), "invalid_readback_transfer_frame")
            tls.settimeout(remaining(deadline))
            tls.unwrap().close()
            return data


def latest(records):
    invocation = max(records, key=lambda key: records[key].recorded_at)
    recorded_at = records[invocation].recorded_at
    require(sum(record.recorded_at == recorded_at for record in records.values()) == 1,
            "ambiguous_readback_result")
    return recorded_at, invocation


def replace_state(state_fd, name, data, approval, deadline, checked_at):
    staging = ".readback-" + secrets.token_hex(16)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with os.fdopen(os.open(staging, flags, 0o600, dir_fd=state_fd), "wb") as stream:
        try:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            now = active(approval, deadline)
            require(now >= checked_at, "readback_transfer_clock_reversed")
            os.replace(staging, name, src_dir_fd=state_fd, dst_dir_fd=state_fd)
            return now
        finally:
            try:
                os.unlink(staging, dir_fd=state_fd)
            except FileNotFoundError:
                pass


def accept_snapshot(root, enrollment, approval, data, deadline):
    now = active(approval, deadline)
    check_window(now, enrollment.max_age, enrollment.not_before)
    incoming = snapshot_records(data, enrollment.machine_id, now)
    if not incoming:
        return "alert", "readback_result_missing"
    stamp, invocation = latest(incoming)
    state_fd = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        require_private_directory(os.fstat(state_fd))
        fcntl.flock(state_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        name = f"observed-{enrollment.sha256}.jsonl"
        try:
            saved_raw = read_regular(root / name, MAX_SNAPSHOT_BYTES)
        except FileNotFoundError:
            saved_raw = b""
        saved = snapshot_records(saved_raw, enrollment.machine_id, now)
        require(all(incoming[key].same_observation(saved[key]) for key in incoming.keys() & saved.keys()),
                "conflicting_readback_replay")
        if saved:
            saved_at, saved_invocation = latest(saved)
            if stamp < saved_at:
                return "alert", "readback_result_rollback"
            require(stamp != saved_at or invocation == saved_invocation, "ambiguous_readback_result")
        if not saved or stamp > saved_at:
            # Include newer authenticated failures in the watermark, even when they cannot qualify a readback.
            combined = sorted((incoming | saved).values(), key=lambda record: record.recorded_at)
            evaluated_at = replace_state(state_fd, name, encode_records(combined[-MAX_RECORDS:]),
                                         approval, deadline, now)
        else:
            evaluated_at = active(approval, deadline)
            require(evaluated_at >= now, "readback_transfer_clock_reversed")
        return evaluate_records(incoming, approval, evaluated_at, enrollment.max_age, enrollment.not_before)
    finally:
        os.close(state_fd)


def main(argv=None):
    try:
        parser = Parser(description=__doc__, allow_abbrev=False)
        parser.add_argument("role", choices=("serve", "pull"))
        parser.add_argument("bundle", type=Path)
        parser.add_argument("--live-journal", action="store_true", help="collect the local unit journal (serve only)")
        args = parser.parse_args(argv)
        server = args.role == "serve"
        require(server or not args.live_journal, "invalid_arguments")
        enrollment, approval = load_config(args.bundle)
        now = utc_now()
        require(now < approval.expires, EXPIRED)
        deadline = monotonic() + min(TRANSFER_SECONDS, (approval.expires - now).total_seconds())
        if args.live_journal:
            journal_start(enrollment, now)
        context, peer = tls_context(args.bundle, enrollment, server=server)
        if server:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                listener.bind((LOOPBACK, enrollment.port))
                listener.listen(1)
                serve_one(listener, args.bundle, enrollment, approval, context, peer, deadline,
                          live_journal=args.live_journal)
            return 0
        data = fetch(enrollment, context, peer, deadline)
        status, reason = accept_snapshot(args.bundle, enrollment, approval, data, deadline)
    except GateError as exc:
        reason = str(exc)
        status = "alert" if reason == EXPIRED else "invalid"
    except (OSError, ValueError):
        status, reason = "invalid", "readback_transfer_failed"
    print(json.dumps({"status": status, "reason": reason}, separators=(",", ":")))
    return {"healthy": 0, "alert": 1, "invalid": 2}[status]


if __name__ == "__main__":
    sys.exit(main())
