#!/usr/bin/env python3
"""Systemd entry point for the independent P3 held partner."""

import argparse
from contextlib import contextmanager
import os
from pathlib import Path
import re
import socket
import stat
import sys
import time
from urllib.parse import urlsplit


if __name__ == "__main__":
    # Isolated Python omits the script directory; admit only root-controlled source.
    script = Path(__file__)
    try:
        if not sys.flags.isolated or not sys.dont_write_bytecode or not script.is_absolute():
            raise ValueError()
        for path in (script, *script.parents):
            entry = path.lstat()
            expected = stat.S_ISREG if path == script else stat.S_ISDIR
            if not expected(entry.st_mode) or entry.st_uid != 0 or entry.st_mode & 0o022:
                raise ValueError()
    except (OSError, ValueError):
        sys.exit("P3 held partner rejected: source layout")
    sys.path.insert(0, str(script.parent))


from guest_driver import _systemd_invocation
from guest_preflight import root_directory
from held_credentials import _credential_file, _credential_store
from held_partner import accept_held_partner
from observer_runtime import protected_runtime
from private_calibration import MAX_PEM
from watch import MAX_ATTEMPTS, MAX_WINDOW, P2, Rejected, check, decode, object_fields
from worker_release import connect_supervisor, receive_release


_LIMIT = 8192
_CREDENTIALS = ("partner-ca.pem", "partner-server.pem", "partner-server.key")
_CGROUP = re.compile(r"/system\.slice/[A-Za-z0-9_][A-Za-z0-9_.@-]{0,119}\.service")
_NOTIFY = "/run/systemd/notify"
ENROLLMENT_MAX = 512


def _pin(value):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value) and value != "0" * 64


def _root_file(path):
    with root_directory(path.parent) as directory:
        fd = os.open(path.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            check(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
                  and stat.S_IMODE(info.st_mode) in (0o444, 0o644)
                  and 0 < info.st_size <= _LIMIT, "held-partner-activation-file")
            raw = stream.read(_LIMIT + 1)
            after = os.fstat(stream.fileno())
            check(len(raw) == info.st_size == after.st_size
                  and after.st_ctime_ns == info.st_ctime_ns, "held-partner-activation-file")
            return raw


def read_activation(path, approval):
    check(_pin(approval), "held-partner-activation-pin")
    raw = _root_file(path)
    check(P2.digest(raw) == approval, "held-partner-activation-pin")
    row = decode(raw)
    object_fields(row, "version", "run_id", "plan_sha256", "supervisor_pid", "uid", "writer_uid", "cgroup",
                  "release_deadline_monotonic_ns", "archive", "receipt_goal", "writer_leaf_sha256", "credentials_sha256")
    check(raw == P2.json_bytes(row) and type(row["version"]) is int and row["version"] == 1
          and P2.uuid_is_canonical(row["run_id"]) and _pin(row["plan_sha256"]), "held-partner-activation-scope")
    directory = row["archive"]
    check(isinstance(directory, str) and re.fullmatch(r"/[A-Za-z0-9._/-]+", directory)
          and str(Path(directory)) == directory and ".." not in Path(directory).parts,
          "held-partner-activation-archive")
    uid, writer_uid, pid, cgroup = (row[field] for field in ("uid", "writer_uid", "supervisor_pid", "cgroup"))
    check(all(type(value) is int and 0 < value < 2**32 - 1 for value in (uid, writer_uid)) and uid != writer_uid
          and type(pid) is int and 1 < pid < 2**31 and isinstance(cgroup, str) and _CGROUP.fullmatch(cgroup),
          "held-partner-activation-runtime")
    deadline, goal = row["release_deadline_monotonic_ns"], row["receipt_goal"]
    check(type(deadline) is int and 0 < deadline - time.monotonic_ns() <= MAX_WINDOW * 10**9
          and type(goal) is int and 3 <= goal <= MAX_ATTEMPTS, "held-partner-activation-budget")
    pins = row["credentials_sha256"]
    object_fields(pins, *_CREDENTIALS)
    check(_pin(row["writer_leaf_sha256"]) and all(_pin(pin) for pin in pins.values())
          and len(set(pins.values())) == len(pins), "held-partner-activation-credentials")
    return row


def _enrollment(port, *, run_id, plan_sha256, invocation_id):
    check(type(port) is int and 0 < port <= 65535
          and P2.uuid_is_canonical(run_id) and _pin(plan_sha256) and P2.uuid_is_canonical(invocation_id),
          "held-partner-enrollment-frame")
    return P2.json_bytes({"version": 1, "run_id": run_id, "plan_sha256": plan_sha256,
                          "invocation_id": invocation_id, "port": port})


def enrollment_url(raw, **identity):
    check(type(raw) is bytes and 0 < len(raw) <= ENROLLMENT_MAX, "held-partner-enrollment-frame")
    row = decode(raw)
    object_fields(row, "version", "run_id", "plan_sha256", "invocation_id", "port")
    check(raw == _enrollment(row["port"], **identity), "held-partner-enrollment-frame")
    return f"https://127.0.0.1:{row['port']}/deliveries"


def _notify_ready():
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as peer:
        message = b"READY=1"
        check(peer.sendto(message, socket.MSG_DONTWAIT, _NOTIFY) == len(message), "held-partner-notify")


def run(activation, approval):
    row = read_activation(activation, approval)
    uid, cgroup = row["uid"], row["cgroup"]
    unit = cgroup.rsplit("/", 1)[-1]
    invocation = _systemd_invocation()
    protected_runtime(uid, cgroup, seal=True)
    check(os.environ.get("NOTIFY_SOCKET") == _NOTIFY, "held-partner-notify")
    deadline = row["release_deadline_monotonic_ns"] / 10**9
    identity = {field: row[field] for field in ("run_id", "plan_sha256")} | {"invocation_id": invocation}
    parent = activation.parent
    with connect_supervisor(parent / "release", row["supervisor_pid"], deadline, reason="held-partner-supervisor") as peer:
        lease_ns = receive_release(peer, **identity, deadline=deadline)
        check(time.monotonic_ns() < lease_ns <= row["release_deadline_monotonic_ns"], "held-partner-release")
        lease = lease_ns / 10**9
        plan = _root_file(parent / "plan.json")
        check(P2.digest(plan) == row["plan_sha256"], "held-partner-plan-pin")
        plan_data = decode(plan)
        check(isinstance(plan_data, dict) and plan_data.get("run_id") == row["run_id"], "held-partner-plan-pin")
        cfg = decode(_root_file(parent / "p2-config.json"))
        archive = Path(row["archive"])
        with root_directory(archive.parent):
            pass

        @contextmanager
        def open_fixture(name, *, key=False):
            check(name in _CREDENTIALS and key == (name == _CREDENTIALS[2]), "held-partner-credential-name")
            with _credential_file(store_fd, name, MAX_PEM, uid, device) as (source, raw):
                check(P2.digest(raw) == row["credentials_sha256"][name], "held-partner-credential-pin")
                yield source

        with _credential_store(unit, uid, invocation, files=set(_CREDENTIALS)) as (_, store_fd, device):
            receiver = accept_held_partner(
                plan, cfg, invocation_id=invocation, uid=uid, writer_uid=row["writer_uid"], cgroup=cgroup,
                lease_deadline=lease, archive=archive, ca=_CREDENTIALS[0], cert=_CREDENTIALS[1], key=_CREDENTIALS[2],
                writer_leaf_sha256=row["writer_leaf_sha256"], open_fixture=open_fixture,
            )
            with receiver as (url, accept_one):
                frame = _enrollment(urlsplit(url).port, **identity)
                peer.setblocking(False)
                check(time.monotonic_ns() < lease_ns and peer.send(frame) == len(frame)
                      and time.monotonic_ns() < lease_ns, "held-partner-enrollment-send")
                peer.close()
                _notify_ready()
                for _ in range(row["receipt_goal"]):
                    accept_one()
    return row["receipt_goal"]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--activation", type=Path, required=True)
    parser.add_argument("--activation-sha256", required=True)
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        count = run(args.activation, args.activation_sha256)
    except Rejected as error:
        print(f"P3 held partner rejected: {error}", file=sys.stderr, flush=True)
    except (OSError, P2.Failure, ValueError, RecursionError) as error:
        print(f"P3 held partner rejected: {type(error).__name__}", file=sys.stderr, flush=True)
    else:
        print(f"P3 held partner received {count} originals", flush=True)
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
