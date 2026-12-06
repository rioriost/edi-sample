#!/usr/bin/env python3
"""Systemd entry point for the isolated P3 held writer."""

import argparse
import asyncio
from contextlib import ExitStack, asynccontextmanager
import os
from pathlib import Path
import re
import signal
import socket
import stat
import sys
import time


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
        sys.exit("P3 held writer rejected: source layout")
    sys.path.insert(0, str(script.parent))


from guest_driver import _systemd_invocation, run_held_guest
from guest_preflight import root_directory
from held_attempt import HeldResultPeer, bind_held_attempt
from held_dispatch import HeldPartnerEndpoint
from held_egress import _ASSETS
from observer_result_wire import ResultChannelBinding
from observer_runtime import protected_runtime
from private_progress import HeldProgressPolicy
from watch import MAX_ATTEMPTS, MAX_WINDOW, P2, Rejected, check, decode, load_sealed, object_fields, time_utc
from worker_release import connect_supervisor
from worker_stop import StopSender
from worker_task_gate import TaskGate
from writer_credential_channel import _seconds


ROLES = ("sql", "blob", "bus")
PIN_NAMES = ("plan_sha256", "ready_manifest_sha256", "writer_identity_sha256", "blob_reader_identity_sha256",
             "loopback_manifest_sha256", "sdk_runtime_sha256")
LIMIT = 8192
NOTIFY_PATH = "/run/systemd/notify"


def _pin(value):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value) and value != "0" * 64


def _path(value):
    check(isinstance(value, str) and re.fullmatch(r"/[A-Za-z0-9._/-]+", value), "writer-activation-path")
    path = Path(value)
    check(str(path) == value and ".." not in path.parts, "writer-activation-path")
    return path


def _partner(row):
    object_fields(row, "url", "observer_invocation", "ca", "ca_sha256", "client_pem", "client_sha256")
    return HeldPartnerEndpoint(row["url"], row["observer_invocation"], _path(row["ca"]), row["ca_sha256"],
                               _path(row["client_pem"]), row["client_sha256"])


def _progress(row):
    object_fields(row, "ca", "cert", "key", "peer_sha256")
    check(_pin(row["peer_sha256"]), "writer-activation-progress")
    return HeldProgressPolicy(*(_path(row[key]) for key in ("ca", "cert", "key")), row["peer_sha256"])


def read_activation(path, approval):
    check(_pin(approval), "writer-activation-pin")
    with root_directory(path.parent) as directory:
        fd = os.open(path.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            check(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
                  and stat.S_IMODE(info.st_mode) in (0o444, 0o644)
                  and 0 < info.st_size <= LIMIT, "writer-activation-file")
            raw = stream.read(LIMIT + 1)
            after = os.fstat(stream.fileno())
            check(len(raw) == info.st_size == after.st_size
                  and info.st_ctime_ns == after.st_ctime_ns and P2.digest(raw) == approval, "writer-activation-pin")

    data = decode(raw)
    optional_fields = tuple(name for name in ("partner", "task_gate", "progress")
                            if isinstance(data, dict) and name in data)
    object_fields(data, "version", "run_id", "supervisor_pid", "uid", "cgroup", "release_deadline_monotonic_ns",
                  "fence_at", "ack_goal", "binary_dir", "sha256", "results", *PIN_NAMES, *optional_fields)
    check(type(data["version"]) is int and data["version"] == 1 and P2.uuid_is_canonical(data["run_id"])
          and all(_pin(data[key]) for key in PIN_NAMES), "writer-activation-scope")
    uid, pid, cgroup = (data[key] for key in ("uid", "supervisor_pid", "cgroup"))
    check(type(uid) is int and 0 < uid < 2**32 - 1 and type(pid) is int and 1 < pid < 2**31
          and isinstance(cgroup, str) and len(cgroup) <= 512
          and re.fullmatch(r"(?:/[A-Za-z0-9_][A-Za-z0-9_.@-]*)+\.service", cgroup),
          "writer-activation-runtime")
    limit = data["release_deadline_monotonic_ns"]
    check(type(limit) is int and 0 < limit - time.monotonic_ns() <= MAX_WINDOW * 10**9
          and type(data["ack_goal"]) is int and 3 <= data["ack_goal"] <= MAX_ATTEMPTS,
          "writer-activation-budget")
    time_utc(data["fence_at"])
    _path(data["binary_dir"])
    object_fields(data["sha256"], *_ASSETS)
    check(all(_pin(pin) for pin in data["sha256"].values()), "writer-activation-assets")
    object_fields(data["results"], *ROLES)
    for row in data["results"].values():
        object_fields(row, "observer_invocation", "ca", "cert", "key", "peer_sha256")
        check(P2.uuid_is_canonical(row["observer_invocation"]) and _pin(row["peer_sha256"]),
              "writer-activation-observer")
        for key in ("ca", "cert", "key"):
            _path(row[key])
    if "partner" in data:
        _partner(data["partner"])
    if "progress" in data:
        _progress(data["progress"])
    if "task_gate" in data:
        check(data["task_gate"] is True, "writer-activation-task-gate")
    return data


def _notify_ready():
    address = os.environ.get("NOTIFY_SOCKET")
    check(address == NOTIFY_PATH, "writer-notify-socket")
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as peer:
        message = b"READY=1"
        check(peer.sendto(message, socket.MSG_DONTWAIT, address) == len(message), "writer-notify-send")


async def run(activation, approval):
    check(os.environ.get(P2.PROFILE_ENV) == P2.PRODUCTION_LIKE, "writer-deployment-profile")
    data = read_activation(activation, approval)
    parent = activation.parent
    inputs = parent / "inputs"
    with root_directory(inputs):
        pass
    invocation = _systemd_invocation()
    protected_runtime(data["uid"], data["cgroup"], seal=True)
    check(os.environ.get("NOTIFY_SOCKET") == NOTIFY_PATH, "writer-notify-socket")
    deadline = _seconds(data["release_deadline_monotonic_ns"])
    scope = {name: data[name] for name in ("run_id", "plan_sha256")}
    progress_policy = _progress(data["progress"]) if "progress" in data else None
    peer_options = {
        role: HeldResultPeer(ResultChannelBinding(scope["plan_sha256"], invocation, row["observer_invocation"]),
                             *(_path(row[key]) for key in ("ca", "cert", "key")), row["peer_sha256"])
        for role, row in data["results"].items()
    }

    with ExitStack() as stack:
        release, writer, reader, stop = (
            stack.enter_context(connect_supervisor(parent / name, data["supervisor_pid"], deadline,
                                                   reason="writer-supervisor"))
            for name in ("release", "writer", "reader", "stop")
        )
        sender = StopSender(stop, **scope, invocation_id=invocation)
        binary_dir = _path(data["binary_dir"])
        enroll_leaf = None
        if "task_gate" in data:
            tasks = stack.enter_context(connect_supervisor(parent / "tasks", data["supervisor_pid"], deadline,
                                                           reason="writer-task-gate"))
            enroll_leaf = TaskGate(tasks, **scope, invocation_id=invocation,
                                   supervisor_pid=data["supervisor_pid"], uid=data["uid"])

        @asynccontextmanager
        async def factory(plan_raw, config_raw, preflight):
            async with bind_held_attempt(
                plan_raw, config_raw, preflight, writer_identity_raw=load_sealed(inputs / "writer_ids", limit=LIMIT),
                blob_reader_identity_raw=load_sealed(inputs / "blob_reader_ids", limit=LIMIT), writer_peer=writer,
                blob_reader_peer=reader, unit=data["cgroup"].rsplit("/", 1)[-1],
                work=inputs / "work", binary_dir=binary_dir, ca=binary_dir / "horizondb.pem",
                bus_ca=binary_dir / "platform-ca.pem", partner=_partner(data["partner"]) if "partner" in data else None,
                enroll_leaf=enroll_leaf,
                **peer_options,
                **{name: data[name] for name in ("writer_identity_sha256", "blob_reader_identity_sha256",
                                                "supervisor_pid", "uid", "cgroup", "loopback_manifest_sha256",
                                                "sdk_runtime_sha256", "sha256")},
            ) as attempt:
                yield attempt

        return await run_held_guest(
            inputs / "plan.json", inputs / "p2-config.json", inputs / "ready", data["ready_manifest_sha256"],
            inputs / "receipts", **scope, release_peer=release, release_deadline=deadline, attempt_factory=factory,
            request_stop=sender, fence_at=time_utc(data["fence_at"]), ack_goal=data["ack_goal"], notify_ready=_notify_ready,
            progress=lambda line: print(line, flush=True), held_progress=progress_policy,
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--activation", required=True, type=Path)
    parser.add_argument("--activation-sha256", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        asyncio.run(run(args.activation, args.activation_sha256))
    except Rejected as err:
        print(f"P3 held writer rejected: {err}", file=sys.stderr, flush=True)
    except (OSError, ValueError, RecursionError) as err:
        print(f"P3 held writer rejected: {type(err).__name__}", file=sys.stderr, flush=True)
    else:
        print("P3 held writer submitted stop", flush=True)
    # The independent supervisor, not this worker, closes admission and stops the unit.
    while True:
        signal.pause()


if __name__ == "__main__":
    main()
