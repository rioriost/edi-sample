"""One local, expiring start signal for a held EDI worker; not a credential."""

from contextlib import contextmanager
import math
import os
import re
import socket
import stat
import struct
import sys
import time

from watch import P2, check


_UCred = struct.Struct("=iII")
_Cutoff = struct.Struct("!Q")
_MAGIC = b"edi-worker-release-v1\0"
_FRAME_SIZE = len(_MAGIC) + 32 + 64 + _Cutoff.size


def _prefix(run_id, plan_sha256, invocation_id):
    check(P2.uuid_is_canonical(run_id) and P2.uuid_is_canonical(invocation_id)
          and isinstance(plan_sha256, str) and re.fullmatch(r"[a-f0-9]{64}", plan_sha256),
          "worker-release-identity")
    return _MAGIC + bytes.fromhex(run_id.replace("-", "") + invocation_id.replace("-", "")) + plan_sha256.encode("ascii")


def _cutoff_ns(deadline):
    check(type(deadline) in (float, int) and 0 < deadline < 2**64 / 10**9, "worker-release-deadline")
    cutoff = math.floor(deadline * 10**9)
    check(0 < cutoff < 2**64, "worker-release-deadline")
    return cutoff


def release_frame(*, run_id, plan_sha256, invocation_id, deadline):
    return _prefix(run_id, plan_sha256, invocation_id) + _Cutoff.pack(_cutoff_ns(deadline))


@contextmanager
def connect_supervisor(path, pid, deadline, *, reason):
    """Connect only to the independently pinned original root supervisor."""
    info = path.lstat()
    check(stat.S_ISSOCK(info.st_mode) and info.st_uid == 0 and info.st_gid == os.getegid()
          and stat.S_IMODE(info.st_mode) == 0o660, f"{reason}-socket")
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as peer:
        remaining = deadline - time.monotonic()
        check(remaining > 0, f"{reason}-deadline")
        peer.settimeout(remaining)
        peer.connect(os.fspath(path))
        creds = peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _UCred.size)
        check(len(creds) == _UCred.size and _UCred.unpack(creds)[:2] == (pid, 0)
              and not os.get_inheritable(peer.fileno()), f"{reason}-peer")
        peer.setblocking(True)
        yield peer


def receive_release(peer, *, run_id, plan_sha256, invocation_id, deadline):
    """Consume the exact scoped grant on a connection owned by the caller."""
    check(sys.platform == "linux" and peer.family == socket.AF_UNIX
          and peer.type == socket.SOCK_SEQPACKET, "worker-release-socket")
    expected = _prefix(run_id, plan_sha256, invocation_id)
    local_cutoff = _cutoff_ns(deadline)
    credentials = peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _UCred.size)
    check(len(credentials) == _UCred.size, "worker-release-supervisor")
    pid, uid, _ = _UCred.unpack(credentials)
    check(pid > 1 and uid == 0, "worker-release-supervisor")
    remaining_ns = local_cutoff - time.monotonic_ns()
    check(remaining_ns > 0, "worker-release-deadline")
    peer.settimeout(remaining_ns / 10**9)
    frame, control, flags, _ = peer.recvmsg(_FRAME_SIZE)
    check(not control and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
          and len(frame) == _FRAME_SIZE and frame.startswith(expected), "worker-release-frame")
    cutoff, = _Cutoff.unpack(frame[-_Cutoff.size:])
    check(time.monotonic_ns() < cutoff <= local_cutoff, "worker-release-deadline")
    return cutoff


def wait_for_release(peer, *, run_id, plan_sha256, invocation_id, deadline):
    """Consume the release, close its socket, and return its monotonic expiry in ns.

    The audited ExecStart obtains run and plan pins locally, with the
    expected systemd invocation from its manager. Both ends must use the
    same host monotonic clock. The endpoint must be supervisor-owned.
    """
    with peer:
        return receive_release(peer, run_id=run_id, plan_sha256=plan_sha256, invocation_id=invocation_id,
                               deadline=deadline)
