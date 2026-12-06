"""One local, one-way stop request. Delivery is not a fence."""

from array import array
import os
import re
import socket
import struct
import sys
import time
import uuid

from watch import P2, check
from worker_release import _UCred, _cutoff_ns


_MAGIC = b"edi-stop-v1\0"
_PAYLOAD = struct.Struct("!16s16s32s32sQB")
_SIZE = len(_MAGIC) + _PAYLOAD.size


def _read_credential_packet(peer, cap, *, reason):
    frame, control, flags, _ = peer.recvmsg(cap, socket.CMSG_SPACE(_UCred.size), socket.MSG_CMSG_CLOEXEC)
    # Even rejected ancillary messages may have installed descriptors.
    fds = array("i")
    for level, kind, value in control:
        if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
            fds.frombytes(value[:len(value) - len(value) % fds.itemsize])
    for fd in fds:
        os.close(fd)
    check(not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) and len(control) == 1, reason)
    level, kind, value = control[0]
    check((level, kind, len(value)) == (socket.SOL_SOCKET, socket.SCM_CREDENTIALS, _UCred.size), reason)
    pid, uid, _ = _UCred.unpack(value)
    return frame, pid, uid


def _digest(value):
    check(isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value)
          and value != "0" * 64, "worker-stop-digest")
    return bytes.fromhex(value)


def _ids(run, plan, invocation):
    check(P2.uuid_is_canonical(run) and P2.uuid_is_canonical(invocation), "worker-stop-identity")
    return uuid.UUID(run).bytes, uuid.UUID(invocation).bytes, _digest(plan)


def _frame(identity, head, cutoff_ns, aborted):
    check(type(aborted) is bool, "worker-stop-abort")
    return _MAGIC + _PAYLOAD.pack(*identity, _digest(head), cutoff_ns, aborted)


def _read_frame(frame, identity):
    check(len(frame) == _SIZE and frame.startswith(_MAGIC), "worker-stop-frame")
    run, invocation, plan, head, cutoff_ns, aborted = _PAYLOAD.unpack_from(frame, len(_MAGIC))
    check((run, invocation, plan) == identity and any(head) and aborted in (0, 1)
          and time.monotonic_ns() < cutoff_ns, "worker-stop-frame")
    return head.hex(), cutoff_ns / 10**9, bool(aborted)


class StopSender:
    """Own a separate, connected supervisor socket from before release.

    Invoke as the held guest's ``request_stop`` callback; do not pass the
    descriptor to any child. The audited ExecStart remains in its unit
    after this send until the supervisor stops it.
    """

    def __init__(self, peer, *, run_id, plan_sha256, invocation_id):
        self._peer = peer
        self._identity = _ids(run_id, plan_sha256, invocation_id)
        self._run, self._plan = run_id, plan_sha256
        self._used = False

    async def __call__(self, request):
        check(not self._used, "worker-stop-spent")
        self._used = True
        with self._peer as peer:
            check(sys.platform == "linux" and peer.family == socket.AF_UNIX
                  and peer.type == socket.SOCK_SEQPACKET and not os.get_inheritable(peer.fileno()),
                  "worker-stop-socket")
            credentials = peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _UCred.size)
            check(len(credentials) == _UCred.size, "worker-stop-supervisor")
            pid, uid, _ = _UCred.unpack(credentials)
            check(pid > 1 and uid == 0 and (request.run_id, request.plan_sha256) == (self._run, self._plan),
                  "worker-stop-supervisor")
            cutoff = _cutoff_ns(request.deadline_monotonic)
            frame = _frame(self._identity, request.guest_head_sha256, cutoff, request.aborted)
            check(time.monotonic_ns() < cutoff, "worker-stop-deadline")
            check(peer.send(frame, socket.MSG_DONTWAIT) == len(frame)
                  and time.monotonic_ns() < cutoff, "worker-stop-send")
