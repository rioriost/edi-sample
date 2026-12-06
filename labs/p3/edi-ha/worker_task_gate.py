"""Confirm host enrollment of a held direct child before passing its grants."""

import os
import socket
import struct
from threading import Lock
import time

from watch import MAX_ATTEMPTS, Rejected, check
from worker_release import _UCred
from worker_stop import _ids
from writer_credential_channel import _bound, _channel_lease, _receive, _setup


_LIMIT = 6 * MAX_ATTEMPTS
_MAGIC = b"edi-task-enrollment-v1\0"
_REQUEST = struct.Struct("!16s16s32sQII")
_TICKS = struct.Struct("!Q")
_SIZE = len(_MAGIC) + _REQUEST.size


def _request(identity, cutoff, seq, pid):
    check(type(pid) is int and 1 < pid < 2**31 and 1 <= seq <= _LIMIT, "task-gate-request")
    return _MAGIC + _REQUEST.pack(*identity, cutoff, seq, pid)


def _parse(frame, identity, seq, cutoff):
    check(len(frame) == _SIZE and frame.startswith(_MAGIC), "task-gate-frame")
    run, invocation, plan, end, number, pid = _REQUEST.unpack_from(frame, len(_MAGIC))
    check((run, invocation, plan) == identity and number == seq and 1 < pid < 2**31
          and time.monotonic_ns() < end <= cutoff, "task-gate-frame")
    return pid, end


class TaskGate:
    """Single connection opened by the original writer, never passed to a leaf."""

    def __init__(self, peer, *, run_id, plan_sha256, invocation_id, supervisor_pid, uid):
        _setup(peer)
        sender = peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _UCred.size)
        check(len(sender) == _UCred.size and _UCred.unpack(sender)[:2] == (supervisor_pid, 0)
              and os.getresuid() == (uid,) * 3 and uid > 0
              and os.environ.get("INVOCATION_ID") == invocation_id.replace("-", ""), "task-gate-peer")
        self._identity = _ids(run_id, plan_sha256, invocation_id)
        self._peer, self._supervisor, self._uid, self._owner = peer, supervisor_pid, uid, os.getpid()
        self._seq = 0
        self._closed = False
        self._lock = Lock()

    def __call__(self, pid, *, deadline):
        check(os.getpid() == self._owner and os.getresuid() == (self._uid,) * 3, "task-gate-owner")
        check(self._lock.acquire(blocking=False), "task-gate-busy")
        peer = self._peer
        try:
            check(not self._closed, "task-gate-closed")
            cutoff = _channel_lease(deadline)
            frame = _request(self._identity, cutoff, self._seq + 1, pid)
            _bound(peer, cutoff)
            check(peer.send(frame) == len(frame), "task-gate-send")
            reply = _receive(peer, _SIZE + _TICKS.size, cutoff, (self._supervisor, 0))
            check(len(reply) == _SIZE + _TICKS.size and reply.startswith(frame), "task-gate-reply")
            ticks, = _TICKS.unpack_from(reply, _SIZE)
            check(ticks > 0 and time.monotonic_ns() < cutoff, "task-gate-reply")
            self._seq += 1
        except (OSError, Rejected):
            if not self._closed:
                self._closed = True
                peer.close()
            raise Rejected("task-gate-enrollment") from None
        finally:
            self._lock.release()
