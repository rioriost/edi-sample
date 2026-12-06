"""Serve a credential-free task confirmation on a separately bound writer socket."""

from contextlib import contextmanager
from dataclasses import replace
import os
import socket
from threading import Lock
import time

from host_latch import HostLatch
from systemd_binding import bind_activating_peer
from watch import Rejected, check
from worker_stop import _ids
from worker_task_gate import _LIMIT, _SIZE, _TICKS, _parse
from writer_credential_channel import _channel_lease, _receive, _seconds, _setup


@contextmanager
def arm_task_gate(peer, inventory, *, latch, run_id, plan_sha256, bind_by, release_by):
    """Bind before release and serialize confirmations with durable closure.

    Serve from one supervisor loop. This gate checks direct children, not
    credentials or late descendant coverage.
    """
    with peer:
        check(os.geteuid() == 0 and isinstance(latch, HostLatch)
              and time.monotonic() < bind_by < release_by, "host-task-gate-arm")
        _setup(peer)
        binding = inventory.binding
        current = bind_activating_peer(peer, boot_id=binding.boot_id, unit=binding.unit,
                                       cgroup=binding.cgroup, worker_uid=binding.worker_uid, deadline=bind_by)
        check(current.socket_cookie != binding.socket_cookie
              and replace(current, at=binding.at, socket_cookie=binding.socket_cookie) == binding,
              "host-task-gate-binding")
        cutoff = _channel_lease(release_by)
        identity = _ids(run_id, plan_sha256, binding.invocation_id)
        latch.bind_task_socket(binding, current.socket_cookie, bind_by=bind_by, wait_until=release_by)
        lock = Lock()
        admitted = set()

        def serve_next(*, deadline):
            check(lock.acquire(blocking=False), "host-task-gate-busy")
            try:
                check(len(admitted) < _LIMIT, "host-task-gate-budget")
                by = min(cutoff, _channel_lease(deadline))
                frame = _receive(peer, _SIZE, by, (binding.pid, binding.worker_uid))
                pid, request_ns = _parse(frame, identity, len(admitted) + 1, cutoff)
                end = min(request_ns, by)
                end_at = _seconds(end)

                def admission():
                    return latch.admit_task_confirmation(binding, socket_cookie=current.socket_cookie,
                                                         run_id=run_id, plan_sha256=plan_sha256,
                                                         deadline=end_at, request_ns=request_ns)

                with admission():
                    pass
                ticks = inventory.enroll_child(pid, deadline=end_at)
                child = (pid, ticks)
                check(child not in admitted, "host-task-gate-duplicate")
                reply = frame + _TICKS.pack(ticks)
                with admission():
                    peer.setblocking(False)
                    check(time.monotonic_ns() < end and peer.send(reply, socket.MSG_DONTWAIT) == len(reply)
                          and time.monotonic_ns() < end, "host-task-gate-send")
                admitted.add(child)
                return child
            except OSError:
                peer.close()
                raise Rejected("host-task-gate-io") from None
            except Rejected:
                peer.close()
                raise
            finally:
                lock.release()

        yield serve_next
