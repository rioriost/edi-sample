"""Bound stop-request receiver and supervisor deadline; not a process fence."""

from concurrent.futures import Future
from contextlib import suppress
from dataclasses import replace
import os
import select
import socket
from threading import Event, Thread
import time

from systemd_binding import _peer_pidfd, _process, bind_activating_peer, queue_bound_stop
from watch import P2, Rejected, check
from worker_stop import _SIZE, _ids, _read_credential_packet, _read_frame


def _receive(peer, pidfd, binding, identity, receive_by):
    remaining = receive_by - time.monotonic()
    if remaining <= 0:
        raise TimeoutError
    peer.settimeout(remaining)
    frame, pid, uid = _read_credential_packet(peer, _SIZE, reason="host-stop-credentials")
    live = select.poll()
    live.register(pidfd, select.POLLIN)
    check((pid, uid) == (binding.pid, binding.worker_uid) and not live.poll(0)
          and _process(pid, binding.cgroup) == binding.start_ticks and not live.poll(0), "host-stop-peer")
    action = _read_frame(frame, identity)
    if time.monotonic() >= receive_by:
        raise TimeoutError
    return action


class StopMonitor:
    """Single writer per host monitor; own its socket before issuing release.

    The supervisor owns this thread, not the writer. It first attempts
    durable latch closure, then requests systemd stop even if closure
    failed. An independent OS-level stop deadline is still needed for
    supervisor failure, scheduling stalls or a hung filesystem/manager.
    """

    def __init__(self, peer, binding, *, run_id, plan_sha256, bind_by, receive_by, stop_by, fence_epoch,
                 close_admission):
        check(os.geteuid() == 0 and time.monotonic() < bind_by <= receive_by < stop_by
              and P2.uuid_is_canonical(fence_epoch) and peer.family == socket.AF_UNIX
              and peer.type == socket.SOCK_SEQPACKET and not os.get_inheritable(peer.fileno()), "host-stop-arm")
        identity = _ids(run_id, plan_sha256, binding.invocation_id)
        peer.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        fresh = bind_activating_peer(peer, boot_id=binding.boot_id, unit=binding.unit, cgroup=binding.cgroup,
                                     worker_uid=binding.worker_uid, deadline=bind_by)
        check(fresh.socket_cookie != binding.socket_cookie
              and replace(fresh, at=binding.at, socket_cookie=binding.socket_cookie) == binding, "host-stop-binding")
        pidfd = _peer_pidfd(peer)
        self._wake, self._abandon = Event(), Event()
        self._result = Future()
        self._peer, self._stop_by = peer, stop_by
        self.receive_by, self.socket_cookie = receive_by, fresh.socket_cookie

        def watch():
            action, reason = None, "release-deadline"
            try:
                if self._wake.wait(max(0, receive_by - time.monotonic())) and not self._abandon.is_set():
                    try:
                        action = _receive(peer, pidfd, binding, identity, receive_by)
                        reason = "worker-abort" if action[2] else "worker-request"
                    except TimeoutError:
                        reason = "stop-deadline"
                    except (OSError, Rejected):
                        reason = "stop-rejected"
            finally:
                try:
                    os.close(pidfd)
                    peer.close()
                    if self._abandon.is_set():
                        action, reason = None, "supervisor-exit"
                    head, limit, aborted = action if action is not None else (plan_sha256, stop_by, True)
                    closed = close_admission(fence_epoch=fence_epoch, guest_head_sha256=head,
                                             aborted=aborted, deadline=min(limit, stop_by))
                finally:
                    queue_bound_stop(binding, deadline=stop_by)
            return {"status": "systemd-stop-queued", "trigger": reason, "closure": closed}

        def run():
            try:
                self._result.set_result(watch())
            except BaseException as error:
                self._result.set_exception(error)

        try:
            Thread(target=run, daemon=True, name="edi-stop-watch").start()
        except BaseException:
            os.close(pidfd)
            raise

    def mark_released(self):
        self._wake.set()

    def result(self, *, timeout):
        return self._result.result(timeout=timeout)

    def finish_on_exit(self):
        if not self._result.done():
            self._abandon.set()
            self._wake.set()
            with suppress(OSError):
                self._peer.shutdown(socket.SHUT_RDWR)
        return self.result(timeout=max(0, self._stop_by - time.monotonic()))
