"""Release and enroll the original systemd partner over its private socket."""

from contextlib import ExitStack
import os
import select
import socket
import subprocess
import sys
import time

from held_partner_service import ENROLLMENT_MAX, enrollment_url
from systemd_binding import _peer_pidfd, _process, bind_activating_peer
from watch import P2, Rejected, check
from worker_release import release_frame
from worker_stop import _read_credential_packet


def release_and_enroll(peer, *, boot_id, unit, cgroup, uid, run_id, plan_sha256, deadline, retain_peer=None):
    """Consume the original accepted peer. This does not start the writer or prove a fence."""
    with peer, ExitStack() as stack:
        try:
            check(sys.platform == "linux" and os.geteuid() == 0 and peer.family == socket.AF_UNIX
                  and peer.type == socket.SOCK_SEQPACKET
                  and not os.get_inheritable(peer.fileno()), "held-partner-enrollment-socket")
            fd = _peer_pidfd(peer)
            stack.callback(os.close, fd)
            live = select.poll()
            live.register(fd, select.POLLIN)
            binding = bind_activating_peer(peer, boot_id=boot_id, unit=unit, cgroup=cgroup,
                                          worker_uid=uid, deadline=deadline)
            identity = dict(run_id=run_id, plan_sha256=plan_sha256, invocation_id=binding.invocation_id)
            frame = release_frame(**identity, deadline=deadline)
            peer.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            if retain_peer is not None:
                retain_peer(binding, peer)
            remaining = deadline - time.monotonic()
            check(remaining > 0, "held-partner-enrollment-deadline")
            check(not live.poll(0), "held-partner-enrollment-peer")
            peer.settimeout(remaining)
            check(peer.send(frame) == len(frame), "held-partner-enrollment-release")
            remaining = deadline - time.monotonic()
            check(remaining > 0, "held-partner-enrollment-deadline")
            peer.settimeout(remaining)
            raw, pid, sender = _read_credential_packet(peer, ENROLLMENT_MAX, reason="held-partner-enrollment-peer")
            check((pid, sender) == (binding.pid, uid) and not live.poll(0)
                  and _process(pid, cgroup) == binding.start_ticks and not live.poll(0), "held-partner-enrollment-peer")
            url = enrollment_url(raw, **identity)
            check(time.monotonic() < deadline, "held-partner-enrollment-deadline")
            return binding, url
        except (OSError, P2.Failure, ValueError, RecursionError, subprocess.SubprocessError):
            raise Rejected("held-partner-enrollment-io") from None
