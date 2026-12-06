"""Supervisor-side observer credential handoff; not an identity source."""

from contextlib import contextmanager
from dataclasses import replace
import math
import os
import select
import socket
from threading import Lock
import time

from data_observer_access import DataObserverCredentialUnavailable
from guest_preflight import JWT_LIMIT, token_claims
from observer_credential_channel import ObserverRequest, _REQUEST_LIMIT, _TAIL, _TOKEN, _lease, _prefix, _recv, _setup
from sql_observer_reads import ObserverCredentialUnavailable
from systemd_binding import ServiceBinding, _peer_pidfd, _process, bind_activating_peer, read_kernel_id
from watch import P2, Rejected, check


@contextmanager
def serve_observer_tokens(peer, *, approved: ObserverRequest, binding: ServiceBinding, bind_by,
                          admit, issue_token):
    """Arm before release, then handle one bounded request per call.

    The supervisor's `admit(binding, deadline=...)` context verifies release
    and serializes delivery against closure. It must not suppress exceptions.
    The provider runs outside this guard and must honor its deadline.
    This function does not acquire Azure credentials or prove revocation.
    """
    with peer:
        check(os.geteuid() == 0 and isinstance(binding, ServiceBinding)
              and isinstance(approved, ObserverRequest) and approved.invocation_id == binding.invocation_id
              and callable(admit) and callable(issue_token), "observer-channel-supervisor")
        _setup(peer)
        prefix, lease = _prefix(approved), _lease(approved)
        check(time.monotonic() < bind_by <= approved.deadline_monotonic, "observer-channel-bind")
        fresh = bind_activating_peer(peer, boot_id=binding.boot_id, unit=binding.unit, cgroup=binding.cgroup,
                                     worker_uid=binding.worker_uid, deadline=bind_by)
        check(fresh.socket_cookie != binding.socket_cookie
              and replace(fresh, at=binding.at, socket_cookie=binding.socket_cookie) == binding,
              "observer-channel-binding")
        fd = _peer_pidfd(peer)
        try:
            live = select.poll()
            live.register(fd, select.POLLIN)
            nonce_set = set()
            lock = Lock()

            def running(cutoff):
                check(time.monotonic_ns() < cutoff and not live.poll(0)
                      and _process(binding.pid, binding.cgroup) == binding.start_ticks
                      and read_kernel_id(binding.cgroup, boot_id=binding.boot_id) == binding.kernel_id
                      and not live.poll(0) and time.monotonic_ns() < cutoff, "observer-channel-admission")

            def issue_one():
                check(lock.acquire(blocking=False), "observer-channel-busy")
                try:
                    check(len(nonce_set) < _REQUEST_LIMIT, "observer-channel-budget")
                    size = len(prefix) + _TAIL.size
                    frame = _recv(peer, size, lease, (binding.pid, binding.worker_uid))
                    check(len(frame) == size and frame.startswith(prefix), "observer-channel-scope")
                    nonce, cutoff = _TAIL.unpack_from(frame, len(prefix))
                    check(any(nonce) and nonce not in nonce_set and cutoff <= lease, "observer-channel-request")
                    deadline = min(approved.deadline_monotonic, math.nextafter(cutoff / 10**9, -math.inf))
                    ready = False
                    with admit(binding, deadline=deadline):
                        running(cutoff)
                        ready = True
                    check(ready, "observer-channel-admission")
                    nonce_set.add(nonce)
                    token = issue_token(replace(approved, deadline_monotonic=deadline))
                    check(isinstance(token, str) and 0 < len(token) <= JWT_LIMIT, "observer-channel-token")
                    raw = token.encode("ascii")
                    check(_TOKEN.fullmatch(raw), "observer-channel-token")
                    wall = time.time()
                    remaining = deadline - time.monotonic()
                    check(remaining > 0, "observer-channel-deadline")
                    token_claims({"token_type": "Bearer", "access_token": token},
                                 approved.client_id, approved.object_id, approved.entra_tenant_id, approved.audience,
                                 now=wall, valid_until=wall + remaining)
                    reply = frame + raw
                    sent = False
                    with admit(binding, deadline=deadline):
                        peer.setblocking(False)
                        running(cutoff)
                        check(peer.send(reply, socket.MSG_DONTWAIT) == len(reply)
                              and time.monotonic_ns() < cutoff, "observer-channel-send")
                        sent = True
                    check(sent, "observer-channel-admission")
                except (ObserverCredentialUnavailable, DataObserverCredentialUnavailable, OSError, P2.Failure,
                        Rejected, ValueError, RecursionError):
                    peer.close()
                    raise Rejected("observer-channel-issuance") from None
                finally:
                    lock.release()

            yield issue_one
        finally:
            os.close(fd)
