"""Host-only credential IPC for the held Tenant A service; no Azure client."""

from contextlib import contextmanager
from dataclasses import replace
import os
import select
import socket
from threading import Lock
import time

from host_latch import HostLatch
from systemd_binding import ServiceBinding, _peer_pidfd, _process, bind_activating_peer, read_kernel_id
from watch import MAX_ATTEMPTS, Rejected, check
from writer_credential_channel import (
    BlobReaderCredentialScope, WriterCredentialScope, WriterCredentialUnavailable, _RAW_READER,
    _REQUEST_LIMIT, _ROLES, _TAIL, _channel_lease, _prefix, _receive, _seconds, _setup, _validated_token,
)


class _CredentialIssuer:
    def __init__(self, admit, binding, scope, *, socket_cookie, verify_peer, acquire):
        self._admit, self._binding = admit, binding
        self._scope, self._socket_cookie = scope, socket_cookie
        self._verify_peer, self._acquire = verify_peer, acquire

    def deliver(self, role, *, deadline, send):
        check(callable(send), "writer-credential-issuer")
        request = self._scope.request(role, deadline)

        def admitted():
            return self._admit(self._binding, socket_cookie=self._socket_cookie, run_id=request.run_id,
                               plan_sha256=request.plan_sha256, deadline=deadline)

        def verify():
            check(self._verify_peer(self._binding, deadline=deadline) is True and time.monotonic() < deadline,
                  "writer-credential-peer")

        with admitted():
            verify()
        check(time.monotonic() < deadline, "writer-credential-deadline")
        try:
            token = self._acquire(request)
        except (WriterCredentialUnavailable, OSError):
            raise Rejected("writer-credential-provider") from None
        try:
            _validated_token(token, request)
            with admitted():
                verify()
                check(send(token, deadline=deadline) is True, "writer-credential-send")
        finally:
            del token


class WriterCredentialIssuer(_CredentialIssuer):
    """Compose pinned writer roles with the release/closure latch."""

    def __init__(self, latch, binding, scope, *, socket_cookie, verify_peer, acquire):
        check(isinstance(latch, HostLatch) and isinstance(binding, ServiceBinding)
              and isinstance(scope, WriterCredentialScope) and scope.invocation_id == binding.invocation_id
              and callable(verify_peer) and callable(acquire), "writer-credential-issuer")
        super().__init__(latch.admit_writer_credential, binding, scope, socket_cookie=socket_cookie,
                         verify_peer=verify_peer, acquire=acquire)


@contextmanager
def serve_writer_tokens(peer, *, latch, scope, binding, bind_by, wait_until, acquire):
    """Bind the dedicated socket while the original writer is still held.

    `wait_until` is a local socket bound, not a grant. The latch enforces the
    shorter authenticated release time on each request and response.
    """
    with _serve_tokens(peer, latch=latch, scope=scope, binding=binding, bind_by=bind_by, wait_until=wait_until,
                       acquire=acquire, blob_reader=False) as issue:
        yield issue


@contextmanager
def serve_blob_reader_tokens(peer, *, latch, scope, binding, bind_by, wait_until, acquire):
    """Bind the dedicated raw-reader socket, with only the scoped read provider."""
    with _serve_tokens(peer, latch=latch, scope=scope, binding=binding, bind_by=bind_by, wait_until=wait_until,
                       acquire=acquire, blob_reader=True) as issue:
        yield issue


@contextmanager
def _serve_tokens(peer, *, latch, scope, binding, bind_by, wait_until, acquire, blob_reader):
    scope_type = BlobReaderCredentialScope if blob_reader else WriterCredentialScope
    roles, budget = ((_RAW_READER,), MAX_ATTEMPTS) if blob_reader else (_ROLES, _REQUEST_LIMIT)
    with peer:
        check(os.geteuid() == 0 and isinstance(latch, HostLatch) and isinstance(scope, scope_type)
              and isinstance(binding, ServiceBinding) and binding.invocation_id == scope.invocation_id
              and callable(acquire), "writer-channel-supervisor")
        if blob_reader:
            bind_socket, admit = latch.bind_blob_reader_credential_socket, latch.admit_blob_reader_credential
        else:
            bind_socket, admit = latch.bind_writer_credential_socket, latch.admit_writer_credential
        _setup(peer)
        lease = _channel_lease(wait_until)
        check(type(bind_by) in (int, float) and time.monotonic() < bind_by < _seconds(lease), "writer-channel-bind")
        fresh = bind_activating_peer(peer, boot_id=binding.boot_id, unit=binding.unit, cgroup=binding.cgroup,
                                     worker_uid=binding.worker_uid, deadline=bind_by)
        check(replace(fresh, at=binding.at, socket_cookie=binding.socket_cookie) == binding, "writer-channel-binding")
        fd = _peer_pidfd(peer)
        try:
            bind_socket(binding, fresh.socket_cookie, bind_by=bind_by, wait_until=wait_until)
            live = select.poll()
            live.register(fd, select.POLLIN)
            lock, spent = Lock(), set()
            prefixes = {_prefix(scope.request(role, 0)): role for role in roles}
            size = max(map(len, prefixes)) + _TAIL.size

            def verify(candidate, *, deadline):
                return (candidate == binding and time.monotonic() < deadline and not live.poll(0)
                        and _process(binding.pid, binding.cgroup) == binding.start_ticks
                        and read_kernel_id(binding.cgroup, boot_id=binding.boot_id) == binding.kernel_id
                        and not live.poll(0) and time.monotonic() < deadline)

            issuer = _CredentialIssuer(admit, binding, scope, socket_cookie=fresh.socket_cookie,
                                       verify_peer=verify, acquire=acquire)

            def issue_one():
                check(lock.acquire(blocking=False), "writer-channel-busy")
                try:
                    check(len(spent) < budget, "writer-channel-budget")
                    frame = _receive(peer, size, lease, (binding.pid, binding.worker_uid))
                    role = prefixes.get(frame[:-_TAIL.size])
                    check(role is not None, "writer-channel-scope")
                    nonce, cutoff = _TAIL.unpack(frame[-_TAIL.size:])
                    check(any(nonce) and nonce not in spent and time.monotonic_ns() < cutoff <= lease,
                          "writer-channel-request")
                    spent.add(nonce)

                    def send(token, *, deadline):
                        # The latch still owns admission during this nonblocking send.
                        reply = frame + token.encode("ascii")
                        peer.setblocking(False)
                        return (time.monotonic() < deadline
                                and peer.send(reply, socket.MSG_DONTWAIT) == len(reply)
                                and time.monotonic_ns() < cutoff)

                    issuer.deliver(role, deadline=_seconds(cutoff), send=send)
                except (OSError, Rejected, ValueError):
                    peer.close()
                    raise Rejected("writer-channel-issuance") from None
                finally:
                    lock.release()

            yield issue_one
        finally:
            os.close(fd)
