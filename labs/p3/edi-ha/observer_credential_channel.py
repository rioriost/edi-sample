"""Pass one role's bearer to a bound observer, with no ambient issuer."""

import asyncio
from contextlib import contextmanager
from dataclasses import replace
import os
import re
import socket
import struct
import sys
from threading import Lock
import time
from uuid import uuid4

from data_observer_access import DataObserverCredentialUnavailable, DataObserverTokenRequest
from guest_preflight import BLOB, BUS, JWT_LIMIT
from inventory import DIGEST, string_matches
from sql_observer_reads import ObserverCredentialUnavailable, ObserverTokenRequest
from watch import MAX_ATTEMPTS, MAX_WINDOW, P2, Rejected, check
from worker_release import _UCred, _cutoff_ns
from worker_stop import _read_credential_packet


_HEADER = b"edi-observer-credential-v1\0"
_DATA_HEADER = b"edi-data-observer-credential-v1\0"
_TAIL = struct.Struct("!16sQ")
_TOKEN = re.compile(rb"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){2}")
_REQUEST_LIMIT = 5 * MAX_ATTEMPTS
ObserverRequest = ObserverTokenRequest | DataObserverTokenRequest


def _prefix(request):
    check(isinstance(request, ObserverRequest)
          and all(P2.uuid_is_canonical(value) for value in (request.run_id, request.invocation_id,
                  request.entra_tenant_id, request.client_id, request.object_id))
          and len({request.entra_tenant_id, request.client_id, request.object_id}) == 3
          and string_matches(DIGEST, request.plan_sha256) and request.plan_sha256 != "0" * 64, "observer-channel-scope")
    field_set = [
        request.run_id, request.plan_sha256, request.invocation_id, request.entra_tenant_id,
        request.client_id, request.object_id,
    ]
    if isinstance(request, ObserverTokenRequest):
        check(request.login in ("edi_observer_a", "edi_observer_b") and request.audience == P2.DB_RESOURCE,
              "observer-channel-scope")
        return _HEADER + P2.json_bytes([*field_set, request.login, request.audience]) + b"\0"
    check(request.audience in (BLOB, BUS) and string_matches(DIGEST, request.identity_sha256)
          and request.identity_sha256 != "0" * 64, "observer-channel-scope")
    return _DATA_HEADER + P2.json_bytes([*field_set, request.identity_sha256, request.audience]) + b"\0"


def _lease(request):
    cutoff = _cutoff_ns(request.deadline_monotonic)
    check(0 < cutoff - time.monotonic_ns() <= MAX_WINDOW * 10**9, "observer-channel-lease")
    return cutoff


def _bound(peer, cutoff):
    remaining = cutoff - time.monotonic_ns()
    check(remaining > 0, "observer-channel-deadline")
    peer.settimeout(remaining / 10**9)


def _setup(peer):
    check(sys.platform == "linux" and peer.family == socket.AF_UNIX
          and peer.type == socket.SOCK_SEQPACKET and not os.get_inheritable(peer.fileno()),
          "observer-channel-socket")
    peer.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)


def _recv(peer, size, cutoff, identity):
    _bound(peer, cutoff)
    frame, pid, uid = _read_credential_packet(peer, size, reason="observer-channel-frame")
    check((pid, uid) == identity and time.monotonic_ns() < cutoff, "observer-channel-peer")
    return frame


@contextmanager
def observer_token_client(peer, *, approved: ObserverRequest, issuer_pid: int):
    """Yield the reader's provider, owning a dedicated connected socket.

    The audited reader and trusted supervisor independently pin scope and
    PID before use. The socket must never be copied or passed to children.
    """
    with peer:
        _setup(peer)
        prefix, lease = _prefix(approved), _lease(approved)
        check(type(issuer_pid) is int and issuer_pid > 1, "observer-channel-peer")
        raw = peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _UCred.size)
        check(len(raw) == _UCred.size and _UCred.unpack(raw)[:2] == (issuer_pid, 0), "observer-channel-peer")
        uid, effective, saved = os.getresuid()
        check(0 < uid == effective == saved
              and os.environ.get("INVOCATION_ID") == approved.invocation_id.replace("-", ""),
              "observer-channel-invocation")
        owner = os.getpid()
        lock = Lock()
        spent = 0

        def acquire(request):
            nonlocal spent
            if os.getpid() != owner or os.getresuid() != (uid, uid, uid):
                raise ObserverCredentialUnavailable("observer-channel-process")
            if not lock.acquire(blocking=False):
                raise ObserverCredentialUnavailable("observer-channel-busy")
            try:
                check(spent < _REQUEST_LIMIT and type(request) is type(approved)
                      and replace(request, deadline_monotonic=approved.deadline_monotonic) == approved,
                      "observer-channel-scope")
                cutoff = _cutoff_ns(request.deadline_monotonic)
                check(cutoff <= lease, "observer-channel-lease")
                frame = prefix + _TAIL.pack(uuid4().bytes, cutoff)
                _bound(peer, cutoff)
                check(peer.send(frame) == len(frame), "observer-channel-send")
                reply = _recv(peer, len(frame) + JWT_LIMIT, cutoff, (issuer_pid, 0))
                token = reply[len(frame):]
                check(reply.startswith(frame) and _TOKEN.fullmatch(token), "observer-channel-reply")
                spent += 1
                return token.decode("ascii")
            except (OSError, Rejected, ValueError):
                peer.close()
                raise ObserverCredentialUnavailable("observer-channel-rejected") from None
            finally:
                lock.release()

        yield acquire


@contextmanager
def data_observer_token_client(peer, *, approved: DataObserverTokenRequest, issuer_pid: int):
    with observer_token_client(peer, approved=approved, issuer_pid=issuer_pid) as call:
        check(isinstance(approved, DataObserverTokenRequest), "observer-channel-scope")

        async def acquire(request):
            try:
                return await asyncio.to_thread(call, request)
            except asyncio.CancelledError:
                # Break the bounded receive and make cancellation terminal for this socket.
                try:
                    peer.shutdown(socket.SHUT_RDWR)
                except OSError:
                    peer.close()
                raise
            except ObserverCredentialUnavailable:
                raise DataObserverCredentialUnavailable("observer-channel-rejected") from None

        yield acquire
