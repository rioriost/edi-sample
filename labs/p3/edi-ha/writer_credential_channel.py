"""Invocation-bound credentials for the held writer and its separate Blob reader grant."""

from contextlib import contextmanager
from dataclasses import dataclass, field, replace
import math
import os
import re
import socket
import struct
import sys
from threading import Lock
import time
from uuid import uuid4

from arm_observer import SUBSCRIPTION
from azure_reads import ReadError, validate_config
from guest_driver import HeldPreflight
from guest_preflight import AUDIENCES, JWT_LIMIT, token_claims
from observer_runtime import protected_runtime
from watch import MAX_ATTEMPTS, MAX_WINDOW, P2, SCOPE, Rejected, check, data_observer_ids, decode, object_fields, plan_for
from worker_release import _UCred
from worker_stop import _read_credential_packet


_ROLES = ("db_client_id", "raw_writer_client_id", "sender_client_id", "receiver_client_id")
_RAW_READER = "raw_reader_client_id"
_HEADER = b"edi-writer-credential-v1\0"
_TAIL = struct.Struct("!16sQ")
_TOKEN = re.compile(rb"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){2}")
_REQUEST_LIMIT = 12 * MAX_ATTEMPTS
_SECOND = 10**9


@dataclass(frozen=True)
class WriterCredentialRequest:
    run_id: str
    plan_sha256: str
    invocation_id: str
    entra_tenant_id: str
    role: str
    client_id: str
    object_id: str
    audience: str
    deadline_monotonic: float


@dataclass(frozen=True)
class WriterAccessToken:
    token: str = field(repr=False)
    expires_on: int


class WriterCredentialUnavailable(Exception):
    """Fixed failure code; never contains a credential or provider response."""


class WriterCredentialScope:
    def __init__(self, plan_raw, cfg, identity_raw, *, identity_sha256, invocation_id):
        try:
            check(type(plan_raw) is bytes and 0 < len(plan_raw) <= 8192
                  and type(identity_raw) is bytes and 0 < len(identity_raw) <= 8192
                  and P2.digest(identity_raw) == identity_sha256
                  and P2.uuid_is_canonical(invocation_id), "writer-credential-pins")
            validate_config(cfg)
            plan, _, _ = plan_for(plan_raw, cfg)
            plan_sha256 = P2.digest(plan_raw)
            manifest = decode(identity_raw)
            object_fields(manifest, "version", "plan_sha256", "tenant_id", "object_ids")
            check(type(manifest["version"]) is int and manifest["version"] == 1
                  and manifest["plan_sha256"] == plan_sha256
                  and plan["version"] == 2 and cfg["tenant"] == "a"
                  and SCOPE.fullmatch(plan["cluster_id"])[2] == SUBSCRIPTION, "writer-credential-pins")
            object_ids = manifest["object_ids"]
            object_fields(object_ids, *_ROLES)
            ids = [*(cfg[key] for key in P2.FIELDS if key.endswith("_id")), *plan["sql_observer"].values(),
                   *data_observer_ids(plan), manifest["tenant_id"], *object_ids.values()]
            check(all(P2.uuid_is_canonical(value) for value in ids) and len(ids) == len(set(ids)),
                  "writer-credential-pins")
        except (Rejected, P2.Failure, ReadError, ValueError, RecursionError):
            raise Rejected("writer-credential-pins") from None
        self._identity = (plan["run_id"], plan_sha256, invocation_id, manifest["tenant_id"])
        self._roles = {role: (cfg[role], object_ids[role], AUDIENCES[role]) for role in _ROLES}

    @property
    def invocation_id(self):
        return self._identity[2]

    def matches(self, preflight):
        return (isinstance(preflight, HeldPreflight)
                and self._identity[:3] == (preflight.run_id, preflight.plan_sha256, preflight.invocation_id))

    def request(self, role, deadline):
        check(isinstance(role, str) and role in self._roles, "writer-credential-role")
        return WriterCredentialRequest(*self._identity, role, *self._roles[role], deadline)


class BlobReaderCredentialScope:
    """Pin only the apply worker's raw reader, independently of the writer manifest."""

    def __init__(self, plan_raw, cfg, writer_scope, identity_raw, *, identity_sha256):
        try:
            check(isinstance(writer_scope, WriterCredentialScope)
                  and type(plan_raw) is bytes and 0 < len(plan_raw) <= 8192
                  and type(identity_raw) is bytes and 0 < len(identity_raw) <= 8192
                  and P2.digest(identity_raw) == identity_sha256, "blob-reader-pins")
            validate_config(cfg)
            plan, _, _ = plan_for(plan_raw, cfg)
            writer = writer_scope.request("db_client_id", 0)
            check(plan["version"] == 2 and cfg["tenant"] == "a"
                  and (plan["run_id"], P2.digest(plan_raw)) == (writer.run_id, writer.plan_sha256)
                  and all(cfg[role] == writer_scope.request(role, 0).client_id for role in _ROLES),
                  "blob-reader-pins")
            manifest = decode(identity_raw)
            object_fields(manifest, "version", "plan_sha256", "tenant_id", "client_id", "object_id")
            oid = manifest["object_id"]
            used = {cfg[k] for k in P2.FIELDS if k.endswith("_id")} | set(plan["sql_observer"].values())
            used.update(data_observer_ids(plan))
            used.update(writer_scope.request(role, 0).object_id for role in _ROLES)
            check(type(manifest["version"]) is int and manifest["version"] == 1
                  and (manifest["plan_sha256"], manifest["tenant_id"], manifest["client_id"])
                  == (writer.plan_sha256, writer.entra_tenant_id, cfg[_RAW_READER])
                  and P2.uuid_is_canonical(oid) and oid not in used and oid != writer.entra_tenant_id,
                  "blob-reader-pins")
        except (Rejected, P2.Failure, ReadError, ValueError, RecursionError):
            raise Rejected("blob-reader-pins") from None
        self._writer_scope = writer_scope
        self._request = replace(writer, role=_RAW_READER, client_id=manifest["client_id"],
                                object_id=oid, audience=AUDIENCES[_RAW_READER])

    @property
    def invocation_id(self):
        return self._request.invocation_id

    def matches(self, preflight):
        return (isinstance(preflight, HeldPreflight)
                and (self._request.run_id, self._request.plan_sha256, self.invocation_id)
                == (preflight.run_id, preflight.plan_sha256, preflight.invocation_id))

    def bound_to(self, writer_scope):
        return self._writer_scope is writer_scope

    def request(self, role, deadline):
        check(role == _RAW_READER, "blob-reader-role")
        return replace(self._request, deadline_monotonic=deadline)


def _prefix(request):
    return _HEADER + P2.json_bytes([
        request.run_id, request.plan_sha256, request.invocation_id, request.entra_tenant_id,
        request.role, request.client_id, request.object_id, request.audience,
    ]) + b"\0"


def _nanoseconds(deadline):
    check(type(deadline) in (float, int) and 0 < deadline < 2**64 / _SECOND, "writer-channel-lease")
    numerator, denominator = deadline.as_integer_ratio()
    value = numerator * _SECOND // denominator
    check(0 < value < 2**64, "writer-channel-lease")
    return value


def _seconds(cutoff):
    value = cutoff / _SECOND
    numerator, denominator = value.as_integer_ratio()
    return math.nextafter(value, -math.inf) if numerator * _SECOND > cutoff * denominator else value


def _channel_lease(deadline):
    cutoff = _nanoseconds(deadline)
    check(0 < cutoff - time.monotonic_ns() <= MAX_WINDOW * _SECOND, "writer-channel-lease")
    return cutoff


def _setup(peer):
    check(sys.platform == "linux" and peer.family == socket.AF_UNIX
          and peer.type == socket.SOCK_SEQPACKET and not os.get_inheritable(peer.fileno()),
          "writer-channel-socket")
    peer.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)


def _bound(peer, cutoff):
    remaining = cutoff - time.monotonic_ns()
    check(remaining > 0, "writer-channel-deadline")
    peer.settimeout(remaining / _SECOND)


def _receive(peer, size, cutoff, identity):
    _bound(peer, cutoff)
    frame, pid, uid = _read_credential_packet(peer, size, reason="writer-channel-frame")
    check((pid, uid) == identity and time.monotonic_ns() < cutoff, "writer-channel-peer")
    return frame


def _validated_token(token, request):
    now = time.time()
    remaining = request.deadline_monotonic - time.monotonic()
    check(remaining > 0, "writer-credential-deadline")
    try:
        # Local claim and lifetime checks do not replace service authentication.
        return WriterAccessToken(*token_claims(
            {"token_type": "Bearer", "access_token": token},
            request.client_id, request.object_id, request.entra_tenant_id, request.audience,
            now=now, valid_until=now + remaining,
        ))
    except (Rejected, P2.Failure, ValueError, RecursionError):
        raise Rejected("writer-credential-token") from None


@contextmanager
def writer_token_client(peer, *, scope, issuer_pid, uid, cgroup):
    """Arm before release, then acquire only from the audited main process.

    The supervisor independently pins all fields and is the release authority.
    Never inherit this FD across fork or export it to a child.
    """
    with _token_client(peer, scope=scope, scope_type=WriterCredentialScope, issuer_pid=issuer_pid,
                       uid=uid, cgroup=cgroup, budget=_REQUEST_LIMIT) as acquire:
        yield acquire


@contextmanager
def blob_reader_token_client(peer, *, scope, issuer_pid, uid, cgroup):
    """Arm the separate raw-reader channel, yielding the held apply provider."""
    with _token_client(peer, scope=scope, scope_type=BlobReaderCredentialScope, issuer_pid=issuer_pid,
                       uid=uid, cgroup=cgroup, budget=MAX_ATTEMPTS) as acquire:
        def acquire_read(request, *, preflight):
            if (not isinstance(request, WriterCredentialRequest)
                    or request != scope.request(_RAW_READER, request.deadline_monotonic)):
                peer.close()
                raise WriterCredentialUnavailable("blob-reader-channel-scope")
            return acquire(_RAW_READER, preflight=preflight, deadline=request.deadline_monotonic)

        yield acquire_read


@contextmanager
def _token_client(peer, *, scope, scope_type, issuer_pid, uid, cgroup, budget):
    with peer:
        _setup(peer)
        check(isinstance(scope, scope_type) and type(issuer_pid) is int and issuer_pid > 1
              and os.environ.get("INVOCATION_ID") == scope.invocation_id.replace("-", ""),
              "writer-channel-invocation")
        raw = peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _UCred.size)
        check(len(raw) == _UCred.size and _UCred.unpack(raw)[:2] == (issuer_pid, 0), "writer-channel-peer")
        protected_runtime(uid, cgroup, seal=True)
        owner = os.getpid()
        lock = Lock()
        spent = 0

        def acquire(role, *, preflight, deadline):
            nonlocal spent
            if os.getpid() != owner or os.getresuid() != (uid, uid, uid):
                raise WriterCredentialUnavailable("writer-channel-process")
            if not lock.acquire(blocking=False):
                raise WriterCredentialUnavailable("writer-channel-busy")
            try:
                check(spent < budget and scope.matches(preflight)
                      and type(preflight.deadline_monotonic) in (int, float)
                      and math.isfinite(preflight.deadline_monotonic)
                      and type(deadline) in (int, float) and deadline <= preflight.deadline_monotonic,
                      "writer-channel-scope")
                cutoff = _channel_lease(deadline)
                request = scope.request(role, _seconds(cutoff))
                protected_runtime(uid, cgroup)
                frame = _prefix(request) + _TAIL.pack(uuid4().bytes, cutoff)
                _bound(peer, cutoff)
                check(peer.send(frame) == len(frame), "writer-channel-send")
                reply = _receive(peer, len(frame) + JWT_LIMIT, cutoff, (issuer_pid, 0))
                token = reply[len(frame):]
                check(reply.startswith(frame) and _TOKEN.fullmatch(token), "writer-channel-reply")
                protected_runtime(uid, cgroup)
                access = _validated_token(token.decode("ascii"), request)
                check(time.monotonic_ns() < cutoff, "writer-channel-deadline")
                spent += 1
                return access
            except (OSError, Rejected, ValueError):
                peer.close()
                raise WriterCredentialUnavailable("writer-channel-rejected") from None
            finally:
                lock.release()

        yield acquire
