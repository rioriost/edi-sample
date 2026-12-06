"""Own a released data observer's local grant and result sockets."""

from contextlib import ExitStack, contextmanager
from functools import partial
import math
import os
import socket
import sys

from blob_observer_reads import BlobObserverReads
from blob_observer_results import accept_blob_results
from bus_observer_reads import BusObserverReads
from bus_observer_results import accept_bus_results
from data_inventory_capture import BlobInventoryCapture, BusInventoryCapture
from data_observer_access import DataObserverTokenRequest
from guest_preflight import BLOB, BUS
from observer_credential_channel import data_observer_token_client
from observer_result_wire import ResultChannelBinding
from watch import P2, check
from worker_release import _UCred, wait_for_release


def serve_held_blob_observer(plan_raw, cfg, identity_raw, *, approved: DataObserverTokenRequest,
                             result_binding: ResultChannelBinding, release_peer, credential_peer,
                             supervisor_pid, uid, cgroup, result_ca, result_cert, result_key, writer_leaf_sha256):
    """Yield the result acceptor and the independent Blob inventory supplier."""
    return _serve(plan_raw, cfg, identity_raw, BLOB, BlobObserverReads, BlobInventoryCapture, accept_blob_results,
                  approved, result_binding, release_peer, credential_peer, supervisor_pid, uid, cgroup,
                  result_ca, result_cert, result_key, writer_leaf_sha256)


def serve_held_bus_observer(plan_raw, cfg, identity_raw, *, blob_identity_raw, blob_identity_sha256, archive_fd,
                            approved: DataObserverTokenRequest, result_binding: ResultChannelBinding,
                            release_peer, credential_peer, supervisor_pid, uid, cgroup,
                            result_ca, result_cert, result_key, writer_leaf_sha256):
    """Yield the result acceptor and its Bus inventory supplier; the caller owns the archive FD."""
    reader = partial(BusObserverReads, blob_identity_raw=blob_identity_raw, blob_identity_sha256=blob_identity_sha256)
    capture = partial(BusInventoryCapture, archive_fd=archive_fd)
    return _serve(plan_raw, cfg, identity_raw, BUS, reader, capture, accept_bus_results,
                  approved, result_binding, release_peer, credential_peer, supervisor_pid, uid, cgroup,
                  result_ca, result_cert, result_key, writer_leaf_sha256)


@contextmanager
def _serve(plan_raw, cfg, identity_raw, audience, build_reader, build_capture, accept_results, approved, result_binding,
           release_peer, credential_peer, supervisor_pid, uid, cgroup, result_ca, result_cert, result_key,
           writer_leaf_sha256):
    """Start no data listener and request no grant until authenticated release."""
    with ExitStack() as stack:
        stack.callback(credential_peer.close)
        stack.callback(release_peer.close)
        check(isinstance(approved, DataObserverTokenRequest) and approved.audience == audience
              and isinstance(result_binding, ResultChannelBinding)
              and approved.plan_sha256 == result_binding.plan_sha256
              and approved.invocation_id == result_binding.observer_invocation
              and P2.uuid_is_canonical(result_binding.writer_invocation)
              and result_binding.writer_invocation != approved.invocation_id
              and type(plan_raw) is bytes and 0 < len(plan_raw) <= 8192
              and P2.digest(plan_raw) == approved.plan_sha256
              and type(identity_raw) is bytes and 0 < len(identity_raw) <= 8192
              and P2.digest(identity_raw) == approved.identity_sha256, "held-data-observer-pins")
        check(sys.platform == "linux" and release_peer.family == socket.AF_UNIX
              and release_peer.type == socket.SOCK_SEQPACKET
              and not os.get_inheritable(release_peer.fileno()), "held-data-observer-release")
        release, credential = os.fstat(release_peer.fileno()), os.fstat(credential_peer.fileno())
        check((release.st_dev, release.st_ino) != (credential.st_dev, credential.st_ino),
              "held-data-observer-socket-alias")
        raw = release_peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _UCred.size)
        check(type(supervisor_pid) is int and supervisor_pid > 1 and len(raw) == _UCred.size
              and _UCred.unpack(raw)[:2] == (supervisor_pid, 0), "held-data-observer-supervisor")
        acquire = stack.enter_context(data_observer_token_client(
            credential_peer, approved=approved, issuer_pid=supervisor_pid,
        ))
        released = wait_for_release(
            release_peer, run_id=approved.run_id, plan_sha256=approved.plan_sha256,
            invocation_id=approved.invocation_id, deadline=approved.deadline_monotonic,
        )
        lease = min(approved.deadline_monotonic, math.nextafter(released / 10**9, -math.inf))
        reader = build_reader(
            plan_raw, cfg, identity_raw, identity_sha256=approved.identity_sha256,
            invocation_id=approved.invocation_id, lease_deadline=lease, uid=uid, cgroup=cgroup,
            acquire_token=acquire,
        )
        check(reader.matches_approval(approved), "held-data-observer-approval")
        capture = build_capture(plan_raw, cfg, reader, approved=approved)
        accept_one = stack.enter_context(accept_results(
            plan_raw, cfg, binding=result_binding, identity_sha256=approved.identity_sha256,
            reader=capture if audience == BUS else reader,
            ca=result_ca, cert=result_cert, key=result_key, peer_sha256=writer_leaf_sha256,
        ))
        yield accept_one, capture
