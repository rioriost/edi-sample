"""Observer-only launch path; it cannot start a writer or issue a credential."""

from contextlib import ExitStack, contextmanager
import math
import os
import socket
import sys

from arm_observer import SUBSCRIPTION
from azure_reads import validate_config
from inventory import observer_login
from observer_credential_channel import observer_token_client
from sql_observer_reads import ObserverSqlReads, ObserverTokenRequest
from sql_observer_results import ResultChannelBinding, accept_sql_results
from watch import P2, SCOPE, check, plan_for
from worker_release import _UCred, wait_for_release


@contextmanager
def serve_held_sql_observer(plan_raw, cfg, *, approved: ObserverTokenRequest, result_binding: ResultChannelBinding,
                            release_peer, credential_peer, supervisor_pid, uid, cgroup, work, binary,
                            binary_sha256, db_ca, result_ca, result_cert, result_key, writer_leaf_sha256):
    """Yield the authenticated result handler and a local-only inventory supplier.

    The exclusive supervisor supplies independently staged pins, connected
    sockets and protected unit configuration. No data listener or credential
    request is started before release. The supervisor must still bound the
    service lifecycle and prevent extra child or credential acquisition paths.
    """
    with ExitStack() as stack:
        stack.callback(credential_peer.close)
        stack.callback(release_peer.close)
        check(isinstance(approved, ObserverTokenRequest) and isinstance(result_binding, ResultChannelBinding)
              and approved.plan_sha256 == result_binding.plan_sha256
              and approved.invocation_id == result_binding.observer_invocation
              and P2.uuid_is_canonical(result_binding.writer_invocation)
              and result_binding.writer_invocation != approved.invocation_id
              and type(plan_raw) is bytes and 0 < len(plan_raw) <= 8192
              and P2.digest(plan_raw) == approved.plan_sha256, "held-observer-plan")
        validate_config(cfg)
        plan, _, _ = plan_for(plan_raw, cfg)
        check(plan["version"] == 2 and cfg["tenant"] == "a"
              and SCOPE.fullmatch(plan["cluster_id"])[2] == SUBSCRIPTION
              and (approved.run_id, approved.client_id, approved.object_id, approved.login) == (
                  plan["run_id"], plan["sql_observer"]["client_id"], plan["sql_observer"]["object_id"],
                  observer_login(cfg["tenant"]),
              ), "held-observer-scope")

        check(sys.platform == "linux" and release_peer.family == socket.AF_UNIX and release_peer.type == socket.SOCK_SEQPACKET
              and not os.get_inheritable(release_peer.fileno()), "held-observer-release")
        release_stat = os.fstat(release_peer.fileno())
        credential_stat = os.fstat(credential_peer.fileno())
        check((release_stat.st_dev, release_stat.st_ino) != (credential_stat.st_dev, credential_stat.st_ino),
              "held-observer-socket-alias")
        raw = release_peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _UCred.size)
        check(type(supervisor_pid) is int and supervisor_pid > 1 and len(raw) == _UCred.size
              and _UCred.unpack(raw)[:2] == (supervisor_pid, 0), "held-observer-supervisor")
        acquire = stack.enter_context(observer_token_client(credential_peer, approved=approved, issuer_pid=supervisor_pid))
        released = wait_for_release(
            release_peer, run_id=approved.run_id, plan_sha256=approved.plan_sha256,
            invocation_id=approved.invocation_id, deadline=approved.deadline_monotonic,
        )
        lease = min(approved.deadline_monotonic, math.nextafter(released / 10**9, -math.inf))
        reader = ObserverSqlReads(
            plan_raw, cfg, db_ca, work, binary, uid=uid, cgroup=cgroup,
            invocation_id=approved.invocation_id, lease_deadline=lease, plan_sha256=approved.plan_sha256,
            binary_sha256=binary_sha256, entra_tenant_id=approved.entra_tenant_id, acquire_token=acquire,
        )
        accept_one = stack.enter_context(accept_sql_results(
            plan_raw, cfg, reader=reader, binding=result_binding, ca=result_ca,
            cert=result_cert, key=result_key, peer_sha256=writer_leaf_sha256,
        ))
        yield accept_one, reader.capture_inventory
