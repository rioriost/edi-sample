"""A root-supervisor provider for independently approved, host-local IMDS grants."""

from dataclasses import replace
from pathlib import Path
import os
import resource
import subprocess
import sys
import time

from arm_observer import id_is
from data_observer_access import DataObserverTokenRequest
from guest_preflight import AUDIENCES, BLOB, BUS, SHA, VM_ID, imds_json, imds_token_reply, token_claims
from observer_runtime import _PR_GET_DUMPABLE, _PR_SET_DUMPABLE, _prctl, verify_unit_cgroup
from sql_observer_reads import ObserverTokenRequest
from watch import MAX_WINDOW, P2, Rejected, check
from writer_credential_channel import WriterCredentialRequest


_COMPUTE = "/metadata/instance/compute?api-version=2021-02-01"
_HOST_ROLES = {
    "a": dict(AUDIENCES),
    "sql-observer": {"edi_observer_a": AUDIENCES["db_client_id"]},
    "blob-observer": {"blob": BLOB},
    "bus-observer": {"bus": BUS},
}
_WORK = Path("/")


def _role(request):
    if type(request) is WriterCredentialRequest:
        return "a", request.role
    if type(request) is ObserverTokenRequest:
        return "sql-observer", request.login
    if type(request) is DataObserverTokenRequest:
        check(isinstance(request.identity_sha256, str) and SHA.fullmatch(request.identity_sha256)
              and request.identity_sha256 != "0" * 64, "host-imds-approval")
        check(request.audience in (BLOB, BUS), "host-imds-approval")
        return ("blob-observer", "blob") if request.audience == BLOB else ("bus-observer", "bus")
    raise Rejected("host-imds-approval")


class HostImdsIssuer:
    """Supply one approved request to the existing supervisor IPC guards.

    The VM's immutable ID, the issuer unit's cgroup path and the approvals
    are independent pins. The caller must enforce guest IMDS isolation
    and the IPC admission/closure guard separately.
    """

    def __init__(self, *, host_role, vm_id, cgroup, approvals):
        check(sys.platform == "linux" and os.getresuid() == (0, 0, 0), "host-imds-runtime")
        check(isinstance(host_role, str) and host_role in _HOST_ROLES and P2.uuid_is_canonical(vm_id)
              and type(approvals) is tuple and 1 <= len(approvals) <= len(_HOST_ROLES[host_role]),
              "host-imds-approval")
        roles, ids, scope = {}, set(), None
        now = time.monotonic()
        for approved in approvals:
            host, role = _role(approved)
            audience = _HOST_ROLES[host_role].get(role) if isinstance(role, str) else None
            check(host == host_role and audience is not None and role not in roles and approved.audience == audience,
                  "host-imds-approval")
            principal = (approved.entra_tenant_id, approved.client_id, approved.object_id)
            binding = (approved.run_id, approved.plan_sha256, approved.invocation_id, principal[0])
            check(all(P2.uuid_is_canonical(value) for value in (binding[0], binding[2], *principal))
                  and isinstance(binding[1], str) and SHA.fullmatch(binding[1]) and binding[1] != "0" * 64
                  and len(set(principal)) == 3 and not ids.intersection(principal[1:])
                  and (scope is None or binding == scope)
                  and type(approved.deadline_monotonic) in (float, int)
                  and 0 < approved.deadline_monotonic - now <= MAX_WINDOW, "host-imds-approval")
            roles[role], scope = approved, binding
            ids.update(principal[1:])
        self._pid, self._role, self._vm_id, self._approvals = os.getpid(), host_role, vm_id, roles
        self._cgroup = cgroup
        self._resource = VM_ID.removesuffix("-a") + "-" + host_role
        self._runtime(seal=True)

    def _runtime(self, *, seal=False):
        try:
            check(os.getpid() == self._pid and os.getresuid() == (0, 0, 0), "host-imds-runtime")
            verify_unit_cgroup(self._cgroup)
            if seal:
                resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
                check(_prctl(_PR_SET_DUMPABLE) == 0, "host-imds-runtime")
            check(resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)
                  and _prctl(_PR_GET_DUMPABLE) == 0, "host-imds-runtime")
        except (OSError, ValueError, Rejected):
            raise Rejected("host-imds-runtime") from None

    def __call__(self, request):
        self._runtime()
        host, role = _role(request)
        approved = self._approvals.get(role) if isinstance(role, str) else None
        check(host == self._role and approved is not None
              and replace(request, deadline_monotonic=approved.deadline_monotonic) == approved,
              "host-imds-approval")
        deadline = request.deadline_monotonic
        mono, wall = time.monotonic(), time.time()
        check(type(deadline) in (float, int) and mono < deadline <= approved.deadline_monotonic,
              "host-imds-deadline")
        try:
            vm = imds_json(_COMPUTE, _WORK, deadline=deadline)
            check(id_is(vm.get("resourceId"), self._resource) and vm.get("location") == "japaneast"
                  and id_is(vm.get("vmId"), self._vm_id), "host-imds-vm")
            self._runtime()
            reply = imds_token_reply(_WORK, approved.client_id, approved.audience, deadline=deadline)
            after_mono, after_wall = time.monotonic(), time.time()
            check(mono <= after_mono < deadline and wall <= after_wall
                  and abs((after_wall - wall) - (after_mono - mono)) <= 1, "host-imds-deadline")
            token, _ = token_claims(reply, approved.client_id, approved.object_id, approved.entra_tenant_id,
                                    approved.audience, now=after_wall, valid_until=after_wall + (deadline - after_mono))
            self._runtime()
            check(time.monotonic() < deadline, "host-imds-deadline")
            return token
        except (OSError, P2.Failure, ValueError, RecursionError, subprocess.SubprocessError):
            raise Rejected("host-imds-response") from None
