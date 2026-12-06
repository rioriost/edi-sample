"""Use only in the independently supervised, non-writer SQL observer service."""

from dataclasses import dataclass, replace
from datetime import timedelta
import math
import os
from pathlib import Path
import stat
import subprocess
import sys
import time

from arm_observer import SUBSCRIPTION
from azure_reads import ReadError, utc, validate_config
from guest_preflight import binary_hash, root_directory, token_claims
from inventory import observer_login, scopes
from inventory_source import CapturedInventory
from observer_result_wire import ResultClock, cutoff
from observer_runtime import protected_runtime
from p2_evidence import Evidence, P2
from private_calibration import Rejected as ClockRejected
from sql_reads import checked_observation, observation_cutoff
from watch import MAX_INPUT, MAX_WINDOW, SCOPE, Rejected, check, evidence_directory, plan_for, wall_text


@dataclass(frozen=True)
class ObserverTokenRequest:
    run_id: str
    plan_sha256: str
    invocation_id: str
    entra_tenant_id: str
    client_id: str
    object_id: str
    login: str
    deadline_monotonic: float
    audience: str = P2.DB_RESOURCE


class ObserverCredentialUnavailable(Exception):
    """The trusted provider could not obtain the requested credential."""


def _verified_assets(binary, binary_sha256, ca, work):
    check(work.is_absolute(), "observer-work")
    with evidence_directory(work):
        pass
    with root_directory(binary.parent) as fd:
        check(binary.name == "edi-p3-sql-observer" and binary_hash(fd, binary.name) == binary_sha256,
              "observer-binary")
    with root_directory(ca.parent) as fd:
        info = os.stat(ca.name, dir_fd=fd, follow_symlinks=False)
        check(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022, "observer-ca")
        P2.verify_ca(ca)


class ObserverSqlReads:
    """Private credential-bearing reader, not the writer's observer endpoint.

    An independent launcher must authenticate the issuer, provision an
    exclusive uid and non-swapping unit, and pin the cgroup path, original
    service invocation, lease, plan, executable, and Entra tenant. The provider
    must return a token for the exact request, or raise
    ObserverCredentialUnavailable before its monotonic deadline. It must not
    use IMDS or other ambient credentials as a fallback. Only a separate
    authenticated observation channel may be used from the writer.
    """

    def __init__(self, plan_raw, cfg, ca, work, binary, *, uid, cgroup, invocation_id, lease_deadline,
                 plan_sha256, binary_sha256, entra_tenant_id, acquire_token):
        try:
            check(sys.platform == "linux" and type(uid) is int and 0 < uid < 2**32 - 1
                  and os.getresuid() == (uid, uid, uid), "observer-runtime")
            check(P2.uuid_is_canonical(invocation_id)
                  and os.environ.get("INVOCATION_ID") == invocation_id.replace("-", ""), "observer-invocation")
            check(P2.uuid_is_canonical(entra_tenant_id) and callable(acquire_token), "observer-issuer")
            check(type(lease_deadline) in (float, int) and math.isfinite(lease_deadline)
                  and 0 < lease_deadline - time.monotonic() <= MAX_WINDOW, "observer-lease")
            check(type(plan_raw) is bytes and 0 < len(plan_raw) <= 8192
                  and P2.digest(plan_raw) == plan_sha256, "observer-plan-pin")
            validate_config(cfg)
            plan, (self._start, _, self._finish), self._writer = plan_for(plan_raw, cfg)
            check(plan["version"] == 2 and SCOPE.fullmatch(plan["cluster_id"])[2] == SUBSCRIPTION, "observer-plan")
            self._binary, self._ca, self._work = map(Path, (binary, ca, work))
            _verified_assets(self._binary, binary_sha256, self._ca, self._work)
        except (OSError, ReadError, P2.Failure, ValueError, TypeError, KeyError, RecursionError):
            raise Rejected("observer-config") from None
        protected_runtime(uid, cgroup, seal=True)
        self._uid, self._cgroup = uid, cgroup
        self._limit = plan["sample_limit_s"]
        self._run_id = plan["run_id"]
        self._p2 = Evidence(cfg["tenant"])
        self._acquire_token = acquire_token
        self._request = ObserverTokenRequest(
            self._run_id, plan_sha256, invocation_id, entra_tenant_id,
            plan["sql_observer"]["client_id"], plan["sql_observer"]["object_id"],
            observer_login(self._p2.tenant), lease_deadline,
        )
        self._inventory_scope = None
        if cfg["tenant"] == "a" and "data_observers" in plan:
            self._inventory_scope = scopes(cfg, self._writer, self._run_id, sql_observer=plan["sql_observer"])["sql"]

    @property
    def plan_sha256(self):
        return self._request.plan_sha256

    @property
    def invocation_id(self):
        return self._request.invocation_id

    @property
    def lease_deadline(self):
        return self._request.deadline_monotonic

    def capture_inventory(self, orders, *, opened, deadline):
        """Return the actual completed-work snapshot from inside the caller's fence."""
        check(self._inventory_scope is not None, "sql-capture-plan")
        clock = ResultClock()
        check(utc(opened) and utc(deadline) and self._start <= opened <= clock.wall < deadline <= self._finish,
              "sql-capture-window")
        end = min(deadline, opened + timedelta(seconds=self._limit),
                  cutoff(clock, self._finish, self.lease_deadline, label="sql-capture", limit=self._limit))
        until = min(self.lease_deadline, clock.monotonic_at(end))

        def sample():
            try:
                at, mono = clock.sample(end)
            except ClockRejected:
                raise Rejected("sql-capture-window") from None
            check(clock.wall <= at < end and clock.mono <= mono < until, "sql-capture-window")
            return at

        sample()
        observed, _ = self.observe(orders, deadline=until)
        raw = P2.json_bytes(observed)
        check(len(raw) <= MAX_INPUT, "sql-capture-size")
        sha256 = P2.digest(raw)
        return CapturedInventory("sql", self.plan_sha256, raw, {
            "observer_id": self.invocation_id,
            "scope": {**self._inventory_scope, "writer": self._writer.copy()},
            "captured_at": wall_text(sample()),
            "sha256": sha256,
        })

    def observe(self, orders, *, current=None, deadline):
        until = min(self._request.deadline_monotonic,
                    observation_cutoff(self._start, self._finish, self._limit, orders, deadline))
        protected_runtime(self._uid, self._cgroup)
        check(time.monotonic() < until, "observer-deadline")
        request = replace(self._request, deadline_monotonic=until)
        try:
            token = self._acquire_token(request)
        except ObserverCredentialUnavailable:
            raise Rejected("observer-credential") from None
        try:
            protected_runtime(self._uid, self._cgroup)
            wall = time.time()
            remaining = until - time.monotonic()
            check(remaining > 0, "observer-deadline")
            try:
                # Claims are a precheck, not signature validation. HorizonDB authenticates the bearer.
                token_claims({"token_type": "Bearer", "access_token": token},
                             request.client_id, request.object_id, request.entra_tenant_id, request.audience,
                             now=wall, valid_until=wall + remaining)
            except (Rejected, P2.Failure, ValueError, RecursionError):
                raise Rejected("observer-credential") from None
            try:
                remaining = until - time.monotonic()
                budget_ms = math.floor(remaining * 1000)
                check(0 < budget_ms <= 45000, "observer-deadline")
                code, out, err = P2.command(
                    [self._binary, self._p2.tenant, self._writer["fqdn"], self._writer["ip"], self._ca, str(budget_ms)],
                    self._work, stdin=token.encode("ascii"), env=P2.CLEAN_ENV, timeout=remaining,
                )
                check(code == 0 and not err and time.monotonic() < until, "observer-transport")
                result = checked_observation(out, self._writer, self._p2, self._run_id, orders,
                                             current=current, observer=True)
                check(time.monotonic() < until, "observer-deadline")
                return result
            except (P2.Failure, OSError, ValueError, TypeError, KeyError, RecursionError, subprocess.SubprocessError):
                raise Rejected("observer-read") from None
        finally:
            del token
