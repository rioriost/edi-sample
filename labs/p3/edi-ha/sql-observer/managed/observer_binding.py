"""Read-only binding check for a managed P3 SQL observer; no credential acquisition."""

from dataclasses import dataclass
from pathlib import Path
import re
import subprocess

from arm_observer import SUBSCRIPTION
from azure_reads import ReadError, validate_config
from p2_evidence import P2
from watch import Rejected, SCOPE, decode, plan_for


IDENTITY_TYPE = "Microsoft.ManagedIdentity/userAssignedIdentities"
IDENTITY_API = "2024-11-30"
CATALOG_LOGIN = "id-edi-horizondb-p3-edi-ha-bootstrap"
SQL_PATH = Path(__file__).with_name("binding.sql")
_SQL_REJECTIONS = {
    f"observer-binding-{step}\n".encode("ascii"): f"observer-binding-{step}"
    for step in ("session", "profile", "principal", "role")
}


class BindingRejected(Exception):
    """Fixed diagnostic only; does not include provider data."""


class BindingReadUnavailable(Exception):
    """A trusted adapter could not complete its authenticated read."""


@dataclass(frozen=True, repr=False)
class SqlRequest:
    plan_sha256: str
    fqdn: str
    ip: str
    sql: bytes
    variables: tuple[tuple[str, str], ...]
    database: str = "postgres"
    login: str = CATALOG_LOGIN


def verify_binding(plan_raw, config_raw, *, plan_sha256, identity_resource_id, entra_tenant_id,
                   read_identity, capture_sql):
    """Validate trusted, same-run ARM GET and fixed SQL captures for the approved v2 plan.

    read_identity receives the independently approved (resource ID, API version).
    capture_sql receives SqlRequest and returns CompletedProcess with byte streams.
    Both adapters must authenticate and pin their remote endpoints independently
    and raise BindingReadUnavailable for provider-specific read failures.
    """
    try:
        if (type(plan_raw) is not bytes or not 0 < len(plan_raw) <= 8192
                or type(config_raw) is not bytes or not 0 < len(config_raw) <= 8192
                or P2.digest(plan_raw) != plan_sha256 or not P2.uuid_is_canonical(entra_tenant_id)):
            raise ValueError
        cfg = decode(config_raw)
        validate_config(cfg)
        plan, _, route = plan_for(plan_raw, cfg)
        scope = SCOPE.fullmatch(plan["cluster_id"])
        if plan["version"] != 2 or scope[2] != SUBSCRIPTION:
            raise ValueError
        prefix = f"{scope[1]}/providers/{IDENTITY_TYPE}/"
        if (not isinstance(identity_resource_id, str)
                or not re.fullmatch(re.escape(prefix) + r"[a-z0-9][a-z0-9_-]{0,127}", identity_resource_id)):
            raise ValueError
        observer = plan["sql_observer"]
        if (entra_tenant_id in observer.values()
                or entra_tenant_id in (cfg[key] for key in P2.FIELDS if key.endswith("_id"))):
            raise ValueError
    except (Rejected, ReadError, P2.Failure, ValueError, TypeError, OverflowError, RecursionError):
        raise BindingRejected("observer-binding-input") from None

    try:
        arm = read_identity(identity_resource_id, IDENTITY_API)
        if not isinstance(arm, dict):
            raise ValueError
        resource, kind, properties = arm.get("id"), arm.get("type"), arm.get("properties")
        if not (isinstance(resource, str) and resource.lower() == identity_resource_id.lower()
                and isinstance(kind, str) and kind.lower() == IDENTITY_TYPE.lower()
                and isinstance(properties, dict) and properties.get("clientId") == observer["client_id"]
                and properties.get("principalId") == observer["object_id"]
                and properties.get("tenantId") == entra_tenant_id):
            raise ValueError
    except (BindingReadUnavailable, OSError, subprocess.SubprocessError, ValueError):
        raise BindingRejected("observer-binding-arm") from None

    try:
        result = capture_sql(SqlRequest(
            plan_sha256, route["fqdn"], route["ip"], SQL_PATH.read_bytes(),
            (("observer_tenant", cfg["tenant"]), ("observer_object_id", observer["object_id"]),
             ("entra_tenant_id", entra_tenant_id)),
        ))
        if (not isinstance(result, subprocess.CompletedProcess) or type(result.returncode) is not int
                or result.returncode != 0 or type(result.stderr) is not bytes or result.stderr != b""
                or type(result.stdout) is not bytes):
            raise ValueError
    except (BindingReadUnavailable, OSError, subprocess.SubprocessError, ValueError):
        raise BindingRejected("observer-binding-sql") from None

    if result.stdout == b"observer-binding-ok\n":
        return "observer-binding-ok"
    raise BindingRejected(_SQL_REJECTIONS.get(result.stdout, "observer-binding-sql"))
