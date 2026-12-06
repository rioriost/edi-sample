#!/usr/bin/env python3
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone

SUBSCRIPTION = "67c417f3-5a13-446c-afb9-40cd87f2fdb7"
LAB = "edi-horizondb-p3-ha-pitr"
SCOPE = f"/subscriptions/{SUBSCRIPTION}/resourceGroups/rg-{LAB}"
CLUSTERS = f"{SCOPE}/providers/Microsoft.HorizonDb/clusters"
API = "2026-10-01-preview"


class GateError(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise GateError(reason)


def utc(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
        r"(?:\.[0-9]{1,7})?(?:Z|\+00:00)", value
    ):
        raise GateError("invalid UTC timestamp")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise GateError("invalid UTC timestamp") from exc


def read_arm(path, api_version):
    try:
        result = subprocess.run(
            ["az", "rest", "--subscription", SUBSCRIPTION, "--method", "get",
             "--url", f"https://management.azure.com{path}?api-version={api_version}",
             "--only-show-errors", "--output", "json"],
            check=True, capture_output=True, timeout=30,
        )
        return json.loads(result.stdout)
    except (subprocess.SubprocessError, OSError, ValueError) as exc:
        raise GateError("could not read exact ARM scope") from exc


def verify(env, now, arm=read_arm):
    require(env.get("AZURE_ENV_NAME") == "edi-horizondb-p3-pitr-restore"
            and env.get("AZURE_SUBSCRIPTION_ID") == SUBSCRIPTION
            and env.get("AZURE_LOCATION") == "japaneast", "unexpected environment")
    source = env.get("AZURE_P3_PITR_SOURCE_CLUSTER_NAME", "")
    require(re.fullmatch(r"azhdp3ha[a-z0-9]{13}", source), "unexpected source name")
    cutoff = env.get("AZURE_LAB_EXPIRES_AT", "")
    require(utc(cutoff) > now + timedelta(minutes=30), "insufficient time for restore and cleanup")
    moment = env.get("AZURE_P3_PITR_POINT_UTC", "")
    require(len(moment) == 20 and utc(moment) <= now - timedelta(minutes=5),
            "restore point must be at least five minutes old")
    group = arm(SCOPE, "2025-04-01")
    tags = group["tags"]
    require(group["id"].lower() == SCOPE.lower() and group["location"] == "japaneast"
            and tags["azd-env-name"] == LAB and tags["purpose"] == "p3-ha-pitr-source-lab"
            and tags["expiresAt"] == cutoff, "source group does not match the authorized lab")
    principal = env.get("AZURE_P3_HA_PITR_BOOTSTRAP_PRINCIPAL_ID", "")
    identity_id = f"{SCOPE}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-{LAB}-bootstrap"
    identity = arm(identity_id, "2024-11-30")
    require(re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", principal)
            and principal != "00000000-0000-0000-0000-000000000000"
            and identity["id"].lower() == identity_id.lower()
            and identity["properties"]["principalId"] == principal, "bootstrap identity mismatch")
    result = arm(CLUSTERS, API)
    require(not result.get("nextLink") and len(result["value"]) == 1,
            "expected one source and no existing restore target; inspect rather than reapply")
    cluster = result["value"][0]
    props = cluster["properties"]
    require(cluster["id"].lower() == f"{CLUSTERS}/{source}".lower()
            and cluster["location"] == "japaneast" and props["provisioningState"] == "Succeeded"
            and props["network"]["publicAccess"] == "Disabled"
            and props["postgreSqlVersion"] == "17", "source is not the expected private cluster")
    earliest = props["backup"]["earliestRestorePointUtc"]
    actual, requested = utc(earliest), utc(moment)
    fractional = re.search(r"\.([0-9]{1,7})", earliest)
    require(actual < requested or actual == requested
            and not (fractional and fractional[1].strip("0")),
            "restore point pre-dates the provider's recovery window")


if __name__ == "__main__":
    try:
        verify(os.environ, datetime.now(timezone.utc))
    except GateError as exc:
        sys.exit(f"P3 PITR preprovision: {exc}")
    except (KeyError, TypeError, AttributeError):
        sys.exit("P3 PITR preprovision: unexpected ARM response shape")
