#!/usr/bin/env python3
"""Register identities, create databases, or install a tenant schema on an approved Stamp."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess


HORIZON_API = "2026-10-01-preview"
IDENTITY_API = "2024-11-30"
SCRIPT = Path(__file__).with_suffix(".sql").resolve()
DATABASE_BOOTSTRAP = SCRIPT.parents[3] / "db" / "migrations" / "0001_stamp_databases.sql"
SCHEMA_INSTALL = SCRIPT.with_name("install-schema.sql")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def guid(value):
    return (
        isinstance(value, str)
        and value != "00000000-0000-0000-0000-000000000000"
        and re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", value)
    )


def same_id(value, expected):
    return isinstance(value, str) and value.lower() == expected.lower()


def az_get(resource_id, version, env):
    result = subprocess.run(
        ["az", "resource", "show", "--ids", resource_id, "--api-version", version,
         "--output", "json", "--only-show-errors"],
        env=env, check=True, stdout=subprocess.PIPE, text=True, timeout=30,
    )
    resource = json.loads(result.stdout)
    require(isinstance(resource, dict) and same_id(resource.get("id"), resource_id)
            and isinstance(resource.get("properties"), dict), "ARM resource ID or properties did not match")
    return resource


def read_stamp(args, env):
    def tagged(resource):
        tags = resource.get("tags")
        return (isinstance(tags, dict) and tags.get("stamp") == args.stamp
                and tags.get("tenancy") == "database_per_tenant")

    group = f"/subscriptions/{args.subscription}/resourceGroups/rg-edi-horizondb-database-per-tenant-{args.stamp}"
    cluster_id = f"{group}/providers/Microsoft.HorizonDb/clusters/{args.cluster}"
    cluster = az_get(cluster_id, HORIZON_API, env)
    region, props = cluster.get("location"), cluster["properties"]
    network = props.get("network")
    require(tagged(cluster) and isinstance(region, str) and re.fullmatch(r"[a-z0-9]+", region)
            and props.get("provisioningState") == "Succeeded" and props.get("postgreSqlVersion") == "17"
            and isinstance(network, dict) and network.get("publicAccess") == "Disabled",
            "expected the provisioned private PostgreSQL 17 cluster for this Stamp")

    endpoint = az_get(f"{cluster_id}/endpoints/{args.cluster}", HORIZON_API, env)["properties"]
    writer = endpoint.get("fullyQualifiedDomainName")
    require(isinstance(writer, str), "writer endpoint has no FQDN")
    writer = writer.lower().removesuffix(".")
    require(endpoint.get("role") == "ReadWrite" and endpoint.get("scope") == "Cluster"
            and same_id(endpoint.get("associatedResourceId"), cluster_id)
            and re.fullmatch(rf"{args.cluster}\.rw\.[a-z0-9-]+\.{region}\.horizondb\.azure\.com", writer),
            "writer endpoint did not match the Stamp cluster")

    admin = az_get(f"{cluster_id}/microsoftEntraAdministrators/{args.admin_object_id}",
                   HORIZON_API, env)["properties"]
    admin_type = admin.get("principalType")
    require(admin.get("principalName") == args.admin_role, "cluster administrator login did not match")
    if admin_type == "User":
        require(len(args.admin_role) <= 63
                and re.fullmatch(r"[A-Za-z0-9._'+#-]+@[A-Za-z0-9][A-Za-z0-9.-]*", args.admin_role),
                "expected the direct Entra user principal name as a PostgreSQL login")
        sql_admin_type = "user"
    else:
        require(admin_type == "ServicePrincipal" and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}", args.admin_role),
                "expected a direct Entra User or ServicePrincipal as the cluster administrator")
        sql_admin_type = "service"

    # Bicep assigns the same suffix to the cluster and the two purpose=db UAMIs.
    suffix = args.cluster.removeprefix("azhddbt")
    objects, clients = [], []
    for slot in ("a", "b"):
        identity_id = f"{group}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-{suffix}-{slot}-db"
        identity = az_get(identity_id, IDENTITY_API, env)
        props = identity["properties"]
        principal, client = props.get("principalId"), props.get("clientId")
        require(tagged(identity) and identity.get("location") == region
                and props.get("tenantId") == args.tenant_id and guid(principal) and guid(client),
                f"slot {slot} DB identity does not match the Stamp or Entra tenant")
        objects.append(principal)
        clients.append(client)
    require(len({args.tenant_id, args.admin_object_id, *objects, *clients}) == 6,
            "Stamp identity IDs are not distinct")
    return writer, sql_admin_type, objects


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("stamp", "subscription", "tenant-id", "cluster", "admin-role", "admin-object-id", "sslrootcert"):
        parser.add_argument(f"--{name}", required=True)
    operations = parser.add_mutually_exclusive_group()
    operations.add_argument("--create-databases", action="store_true",
                            help="verify existing bindings and create the two databases without registering roles")
    operations.add_argument("--install-schema", choices=("a", "b"),
                            help="verify existing bindings and install the schema for one slot")
    args = parser.parse_args(argv)
    action, script, target = "registration", SCRIPT, []
    if args.create_databases:
        action, script = "database creation", DATABASE_BOOTSTRAP
    elif args.install_schema:
        action, script = "schema installation", SCHEMA_INSTALL
        target = ["-v", f"stamp_schema_db=edi_dbt_{args.install_schema}"]
    try:
        require(re.fullmatch(r"[a-z0-9][a-z0-9-]{1,28}[a-z0-9]", args.stamp)
                and re.fullmatch(r"azhddbt[a-z0-9]{13}", args.cluster),
                "expected the approved Stamp name and its AZURE_HORIZONDB_CLUSTER_NAME")
        require(all(map(guid, (args.subscription, args.tenant_id, args.admin_object_id))),
                "expected canonical Azure IDs")
        ca = Path(args.sslrootcert).resolve(strict=True)
        require(ca.is_file(), "expected a trusted CA file")
        token = os.environ.get("PGPASSWORD")
        require(token and not any(c.isspace() for c in token), "set PGPASSWORD to the short-lived Entra admin token")
        env = {key: value for key, value in os.environ.items() if not key.startswith("PG")}
        writer, admin_type, (a_oid, b_oid) = read_stamp(args, env)
        sql_env = env | {
            "PGPASSWORD": token, "PGSSLMODE": "verify-full", "PGSSLROOTCERT": str(ca),
            "PGGSSENCMODE": "disable", "PGCONNECT_TIMEOUT": "10",
            "PGOPTIONS": "-c statement_timeout=30000 -c lock_timeout=5000",
        }
        subprocess.run(
            ["psql", "-X", "-w", "-q", "--host", writer, "--port", "5432", "--dbname", "postgres",
             "--username", args.admin_role, "-v", f"bootstrap={args.admin_role}",
             "-v", f"bootstrap_oid={args.admin_object_id}", "-v", f"bootstrap_type={admin_type}",
             "-v", f"tenant_id={args.tenant_id}",
             "-v", f"a_oid={a_oid}", "-v", f"b_oid={b_oid}", *target, "-f", str(script)],
            env=sql_env, check=True, timeout=120,
        )
    except subprocess.CalledProcessError as error:
        parser.exit(1, f"Stamp {action} failed: {error.cmd[0]} returned exit status {error.returncode}\n")
    except subprocess.TimeoutExpired as error:
        parser.exit(1, f"Stamp {action} failed: {error.cmd[0]} timed out\n")
    except (ValueError, OSError) as error:
        parser.exit(1, f"Stamp {action} failed: {error}\n")
    if args.create_databases:
        print(f"Stamp databases edi_dbt_a and edi_dbt_b created on {writer}; tenant schema installation is still required.")
    elif args.install_schema:
        print(f"Stamp schema installed in edi_dbt_{args.install_schema} on {writer}.")
    else:
        print(f"Stamp principal bindings verified on {writer}; no EDI database was created.")


if __name__ == "__main__":
    main()
