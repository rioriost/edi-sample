#!/usr/bin/env python3
"""Read-only Azure ARM observation of the approved lab writer and nodes."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import ipaddress
from pathlib import Path
import re
import subprocess

from watch import (API, GROUP, P2, Parser, Rejected, SCOPE, check, decode, emit,
                   load_sealed, node_roles, plan_for, utc_now, wall_text)


SUBSCRIPTION = "67c417f3-5a13-446c-afb9-40cd87f2fdb7"
PE_NET = ipaddress.IPv4Network("10.66.0.64/26")
ARM = "https://management.azure.com"
RUN = re.compile(r"p3-ediha-[0-9]{8}t[0-9]{4}z")
ROLES = {"ReadWrite": "writer", "ReadOnly": "reader"}


def id_is(value, expected):
    return isinstance(value, str) and value.lower() == expected.lower()


def resource_props(data, resource_id):
    check(id_is(data["id"], resource_id), "arm-resource-id")
    return data["properties"]


def az_get(resource_id, api):
    result = subprocess.run(
        ["az", "rest", "--url", f"{ARM}{resource_id}?api-version={api}", "--method", "get",
         "--subscription", SUBSCRIPTION, "--only-show-errors", "--output", "json"],
        capture_output=True, timeout=16, check=False,
    )
    check(result.returncode == 0 and 0 < len(result.stdout) <= 131072, "arm-read")
    return decode(result.stdout)


def snapshot(plan_raw, cfg, run, get=az_get, clock=utc_now):
    plan, (start, _, finish), writer = plan_for(plan_raw, cfg)
    cluster = plan["cluster_id"]
    scope = SCOPE.fullmatch(cluster)
    ip = ipaddress.IPv4Address(writer["ip"])
    check(scope[2] == SUBSCRIPTION and RUN.fullmatch(run) and ip in PE_NET and start <= clock() < finish,
          "arm-lab-scope")
    group, cluster_name = scope[1], scope[3]
    pool, endpoint = cluster + "/pools/defaultpool", cluster + f"/endpoints/{cluster_name}"
    pe_id = writer["private_endpoint_id"]
    network = group + "/providers/Microsoft.Network"
    nic_id = network + "/networkInterfaces/nic-pe-edi-horizondb-p3-edi-ha-db"
    subnet = network + "/virtualNetworks/vnet-edi-horizondb-p3-edi-ha/subnets/snet-private-endpoint"
    alias = writer["fqdn"].removeprefix(cluster_name + ".").removesuffix(".horizondb.azure.com")
    dns_id = network + f"/privateDnsZones/privatelink.horizondb.azure.com/A/{alias}"
    lookups = {
        "group": (group, "2025-04-01"), "cluster": (cluster, API), "pool": (pool, API),
        "nodes": (pool + "/nodes", API), "endpoint": (endpoint, API),
        "pe": (pe_id, "2025-05-01"), "nic": (nic_id, "2025-05-01"), "dns": (dns_id, "2024-06-01"),
    }
    with ThreadPoolExecutor(max_workers=8) as workers:
        jobs = {key: workers.submit(get, *request) for key, request in lookups.items()}
        state = {key: work.result() for key, work in jobs.items()}
    at = clock()
    group_body = state["group"]
    tags = group_body["tags"]
    expiry = datetime.strptime(tags["expiresAt"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    expected_tags = {"azd-env-name": "edi-horizondb-p3-edi-ha", "workload": "edi-horizondb",
                     "purpose": "p3-edi-ha-lab", "runId": run, "expiresAt": tags["expiresAt"]}
    if "data_observers" in plan:
        expected_tags["topology"] = "held"
        expected_tags["ediHaStage"] = "closed"
    check(id_is(group_body["id"], group) and group_body["name"] == GROUP and group_body["location"] == "japaneast"
          and tags == expected_tags
          and start <= at < finish <= expiry, "arm-lab-window")
    db = resource_props(state["cluster"], cluster)
    p = resource_props(state["pool"], pool)
    check(db["state"] == "Ready" and db["provisioningState"] == "Succeeded"
          and db["network"]["publicAccess"] == "Disabled" and db["postgreSqlVersion"] == "17"
          and id_is(db["readWritePool"]["designatedPoolResourceId"], pool)
          and p["state"] == "Ready" and p["provisioningState"] == "Succeeded"
          and p["highAvailability"]["mode"] == "ZoneRedundant" and p["nodeCount"] == 2, "arm-ha-mode")
    values = state["nodes"]["value"]
    check(not state["nodes"].get("nextLink") and len(values) == 2, "arm-node-inventory")
    nodes = []
    for row in values:
        rid = f"{pool}/nodes/{row['name']}"
        props = resource_props(row, rid)
        check(props["role"] in ROLES, "arm-node-role")
        nodes.append({"id": rid, "zone": props["availabilityZone"], "role": ROLES[props["role"]]})
    node_roles(nodes, cluster)
    ep = resource_props(state["endpoint"], endpoint)
    check(ep["role"] == "ReadWrite" and ep["scope"] == "Cluster" and id_is(ep["associatedResourceId"], cluster)
          and ep["fullyQualifiedDomainName"].lower().rstrip(".") == writer["fqdn"], "arm-writer")

    pe = resource_props(state["pe"], pe_id)
    conn, = pe["privateLinkServiceConnections"]
    link = conn["properties"]
    check(id_is(link["privateLinkServiceId"], cluster) and link["groupIds"] == [cluster_name]
          and link["privateLinkServiceConnectionState"]["status"] == "Approved"
          and id_is(pe["subnet"]["id"], subnet)
          and [entry["id"].lower() for entry in pe["networkInterfaces"]] == [nic_id.lower()], "arm-pe")
    nic = resource_props(state["nic"], nic_id)
    matched = []
    for item in nic["ipConfigurations"]:
        config = item["properties"]
        binding = config.get("privateLinkConnectionProperties", {})
        names = [name.lower().rstrip(".") for name in binding.get("fqdns", [])]
        if names in ([alias + ".horizondb.azure.com"], [writer["fqdn"]]):
            check(binding.get("groupId") == binding.get("requiredMemberName") == cluster_name
                  and not config.get("publicIPAddress"), "arm-pe-binding")
            matched.append(config["privateIPAddress"])
    dns = resource_props(state["dns"], dns_id)
    check(matched == [writer["ip"]] and dns["aRecords"] == [{"ipv4Address": writer["ip"]}], "arm-pe-ip")
    return {"version": 1, "status": "arm-observed", "at": wall_text(at), "plan_sha256": P2.digest(plan_raw),
            "run_id": plan["run_id"], "deployment_run": run, "writer": writer,
            "nodes": sorted(nodes, key=lambda row: row["id"])}


def main(argv=None):
    parser = Parser(description=__doc__)
    parser.add_argument("plan", type=Path)
    parser.add_argument("p2_config", type=Path)
    parser.add_argument("deployment_run")
    try:
        args = parser.parse_args(argv)
        plan = load_sealed(args.plan, limit=8192)
        raw = load_sealed(args.p2_config, limit=8192)
        cfg = P2.config(args.p2_config)
        check(cfg == decode(raw), "arm-changed-input")
        receipt = snapshot(plan, cfg, args.deployment_run)
        check(load_sealed(args.plan, limit=8192) == plan
              and load_sealed(args.p2_config, limit=8192) == raw, "arm-changed-input")
        emit(receipt)
        return 0
    except Rejected as error:
        emit({"version": 1, "status": "rejected", "step": str(error)})
    except (OSError, ValueError, KeyError, TypeError, RecursionError, P2.Failure, subprocess.SubprocessError):
        emit({"version": 1, "status": "rejected", "step": "arm-input-or-response"})
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
