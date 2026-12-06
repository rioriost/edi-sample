#!/usr/bin/env python3
"""Read-only input, compiled template, preview and live resource guards."""

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("probe", ROOT / "scripts/probe.py")
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)

SUB = "67c417f3-5a13-446c-afb9-40cd87f2fdb7"
ENV = "edi-horizondb-p2-public-control"
GROUP, REGION = f"rg-{ENV}", "japaneast"
GROUP_ID = f"/subscriptions/{SUB}/resourceGroups/{GROUP}"
DB_ENV = "edi-horizondb-p2-e2e"
DB_GROUP = f"rg-{DB_ENV}"
DB_GROUP_ID = f"/subscriptions/{SUB}/resourceGroups/{DB_GROUP}"
DNS_ZONE = "privatelink.horizondb.azure.com"
DNS_ZONE_ID = f"{DB_GROUP_ID}/providers/Microsoft.Network/privateDnsZones/{DNS_ZONE}"
NETWORK_API, COMPUTE_API, DISK_API = "2025-05-01", "2025-11-01", "2025-01-02"
PARAMETER_SCHEMA = "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#"
PARAMETER_VERSION = "1.0.0.0"
PARAMS = {
    "environmentName": "AZURE_ENV_NAME", "location": "AZURE_LOCATION", "stage": "AZURE_P2_PUBLIC_STAGE",
    "owner": "AZURE_P2_PUBLIC_OWNER", "expiresAt": "AZURE_P2_PUBLIC_EXPIRES_AT",
    "sourceIpv4": "AZURE_P2_PUBLIC_SOURCE_IP", "targetIpv4": "AZURE_P2_PUBLIC_TARGET_IP",
    "writer": "AZURE_P2_PUBLIC_WRITER", "writerIpv4": "AZURE_P2_PUBLIC_WRITER_IP",
    "authorityZone": "AZURE_P2_PUBLIC_DNS_ZONE", "authorityName": "AZURE_P2_PUBLIC_DNS_SERVER",
    "authorityIpv4": "AZURE_P2_PUBLIC_DNS_IP",
}
KINDS = {
    "pip": "Microsoft.Network/publicIPAddresses", "nic": "Microsoft.Network/networkInterfaces",
    "nsg": "Microsoft.Network/networkSecurityGroups", "vnet": "Microsoft.Network/virtualNetworks",
    "vm": "Microsoft.Compute/virtualMachines", "disk": "Microsoft.Compute/disks",
}
PREFIXES = {"source": "10.240.36.0/28", "target": "10.240.36.16/28"}
ROLES = tuple(PREFIXES)


class Rejected(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise Rejected(message)


def same_id(value, expected):
    return isinstance(value, str) and value.lower() == expected.lower()


def id_for(kind, role):
    return f"{GROUP_ID}/providers/{KINDS[kind]}/{kind}-{ENV}-{role}"


def run(*args, timeout=30):
    try:
        return subprocess.run(args, check=True, capture_output=True, text=True, timeout=timeout).stdout
    except (OSError, subprocess.SubprocessError) as error:
        raise Rejected(f"{args[0]} could not confirm {' '.join(args[1:3])}.") from error


def az(*args):
    return json.loads(run("az", *args, "--subscription", SUB, "--only-show-errors", "-o", "json"))


def arm(resource_id, version):
    return az("rest", "--method", "get", "--url",
              f"https://management.azure.com{resource_id}?api-version={version}")


def properties(resource, resource_id):
    require(same_id(resource.get("id"), resource_id) and isinstance(resource.get("properties"), dict),
            "ARM returned an unexpected resource ID or body.")
    return resource["properties"]


def tags_for(p):
    return {"azd-env-name": ENV, "workload": "edi-horizondb", "purpose": "p2-public-path-control",
            "owner": p["owner"], "expiresAt": p["expiresAt"]}


def from_env(env):
    require(env.get("AZURE_SUBSCRIPTION_ID") == SUB and env.get("AZURE_RESOURCE_GROUP") in (None, "", GROUP),
            "Wrong azd subscription or group.")
    p = {key: env.get(var, "") for key, var in PARAMS.items()}
    validate_inputs(p)
    return p


def validate_inputs(p, now=None):
    require(set(p) == set(PARAMS) and all(isinstance(v, str) for v in p.values()),
            "Expected the exact string parameter set.")
    require(p["environmentName"] == ENV and p["location"] == REGION and p["stage"] in ("addresses", "full"),
            "Wrong environment, location or stage.")
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}", p["owner"]), "Invalid owner tag.")
    expiry_config = {"expires": p["expiresAt"]}
    cutoff = probe.cutoff(expiry_config)
    now = now or datetime.now(timezone.utc)
    require(now < cutoff and cutoff + timedelta(hours=1) <= now + timedelta(hours=4),
            "Deadline must leave a cleanup hour and be at most four hours away.")
    if p["stage"] == "addresses":
        require(not any(p[key] for key in tuple(PARAMS)[5:]), "Address allocation must not include trial inputs.")
        return
    for role in ROLES:
        probe.validate({"role": role, "local_ip": probe.PRIVATE[role], "expires": p["expiresAt"],
                        "source": p["sourceIpv4"], "target": p["targetIpv4"], "writer": p["writer"],
                        "writer_ip": p["writerIpv4"], "authority_zone": p["authorityZone"],
                        "authority_name": p["authorityName"], "authority_ip": p["authorityIpv4"]})


def read_writer():
    rows = az("resource", "list", "-g", DB_GROUP, "--resource-type", "Microsoft.HorizonDb/clusters")
    require(len(rows) == 1, "The approved integration group must have exactly one HorizonDB cluster.")
    name = rows[0]["name"]
    require(re.fullmatch(r"azhdp2e2e[a-z0-9]{13}", name), "Unexpected integration cluster name.")
    cluster_id = f"{DB_GROUP_ID}/providers/Microsoft.HorizonDb/clusters/{name}"
    require(same_id(rows[0]["id"], cluster_id), "Unexpected integration cluster ID.")
    cluster = arm(cluster_id, "2026-10-01-preview")
    cp = properties(cluster, cluster_id)
    require(cluster["location"] == REGION and cp["network"]["publicAccess"] == "Disabled"
            and cp["provisioningState"] == "Succeeded", "HorizonDB is not attested private and ready.")
    pe_id = f"{DB_GROUP_ID}/providers/Microsoft.Network/privateEndpoints/pe-{DB_ENV}-db"
    pe = properties(arm(pe_id, NETWORK_API), pe_id)
    link, = pe["privateLinkServiceConnections"]
    nic, = pe["networkInterfaces"]
    expected_nic = f"{DB_GROUP_ID}/providers/Microsoft.Network/networkInterfaces/nic-pe-{DB_ENV}-db"
    require(same_id(link["properties"]["privateLinkServiceId"], cluster_id)
            and link["properties"]["groupIds"] == [name]
            and link["properties"]["privateLinkServiceConnectionState"]["status"] == "Approved"
            and same_id(nic["id"], expected_nic), "Private endpoint is not bound to the exact cluster.")
    addr, = properties(arm(expected_nic, NETWORK_API), expected_nic)["ipConfigurations"]
    private_ip = addr["properties"]["privateIPAddress"]
    page = arm(f"{DNS_ZONE_ID}/A", "2024-06-01")
    require(not page.get("nextLink") and len(page["value"]) == 1, "Expected one private writer A record.")
    record = page["value"][0]
    label = record["name"].lower()
    rp = properties(record, f"{DNS_ZONE_ID}/A/{label}")
    canonical = f"{name}.{label}.horizondb.azure.com"
    require(probe.WRITER.fullmatch(canonical) and rp["aRecords"] == [{"ipv4Address": private_ip}]
            and rp["ttl"] > 0 and cp.get("writerEndpoint") in (None, canonical),
            "Canonical writer did not match the approved private DNS/endpoint evidence.")
    return canonical


def dig(name, kind):
    require(probe.hostname(name), "Invalid DNS input.")
    text = run("dig", "+ignore", "+time=3", "+tries=1", "+noall", "+comments", "+answer", name + ".", kind,
               timeout=6)
    header = re.search(r"status: (NOERROR|NXDOMAIN),", text)
    flags = re.search(r"^;; flags: ([^;]+);", text, re.M)
    require(header and flags and {"qr", "ra"} <= set(flags[1].split()) and "tc" not in flags[1].split(),
            "Local DNS query did not yield a complete recursive answer.")
    records = []
    for row in text.splitlines():
        if not row or row.startswith(";"):
            continue
        fields = row.lower().split()
        require(len(fields) == 5 and fields[2] == "in", "Malformed local DNS answer.")
        owner, rr, value = fields[0].removesuffix("."), fields[3], fields[4].removesuffix(".")
        records.append((owner, rr, value))
    require(not any(rr == kind.lower() for _, rr, _ in records) or header[1] == "NOERROR",
            "Local DNS returned an inconsistent status.")
    return records


def writer_ips(name):
    records = dig(name, "A")
    seen = set()
    while name not in seen and len(seen) < 8:
        seen.add(name)
        aliases = {v for owner, rr, v in records if owner == name and rr == "cname"}
        addresses = sorted({v for owner, rr, v in records if owner == name and rr == "a"})
        require(len(aliases) <= 1 and not (addresses and aliases), "Ambiguous writer DNS aliases.")
        if not aliases:
            verified = []
            for value in addresses:
                try:
                    verified.append(probe.public_ipv4(value))
                except ValueError:
                    continue
            require(not verified or verified == addresses, "Mixed public/nonpublic writer addresses.")
            return verified
        name = aliases.pop()
    raise Rejected("Excessive writer DNS aliases.")


def account():
    current = json.loads(run("az", "account", "show", "--query", "id", "-o", "json", "--only-show-errors"))
    require(current == SUB, "The active Azure CLI subscription is not approved.")


def check_group(p):
    group = az("group", "show", "-n", GROUP)
    require(same_id(group["id"], GROUP_ID) and group["location"] == REGION and group["tags"] == tags_for(p),
            "Group does not match approved scope, location and tags.")


def ip_row(p, role, bound):
    ip_id = id_for("pip", role)
    resource = arm(ip_id, NETWORK_API)
    props = properties(resource, ip_id)
    conf = props.get("ipConfiguration")
    require(resource["location"] == REGION and resource["tags"] == tags_for(p)
            and resource["sku"] == {"name": "Standard", "tier": "Regional"}
            and props["publicIPAllocationMethod"] == "Static" and props["publicIPAddressVersion"] == "IPv4"
            and props["provisioningState"] == "Succeeded" and not props.get("dnsSettings")
            and probe.public_ipv4(props["ipAddress"]) == p[f"{role}Ipv4"]
            and (same_id((conf or {}).get("id"), id_for("nic", role) + "/ipConfigurations/primary") if bound else
                 conf is None), "Public IP is not the expected static, dedicated allocation/binding.")


def check_writer(p):
    require(read_writer() == p["writer"] and writer_ips(p["writer"]) == (
        [p["writerIpv4"]] if p["writerIpv4"] else []
    ), "The exact canonical writer or its preapproved unique public IPv4 differs from current evidence.")
    if p["authorityIpv4"]:
        zone, server, ip = (p[key] for key in ("authorityZone", "authorityName", "authorityIpv4"))
        require((zone, "ns", server) in dig(zone, "NS") and (server, "a", ip) in dig(server, "A"),
                "DNS authority is not currently delegated with this UDP address.")


def live_inputs(p):
    account()
    if p["stage"] == "addresses":
        require(az("group", "exists", "-n", GROUP) is False, "The dedicated group must not exist.")
        return
    check_group(p)
    inventory = {row["id"].lower() for row in az("resource", "list", "-g", GROUP)}
    require(inventory == {id_for("pip", role).lower() for role in ROLES}, "Expected exactly two unattached PIPs.")
    for role in ROLES:
        ip_row(p, role, bound=False)
    check_writer(p)
    validate_inputs(p)


def unique_json(path):
    def pairs(items):
        require(len(dict(items)) == len(items), "Duplicate JSON object key.")
        return dict(items)

    return json.loads(Path(path).read_text(), object_pairs_hook=pairs)


def parameters(path):
    doc = unique_json(path)
    require(set(doc) == {"$schema", "contentVersion", "parameters"} and doc["$schema"] == PARAMETER_SCHEMA
            and doc["contentVersion"] == PARAMETER_VERSION and
            all(set(entry) == {"value"} for entry in doc["parameters"].values()), "Unexpected ARM parameter object.")
    p = {key: entry["value"] for key, entry in doc["parameters"].items()}
    validate_inputs(p)
    return p


def fingerprint(template):
    return hashlib.sha256(json.dumps(template, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def check_template(path):
    require(fingerprint(unique_json(path)) == (ROOT / "infra/template.sha256").read_text().strip(),
            "Compiled ARM differs from the reviewed template (including guest and rule expressions).")


def rules(p, role):
    local = probe.PRIVATE[role] + "/32"
    rows = {
        "DenyOtherInbound": (110, "Inbound", "Deny", "*", "*", "*", "*"),
        "AllowRunCommandAgentHttps": (100, "Outbound", "Allow", "Tcp", local, "AzureCloud", "443"),
        "DenyOtherOutbound": (4096, "Outbound", "Deny", "*", "*", "*", "*"),
    }
    if role == "target":
        rows["AllowSourcePublicIpv4"] = (100, "Inbound", "Allow", "Tcp", p["sourceIpv4"] + "/32", local, "5432")
    else:
        rows["AllowControlPublicIpv4"] = (110, "Outbound", "Allow", "Tcp", local, p["targetIpv4"] + "/32", "5432")
        if p["writerIpv4"]:
            rows["AllowExactWriterPublicIpv4"] = (
                120, "Outbound", "Allow", "Tcp", local, p["writerIpv4"] + "/32", "5432")
        if p["authorityIpv4"]:
            rows["AllowExactDnsAuthorityUdp"] = (130, "Outbound", "Allow", "Udp", local,
                                                p["authorityIpv4"] + "/32", "53")
    names = ("priority", "direction", "access", "protocol", "sourceAddressPrefix",
             "destinationAddressPrefix", "destinationPortRange")
    return {key: {**dict(zip(names, values)), "sourcePortRange": "*"} for key, values in rows.items()}


def verify_view(p, kind, role, row, *, preview=False):
    require(row["location"] == REGION and row["tags"] == tags_for(p), "Unexpected resource location/tags.")
    props = row["properties"]
    if kind == "pip":
        require(row["sku"] == {"name": "Standard", "tier": "Regional"}
                and props["publicIPAllocationMethod"] == "Static" and props["publicIPAddressVersion"] == "IPv4"
                and not (props.get("dnsSettings") or props.get("publicIPPrefix") or props.get("natGateway")
                         or props.get("linkedPublicIPAddress") or props.get("ipConfiguration")),
                "Unexpected public IPv4 configuration.")
    elif kind == "vnet":
        subnet, = props["subnets"]
        sp = subnet["properties"]
        require(props["addressSpace"]["addressPrefixes"] == [PREFIXES[role]] and subnet["name"] == "control"
                and sp["addressPrefix"] == PREFIXES[role] and sp["defaultOutboundAccess"] is False
                and same_id(sp["networkSecurityGroup"]["id"], id_for("nsg", role))
                and not any(sp.get(key) for key in ("natGateway", "routeTable",
                                                   "serviceEndpoints", "delegations", "serviceEndpointPolicies"))
                and not props.get("virtualNetworkPeerings") and not (props.get("dhcpOptions") or {}).get("dnsServers"),
                "A VNet/subnet adds a private route, external attachment or alternate egress.")
    elif kind == "nsg":
        expected = rules(p, role)
        actual = props["securityRules"]
        require(len(actual) == len(expected) and {r["name"] for r in actual} == set(expected),
                "Unexpected NSG rule set.")
        for r in actual:
            rule = r["properties"]
            require({key: rule.get(key) for key in expected[r["name"]]} == expected[r["name"]]
                    and not any(rule.get(key) for key in ("sourceAddressPrefixes", "destinationAddressPrefixes",
                                                        "sourceApplicationSecurityGroups",
                                                        "destinationApplicationSecurityGroups",
                                                        "sourcePortRanges", "destinationPortRanges")),
                    "Unexpected NSG rule scope or allow.")
    elif kind == "nic":
        ip, = props["ipConfigurations"]
        conf = ip["properties"]
        require(ip["name"] == "primary" and props["enableIPForwarding"] is False
                and not props.get("networkSecurityGroup")
                and same_id(conf["subnet"]["id"], id_for("vnet", role) + "/subnets/control")
                and conf["privateIPAddress"] == probe.PRIVATE[role] and conf["privateIPAllocationMethod"] == "Static"
                and conf["privateIPAddressVersion"] == "IPv4"
                and (conf.get("primary") is True or (preview and "primary" not in conf))
                and same_id(conf["publicIPAddress"]["id"], id_for("pip", role))
                and not any(conf.get(key) for key in ("loadBalancerBackendAddressPools",
                                                     "loadBalancerInboundNatRules",
                                                     "applicationGatewayBackendAddressPools"))
                and not (props.get("dnsSettings") or {}).get("dnsServers"), "Wrong network path or PIP binding.")
    elif kind == "vm":
        os_profile = props["osProfile"]
        nic, = props["networkProfile"]["networkInterfaces"]
        storage = props["storageProfile"]
        disk = storage["osDisk"]
        require(not row.get("identity") and "adminPassword" not in os_profile
                and os_profile["linuxConfiguration"]["disablePasswordAuthentication"] is True
                and os_profile["linuxConfiguration"]["provisionVMAgent"] is True
                and same_id(nic["id"], id_for("nic", role)) and not storage.get("dataDisks")
                and props["hardwareProfile"]["vmSize"] == "Standard_D2as_v5"
                and props["securityProfile"]["securityType"] == "TrustedLaunch"
                and all(props["securityProfile"]["uefiSettings"][key] is True for key in (
                    "secureBootEnabled", "vTpmEnabled"))
                and disk["name"] == id_for("disk", role).rsplit("/", 1)[-1]
                and disk["diskSizeGB"] == 32 and disk["deleteOption"] == "Delete"
                and disk["createOption"] == "FromImage" and disk["osType"] == "Linux"
                # Provider what-if omits managedDisk. The pinned template and live readback still require it.
                and ((preview and "managedDisk" not in disk)
                     or (disk.get("managedDisk") or {}).get("storageAccountType") == "StandardSSD_LRS")
                and all(storage["imageReference"].get(key) == value for key, value in {
                    "publisher": "Canonical", "offer": "ubuntu-24_04-lts",
                    "sku": "server", "version": "24.04.202611170",
                }.items()),
                "VM does not match the isolated pinned no-identity/no-password profile.")


def verify_preview(p, report):
    require(report.get("status") == "Succeeded" and not any(report.get(key) for key in
            ("error", "diagnostics", "potentialChanges")) and isinstance(report.get("changes"), list),
            "Provider what-if is incomplete or returned diagnostics.")
    addresses = p["stage"] == "addresses"
    fixed = {id_for(kind, role).lower(): (kind, role) for role in ROLES
             for kind in (("pip",) if addresses else ("vnet", "nsg", "nic", "vm"))}
    optional = {} if addresses else {id_for("disk", role).lower(): role for role in ROLES}
    unchanged = set() if addresses else {GROUP_ID.lower(), *(id_for("pip", role).lower() for role in ROLES)}
    if addresses:
        fixed[GROUP_ID.lower()] = ("group", "")
    seen = set()
    for item in report["changes"]:
        rid, change = item["resourceId"].lower(), item["changeType"]
        require(rid not in seen, "Duplicate what-if resource.")
        seen.add(rid)
        if rid in unchanged:
            require(change in ("NoChange", "Ignore") and not item.get("delta"), "Unexpected existing-scope change.")
            continue
        require(change == "Create" and rid in fixed.keys() | optional.keys() and not item.get("before"),
                f"Unapproved ARM change: {change} {rid}")
        row = item["after"]
        require(isinstance(row, dict) and same_id(row.get("id"), rid), "Missing exact full resource preview.")
        if rid in fixed:
            kind, role = fixed[rid]
            if kind == "group":
                require(row["location"] == REGION and row["tags"] == tags_for(p), "Wrong group preview.")
            else:
                verify_view(p, kind, role, row, preview=True)
        else:
            require(row["location"] == REGION and row["sku"]["name"] == "StandardSSD_LRS"
                    and row["properties"]["diskSizeGB"] == 32, "Unexpected generated OS disk.")
    require(fixed.keys() <= seen, "Expected creates are absent from full what-if.")


def ready(p):
    require(p["stage"] == "full", "Ready requires full-stage inputs.")
    account()
    check_group(p)
    rows = az("resource", "list", "-g", GROUP)
    expected = {id_for(kind, role).lower() for role in ROLES for kind in KINDS}
    require({row["id"].lower() for row in rows} == expected, "Unexpected live resource inventory. Stop for review.")
    check_writer(p)
    for role in ROLES:
        ip_row(p, role, bound=True)
        for kind in ("vnet", "nsg", "nic", "vm", "disk"):
            rid = id_for(kind, role)
            res = arm(rid, {"vm": COMPUTE_API, "disk": DISK_API}.get(kind, NETWORK_API))
            props = properties(res, rid)
            require(props["provisioningState"] == "Succeeded", "Resource is not ready.")
            if kind == "disk":
                require(res["location"] == REGION and res["sku"]["name"] == "StandardSSD_LRS"
                        and props["diskSizeGB"] == 32 and same_id(res["managedBy"], id_for("vm", role)),
                        "Unexpected generated OS disk binding.")
            else:
                verify_view(p, kind, role, res)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("inputs", "params", "writer", "template", "preview", "ready"))
    parser.add_argument("--template")
    parser.add_argument("--parameters")
    parser.add_argument("--report")
    args = parser.parse_args()
    if args.command == "inputs":
        p = from_env(os.environ)
        if args.parameters:
            require(parameters(args.parameters) == p, "Parameter file differs from the active input values.")
        live_inputs(p)
    elif args.command == "params":
        p = from_env(os.environ)
        print(json.dumps({"$schema": PARAMETER_SCHEMA,
                          "contentVersion": PARAMETER_VERSION, "parameters": {k: {"value": v} for k, v in p.items()}},
                         indent=2))
        return
    elif args.command == "writer":
        account()
        writer = read_writer()
        print(json.dumps({"writer": writer, "publicIpv4": writer_ips(writer)}))
        return
    elif args.command == "template":
        check_template(args.template)
    elif args.command == "preview":
        check_template(args.template)
        verify_preview(parameters(args.parameters), unique_json(args.report))
    else:
        ready(parameters(args.parameters))
    print(f"PASS: {args.command}")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        sys.exit(f"STOP: {error}")
