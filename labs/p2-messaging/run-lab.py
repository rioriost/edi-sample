#!/usr/bin/env python3
"""Attest the dedicated messaging lab and optionally run its in-VM SDK probe."""

import argparse
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

GROUP = "rg-edi-horizondb-p2-messaging"
REGION = "japaneast"
PURPOSE = "p2-messaging-data-plane-lab"
PE_NETWORK = ipaddress.IPv4Network("10.240.34.16/28")
ROLES = ("blob-writer", "blob-reader", "bus-sender", "bus-receiver")
CLIENT_KEYS = {f"{role}-{tenant}" for tenant in ("a", "b") for role in ROLES}
UUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")
BUS_HOST = r"(?:servicebus\.windows\.net|z\d+\.servicebus\.azure\.net)"
BUS_ZONES = {"privatelink.servicebus.windows.net", "privatelink.servicebus.azure.net"}
HERE = Path(__file__).resolve().parent


class LabError(Exception):
    pass


def require(condition, stage):
    if not condition:
        raise LabError(stage)


def azure(subscription, *args, timeout=90):
    env = {**os.environ, "AZURE_EXTENSION_USE_DYNAMIC_INSTALL": "no"}
    try:
        result = subprocess.run(
            ["az", *args, "--subscription", subscription, "--only-show-errors", "-o", "json"],
            env=env, capture_output=True, check=True, text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired as error:
        raise LabError(f"{' '.join(args[:3])}: timed out; Azure operation may still be running") from error
    except subprocess.CalledProcessError as error:
        codes = re.findall(r"\(([A-Z][A-Za-z0-9]{2,60})\)", error.stderr)
        code = f" ({codes[0]})" if codes else ""
        raise LabError(f"{' '.join(args[:3])}: Azure CLI failed{code}") from error
    return json.loads(result.stdout)


def inspect(args):
    sub = args.subscription
    base = f"/subscriptions/{sub}/resourceGroups/{GROUP}"
    group = azure(sub, "group", "show", "--name", GROUP)
    require(group["id"].lower() == base.lower() and group["location"] == REGION, "resource group scope")
    require(group["tags"]["purpose"] == PURPOSE and group["tags"]["expiresAt"] == args.expiry, "lab tags")
    deploy = azure(sub, "deployment", "sub", "show", "--name", args.deployment)["properties"]
    params = {name.lower(): value["value"] for name, value in deploy["parameters"].items()}
    require(
        deploy["provisioningState"] == "Succeeded" and deploy["mode"] == "Incremental"
        and params["deploymentstage"] == "full" and params["environmentname"] == GROUP[3:]
        and params["location"] == REGION and params["expiresat"] == args.expiry,
        "deployment inputs and state",
    )
    outputs = {key.lower(): value["value"] for key, value in deploy["outputs"].items()}
    require(outputs["azure_resource_group"] == GROUP, "deployment group output")
    storage, bus, vm_name, blob_pe, bus_pe, client_ids = (
        outputs[f"azure_p2_msg_{key}"]
        for key in ("storage_name", "namespace_name", "vm_name", "blob_pe_name", "bus_pe_name", "client_ids")
    )
    require(bool(re.fullmatch(r"[a-z0-9]{3,24}", storage)), "storage name")
    require(bool(re.fullmatch(r"[a-z][a-z0-9-]{4,48}[a-z0-9]", bus)), "namespace name")
    require(all(re.fullmatch(r"[a-zA-Z0-9-]{2,64}", n) for n in (vm_name, blob_pe, bus_pe))
            and blob_pe != bus_pe, "VM and endpoint names")
    require(set(client_ids) == CLIENT_KEYS and all(UUID.fullmatch(v) for v in client_ids.values())
            and len(set(client_ids.values())) == 8, "managed identity outputs")

    account = azure(sub, "storage", "account", "show", "-g", GROUP, "-n", storage)
    namespace = azure(sub, "servicebus", "namespace", "show", "-g", GROUP, "-n", bus)
    require(account["sku"]["name"] == "Standard_LRS" and account["publicNetworkAccess"] == "Disabled"
            and account["allowSharedKeyAccess"] is False and account["allowBlobPublicAccess"] is False
            and account["enableHttpsTrafficOnly"] is True and account["minimumTlsVersion"] == "TLS1_2"
            and account["networkRuleSet"]["defaultAction"] == "Deny"
            and account["networkRuleSet"]["bypass"] == "None", "Blob account security")
    require(
        namespace["sku"]["name"] == "Premium" and namespace["sku"]["capacity"] == 1
        and namespace["publicNetworkAccess"] == "Disabled" and namespace["disableLocalAuth"] is True
        and namespace["minimumTlsVersion"] == "1.2", "Service Bus namespace security",
    )
    ns_rules = azure(sub, "servicebus", "namespace", "network-rule-set", "show",
                     "-g", GROUP, "--namespace-name", bus)
    # Service Bus can normalize the firewall default when the public plane is disabled.
    require(ns_rules["defaultAction"] in ("Deny", "Allow") and ns_rules["publicNetworkAccess"] == "Disabled"
            and ns_rules["trustedServiceAccessEnabled"] is False
            and not ns_rules["ipRules"] and not ns_rules["virtualNetworkRules"], "Service Bus network rules")
    queues = [azure(sub, "servicebus", "queue", "show", "-g", GROUP, "--namespace-name", bus,
                    "--name", f"outbox-{tenant}") for tenant in ("a", "b")]
    queue_settings = ("requiresDuplicateDetection", "duplicateDetectionHistoryTimeWindow", "requiresSession",
                      "enablePartitioning", "lockDuration", "defaultMessageTimeToLive",
                      "maxDeliveryCount", "deadLetteringOnMessageExpiration", "autoDeleteOnIdle")
    require(all(q["requiresDuplicateDetection"] is True and q["requiresSession"] is False
                and q["enablePartitioning"] is False and q["maxDeliveryCount"] == 5
                and q["deadLetteringOnMessageExpiration"] is True for q in queues), "outbox queue configuration")
    endpoint = namespace["serviceBusEndpoint"]
    require(bool(re.fullmatch(rf"https://{re.escape(bus)}\.{BUS_HOST}(?::443)?/?", endpoint)),
            "provider namespace endpoint")

    def private_ip(name, target, group_id, zones):
        pe = azure(sub, "network", "private-endpoint", "show", "-g", GROUP, "-n", name)
        require(pe["provisioningState"] == "Succeeded" and len(pe["networkInterfaces"]) == 1
                and len(pe["privateLinkServiceConnections"]) == 1, "private endpoint shape")
        connection = pe["privateLinkServiceConnections"][0]
        require(connection["privateLinkServiceConnectionState"]["status"] == "Approved"
                and connection["privateLinkServiceId"].lower() == target.lower()
                and connection["groupIds"] == [group_id], "private endpoint target")
        groups = azure(sub, "network", "private-endpoint", "dns-zone-group", "list",
                       "-g", GROUP, "--endpoint-name", name)
        zone_ids = sorted(z["privateDnsZoneId"].lower() for g in groups for z in g["privateDnsZoneConfigs"])
        expected = sorted(f"{base}/providers/Microsoft.Network/privateDnsZones/{z}".lower() for z in zones)
        require(len(groups) == 1 and groups[0]["provisioningState"] == "Succeeded"
                and zone_ids == expected, "private endpoint DNS zone group")
        nic_id = pe["networkInterfaces"][0]["id"]
        require(nic_id.lower().startswith(f"{base.lower()}/providers/microsoft.network/networkinterfaces/"),
                "private endpoint NIC scope")
        nic = azure(sub, "network", "nic", "show", "--ids", nic_id)
        require(len(nic["ipConfigurations"]) == 1, "private endpoint IP configuration")
        ip = nic["ipConfigurations"][0]["privateIPAddress"]
        require(ipaddress.IPv4Address(ip) in PE_NETWORK, "private endpoint subnet IP")
        return ip, [pe["id"], target, group_id, zone_ids, nic_id, ip]

    zones = params["servicebusprivatednszones"]
    require(isinstance(zones, list) and 1 <= len(zones) <= 2 and len(set(zones)) == len(zones)
            and set(zones) <= BUS_ZONES, "Service Bus private DNS inputs")
    blob_ip, blob_link = private_ip(blob_pe, account["id"], "blob", ["privatelink.blob.core.windows.net"])
    bus_ip, bus_link = private_ip(bus_pe, namespace["id"], "namespace", zones)
    require(blob_ip != bus_ip, "distinct private addresses")

    vm = azure(sub, "vm", "show", "-g", GROUP, "-n", vm_name)
    vm_interfaces = vm["networkProfile"]["networkInterfaces"]
    require(vm["provisioningState"] == "Succeeded" and vm["hardwareProfile"]["vmSize"] == "Standard_D2as_v5"
            and vm["osProfile"]["linuxConfiguration"]["disablePasswordAuthentication"] is True
            and vm["securityProfile"]["securityType"] == "TrustedLaunch"
            and len(vm_interfaces) == 1 and vm["identity"]["type"] == "UserAssigned",
            "VM security and identity mode")
    identities = vm["identity"]["userAssignedIdentities"]
    require(len(identities) == 8 and {v["clientId"] for v in identities.values()} == set(client_ids.values())
            and all(k.lower().startswith(f"{base.lower()}/providers/microsoft.managedidentity/userassignedidentities/")
                    for k in identities), "VM identities")
    nic_id = vm_interfaces[0]["id"]
    require(nic_id.lower().startswith(f"{base.lower()}/providers/microsoft.network/networkinterfaces/"), "VM NIC scope")
    nic = azure(sub, "network", "nic", "show", "--ids", nic_id)
    require(len(nic["ipConfigurations"]) == 1 and not nic["ipConfigurations"][0].get("publicIPAddress"),
            "VM private NIC")
    subnet_id = nic["ipConfigurations"][0]["subnet"]["id"]
    require(subnet_id.lower().startswith(f"{base.lower()}/providers/microsoft.network/virtualnetworks/")
            and subnet_id.endswith("/subnets/snet-runner"), "VM runner subnet")
    subnet = azure(sub, "network", "vnet", "subnet", "show", "--ids", subnet_id)
    require(subnet["addressPrefix"] == "10.240.34.0/28" and subnet["defaultOutboundAccess"] is False
            and subnet["privateEndpointNetworkPolicies"] == "Disabled", "runner subnet policies")
    nsg_id = subnet["networkSecurityGroup"]["id"]
    require(nsg_id.lower().startswith(f"{base.lower()}/providers/microsoft.network/networksecuritygroups/"),
            "runner subnet NSG scope")
    nsg = azure(sub, "network", "nsg", "show", "--ids", nsg_id)
    rules = sorted(
        (r["priority"], r["name"], r["direction"], r["access"], r["protocol"],
         r["sourceAddressPrefix"], r["sourcePortRange"], r["destinationAddressPrefix"],
         r["destinationPortRange"])
        for r in nsg["securityRules"]
    )
    require(rules == [
        (100, "DenyAllInbound", "Inbound", "Deny", "*", "*", "*", "*", "*"),
        (110, "AllowPrivateEndpointsHttps", "Outbound", "Allow", "Tcp", "*", "*", str(PE_NETWORK), "443"),
        (120, "AllowAzureRunCommandHttps", "Outbound", "Allow", "Tcp", "*", "*", "AzureCloud", "443"),
        (130, "AllowPackageDependenciesHttps", "Outbound", "Allow", "Tcp", "*", "*", "Internet", "443"),
        (4096, "DenyOtherOutbound", "Outbound", "Deny", "*", "*", "*", "*", "*"),
    ], "runner NSG rules")
    require(all(not r.get(field) for r in nsg["securityRules"] for field in
                ("destinationPortRanges", "sourcePortRanges", "destinationAddressPrefixes", "sourceAddressPrefixes",
                 "sourceApplicationSecurityGroups", "destinationApplicationSecurityGroups")), "runner NSG rule alternatives")

    resources = azure(sub, "resource", "list", "-g", GROUP)
    role_page = azure(sub, "rest", "--method", "get", "--url",
                      f"https://management.azure.com{base}/providers/Microsoft.Authorization/"
                      "roleAssignments?api-version=2022-04-01")
    require(not role_page.get("nextLink"), "unexpected role assignment pagination")
    principals = {v["clientId"]: v["principalId"].lower() for v in identities.values()}
    roles = []
    for record in role_page["value"]:
        role = record["properties"]
        scope = role["scope"].lower()
        if scope == base.lower() or scope.startswith(base.lower() + "/"):
            require(role["principalType"] == "ServicePrincipal" and not role.get("condition"), "lab role properties")
            roles.append(role)
        else:
            # The group-scoped ARM list also returns assignments inherited from ancestors.
            require(scope == f"/subscriptions/{sub}" or
                    re.fullmatch(r"/providers/microsoft.management/managementgroups/[^/]+", scope),
                    "unexpected role scope")
            require(role["principalId"].lower() not in principals.values(), "inherited access for lab identity")
    role_ids = {
        "blob-writer": "ba92f5b4-2d11-453d-a403-e96b0029c9fe",
        "blob-reader": "2a2b9908-6ea1-4ae2-8e65-a410df84e7d1",
        "bus-sender": "69a216fc-b8fb-44d8-bc22-1f3c2cd27a39",
        "bus-receiver": "4f6d3b9b-027b-4f4c-9142-0e5a2a2247e0",
    }
    expected_roles = sorted(
        (principals[client_ids[f"{role}-{t}"]], role_ids[role],
         (f"{account['id']}/blobServices/default/containers/raw-{t}" if role.startswith("blob-")
          else f"{namespace['id']}/queues/outbox-{t}").lower())
        for t in ("a", "b") for role in ROLES
    )
    actual_roles = sorted((r["principalId"].lower(), r["roleDefinitionId"].split("/")[-1].lower(),
                           r["scope"].lower()) for r in roles)
    require(actual_roles == expected_roles, "exact entity-level access assignments")
    projection = {
        "resourceIds": sorted(r["id"].lower() for r in resources),
        "namespace": [namespace["id"], endpoint, namespace["sku"],
                      {k: ns_rules[k] for k in ("defaultAction", "publicNetworkAccess", "trustedServiceAccessEnabled")}],
        "queues": [[q["id"], {k: q[k] for k in queue_settings}] for q in queues],
        "storage": [account["id"], account["sku"], account["networkRuleSet"]],
        "endpoints": [blob_link, bus_link], "roles": actual_roles,
        "vm": [vm["id"], vm["hardwareProfile"], vm["securityProfile"], vm["storageProfile"],
               nic_id, subnet_id, nsg_id, rules, identities],
    }
    digest = hashlib.sha256(json.dumps(projection, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    snapshot = {"schema": 1, "digest": digest, "resources": len(resources), "entityRoles": len(roles), "busDnsZones": zones}
    return snapshot, vm_name, [
        "--storage", storage, "--bus-endpoint", endpoint, "--blob-ip", blob_ip, "--bus-ip", bus_ip,
        "--client-ids-json", json.dumps(client_ids, separators=(",", ":")), "--run-id", secrets.token_hex(16),
    ]


def guest_script(arguments):
    encoded = {name: base64.b64encode((HERE / name).read_bytes()).decode("ascii")
               for name in ("probe.py", "requirements.txt")}
    command = shlex.join(arguments)
    return f"""#!/bin/bash
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C PYTHONDONTWRITEBYTECODE=1
unset http_proxy https_proxy all_proxy no_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY
work=$(mktemp -d /tmp/edi-messaging.XXXXXXXX)
cleanup() {{
    python3 -c 'from pathlib import Path; import shutil; p = Path.cwd() / ".venv"; p.exists() and shutil.rmtree(p)'
    rm -f -- "$work/ubuntu.sources" "$work/probe.py" "$work/requirements.txt"
    cd /tmp
    rmdir -- "$work"
}}
trap cleanup EXIT
step=guest-workspace
trap 'printf "P2_GUEST_ERROR step=%s\\n" "$step" >&2' ERR
cd "$work"
step=ubuntu-index
if ! dpkg-query -W -f='${{Status}}' python3-venv 2>/dev/null | grep -qx 'install ok installed'; then
    cat > ubuntu.sources <<'EOF'
Types: deb
URIs: https://archive.ubuntu.com/ubuntu
Suites: noble noble-updates
Components: main universe
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg

Types: deb
URIs: https://security.ubuntu.com/ubuntu
Suites: noble-security
Components: main universe
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
EOF
    apt_options=(-o "Dir::Etc::sourcelist=$work/ubuntu.sources" -o Dir::Etc::sourceparts=-
        -o Acquire::https::Proxy=DIRECT -o Acquire::https::Verify-Peer=true
        -o Acquire::https::Verify-Host=true -o Acquire::https::AllowRedirect=false
        -o Acquire::https::Timeout=15 -o Acquire::ForceIPv4=true
        -o Acquire::Retries=1 -o APT::Update::Error-Mode=any -o APT::Get::List-Cleanup=false)
    export DEBIAN_FRONTEND=noninteractive
    timeout 240 apt-get "${{apt_options[@]}}" update >/dev/null 2>&1
    step=ubuntu-venv
    timeout 240 apt-get "${{apt_options[@]}}" install -y --no-install-recommends python3-venv >/dev/null 2>&1
fi
step=python-sdk
printf '%s' '{encoded["probe.py"]}' | base64 --decode > probe.py
printf '%s' '{encoded["requirements.txt"]}' | base64 --decode > requirements.txt
python3 -m venv .venv
timeout 120 .venv/bin/python -m pip --isolated --disable-pip-version-check --no-input \\
    install --index-url https://pypi.org/simple --only-binary=:all: -r requirements.txt >/dev/null 2>&1
step=sdk-probe
timeout 480 .venv/bin/python probe.py {command}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--subscription", required=True)
    parser.add_argument("--deployment", required=True, help="Name of the approved full azd ARM deployment")
    parser.add_argument("--expiry", required=True, help="Exact approved expiresAt tag (UTC)")
    parser.add_argument("--run", action="store_true", help="Run the authorized SDK probe; default is read-only")
    args = parser.parse_args()
    try:
        require(UUID.fullmatch(args.subscription), "subscription UUID")
        require(re.fullmatch(r"edi-horizondb-p2-messaging-[a-zA-Z0-9-]+", args.deployment), "deployment name")
        expiry = datetime.strptime(args.expiry, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        snapshot, vm_name, arguments = inspect(args)
        print(json.dumps(snapshot, sort_keys=True), flush=True)
        if args.run:
            require(datetime.now(timezone.utc) < expiry, "lab expiry")
            with tempfile.TemporaryDirectory(prefix="edi-messaging-run-") as directory:
                script = Path(directory) / "probe.sh"
                script.write_text(guest_script(arguments), encoding="utf-8")
                result = azure(args.subscription, "vm", "run-command", "invoke", "--command-id", "RunShellScript",
                               "-g", GROUP, "-n", vm_name, "--scripts", f"@{script}", timeout=900)
            lines = []
            for entry in result["value"]:
                for line in entry["message"].splitlines():
                    if re.fullmatch(r"P2_[A-Z0-9_]+[ A-Za-z0-9_=./:-]{0,130}", line):
                        lines.append(line)
            for line in lines:
                print(line)
            require("P2_MESSAGING_OK" in lines, "Azure guest did not attest success")
    except (LabError, ValueError, KeyError, TypeError, OSError) as error:
        stage = str(error) if isinstance(error, LabError) else type(error).__name__
        print(f"P2_MESSAGING_ERROR: {stage}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
