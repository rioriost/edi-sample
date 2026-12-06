#!/usr/bin/env python3
"""Verify captured Azure CLI evidence for the diagnostic's install, closed or ready stage."""

import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys

from read_receipt import LOG_LIMIT, check_early_baseline, read_receipt


ENVIRONMENT = "edi-horizondb-p3-sql-diagnostic"
SUB = "67c417f3-5a13-446c-afb9-40cd87f2fdb7"
GROUP = f"rg-{ENVIRONMENT}"
GROUP_ID = f"/subscriptions/{SUB}/resourceGroups/{GROUP}"
RUNNER = f"vm-{ENVIRONMENT}"
VM = f"{GROUP_ID}/providers/Microsoft.Compute/virtualMachines/{RUNNER}"
DISK = f"{GROUP_ID}/providers/Microsoft.Compute/disks/{RUNNER}-disk-os-01"
BOOTSTRAP = (f"{GROUP_ID}/providers/Microsoft.ManagedIdentity/"
             "userAssignedIdentities/id-edi-horizondb-p3-edi-ha-bootstrap")
NETWORK = f"{GROUP_ID}/providers/Microsoft.Network"
NIC = f"{NETWORK}/networkInterfaces/nic-{ENVIRONMENT}-runner"
NSG = f"{NETWORK}/networkSecurityGroups/nsg-{ENVIRONMENT}-runner"
SUBNET = f"{NETWORK}/virtualNetworks/vnet-{ENVIRONMENT}/subnets/snet-runner"
PE_SUBNET = ipaddress.IPv4Network("10.65.0.64/26")
NORMAL_INSTALL_LIMIT = 16 * 1024
EFFECTIVE_LIMIT = 2 * 1024 * 1024
ARM_MODEL_LIMIT = 256 * 1024
READY_MODELS = {
    "group": (GROUP_ID, "2025-04-01"),
    "vm": (VM, "2025-11-01"),
    "nic": (NIC, "2025-05-01"),
    "disk": (DISK, "2025-01-02"),
}


class ReadyDrift(ValueError):
    """Names of models that changed, without their contents."""


class ClosureError(ValueError):
    """A fixed diagnostic safe to report without dumping captures."""


def require(condition, reason):
    if not condition:
        raise ClosureError(reason)


def install_receipt(response, challenge):
    if not re.fullmatch(r"[a-f0-9]{32}", challenge):
        raise ValueError("invalid challenge")
    receipt = f"p3-sqldiag-install-ok challenge={challenge}"
    statuses = response["value"]
    if response.get("error") is not None or not isinstance(statuses, list) or not all(
        entry["level"] == "Info" and isinstance(entry["message"], str) for entry in statuses
    ):
        raise ValueError("unexpected action status")
    by_code = {entry["code"]: entry["message"] for entry in statuses}
    if len(statuses) != len(by_code):
        raise ValueError("duplicate action status")
    stdout = "ComponentStatus/StdOut/succeeded"
    stderr = "ComponentStatus/StdErr/succeeded"
    combined = "ProvisioningState/succeeded"
    line = re.escape(receipt)
    if set(by_code) == {stdout, stderr}:
        ok = re.fullmatch(line + r"(?:\r?\n)?", by_code[stdout]) and by_code[stderr] == ""
    elif set(by_code) == {combined}:
        ok = re.fullmatch(r"Enable succeeded: ?\r?\n(?:\r?\n)?\[stdout\]\r?\n" + line
                          + r"\r?\n(?:\r?\n)?\[stderr\](?:\r?\n)*", by_code[combined])
    else:
        ok = False
    if not ok:
        raise ValueError("missing exact install receipt or unexpected script output")
    return receipt


def single_rule_field(rule, name, normalize, *, dual_stack_wildcard=False):
    single = rule.get(name)
    plural = rule.get(name + ("es" if name.endswith("Prefix") else "s"))
    if plural is not None and (not isinstance(plural, list) or any(not isinstance(x, str) for x in plural)):
        raise ValueError("invalid effective rule field")
    if single is not None and not isinstance(single, str):
        raise ValueError("invalid effective rule field")
    scalar = normalize(single.casefold()) if single is not None else None
    if (dual_stack_wildcard and scalar in (None, "*") and plural is not None and len(plural) == 2
            and set(plural) == {"0.0.0.0/0", "::/0"}):
        return "*"
    if plural:
        value = normalize(plural[0].casefold())
        if len(plural) != 1 or (scalar is not None and scalar != value):
            raise ValueError("unexpected effective rule alternatives")
        scalar = value
    if scalar is None:
        raise ValueError("missing effective rule field")
    return scalar


def address(value):
    if value in ("*", "0.0.0.0/0"):
        return "*"
    if value.endswith("/32"):
        return str(ipaddress.IPv4Address(value[:-3]))
    return value


def port(value):
    if value == "0-65535":
        return "*"
    if value == "5432-5432":
        return "5432"
    return value


def effective_rule(rule):
    source = single_rule_field(rule, "sourceAddressPrefix", address, dual_stack_wildcard=True)
    dest = single_rule_field(rule, "destinationAddressPrefix", address, dual_stack_wildcard=True)
    for field, literal in (("expandedSourceAddressPrefix", source), ("expandedDestinationAddressPrefix", dest)):
        expanded = rule.get(field)
        if expanded is None or expanded == []:
            continue
        if not isinstance(expanded, list) or any(not isinstance(item, str) for item in expanded):
            raise ValueError("invalid expanded address")
        expected = "168.63.129.16" if literal == "azureplatformdns" else literal
        if {address(item) for item in expanded} != {expected}:
            raise ValueError("effective address expansion differs")
    protocol = rule["protocol"].casefold()
    return (rule["direction"].casefold(), rule["priority"], "*" if protocol == "all" else protocol,
            source, dest, single_rule_field(rule, "sourcePortRange", port),
            single_rule_field(rule, "destinationPortRange", port), rule["access"].casefold())


def resource_id(entry):
    return entry["id"].casefold()


def check_ipv6_admin_deny(group):
    association = group["association"]
    prefix = f"{NETWORK}/adminNetworkSecurityGroups/".casefold()
    if (group.keys() - {"association", "networkSecurityGroup", "effectiveSecurityRules", "tagMap"}
            or association.keys() != {"networkManager"} or group["networkSecurityGroup"] != {}
            or not re.fullmatch(re.escape(prefix) + r"[-_a-z0-9]+", resource_id(association["networkManager"]))):
        raise ValueError("unexpected administrative rule association")
    rules = group["effectiveSecurityRules"]
    if not isinstance(rules, list) or len(rules) != 1:
        raise ValueError("unexpected administrative rule set")
    rule = rules[0]
    fields = {"name", "priority", "access", "protocol", "direction",
              "sourceAddressPrefix", "sourceAddressPrefixes", "destinationAddressPrefix", "destinationAddressPrefixes",
              "sourcePortRange", "sourcePortRanges", "destinationPortRange", "destinationPortRanges",
              "expandedSourceAddressPrefix", "expandedDestinationAddressPrefix"}
    if (rule.keys() - fields or rule["name"].casefold() != "securityrules/defaultipv6outbounddeny"
            or type(rule["priority"]) is not int or rule["priority"] != 0
            or (rule["direction"].casefold(), rule["protocol"].casefold(), rule["access"].casefold())
            != ("outbound", "all", "deny")
            or single_rule_field(rule, "sourceAddressPrefix", address) != "::/0"
            or any(single_rule_field(rule, port_field, port) != "*"
                   for port_field in ("sourcePortRange", "destinationPortRange"))
            or any(rule.get(field) not in (None, []) for field in
                   ("expandedSourceAddressPrefix", "expandedDestinationAddressPrefix"))):
        raise ValueError("unexpected administrative rule")
    destinations = rule["destinationAddressPrefixes"]
    if (not isinstance(destinations, list) or not destinations
            or rule["destinationAddressPrefix"] != destinations[0]):
        raise ValueError("unexpected administrative destinations")
    networks = set()
    for item in destinations:
        if not isinstance(item, str) or "%" in item or not item.endswith("/128"):
            raise ValueError("expected literal IPv6 host destinations in administrative deny")
        network = ipaddress.IPv6Network(item)
        if network.network_address.ipv4_mapped is not None or network in networks:
            raise ValueError("unexpected administrative IPv6 address")
        networks.add(network)


def check_effective_nsg(response, endpoint):
    ip = ipaddress.IPv4Address(endpoint)
    if ip not in PE_SUBNET or not 4 <= int(ip) - int(PE_SUBNET.network_address) < 63:
        raise ValueError("invalid diagnostic endpoint")
    groups = response["value"] if isinstance(response, dict) else response
    if isinstance(response, dict) and (response.get("nextLink") or response.get("error") is not None):
        raise ValueError("incomplete effective NSG response")
    if not isinstance(groups, list) or len(groups) not in (1, 2):
        raise ValueError("unexpected effective NSG or administrative group count")
    admin = [entry for entry in groups if entry["association"].get("networkManager") is not None]
    nsg = [entry for entry in groups if entry["association"].get("networkManager") is None]
    if len(nsg) != 1:
        raise ValueError("expected exactly one effective NSG")
    if admin:
        check_ipv6_admin_deny(admin[0])
    group = nsg[0]
    association = group["association"]
    nic = association.get("networkInterface")
    if (association.keys() - {"subnet", "networkInterface", "networkManager"}
            or resource_id(group["networkSecurityGroup"]) != NSG.casefold()
            or resource_id(association["subnet"]) != SUBNET.casefold()
            or (nic is not None and resource_id(nic) != NIC.casefold())):
        raise ValueError("effective NSG scope differs")
    expected = {
        "securityrules/denyallinbound": ("inbound", 100, "*", "*", "*", "*", "*", "deny"),
        "securityrules/allowexacthorizondbendpoint": ("outbound", 110, "tcp", "10.65.0.4", endpoint, "*", "5432", "allow"),
        "securityrules/denyplatformdns": ("outbound", 200, "*", "*", "azureplatformdns", "*", "*", "deny"),
        "securityrules/denyotheroutbound": ("outbound", 4096, "*", "*", "*", "*", "*", "deny"),
    }
    seen = set()
    for rule in group["effectiveSecurityRules"]:
        name = rule["name"].casefold()
        priority = rule["priority"]
        if name in seen or type(priority) is not int:
            raise ValueError("duplicate or invalid effective rule")
        seen.add(name)
        if name in expected:
            if effective_rule(rule) != expected[name]:
                raise ValueError("effective diagnostic rule differs")
        elif not (name.startswith("defaultsecurityrules/") and 65000 <= priority <= 65500
                  and rule["direction"] in ("Inbound", "Outbound")):
            raise ValueError("unexpected effective rule")
    if not expected.keys() <= seen:
        raise ValueError("missing effective diagnostic rule")


def read_bounded(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
            raise ValueError("invalid evidence type or size")
        data = stream.read(limit + 1)
        observed = os.fstat(stream.fileno())
        if len(data) != info.st_size or (observed.st_size, observed.st_mtime_ns, observed.st_ctime_ns) != (
                info.st_size, info.st_mtime_ns, info.st_ctime_ns):
            raise ValueError("evidence changed during verification")
    return data


def decode_json(raw):
    def unique(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate evidence field")
        return result

    return json.loads(raw, object_pairs_hook=unique)


def read_json(path, limit):
    return decode_json(read_bounded(path, limit))


def instance_state(raw, vm_id, expected_identity=None, *, allow_transient=False):
    require(0 < len(raw) <= ARM_MODEL_LIMIT, "invalid VM instance view size")
    vm = decode_json(raw)
    require(vm["id"].casefold() == VM.casefold(), "unexpected instance view VM")
    generation = vm.get("vmId")
    require(isinstance(generation, str) and generation.lower() == vm_id, "diagnostic VM generation changed")
    identity = vm.get("identity")
    if identity is None:
        identity = {}
    require(isinstance(identity, dict), "invalid VM identity readback")
    if expected_identity is None:
        require(identity.get("type") in (None, "None") and not identity.get("principalId")
                and not identity.get("userAssignedIdentities"), "closure VM is not identity-free")
    else:
        assigned = identity.get("userAssignedIdentities")
        require(identity.get("type") == "UserAssigned" and not identity.get("principalId")
                and isinstance(assigned, dict) and len(assigned) == 1, "unexpected runtime VM identity")
        (key, user), = assigned.items()
        require(key.casefold() == BOOTSTRAP.casefold() and isinstance(user, dict)
                and (not user or (user.get("principalId"), user.get("clientId")) == expected_identity),
                "unexpected runtime VM identity")
    statuses = vm["instanceView"]["statuses"]
    require(isinstance(statuses, list) and all(
        isinstance(item, dict) and isinstance(item.get("code"), str) and item["code"] for item in statuses
    ), "invalid VM instance statuses")
    provisioning = vm.get("provisioningState")
    require(provisioning == "Succeeded" or (allow_transient and provisioning == "Updating"),
            "unexpected diagnostic VM provisioning state")
    codes = [item["code"] for item in statuses]
    reported = [code.casefold() for code in codes if code.casefold().startswith("provisioningstate/")]
    require(not reported or reported == [f"provisioningstate/{provisioning.lower()}"],
            "conflicting diagnostic VM provisioning states")
    states = [code for code in codes if code.startswith("PowerState/")]
    require(len(states) == 1 or (allow_transient and not states), "missing or ambiguous VM power state")
    return (states[0] if states else None), provisioning


def power_state(raw, vm_id, expected_identity=None, *, allow_updating=False):
    state, _ = instance_state(raw, vm_id, expected_identity, allow_transient=allow_updating)
    require(state is not None, "missing or ambiguous VM power state")
    return state


def check_verified_boot(effective, boot_log, receipt, vm_id):
    directory = effective.parent
    if (not directory.is_absolute() or directory.name != "verified" or directory.parent.name != "closed-boot"
            or effective.name != "effective.json" or boot_log != directory / "boot.log"
            or directory.resolve(strict=True) != directory):
        raise ValueError("unpublished closure capture")
    info = directory.stat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077
            or read_bounded(directory / "closed-ok", 128) != f"{receipt} vm-id={vm_id}\n".encode("ascii")):
        raise ValueError("missing matching closure receipt")
    check_early_baseline(read_bounded(directory / "before.log", LOG_LIMIT))
    for label, expected in (("before", "deallocated"), ("running", "running"),
                            ("running-confirmed", "running"), ("deallocated", "deallocated")):
        raw = read_bounded(directory / f"{label}.json", ARM_MODEL_LIMIT)
        require(power_state(raw, vm_id, allow_updating=(expected == "running")) == f"PowerState/{expected}",
                f"unexpected closure {label} power state")


def ready_state(read_model, run_id, vm_id):
    if (not re.fullmatch(r"p3-sqldiag-[0-9]{8}t[0-9]{4}z", run_id)
            or not re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", vm_id)
            or vm_id == "00000000-0000-0000-0000-000000000000"):
        raise ValueError("expected approved diagnostic run and VM UUID")
    state = {}
    for label, (expected, version) in READY_MODELS.items():
        model = read_model(label, expected, version)
        if (resource_id(model) != expected.casefold() or model["location"] != "japaneast"
                or model["properties"]["provisioningState"] != "Succeeded" or model["tags"]["runId"] != run_id):
            raise ValueError(f"unexpected ready {label} model")
        for field in ("etag", "systemData"):
            model.pop(field, None)
        state[label] = model

    vm = state["vm"]
    config = vm["properties"]
    identity = vm["identity"]
    assigned = identity["userAssignedIdentities"]
    links = config["networkProfile"]["networkInterfaces"]
    link = config["storageProfile"]["osDisk"]["managedDisk"]
    nic = state["nic"]["properties"]
    if (state["group"]["tags"]["sqlDiagnosticStage"] != "ready" or config["vmId"].casefold() != vm_id
            or identity["type"] != "UserAssigned" or identity.get("principalId") not in (None, "")
            or not isinstance(assigned, dict) or len(assigned) != 1
            or next(iter(assigned)).casefold() != BOOTSTRAP.casefold()
            or [resource_id(item) for item in links] != [NIC.casefold()]
            or resource_id(link) != DISK.casefold() or resource_id(nic["virtualMachine"]) != VM.casefold()
            or state["disk"]["managedBy"].casefold() != VM.casefold()):
        raise ValueError("ready stage, VM, identity or resource links differ")
    for entry in nic["ipConfigurations"]:
        entry.pop("etag", None)
    return state


def canonical(model):
    return json.dumps(model, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def ready_digest(state):
    return hashlib.sha256(canonical(state)).hexdigest()


def compare_ready_state(before, after, run_id, vm_id):
    if before.samefile(after):
        raise ValueError("expected separate ready readbacks")

    def load(directory):
        return ready_state(lambda label, *_: read_json(directory / f"{label}.json", ARM_MODEL_LIMIT), run_id, vm_id)

    original, repeated = load(before), load(after)
    changed = [label for label in original if canonical(original[label]) != canonical(repeated[label])]
    if changed:
        raise ReadyDrift("ready configuration changed: " + ", ".join(changed))
    return ready_digest(original)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    modes = parser.add_subparsers(dest="stage", required=True)
    install = modes.add_parser("install")
    install.add_argument("response", type=Path)
    install.add_argument("challenge")
    closed = modes.add_parser("closed")
    closed.add_argument("response", type=Path)
    closed.add_argument("boot_log", type=Path)
    closed.add_argument("endpoint_ipv4")
    closed.add_argument("challenge")
    closed.add_argument("--verified-boot", metavar="VM_ID", help="require published pre-window evidence for this VM UUID")
    ready = modes.add_parser("ready-reapply")
    ready.add_argument("before", type=Path)
    ready.add_argument("after", type=Path)
    ready.add_argument("run_id")
    ready.add_argument("vm_id")
    args = parser.parse_args()
    try:
        if args.stage == "install":
            result = install_receipt(read_json(args.response, NORMAL_INSTALL_LIMIT), args.challenge)
        elif args.stage == "closed":
            check_effective_nsg(read_json(args.response, EFFECTIVE_LIMIT), args.endpoint_ipv4)
            read_receipt(read_bounded(args.boot_log, LOG_LIMIT), args.challenge, early=True)
            result = f"p3-sqldiag-closed-ok challenge={args.challenge}"
            if args.verified_boot is not None:
                check_verified_boot(args.response, args.boot_log, result, args.verified_boot)
        else:
            digest = compare_ready_state(args.before, args.after, args.run_id, args.vm_id)
            result = f"p3-sqldiag-ready-state-ok run={args.run_id} vm-id={args.vm_id} sha256={digest}"
    except ReadyDrift as err:
        sys.exit(str(err))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        sys.exit(f"SQL diagnostic {args.stage} evidence rejected; inspect the original capture offline")
    print(result)


if __name__ == "__main__":
    main()
