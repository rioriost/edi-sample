#!/usr/bin/env python3
"""Verify an independently captured identity-free held boot evidence directory offline."""

import argparse
from datetime import datetime, timedelta, timezone
from pathlib import Path
import re

from held_effective_nsg import ENVIRONMENT, HOST_IPS, SUBSCRIPTION, check_effective_nsg, validate_endpoint_ips
from watch import P2, UUID, Rejected, check, decode, emit, evidence_directory, load_sealed, object_fields, time_utc


_GROUP = f"/subscriptions/{SUBSCRIPTION}/resourceGroups/rg-{ENVIRONMENT}"
_COMPUTE = f"{_GROUP}/providers/Microsoft.Compute/virtualMachines"
_NETWORK = f"{_GROUP}/providers/Microsoft.Network"
_RUN = re.compile(r"p3-ediha-[0-9]{8}t[0-9]{4}z")
_CHALLENGE = re.compile(r"[a-f0-9]{32}")
_EXPIRY = "%Y-%m-%dT%H:%M:%SZ"
_MARKER = b"p3-edi-held-boot-v"
LOG_LIMIT = 8 * 1024 * 1024
EFFECTIVE_LIMIT = 2 * 1024 * 1024
_RECEIPT = re.compile(_MARKER + rb"([12]) ([a-f0-9]{32}) (" + UUID.encode("ascii")
                      + rb") ([1-9][0-9]{0,18}) ([1-9][0-9]{0,18})(?: ([1-9][0-9]{0,18}))?\r?\n")


def _id(value, expected):
    return isinstance(value, str) and value.lower() == expected.lower()


def _uuid(value):
    return isinstance(value, str) and bool(re.fullmatch(UUID, value)) and value != "00000000-0000-0000-0000-000000000000"


def _scope(raw, pin):
    check(P2.digest(raw) == pin, "closed-scope-digest")
    scope = decode(raw)
    object_fields(scope, "version", "deployment_run", "expires_at", "not_before", "not_after", "endpoint_ips", "hosts")
    check(type(scope["version"]) is int and scope["version"] in (1, 2)
          and isinstance(scope["deployment_run"], str) and _RUN.fullmatch(scope["deployment_run"]), "closed-scope")
    start, stop = (time_utc(scope[k]) for k in ("not_before", "not_after"))
    expiry = datetime.strptime(scope["expires_at"], _EXPIRY).replace(tzinfo=timezone.utc)
    check(expiry.strftime(_EXPIRY) == scope["expires_at"]
          and start < stop <= min(start + timedelta(minutes=15), expiry - timedelta(hours=1)), "closed-window")
    try:
        validate_endpoint_ips(scope["endpoint_ips"])
    except ValueError:
        raise Rejected("closed-endpoint-pins") from None
    object_fields(scope["hosts"], *HOST_IPS)
    for host in scope["hosts"].values():
        object_fields(host, "vm_id", "challenge")
        challenge = host["challenge"]
        check(_uuid(host["vm_id"]) and isinstance(challenge, str)
              and _CHALLENGE.fullmatch(challenge) and challenge != "0" * 32, "closed-host-pin")
    for field in ("vm_id", "challenge"):
        check(len({host[field] for host in scope["hosts"].values()}) == len(HOST_IPS), "closed-duplicate-host-pin")
    return scope, start, stop


def _group(group, scope, *, stage="closed"):
    check(_id(group["id"], _GROUP) and group["name"] == f"rg-{ENVIRONMENT}" and group["location"] == "japaneast"
          and group["tags"] == {"azd-env-name": ENVIRONMENT, "workload": "edi-horizondb", "purpose": "p3-edi-ha-lab",
                                "topology": "held", "ediHaStage": stage, "runId": scope["deployment_run"],
                                "expiresAt": scope["expires_at"]}, "closed-group")


def _vm_name(role):
    return f"vm-{ENVIRONMENT}-{role}"


def _nic_id(role):
    return f"{_NETWORK}/networkInterfaces/nic-{ENVIRONMENT}-{role}-runner"


def _power_state(vm):
    status = vm["instanceView"]["statuses"]
    check(isinstance(status, list) and all(
        isinstance(entry, dict) and isinstance(entry.get("code"), str) and entry["code"] for entry in status
    ), "closed-vm-power")
    states = [entry["code"] for entry in status if entry["code"].startswith("PowerState/")]
    check(len(states) <= 1, "closed-vm-power")
    return states[0] if states else None


def _vm(vm, role, vm_id, *, power=None, allow_updating=False):
    name = _vm_name(role)
    links = vm["networkProfile"]["networkInterfaces"]
    diagnostics = vm["diagnosticsProfile"]["bootDiagnostics"]
    provisioning_states = ("Succeeded", "Updating") if allow_updating else ("Succeeded",)
    check(_id(vm["id"], f"{_COMPUTE}/{name}") and _id(vm["vmId"], vm_id) and vm["name"] == name
          and vm["location"] == "japaneast" and vm["provisioningState"] in provisioning_states
          and isinstance(links, list) and len(links) == 1 and _id(links[0]["id"], _nic_id(role))
          and diagnostics["enabled"] is True and diagnostics.get("storageUri") is None, "closed-vm")
    identity = vm.get("identity")
    check(identity is None or (isinstance(identity, dict)
          and identity.keys() <= {"type", "principalId", "tenantId", "userAssignedIdentities"}
          and identity.get("type") == "None" and identity.get("principalId") in (None, "")
          and identity.get("tenantId") in (None, "") and identity.get("userAssignedIdentities") in (None, {})),
          "closed-vm-identity")
    if power is not None:
        check(_power_state(vm) == f"PowerState/{power}", "closed-vm-power")


def _inventory(inventory, scope, *, allow_updating=False):
    check(isinstance(inventory, list) and len(inventory) == len(HOST_IPS), "closed-vm-inventory")
    vms = {vm["name"]: vm for vm in inventory}
    check(vms.keys() == {_vm_name(role) for role in HOST_IPS}, "closed-vm-inventory")
    for role, host in scope["hosts"].items():
        _vm(vms[_vm_name(role)], role, host["vm_id"], allow_updating=allow_updating)


def _baseline(log):
    check(bool(log) and _MARKER not in log, "closed-boot-baseline")


def _effective(raw, role, endpoint_ips):
    try:
        check_effective_nsg(decode(raw), role=role, endpoint_ips=endpoint_ips)
    except ValueError:
        raise Rejected("closed-effective-nsg") from None


def _boot(log, challenge, version=1):
    check(log.count(_MARKER) == 1, "closed-boot-receipt-count")
    start = log.index(_MARKER)
    end = log.find(b"\n", start, start + 160)
    check((start == 0 or log[start - 1:start] == b"\n") and end >= 0, "closed-boot-receipt")
    receipt = _RECEIPT.fullmatch(log[start:end + 1])
    check(receipt is not None and receipt[1] == str(version).encode("ascii")
          and receipt[2] == challenge.encode("ascii") and (receipt[6] is not None) == (version == 2),
          "closed-boot-receipt")
    boot_id = receipt[3].decode("ascii")
    guard, networkd = int(receipt[4]), int(receipt[5])
    check(_uuid(boot_id) and 0 < guard < networkd < 2**63, "closed-boot-order")
    result = {"boot_id": boot_id, "guard_active_us": guard, "networkd_start_us": networkd}
    if version == 2:
        completed = int(receipt[6])
        check(networkd < completed < 2**63, "closed-imds-probe-order")
        result["imds_probe_completed_us"] = completed
    return result


def _timeline(timeline, start, stop):
    fields = ("serial_before", "before", "running", "effective_nsg", "serial", "running_confirmed", "deallocated")
    object_fields(timeline, *fields)
    baseline, before, running, effective, serial, confirmed, terminal = (
        time_utc(timeline[field]) for field in fields
    )
    check(start <= baseline <= before < running <= min(effective, serial)
          and max(effective, serial) <= confirmed < terminal < stop, "closed-capture-order")


def verify(directory, scope_sha256):
    with evidence_directory(directory) as fd:
        def read(name, limit=128 * 1024):
            return load_sealed(name, dir_fd=fd, limit=limit)

        scope, start, stop = _scope(read("scope.json", 8192), scope_sha256)
        for phase in ("before", "running", "deallocated"):
            _group(decode(read(f"{phase}.group.json")), scope)
            _inventory(decode(read(f"{phase}.inventory.json")), scope, allow_updating=(phase == "running"))
        receipts = {}
        for role, host in scope["hosts"].items():
            try:
                _timeline(decode(read(f"{role}.timeline.json", 1024)), start, stop)
                for phase, power in (("before", "deallocated"), ("running", "running"),
                                     ("running-confirmed", "running"), ("deallocated", "deallocated")):
                    _vm(decode(read(f"{role}.{phase}.json")), role, host["vm_id"], power=power,
                        allow_updating=(power == "running"))
                _effective(read(f"{role}.effective-nsg.json", EFFECTIVE_LIMIT), role, scope["endpoint_ips"])
                _baseline(read(f"{role}.before.boot.log", LOG_LIMIT))
                receipts[role] = _boot(read(f"{role}.boot.log", LOG_LIMIT), host["challenge"], scope["version"])
            except Rejected as exc:
                raise Rejected(f"{role}:{exc}") from None
            except (OSError, ValueError, KeyError, TypeError, RecursionError, P2.Failure):
                raise Rejected(f"{role}:closed-capture") from None
        check(len({record["boot_id"] for record in receipts.values()}) == len(HOST_IPS), "closed-duplicate-boot")
        return {"version": scope["version"], "status": "closed-boot-readbacks-verified", "scope_sha256": scope_sha256,
                "deployment_run": scope["deployment_run"], "hosts": receipts}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("directory", type=Path)
    parser.add_argument("scope_sha256")
    args = parser.parse_args(argv)
    try:
        emit(verify(args.directory, args.scope_sha256))
        return 0
    except Rejected as exc:
        emit({"version": 1, "status": "rejected", "step": str(exc)})
    except (OSError, ValueError, KeyError, TypeError, RecursionError, P2.Failure):
        emit({"version": 1, "status": "rejected", "step": "closed-scope-or-inventory"})
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
