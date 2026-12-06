#!/usr/bin/env python3
"""Fail closed on destructive, incomplete, or out-of-scope P3 what-if results."""

import argparse
import collections
import json
import re
import sys
from pathlib import Path


GROUP = "rg-edi-horizondb-p3-audit-worm"
REQUIRED = {
    "microsoft.resources/resourcegroups": 1,
    "microsoft.storage/storageaccounts": 1,
    "microsoft.storage/storageaccounts/blobservices/containers": 2,
    "microsoft.storage/storageaccounts/blobservices/containers/immutabilitypolicies": 1,
    "microsoft.managedidentity/userassignedidentities": 2,
    "microsoft.authorization/roleassignments": 3,
    "microsoft.compute/virtualmachines": 1,
    "microsoft.network/networkinterfaces": 1,
    "microsoft.network/networksecuritygroups": 1,
    "microsoft.network/virtualnetworks": 1,
    "microsoft.network/natgateways": 1,
    "microsoft.network/publicipaddresses": 1,
    "microsoft.network/privateendpoints": 1,
    "microsoft.network/privateendpoints/privatednszonegroups": 1,
    "microsoft.network/privatednszones": 1,
    "microsoft.network/privatednszones/virtualnetworklinks": 1,
}
OPTIONAL = {
    "microsoft.storage/storageaccounts/blobservices": 1,
    "microsoft.network/virtualnetworks/subnets": 2,
}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def resource_type(resource, scope):
    if resource == scope:
        return "microsoft.resources/resourcegroups"
    parts = resource.rsplit("/providers/", 1)[-1].split("/")
    require(len(parts) >= 3 and len(parts) % 2 == 1 and all(parts), "invalid scoped ARM resource ID")
    return "/".join((parts[0], *parts[1::2]))


def verify(document, subscription, phase):
    require(document["status"] == "Succeeded" and not document.get("error")
            and not document.get("diagnostics") and not document.get("potentialChanges"),
            "what-if was unsuccessful or reported diagnostics")
    require(re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", subscription),
            "invalid subscription")
    scope = f"/subscriptions/{subscription}/resourcegroups/{GROUP}"
    identifiers = set()
    scoped_types = collections.Counter()
    dispositions = collections.Counter()
    for item in document["changes"]:
        resource = item["resourceId"].lower()
        change = item["changeType"]
        require(resource not in identifiers, "duplicate what-if resource")
        identifiers.add(resource)
        if resource != scope and not resource.startswith(scope + "/"):
            require(change == "Ignore", "nonignored change outside the dedicated lab")
            continue
        allowed = {"Create"} if phase == "create" else {"NoChange", "Modify"}
        require(change in allowed, "unexpected scoped change type (including create/delete on repeat)")
        kind = resource_type(resource, scope)
        require(kind in REQUIRED or kind in OPTIONAL, "undeclared resource type in WORM lab")
        scoped_types[kind] += 1
        dispositions[change] += 1
    require(all(scoped_types[kind] == count for kind, count in REQUIRED.items())
            and all(scoped_types[kind] <= count for kind, count in OPTIONAL.items()),
            "what-if does not cover the expected WORM lab inventory")
    return dispositions


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("create", "repeat"))
    parser.add_argument("subscription")
    parser.add_argument("receipt", type=Path)
    args = parser.parse_args()
    try:
        result = verify(json.loads(args.receipt.read_text(encoding="utf-8")), args.subscription, args.phase)
    except (OSError, KeyError, TypeError, AttributeError, ValueError):
        print("P3 what-if blocked: failed, incomplete, or out-of-scope evidence", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    if result["Modify"]:
        print("P3 repeat requires reconciliation of every Modify before proceeding", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
