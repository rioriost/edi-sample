#!/usr/bin/env python3
"""Verify pinned, saved ARM Provider validation and what-if for a fresh held foundation."""

import argparse
from datetime import datetime, timedelta, timezone
from pathlib import Path
import re

from held_closed_readback import ENVIRONMENT, SUBSCRIPTION, _GROUP, _RUN, _id
from watch import P2, Rejected, check, decode, emit, evidence_directory, load_sealed, object_fields, same, time_utc, utc_now


_LOCATION = "japaneast"
_DEPLOYMENT = "Microsoft.Resources/deployments"
_IDENTITY = "Microsoft.ManagedIdentity/userAssignedIdentities"
_NAMESPACE = "Microsoft.ServiceBus/namespaces"
_SHA = re.compile(r"[a-f0-9]{64}")
_TEMPLATE_HASH = re.compile(r"[1-9][0-9]{0,19}")
_EXPIRY = re.compile(r"20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_ROLES = (
    "bootstrap", "sql-observer-a", "blob-observer-a", "bus-observer-a",
    *(f"{role}-{tenant}" for tenant in ("a", "b")
      for role in ("db", "blob-writer", "blob-reader", "bus-sender", "bus-receiver")),
)


def _lifecycle(run, expiry):
    check(isinstance(run, str) and _RUN.fullmatch(run) and isinstance(expiry, str) and _EXPIRY.fullmatch(expiry),
          "foundation-parameter-lifecycle")
    start = datetime.strptime(run, "p3-ediha-%Y%m%dt%H%Mz").replace(tzinfo=timezone.utc)
    stop = datetime.fromisoformat(expiry[:-1] + "+00:00")
    check(start < stop <= start + timedelta(hours=8), "foundation-window")
    return start, stop


def _parameter_scope(doc):
    object_fields(doc, "$schema", "contentVersion", "parameters")
    check(doc["$schema"] == "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#"
          and doc["contentVersion"] == "1.0.0.0", "foundation-parameter-envelope")
    params = doc["parameters"]
    expected = {"environmentName": ENVIRONMENT, "location": _LOCATION, "deploymentStage": "foundation",
                "topology": "held", "bootstrapPrincipalId": "", "sshPublicKey": "", "serviceBusPrivateDnsZones": [],
                "allowInstallHttps": False, "heldEndpointIps": {"db": "", "blob": "", "bus": ""}, "heldPrincipalIds": {}}
    object_fields(params, *expected, "runId", "expiresAt")
    for row in params.values():
        object_fields(row, "value")
    check(all(same(params[key]["value"], value) for key, value in expected.items()), "foundation-parameter-scope")
    return {key: row["value"] for key, row in params.items()}


def _inventory(params):
    tags = {"azd-env-name": ENVIRONMENT, "workload": "edi-horizondb", "purpose": "p3-edi-ha-lab", "topology": "held",
            "runId": params["runId"], "expiresAt": params["expiresAt"]}
    regional = {"location": _LOCATION, "tags": tags}
    namespace = f"{_GROUP}/providers/{_NAMESPACE}/sb-{ENVIRONMENT}-{SUBSCRIPTION[:8]}"
    return {
        _GROUP: {"type": "Microsoft.Resources/resourceGroups", "apiVersion": "2025-04-01", **regional},
        **{f"{_GROUP}/providers/{_IDENTITY}/id-{ENVIRONMENT}-{role}":
           {"type": _IDENTITY, "apiVersion": "2024-11-30", **regional} for role in _ROLES},
        namespace: {"type": _NAMESPACE, "apiVersion": "2024-01-01", **regional,
                    "sku": {"name": "Premium", "capacity": 1}, "properties": {
                        "disableLocalAuth": True, "minimumTlsVersion": "1.2", "premiumMessagingPartitions": 1,
                        "publicNetworkAccess": "Disabled",
                    }},
        f"{namespace}/networkRuleSets/default": {
            "type": f"{_NAMESPACE}/networkRuleSets", "apiVersion": "2024-01-01",
            "properties": {"defaultAction": "Deny", "publicNetworkAccess": "Disabled",
                           "trustedServiceAccessEnabled": False},
        },
    }


def _clean(doc):
    return (doc.get("error") is None and doc.get("nextLink") is None
            and all(doc.get(field) in (None, []) for field in ("diagnostics", "potentialChanges")))


def _validation(doc, expected, params, template_hash, start, captured):
    name = doc["name"]
    check(_clean(doc) and doc.get("status") in (None, "Succeeded")
          and isinstance(name, str) and re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", name)
          and _id(doc["id"], f"/subscriptions/{SUBSCRIPTION}/providers/{_DEPLOYMENT}/{name}")
          and doc["location"] == _LOCATION and doc["type"] == _DEPLOYMENT, "foundation-validation-envelope")
    details = doc["properties"]
    check(_clean(details) and details["provisioningState"] == "Succeeded" and details["mode"] == "Incremental"
          and details["validationLevel"] == "Provider" and details["templateHash"] == template_hash
          and details.get("templateLink") is None and details.get("parametersLink") is None,
          "foundation-validation-incomplete")
    rows = details["parameters"]
    object_fields(rows, *params)
    types = {str: "String", list: "Array", bool: "Bool", dict: "Object"}
    for key, value in params.items():
        object_fields(rows[key], "type", "value")
        check(rows[key]["type"] == types[type(value)] and same(rows[key]["value"], value),
              "foundation-validation-parameters")
    stamp = datetime.fromisoformat(details["timestamp"].replace("Z", "+00:00"))
    check(stamp.utcoffset() == timedelta(0) and start <= stamp <= captured, "foundation-validation-timestamp")
    allow = {path.lower() for path in expected}
    nested = f"{_GROUP}/providers/{_DEPLOYMENT}/".lower()
    extra = re.compile(re.escape(nested) + r"(?:held-foundation-identities|namespace-[a-z0-9]{13})")
    resources = details["validatedResources"]
    check(type(resources) is list and len(allow) <= len(resources) <= len(allow) + 2, "foundation-validation-inventory")
    seen = set()
    namespace_modules = 0
    for row in resources:
        key = row["id"].lower()
        check(key not in seen and (key in allow or extra.fullmatch(key)), "foundation-validation-inventory")
        namespace_modules += key.startswith(nested + "namespace-")
        seen.add(key)
    check(allow <= seen and namespace_modules <= 1, "foundation-validation-inventory")


def _payload(after, path, spec):
    state = dict(after)
    check(_id(state.pop("id", None), path) and state.pop("name", None) == path.rsplit("/", 1)[-1],
          "foundation-preview-payload")
    if "resourceGroup" in state:
        check(state.pop("resourceGroup") == f"rg-{ENVIRONMENT}" and path != _GROUP, "foundation-preview-payload")
    if spec["type"] == _NAMESPACE:
        sku = dict(state["sku"])
        check(sku.pop("tier", "Premium") == "Premium", "foundation-preview-payload")
        state["sku"] = sku
    if spec["type"] == f"{_NAMESPACE}/networkRuleSets":
        properties = dict(state["properties"])
        for field in ("ipRules", "virtualNetworkRules"):
            check(properties.pop(field, []) == [], "foundation-preview-payload")
        state["properties"] = properties
    check(same(state, spec), "foundation-preview-payload")


def _preview(doc, expected):
    check(_clean(doc) and doc.get("status") == "Succeeded" and "properties" not in doc, "foundation-preview-incomplete")
    paths = {path.lower(): path for path in expected}
    seen = set()
    changes = doc["changes"]
    check(type(changes) is list and len(changes) == len(paths), "foundation-preview-inventory")
    for row in changes:
        key = row["resourceId"].lower()
        check(key in paths and key not in seen, "foundation-preview-inventory")
        check(_clean(row) and row["changeType"] == "Create" and row.get("before") is None
              and row.get("delta") in (None, []) and row.get("unsupportedReason") is None
              and row.get("extension") is None and row.get("identifiers") is None and type(row["after"]) is dict,
              "foundation-preview-change")
        path = paths[key]
        _payload(row["after"], path, expected[path])
        seen.add(key)


def verify(directory, template_pin, parameters_pin, capture_pin, *, clock=utc_now):
    with evidence_directory(directory) as fd:
        def read(name, pin, limit):
            check(isinstance(pin, str) and _SHA.fullmatch(pin), "foundation-evidence-pin")
            raw = load_sealed(name, dir_fd=fd, limit=limit)
            check(P2.digest(raw) == pin, "foundation-evidence-digest")
            return decode(raw)

        capture = read("capture.json", capture_pin, 4096)
        object_fields(capture, "version", "captured_at", "template_sha256", "parameters_sha256",
                      "validation_sha256", "what_if_sha256")
        check(type(capture["version"]) is int and capture["version"] == 1
              and capture["template_sha256"] == template_pin and capture["parameters_sha256"] == parameters_pin,
              "foundation-capture-inputs")
        captured = time_utc(capture["captured_at"])
        params = _parameter_scope(read("parameters.json", parameters_pin, 8192))
        start, stop = _lifecycle(params["runId"], params["expiresAt"])
        check(start <= captured <= clock() < stop, "foundation-window")
        template = read("template.json", template_pin, 2 * 1024 * 1024)
        generator = template["metadata"]["_generator"]
        template_hash = generator["templateHash"]
        check(generator["name"] == "bicep" and isinstance(template_hash, str)
              and _TEMPLATE_HASH.fullmatch(template_hash), "foundation-template-hash")
        expected = _inventory(params)
        _validation(read("validate.json", capture["validation_sha256"], 256 * 1024), expected, params,
                    template_hash, start, captured)
        _preview(read("what-if.json", capture["what_if_sha256"], 256 * 1024), expected)
        check(captured <= clock() < stop, "foundation-window")
    return {"version": 1, "status": "held-foundation-preview-verified", "resource_count": len(expected),
            "run_id": params["runId"], "template_hash": template_hash, "capture_sha256": capture_pin}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("directory", type=Path)
    parser.add_argument("template_sha256")
    parser.add_argument("parameters_sha256")
    parser.add_argument("capture_sha256")
    args = parser.parse_args(argv)
    try:
        emit(verify(args.directory, args.template_sha256, args.parameters_sha256, args.capture_sha256))
        return 0
    except Rejected as exc:
        emit({"version": 1, "status": "rejected", "step": str(exc)})
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, P2.Failure):
        emit({"version": 1, "status": "rejected", "step": "foundation-invalid-capture"})
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
