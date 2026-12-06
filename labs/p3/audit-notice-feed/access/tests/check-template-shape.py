#!/usr/bin/env python3
"""Verify the staged notice-feed Blob access profile from compiled ARM JSON."""

import argparse
import json
import sys
from pathlib import Path


ENVIRONMENT = "edi-horizondb-p3-notice-feed"
LOCATION = "japaneast"
CONTAINER = "Microsoft.Storage/storageAccounts/blobServices/containers"
BLOBS = CONTAINER + "/blobs"
DEPLOYMENT = "Microsoft.Resources/deployments"
IDENTITY = "Microsoft.ManagedIdentity/userAssignedIdentities"
DEFINITION = "Microsoft.Authorization/roleDefinitions"
ASSIGNMENT = "Microsoft.Authorization/roleAssignments"
SCHEMAS = "https://schema.management.azure.com/schemas/"
STAGES = ("identities", "grants")


class ShapeError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise ShapeError(message)


def check_fields(actual, expected, path, *, separate=(), optional=()):
    require(type(actual) is dict, f"{path}: expected an object")
    keys = expected.keys() | set(separate)
    missing = keys - actual.keys()
    extra = actual.keys() - keys - set(optional)
    require(not missing, f"{path}: missing fields {sorted(missing)}")
    require(not extra, f"{path}: unexpected fields {sorted(extra)}")
    for key, value in expected.items():
        expect(actual[key], value, f"{path}.{key}")


def expect(actual, expected, path):
    require(type(actual) is type(expected), f"{path}: expected {type(expected).__name__}")
    if type(expected) is dict:
        check_fields(actual, expected, path)
    elif type(expected) is list:
        require(len(actual) == len(expected), f"{path}: expected {len(expected)} items")
        for index, (item, wanted) in enumerate(zip(actual, expected)):
            expect(item, wanted, f"{path}[{index}]")
    else:
        require(actual == expected, f"{path}: expected {expected!r}")


def expression(term):
    return f"[{term}]"


def parameter(name):
    return f"parameters('{name}')"


def variable(name):
    return f"variables('{name}')"


def formatted(pattern, *arguments):
    escaped = pattern.replace("'", "''")
    return f"format('{escaped}', {', '.join(arguments)})"


def resource_id(kind, *names):
    return f"resourceId('{kind}', {', '.join(names)})"


def string_param(**constraints):
    return {"type": "string", **constraints}


def check_document(template, path, params, *, subscription=False, variables=None):
    schema = ("2018-05-01/subscriptionDeploymentTemplate.json#" if subscription
              else "2019-04-01/deploymentTemplate.json#")
    expected = {"$schema": SCHEMAS + schema, "contentVersion": "1.0.0.0"}
    if variables is not None:
        expected["variables"] = variables
    check_fields(template, expected, path, separate=("parameters", "resources"), optional=("metadata",))
    check_fields(template["parameters"], {}, f"{path}.parameters", separate=params)
    for name, spec in params.items():
        check_fields(template["parameters"][name], spec, f"{path}.parameters.{name}", optional=("metadata",))
    return template["resources"]


def inventory(resources, path, names):
    require(type(resources) is list and len(resources) == len(names),
            f"{path}: expected {len(names)} resources")
    found = {}
    for resource in resources:
        require(type(resource) is dict and type(resource.get("name")) is str,
                f"{path}: expected resources with string names")
        name = resource["name"]
        require(name in names and name not in found, f"{path}: unexpected or duplicate resource {name!r}")
        found[name] = resource
    return found


def loop(name, items):
    return {"name": name, "count": expression(f"length({variable(items)})")}


def check_identities(template, path):
    resources = check_document(template, path, {
        "name": string_param(), "location": string_param(), "tags": {"type": "object"},
    }, variables={"purposes": ["publisher", "readback", "monitor"]})
    expect(resources, [{
        "copy": loop("identities", "purposes"),
        "type": IDENTITY,
        "apiVersion": "2024-11-30",
        "name": expression(formatted("id-{0}-{1}", parameter("name"), f"{variable('purposes')}[copyIndex()]")),
        "location": expression(parameter("location")),
        "tags": expression(parameter("tags")),
    }], f"{path}.resources")


def check_grants(template, path):
    pins = variable("pins")
    resources = check_document(template, path, {
        "accountName": string_param(), "accessPins": string_param(),
    }, variables={
        "pins": expression(f"json({parameter('accessPins')})"),
        "blobRead": BLOBS + "/read",
        "noList": expression(formatted(
            "!(ActionMatches{{'{0}'}} AND SubOperationMatches{{'Blob.List'}})", variable("blobRead"),
        )),
        "readerIds": [expression(f"{pins}.{name}.principalId") for name in ("readback", "monitor")],
    })

    container = resource_id(CONTAINER, parameter("accountName"), "'default'", "'p3-audit-notices'")
    expected = {}
    for role, data_action, principal, description in (
        ("create", BLOBS + "/add/action", f"{pins}.publisher.principalId",
         "Create new objects in the P3 audit notice trial."),
        ("read", expression(variable("blobRead")), f"{variable('readerIds')}[copyIndex()]",
         "Read known objects in the P3 audit notice trial. Grants must exclude Blob.List."),
    ):
        role_name = f"{pins}.{role}RoleId"
        definition = resource_id(DEFINITION, role_name)
        role_id = expression(definition)
        expected[f"{role} role"] = {
            "type": DEFINITION,
            "apiVersion": "2022-04-01",
            "name": expression(role_name),
            "properties": {
                "roleName": expression(formatted(f"p3-audit-notices-{role}-{{0}}", role_name)),
                "description": description,
                "type": "CustomRole",
                "assignableScopes": [expression("resourceGroup().id")],
                "permissions": [{
                    "actions": [], "notActions": [], "dataActions": [data_action], "notDataActions": [],
                }],
            },
        }
        name = expression(f"guid({container}, {principal}, {definition})")
        assignment = {
            "type": ASSIGNMENT,
            "apiVersion": "2022-04-01",
            "name": name,
            "scope": expression(container),
            "dependsOn": [role_id],
            "properties": {
                "principalId": expression(principal),
                "principalType": "ServicePrincipal",
                "roleDefinitionId": role_id,
            },
        }
        if role == "read":
            assignment["copy"] = loop("readers", "readerIds")
            assignment["properties"].update(condition=expression(variable("noList")), conditionVersion="2.0")
        expected[f"{role} assignment"] = assignment

    found = inventory(resources, f"{path}.resources", {item["name"] for item in expected.values()})
    for label, item in expected.items():
        expect(found[item["name"]], item, f"{path}.{label}")


def check_template(template):
    resources = check_document(template, "root", {
        "environmentName": string_param(allowedValues=[ENVIRONMENT]),
        "location": string_param(allowedValues=[LOCATION]),
        "deploymentStage": string_param(allowedValues=list(STAGES)),
        "labOwner": string_param(minLength=1, maxLength=64),
        "expiresAt": string_param(minLength=20, maxLength=20),
        "accountName": string_param(minLength=23, maxLength=23),
        "accessPins": string_param(defaultValue=""),
    }, subscription=True)
    env = parameter("environmentName")
    names = {stage: expression(formatted(f"{stage}-{{0}}", env)) for stage in STAGES}
    found = inventory(resources, "root.resources", set(names.values()))
    for stage, name in names.items():
        path = f"root.{stage}"
        deployment = found[name]
        check_fields(deployment, {
            "type": DEPLOYMENT,
            "apiVersion": "2025-04-01",
            "condition": expression(f"equals({parameter('deploymentStage')}, '{stage}')"),
            "name": name,
            "resourceGroup": expression(formatted("rg-{0}", env)),
        }, path, separate=("properties",))
        if stage == "identities":
            params = {
                "name": expression(env),
                "location": expression(parameter("location")),
                "tags": {
                    "azd-env-name": expression(env),
                    "purpose": "p3-audit-notices",
                    "owner": expression(parameter("labOwner")),
                    "expiresAt": expression(parameter("expiresAt")),
                },
            }
            check_stage = check_identities
        else:
            params = {name: expression(parameter(name)) for name in ("accountName", "accessPins")}
            check_stage = check_grants
        props = deployment["properties"]
        check_fields(props, {
            "mode": "Incremental",
            "expressionEvaluationOptions": {"scope": "inner"},
            "parameters": {key: {"value": value} for key, value in params.items()},
        }, f"{path}.properties", separate=("template",))
        check_stage(props["template"], f"{path}.template")


def unique_object(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate JSON object key")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("template", type=Path, help="compiled ARM JSON file")
    args = parser.parse_args()
    try:
        with args.template.open(encoding="utf-8") as source:
            check_template(json.load(source, object_pairs_hook=unique_object))
    except (OSError, ValueError, RecursionError) as error:
        print(f"Notice-feed access ARM shape check failed: {error}", file=sys.stderr)
        return 1
    print("Staged notice-feed Blob access ARM shape verified.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
