#!/usr/bin/env python3
"""Verify the brokerless notice-feed profile from an already compiled ARM template."""

import argparse
import json
import sys
from pathlib import Path


ENVIRONMENT = "edi-horizondb-p3-notice-feed"
LOCATION = "japaneast"
PREFIX = "10.76.16.0/27"
SUBNET = "snet-endpoints"
ZONE = "privatelink.blob.core.windows.net"
CONTAINER = "p3-audit-notices"
GROUP = "Microsoft.Resources/resourceGroups"
DEPLOYMENT = "Microsoft.Resources/deployments"
ACCOUNT = "Microsoft.Storage/storageAccounts"
CONTAINER_TYPE = ACCOUNT + "/blobServices/containers"
VNET = "Microsoft.Network/virtualNetworks"
DNS = "Microsoft.Network/privateDnsZones"
LINK = DNS + "/virtualNetworkLinks"
ENDPOINT = "Microsoft.Network/privateEndpoints"
ZONE_GROUP = ENDPOINT + "/privateDnsZoneGroups"
SCHEMAS = "https://schema.management.azure.com/schemas/"
API_VERSIONS = {
    GROUP: "2024-03-01",
    DEPLOYMENT: "2025-04-01",
    ACCOUNT: "2025-01-01",
    CONTAINER_TYPE: "2025-01-01",
    VNET: "2025-05-01",
    DNS: "2024-06-01",
    LINK: "2024-06-01",
    ENDPOINT: "2025-05-01",
    ZONE_GROUP: "2025-05-01",
}


class ShapeError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise ShapeError(message)


def fields(actual, path, required, optional=()):
    require(type(actual) is dict, f"{path}: expected an object")
    require(set(required) <= actual.keys(), f"{path}: missing fields {sorted(set(required) - actual.keys())}")
    extra = actual.keys() - set(required) - set(optional)
    require(not extra, f"{path}: unexpected fields {sorted(extra)}")


def expect(actual, expected, path):
    require(type(actual) is type(expected), f"{path}: expected {type(expected).__name__}")
    if type(expected) is dict:
        fields(actual, path, expected)
        for key in expected:
            expect(actual[key], expected[key], f"{path}.{key}")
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


def call(function, *arguments):
    return f"{function}({', '.join(arguments)})"


def formatted(pattern, *arguments):
    return call("format", repr(pattern), *arguments)


def resource_id(kind, *names):
    return call("resourceId", repr(kind), *names)


def inventory(template, path, kinds):
    resources = template["resources"]
    require(type(resources) is list, f"{path}.resources: expected a resource array")
    by_type = {}
    for resource in resources:
        require(type(resource) is dict and type(resource.get("type")) is str,
                f"{path}.resources: expected resources with string types")
        kind = resource["type"]
        require(kind not in by_type, f"{path}.resources: duplicate resource type {kind}")
        by_type[kind] = resource
    fields(by_type, f"{path}.resources", kinds)
    return by_type


def check_resource(resource, dependencies=(), *, checked_separately=(), **expected):
    path = resource["type"]
    allowed = {"type", "apiVersion", *expected, *checked_separately}
    if dependencies:
        allowed.add("dependsOn")
    fields(resource, path, allowed)
    expect(resource["apiVersion"], API_VERSIONS[path], f"{path}.apiVersion")
    for field, value in expected.items():
        expect(resource[field], value, f"{path}.{field}")
    if dependencies:
        actual = resource["dependsOn"]
        want = {expression(term) for term in dependencies}
        require(type(actual) is list and all(type(item) is str for item in actual)
                and len(actual) == len(want) and set(actual) == want,
                f"{path}.dependsOn: expected dependencies on the profile resources only")


def check_foundation(template):
    path = "foundation.template"
    fields(template, path, ("$schema", "contentVersion", "parameters", "resources"), ("metadata",))
    expect(template["$schema"], SCHEMAS + "2019-04-01/deploymentTemplate.json#", f"{path}.$schema")
    expect(template["parameters"], {
        "name": {"type": "string"},
        "accountName": {"type": "string"},
        "location": {"type": "string"},
        "tags": {"type": "object"},
    }, f"{path}.parameters")
    resources = inventory(template, path, (ACCOUNT, CONTAINER_TYPE, VNET, DNS, LINK, ENDPOINT, ZONE_GROUP))

    account = parameter("accountName")
    name = parameter("name")
    vnet = formatted("vnet-{0}", name)
    link = formatted("link-{0}", name)
    endpoint = formatted("pe-{0}", name)
    account_id = resource_id(ACCOUNT, account)
    vnet_id = resource_id(VNET, vnet)
    zone_id = resource_id(DNS, repr(ZONE))
    link_id = resource_id(LINK, repr(ZONE), link)
    endpoint_id = resource_id(ENDPOINT, endpoint)
    location = expression(parameter("location"))
    tags = expression(parameter("tags"))

    check_resource(resources[ACCOUNT], name=expression(account), location=location, tags=tags,
                   kind="StorageV2", sku={"name": "Standard_ZRS"}, properties={
                       "accessTier": "Hot",
                       "allowBlobPublicAccess": False,
                       "allowSharedKeyAccess": False,
                       "defaultToOAuthAuthentication": True,
                       "publicNetworkAccess": "Disabled",
                       "supportsHttpsTrafficOnly": True,
                       "minimumTlsVersion": "TLS1_2",
                       "allowCrossTenantReplication": False,
                       "encryption": {"keySource": "Microsoft.Storage", "requireInfrastructureEncryption": True},
                       "networkAcls": {
                           "defaultAction": "Deny", "bypass": "None", "ipRules": [],
                           "virtualNetworkRules": [], "resourceAccessRules": [],
                       },
                   })
    check_resource(resources[CONTAINER_TYPE], dependencies=(account_id,),
                   name=expression(formatted("{0}/{1}/{2}", account, "'default'", repr(CONTAINER))),
                   properties={"publicAccess": "None"})

    check_resource(resources[VNET], name=expression(vnet), location=location, tags=tags, properties={
        "addressSpace": {"addressPrefixes": [PREFIX]},
        "privateEndpointVNetPolicies": "Disabled",
        "subnets": [{"name": SUBNET, "properties": {
            "addressPrefix": PREFIX,
            "defaultOutboundAccess": False,
            "privateEndpointNetworkPolicies": "Disabled",
        }}],
    })
    check_resource(resources[DNS], name=ZONE, location="global", tags=tags)
    check_resource(resources[LINK], dependencies=(vnet_id, zone_id),
                   name=expression(formatted("{0}/{1}", repr(ZONE), link)), location="global", tags=tags,
                   properties={
                       "virtualNetwork": {"id": expression(vnet_id)},
                       "registrationEnabled": False,
                       "resolutionPolicy": "Default",
                   })
    check_resource(resources[ENDPOINT], dependencies=(account_id, vnet_id),
                   name=expression(endpoint), location=location, tags=tags, properties={
                       "ipVersionType": "IPv4",
                       "subnet": {"id": expression(formatted(f"{{0}}/subnets/{SUBNET}", vnet_id))},
                       "privateLinkServiceConnections": [{
                           "name": "blob",
                           "properties": {"privateLinkServiceId": expression(account_id), "groupIds": ["blob"]},
                       }],
                   })
    check_resource(resources[ZONE_GROUP], dependencies=(endpoint_id, link_id, zone_id),
                   name=expression(formatted("{0}/{1}", endpoint, "'default'")), properties={
                       "privateDnsZoneConfigs": [{
                           "name": "blob", "properties": {"privateDnsZoneId": expression(zone_id)},
                       }],
                   })


def check_template(template):
    fields(template, "root", ("$schema", "contentVersion", "parameters", "variables", "resources", "outputs"),
           ("metadata",))
    expect(template["$schema"], SCHEMAS + "2018-05-01/subscriptionDeploymentTemplate.json#", "root.$schema")
    params = template["parameters"]
    fields(params, "root.parameters", ("environmentName", "location", "labOwner", "expiresAt"))
    for key, value in (("environmentName", ENVIRONMENT), ("location", LOCATION)):
        path = f"root.parameters.{key}"
        spec = params[key]
        fields(spec, path, ("type", "allowedValues"), ("metadata", "defaultValue"))
        expect(spec["type"], "string", f"{path}.type")
        expect(spec["allowedValues"], [value], f"{path}.allowedValues")
        if "defaultValue" in spec:
            expect(spec["defaultValue"], value, f"{path}.defaultValue")
    for key, minimum, maximum in (("labOwner", 1, 64), ("expiresAt", 20, 20)):
        path = f"root.parameters.{key}"
        fields(params[key], path, ("type", "minLength", "maxLength"), ("metadata",))
        expect(params[key]["type"], "string", f"{path}.type")
        expect(params[key]["minLength"], minimum, f"{path}.minLength")
        expect(params[key]["maxLength"], maximum, f"{path}.maxLength")

    environment = parameter("environmentName")
    location = parameter("location")
    group = formatted("rg-{0}", environment)
    account = variable("accountName")
    tags = variable("tags")
    variables = template["variables"]
    fields(variables, "root.variables", ("accountName", "accountId", "tags"))
    # Compare emitted ARM expressions, retaining the actual subscription binding instead of simulating it.
    expect(variables["accountName"], expression(formatted(
        "stp3notice{0}", call("uniqueString", "subscription().id", environment, location),
    )), "root.variables.accountName")
    expect(variables["accountId"], expression(call(
        "resourceId", "subscription().subscriptionId", group, repr(ACCOUNT), account,
    )), "root.variables.accountId")

    expect(variables["tags"], {
        "azd-env-name": expression(environment),
        "purpose": "p3-audit-notices",
        "owner": expression(parameter("labOwner")),
        "expiresAt": expression(parameter("expiresAt")),
    }, "root.variables.tags")

    root = inventory(template, "root", (GROUP, DEPLOYMENT))
    check_resource(root[GROUP], name=expression(group), location=expression(location), tags=expression(tags))
    deployment = root[DEPLOYMENT]
    check_resource(deployment, dependencies=(call("subscriptionResourceId", repr(GROUP), group),),
                   checked_separately=("properties",), resourceGroup=expression(group),
                   name=expression(formatted("foundation-{0}", environment)))
    props = deployment["properties"]
    fields(props, "foundation.properties", ("mode", "expressionEvaluationOptions", "parameters", "template"))
    expect(props["mode"], "Incremental", "foundation.properties.mode")
    expect(props["expressionEvaluationOptions"], {"scope": "inner"}, "foundation.properties.expressionEvaluationOptions")
    expect(props["parameters"], {
        key: {"value": expression(term)}
        for key, term in (("name", environment), ("accountName", account), ("location", location), ("tags", tags))
    }, "foundation.properties.parameters")
    check_foundation(props["template"])

    output_expressions = {
        "AZURE_RESOURCE_GROUP": group,
        "AUDIT_NOTICE_FEED_ACCOUNT_ID": variable("accountId"),
        "AUDIT_NOTICE_FEED_CONTAINER_ID": formatted(
            f"{{0}}/blobServices/default/containers/{CONTAINER}", variable("accountId"),
        ),
    }
    expect(template["outputs"], {
        key: {"type": "string", "value": expression(term)}
        for key, term in output_expressions.items()
    }, "root.outputs")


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
        print(f"Notice-feed ARM shape check failed: {error}", file=sys.stderr)
        return 1
    print("Brokerless notice-feed ARM shape verified.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
