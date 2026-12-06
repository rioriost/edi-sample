"""Verify decoded Azure effective NSG evidence for a closed held P3 EDI runner."""

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Network, ip_network
import re


ENVIRONMENT = "edi-horizondb-p3-edi-ha"
SUBSCRIPTION = "67c417f3-5a13-446c-afb9-40cd87f2fdb7"
HOST_IPS = {
    "a": "10.66.0.4",
    "observer": "10.66.0.5",
    "b": "10.66.0.6",
    "bootstrap": "10.66.0.7",
    "sql-observer": "10.66.0.8",
    "blob-observer": "10.66.0.9",
    "bus-observer": "10.66.0.10",
}

_GROUP = f"rg-{ENVIRONMENT}"
_NETWORK = f"/subscriptions/{SUBSCRIPTION}/resourceGroups/{_GROUP}/providers/Microsoft.Network"
_SUBNET = f"{_NETWORK}/virtualNetworks/vnet-{ENVIRONMENT}/subnets/snet-runner"
_NSG_PREFIX = f"{_NETWORK}/networkSecurityGroups/nsg-{ENVIRONMENT}-"
_PE_PREFIX = "10.66.0.64/26"
_PE_FIRST, _PE_LAST = IPv4Address("10.66.0.68"), IPv4Address("10.66.0.126")
_RESULT_PORTS = {"sql-observer": "8444", "blob-observer": "8445", "bus-observer": "8446"}
_DATA_PORTS = {"db": "5432", "blob": "443", "bus": "443"}
_DATA_ACCESS = {
    "a": ("db", "blob", "bus"),
    "b": (),
    "bootstrap": ("db",),
    "observer": (),
    "sql-observer": ("db",),
    "blob-observer": ("blob",),
    "bus-observer": ("bus",),
}


def validate_endpoint_ips(endpoint_ips):
    """Require one distinct, canonical IPv4 pin per PE in the usable PE range."""
    if not isinstance(endpoint_ips, dict) or endpoint_ips.keys() != _DATA_PORTS.keys():
        raise ValueError("expected exactly db, blob and bus endpoint pins")
    seen = set()
    for value in endpoint_ips.values():
        if not isinstance(value, str):
            raise ValueError("endpoint pin must be an IPv4 string")
        ip = IPv4Address(value)
        if value != str(ip) or not _PE_FIRST <= ip <= _PE_LAST or ip in seen:
            raise ValueError("endpoint pin outside usable PE range or not distinct")
        seen.add(ip)


@dataclass(frozen=True)
class _Rule:
    direction: str
    priority: int
    source: str = "*"
    destination: str = "*"
    port: str = "*"
    access: str = "allow"
    protocol: str = "tcp"


_DENIES = {
    "DenyOtherInbound": _Rule("inbound", 109, access="deny", protocol="*"),
    "DenyOtherOutbound": _Rule("outbound", 4096, access="deny", protocol="*"),
}
_PROGRESS_SOURCE, _PROGRESS_DEST = HOST_IPS["a"], HOST_IPS["observer"]
_SEND_PROGRESS = _Rule("outbound", 100, _PROGRESS_SOURCE, _PROGRESS_DEST, "8443")
_RECEIVE_PROGRESS = _Rule("inbound", 100, _PROGRESS_SOURCE, _PROGRESS_DEST, "8443")


def _result_rule(direction, priority, peer):
    return _Rule(direction, priority, _PROGRESS_SOURCE, HOST_IPS[peer], _RESULT_PORTS[peer])


def _subnet_rules():
    rules = {
        **_DENIES,
        "SendProgress": _SEND_PROGRESS,
        "ReceiveProgress": _RECEIVE_PROGRESS,
        "DenyObserverDataPlane": _Rule("outbound", 105, _PROGRESS_DEST, _PE_PREFIX, access="deny", protocol="*"),
        "DenyObserverInstallHttps": _Rule("outbound", 155, _PROGRESS_DEST, "internet", "443", access="deny"),
        "AllowHorizonDbPrivateEndpoint": _Rule("outbound", 110, destination=_PE_PREFIX, port="5432"),
        "AllowPrivateEndpointsHttps": _Rule("outbound", 120, destination=_PE_PREFIX, port="443"),
    }
    for index, peer in enumerate(_RESULT_PORTS):
        rules[f"ReceiveResult-{peer}"] = _result_rule("inbound", 102 + index, peer)
        rules[f"SendResult-{peer}"] = _result_rule("outbound", 102 + index, peer)
    return rules


def _nic_rules(role, endpoint_ips):
    rules = dict(_DENIES)
    if role == "a":
        rules["SendProgress"] = _SEND_PROGRESS
        for index, peer in enumerate(_RESULT_PORTS):
            rules[f"SendResult-{peer}"] = _result_rule("outbound", 102 + index, peer)
    elif role == "observer":
        rules["ReceiveProgress"] = _RECEIVE_PROGRESS
    elif role in _RESULT_PORTS:
        rules["ReceiveResult"] = _result_rule("inbound", 102, role)
    # Bicep enumerates the filtered list separately for each NIC.
    for index, endpoint in enumerate(_DATA_ACCESS[role]):
        rules[f"AllowPrivateEndpoint-{endpoint}"] = _Rule(
            "outbound", 110 + index, HOST_IPS[role], endpoint_ips[endpoint], _DATA_PORTS[endpoint]
        )
    return rules


# Azure's documented defaults are optional in a capture, but never exempt by name alone.
_DEFAULT_RULES = {
    "defaultsecurityrules/allowvnetinbound": _Rule(
        "inbound", 65000, "virtualnetwork", "virtualnetwork", protocol="*"
    ),
    "defaultsecurityrules/allowazureloadbalancerinbound": _Rule(
        "inbound", 65001, "azureloadbalancer", protocol="*"
    ),
    "defaultsecurityrules/denyallinbound": _Rule("inbound", 65500, access="deny", protocol="*"),
    "defaultsecurityrules/allowvnetoutbound": _Rule("outbound", 65000, "virtualnetwork", "virtualnetwork", protocol="*"),
    "defaultsecurityrules/allowinternetoutbound": _Rule("outbound", 65001, destination="internet", protocol="*"),
    "defaultsecurityrules/denyalloutbound": _Rule("outbound", 65500, access="deny", protocol="*"),
}
_SERVICE_TAGS = {"internet", "virtualnetwork", "azureloadbalancer"}
_DUAL_STACK = {"0.0.0.0/0", "::/0"}
_SELECTORS = (
    ("sourceAddressPrefix", "sourceAddressPrefixes"),
    ("destinationAddressPrefix", "destinationAddressPrefixes"),
    ("sourcePortRange", "sourcePortRanges"),
    ("destinationPortRange", "destinationPortRanges"),
)
_EXPANSIONS = ("expandedSourceAddressPrefix", "expandedDestinationAddressPrefix")
_RULE_FIELDS = {"name", "direction", "priority", "protocol", "access", *_EXPANSIONS}
_RULE_FIELDS.update(field for pair in _SELECTORS for field in pair)


def _object(value, fields, label):
    if not isinstance(value, dict) or value.keys() - fields:
        raise ValueError(f"invalid {label} object")
    return value


def _text(value):
    if not isinstance(value, str) or not value or not value.isascii():
        raise ValueError("invalid effective NSG text field")
    return value.lower()


def _resource_id(value):
    reference = _object(value, {"id", "resourceGroup"}, "resource reference")
    if "resourceGroup" in reference and _text(reference["resourceGroup"]) != _GROUP:
        raise ValueError("unexpected resource group metadata")
    return _text(reference.get("id"))


def _check_association(association, required, nic):
    # Either entry may echo the other exact resource, but it must name its own attachment.
    for key, expected in (("subnet", _SUBNET), ("networkInterface", nic)):
        reference = association.get(key)
        if (key == required or reference is not None) and _resource_id(reference) != expected.lower():
            raise ValueError(f"unexpected {key} association")


def _address(value):
    if value == "0.0.0.0/0":
        return "*"
    if value.endswith("/32"):
        return str(IPv4Address(value[:-3]))
    return value


def _port(value):
    if value == "0-65535":
        return "*"
    first, separator, last = value.partition("-")
    return first if separator and first == last else value


def _optional_list(value):
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError("invalid effective NSG list field")
    return value


def _check_selector(rule, fields, expected, normalize):
    singular, plural = fields
    values = [_text(item) for item in _optional_list(rule.get(plural))]
    scalar = _text(rule[singular]) if rule.get(singular) is not None else None
    if (expected == "*" and normalize is _address and len(values) == 2 and set(values) == _DUAL_STACK
            and (scalar is None or _address(scalar) == "*")):
        return
    # REST/CLI can emit redundant descriptions, including a repeated wildcard.
    if scalar is not None:
        values.insert(0, scalar)
    if not values or any(normalize(item) != expected for item in values):
        raise ValueError(f"{singular} differs")


def _check_ip_list(entries):
    for item in entries:
        value = _text(item)
        if "%" in value:
            raise ValueError("unexpected address zone in service tag expansion")
        ip_network(value)


def _check_expansion(value, expected):
    entries = _optional_list(value)
    if expected in _SERVICE_TAGS:
        # Only the already shadowed defaults and the explicit Internet deny use tags.
        _check_ip_list(entries)
    elif any(_address(_text(item)) != expected for item in entries):
        raise ValueError("literal address expansion differs")


def _check_tag_map(value):
    if value is None:
        return
    if not isinstance(value, dict):
        raise ValueError("invalid service tag map")
    seen = set()
    for key, entries in value.items():
        tag = _text(key)
        if (tag not in _SERVICE_TAGS and tag != "azureplatformdns") or tag in seen or not isinstance(entries, list):
            raise ValueError("invalid service tag map entry")
        _check_expansion(entries, "168.63.129.16" if tag == "azureplatformdns" else tag)
        seen.add(tag)


def _check_rule(rule, expected):
    protocol = _text(rule.get("protocol"))
    if (type(rule.get("priority")) is not int or rule["priority"] != expected.priority
            or _text(rule.get("access")) != expected.access or _text(rule.get("direction")) != expected.direction
            or ("*" if protocol == "all" else protocol) != expected.protocol):
        raise ValueError("priority, direction, protocol or access differs")
    for fields, value, normalize in zip(
        _SELECTORS, (expected.source, expected.destination, "*", expected.port), (_address, _address, _port, _port)
    ):
        _check_selector(rule, fields, value, normalize)
    for field, value in zip(_EXPANSIONS, (expected.source, expected.destination)):
        _check_expansion(rule.get(field), value)


def _check_rules(rules, expected, layer):
    if not isinstance(rules, list):
        raise ValueError(f"missing {layer} effective rules")
    custom = {f"securityrules/{name.lower()}": rule for name, rule in expected.items()}
    seen = set()
    for item in rules:
        rule = _object(item, _RULE_FIELDS, "effective rule")
        name = _text(rule.get("name"))
        spec = custom.get(name, _DEFAULT_RULES.get(name))
        if name in seen or spec is None:
            raise ValueError(f"unexpected or duplicate {layer} rule")
        try:
            _check_rule(rule, spec)
        except ValueError as exc:
            raise ValueError(f"{layer} {name}: {exc}") from exc
        seen.add(name)
    if custom.keys() - seen:
        raise ValueError(f"missing {layer} custom rules")


def _check_ipv6_admin_deny(group, association):
    reference = _resource_id(association["networkManager"])
    prefix = f"{_NETWORK}/adminNetworkSecurityGroups/".lower()
    if (association.keys() != {"networkManager"} or group.get("networkSecurityGroup") != {}
            or not re.fullmatch(re.escape(prefix) + r"[-_a-z0-9]+", reference)):
        raise ValueError("unexpected administrative rule association")
    rules = group.get("effectiveSecurityRules")
    if not isinstance(rules, list) or len(rules) != 1:
        raise ValueError("unexpected administrative rule set")
    rule = _object(rules[0], _RULE_FIELDS, "administrative rule")
    if (_text(rule.get("name")) != "securityrules/defaultipv6outbounddeny"
            or type(rule.get("priority")) is not int or rule["priority"] != 0
            or tuple(_text(rule.get(key)) for key in ("direction", "protocol", "access")) != ("outbound", "all", "deny")
            or any(rule.get(field) not in (None, []) for field in _EXPANSIONS)):
        raise ValueError("unexpected administrative rule")
    _check_selector(rule, _SELECTORS[0], "::/0", _address)
    for fields in _SELECTORS[2:]:
        _check_selector(rule, fields, "*", _port)
    destinations = _optional_list(rule.get("destinationAddressPrefixes"))
    if not destinations or rule.get("destinationAddressPrefix") != destinations[0]:
        raise ValueError("unexpected administrative destinations")
    networks = set()
    for item in destinations:
        value = _text(item)
        if "%" in value or not value.endswith("/128"):
            raise ValueError("expected literal IPv6 host destinations in administrative deny")
        host = IPv6Network(value).network_address
        if host.ipv4_mapped is not None or host in networks:
            raise ValueError("unexpected administrative IPv6 address")
        networks.add(host)


def check_effective_nsg(response, *, role, endpoint_ips):
    """Require both closed NSG layers; accept at most one deny-only administrative layer."""
    if not isinstance(role, str) or role not in HOST_IPS:
        raise ValueError("invalid held runner role")
    validate_endpoint_ips(endpoint_ips)
    if isinstance(response, dict):
        envelope = _object(response, {"value", "nextLink", "error"}, "effective NSG response")
        if envelope.get("nextLink") is not None or envelope.get("error") is not None:
            raise ValueError("incomplete or failed effective NSG response")
        response = envelope.get("value")
    if not isinstance(response, list) or len(response) not in (2, 3):
        raise ValueError("expected two effective NSG layers and at most one administrative group")

    nic = f"{_NETWORK}/networkInterfaces/nic-{ENVIRONMENT}-{role}-runner"
    remaining = {
        (_NSG_PREFIX + "runner").lower(): ("subnet", _subnet_rules()),
        (_NSG_PREFIX + f"held-{role}").lower(): ("networkInterface", _nic_rules(role, endpoint_ips)),
    }
    seen_admin = False
    for item in response:
        group = _object(item, {"networkSecurityGroup", "association", "effectiveSecurityRules", "tagMap"}, "NSG")
        association = _object(group.get("association"), {"subnet", "networkInterface", "networkManager"}, "association")
        _check_tag_map(group.get("tagMap"))
        if association.get("networkManager") is not None:
            if seen_admin:
                raise ValueError("duplicate administrative rule group")
            _check_ipv6_admin_deny(group, association)
            seen_admin = True
            continue
        layer = remaining.pop(_resource_id(group.get("networkSecurityGroup")), None)
        if layer is None:
            raise ValueError("unexpected or duplicate effective NSG")
        attachment, rules = layer
        _check_association(association, attachment, nic)
        _check_rules(group.get("effectiveSecurityRules"), rules, attachment)
    if remaining:
        raise ValueError("missing effective NSG layer")
