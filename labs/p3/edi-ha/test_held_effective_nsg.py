from copy import deepcopy
import unittest

from held_effective_nsg import check_effective_nsg, validate_endpoint_ips


ENV = "edi-horizondb-p3-edi-ha"
NETWORK = ("/subscriptions/67c417f3-5a13-446c-afb9-40cd87f2fdb7"
           f"/resourceGroups/rg-{ENV}/providers/Microsoft.Network")
SUBNET = f"{NETWORK}/virtualNetworks/vnet-{ENV}/subnets/snet-runner"
PINS = {"db": "10.66.0.68", "blob": "10.66.0.91", "bus": "10.66.0.126"}
PE_SUBNET = "10.66.0.64/26"
RESULTS = (
    ("sql-observer", 102, "10.66.0.8", "8444"),
    ("blob-observer", 103, "10.66.0.9", "8445"),
    ("bus-observer", 104, "10.66.0.10", "8446"),
)
PROFILES = {
    "a": ("10.66.0.4", (("db", 110, "5432"), ("blob", 111, "443"), ("bus", 112, "443"))),
    "b": ("10.66.0.6", ()),
    "bootstrap": ("10.66.0.7", (("db", 110, "5432"),)),
    "observer": ("10.66.0.5", ()),
    "sql-observer": ("10.66.0.8", (("db", 110, "5432"),)),
    "blob-observer": ("10.66.0.9", (("blob", 110, "443"),)),
    "bus-observer": ("10.66.0.10", (("bus", 110, "443"),)),
}


def _rule(name, direction, priority, source="0.0.0.0/0", dest="0.0.0.0/0", port="0-65535", *,
          access="Allow", protocol="Tcp", kind="securityRules"):
    return {
        "name": f"{kind}/{name}", "direction": direction, "priority": priority, "access": access,
        "protocol": protocol, "sourceAddressPrefix": source, "destinationAddressPrefix": dest,
        "sourcePortRange": "0-65535", "destinationPortRange": port,
    }


def _deny_all():
    return [
        _rule("DenyOtherInbound", "Inbound", 109, access="Deny", protocol="All"),
        _rule("DenyOtherOutbound", "Outbound", 4096, access="Deny", protocol="All"),
    ]


def response_for(role, endpoint_ips):
    """Build fresh synthetic REST evidence for a held closed runner."""
    host, data = PROFILES[role]
    send_progress = _rule("SendProgress", "Outbound", 100, "10.66.0.4/32", "10.66.0.5/32", "8443-8443")
    receive_progress = _rule("ReceiveProgress", "Inbound", 100, "10.66.0.4/32", "10.66.0.5/32", "8443-8443")
    subnet_rules = [
        *_deny_all(), send_progress, receive_progress,
        _rule("DenyObserverDataPlane", "Outbound", 105, "10.66.0.5/32", PE_SUBNET, access="Deny", protocol="All"),
        _rule("DenyObserverInstallHttps", "Outbound", 155, "10.66.0.5/32", "Internet", "443-443", access="Deny"),
        _rule("AllowHorizonDbPrivateEndpoint", "Outbound", 110, dest=PE_SUBNET, port="5432-5432"),
        _rule("AllowPrivateEndpointsHttps", "Outbound", 120, dest=PE_SUBNET, port="443-443"),
    ]
    nic_rules = _deny_all()
    if role == "a":
        nic_rules.append(dict(send_progress))
    if role == "observer":
        nic_rules.append(dict(receive_progress))
    for peer, priority, ip, port in RESULTS:
        send = _rule(f"SendResult-{peer}", "Outbound", priority, "10.66.0.4/32", ip + "/32", port)
        subnet_rules.extend([send, _rule(f"ReceiveResult-{peer}", "Inbound", priority, "10.66.0.4", ip, port)])
        if role == "a":
            nic_rules.append(dict(send))
        if role == peer:
            nic_rules.append(_rule("ReceiveResult", "Inbound", 102, "10.66.0.4", ip, port))
    for endpoint, priority, port in data:
        nic_rules.append(_rule(f"AllowPrivateEndpoint-{endpoint}", "Outbound", priority, host,
                               endpoint_ips[endpoint] + "/32", port))
    prefix = f"{NETWORK}/networkSecurityGroups/nsg-{ENV}"
    nic = f"{NETWORK}/networkInterfaces/nic-{ENV}-{role}-runner"
    return {"value": [
        {"networkSecurityGroup": {"id": prefix + "-runner"}, "association": {"subnet": {"id": SUBNET}},
         "effectiveSecurityRules": subnet_rules},
        {"networkSecurityGroup": {"id": prefix + f"-held-{role}"}, "association": {"networkInterface": {"id": nic}},
         "effectiveSecurityRules": nic_rules},
    ]}


def _find(rules, name):
    return next(rule for rule in rules if rule["name"] == f"securityRules/{name}")


def _default(name, direction, priority, source="0.0.0.0/0", dest="0.0.0.0/0", *, access="Allow"):
    return _rule(name, direction, priority, source, dest, access=access, protocol="All", kind="defaultSecurityRules")


def cli_response_for(role, endpoint_ips):
    """Recreate the CLI shapes seen in the SQL diagnostic with synthetic held rules."""
    response = response_for(role, endpoint_ips)
    internet = ["192.0.2.0/24", "2001:db8::/32"]
    group = f"rg-{ENV}"
    tags = {"Internet": internet, "AzurePlatformDNS": ["168.63.129.16/32"],
            "VirtualNetwork": ["10.66.0.0/24", "2001:db8:1::/48"],
            "AzureLoadBalancer": ["168.63.129.16/32", "2001:db8:2::1/128"]}
    for layer in response["value"]:
        layer["networkSecurityGroup"]["resourceGroup"] = group.upper()
        for ref in layer["association"].values():
            ref["resourceGroup"] = group
        layer["tagMap"] = deepcopy(tags)
        default = _default("AllowInternetOutBound", "Outbound", 65001, dest="Internet")
        default["expandedDestinationAddressPrefix"] = internet
        layer["effectiveSecurityRules"].append(default)
        for rule in layer["effectiveSecurityRules"]:
            for name in ("sourceAddressPrefix", "destinationAddressPrefix"):
                value = rule[name]
                rule[name + "es"] = ["0.0.0.0/0", "::/0"] if value == "0.0.0.0/0" else [value]
            for name in ("sourcePortRange", "destinationPortRange"):
                rule[name + "s"] = [rule[name]]
    destinations = ["2001:db8::1/128", "2001:db8::2/128"]
    admin = _rule("DefaultIPv6OutboundDeny", "Outbound", 0, "::/0", destinations[0], access="Deny", protocol="All")
    admin.update(sourceAddressPrefixes=["::/0"], destinationAddressPrefixes=destinations,
                 sourcePortRanges=["0-65535"], destinationPortRanges=["0-65535"])
    response["value"].append({
        "networkSecurityGroup": {}, "tagMap": tags, "effectiveSecurityRules": [admin],
        "association": {"networkManager": {"id": f"{NETWORK}/adminNetworkSecurityGroups/opaque-01",
                                           "resourceGroup": group}},
    })
    return response


class HeldEffectiveNsgTests(unittest.TestCase):
    def test_all_seven_profiles_with_no_default_rules_emitted(self):
        for role in PROFILES:
            with self.subTest(role=role):
                self.assertIsNone(check_effective_nsg(response_for(role, PINS), role=role, endpoint_ips=PINS))

    def test_cli_list_with_equivalent_selectors_and_optional_exact_associations(self):
        subnet, nic = response_for("a", PINS)["value"]
        subnet["association"]["networkInterface"] = {"id": nic["association"]["networkInterface"]["id"].upper()}
        nic["association"]["subnet"] = {"id": SUBNET.lower()}
        nic["association"]["networkManager"] = None
        nic["networkSecurityGroup"]["id"] = nic["networkSecurityGroup"]["id"].upper()
        db = _find(nic["effectiveSecurityRules"], "AllowPrivateEndpoint-db")
        db["destinationAddressPrefixes"] = [db.pop("destinationAddressPrefix")]
        db["expandedDestinationAddressPrefix"] = [PINS["db"]]
        db["destinationPortRanges"] = ["5432-5432"]
        db["sourceAddressPrefixes"] = ["10.66.0.4/32"]
        db["sourcePortRange"] = "*"
        https = _find(subnet["effectiveSecurityRules"], "AllowPrivateEndpointsHttps")
        https["sourceAddressPrefixes"] = ["0.0.0.0/0", "0.0.0.0/0"]
        observer_internet = _find(subnet["effectiveSecurityRules"], "DenyObserverInstallHttps")
        observer_internet["expandedDestinationAddressPrefix"] = ["13.104.0.0/13", "2001:db8::/32"]
        subnet["tagMap"] = {"Internet": ["13.104.0.0/13"]}
        self.assertIsNone(check_effective_nsg([nic, subnet], role="a", endpoint_ips=PINS))
        self.assertIsNone(check_effective_nsg(
            {"value": [nic, subnet], "nextLink": None}, role="a", endpoint_ips=PINS
        ))

    def test_real_cli_metadata_and_dual_stack_representation_on_all_seven_profiles(self):
        for role in PROFILES:
            with self.subTest(role=role):
                subnet, nic, admin = cli_response_for(role, PINS)["value"]
                check_effective_nsg([nic, admin, subnet], role=role, endpoint_ips=PINS)

    def test_administrative_layer_cannot_replace_required_layers_or_add_other_rules(self):
        subnet, nic, admin = cli_response_for("a", PINS)["value"]
        rule = admin["effectiveSecurityRules"][0]
        for evidence in (
            [subnet, admin], [nic, admin], [subnet, admin, admin], [subnet, nic, admin, admin],
            [subnet, nic, {**admin, "effectiveSecurityRules": []}],
            [subnet, nic, {**admin, "effectiveSecurityRules": [rule, rule]}],
            [subnet, nic, {**admin, "networkSecurityGroup": nic["networkSecurityGroup"]}],
            [subnet, nic, {**admin, "association": {**admin["association"], **nic["association"]}}],
        ):
            with self.subTest(evidence=evidence), self.assertRaises(ValueError):
                check_effective_nsg(evidence, role="a", endpoint_ips=PINS)

    def test_refuses_any_administrative_rule_not_the_scoped_ipv6_deny(self):
        for changes in (
            {"access": "AlwaysAllow"}, {"access": "Allow"}, {"priority": False}, {"protocol": "Tcp"},
            {"direction": "Inbound"}, {"name": "securityRules/CustomDeny"},
            {"sourceAddressPrefixes": ["::/0", "0.0.0.0/0"]}, {"sourceAddressPrefix": "*"},
            {"destinationPortRanges": ["443"]}, {"expandedDestinationAddressPrefix": ["2001:db8::1/128"]},
            {"destinationAddressPrefix": "::/0", "destinationAddressPrefixes": ["::/0"]},
            {"destinationAddressPrefix": "192.0.2.1/32", "destinationAddressPrefixes": ["192.0.2.1/32"]},
            {"destinationAddressPrefixes": ["2001:db8::1/128", "::ffff:192.0.2.1/128"]},
            {"destinationAddressPrefixes": ["2001:db8::1/128", "2001:db8::0001/128"]},
            {"destinationAddressPrefixes": ["2001:db8::2/128"]},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                response = cli_response_for("a", PINS)
                response["value"][2]["effectiveSecurityRules"][0].update(changes)
                check_effective_nsg(response, role="a", endpoint_ips=PINS)

    def test_cli_metadata_cannot_override_resource_scope(self):
        for layer, where, changes in (
            (0, "subnet", {"resourceGroup": "foreign"}),
            (1, "networkInterface", {"unknownField": None}),
            (0, "nsg", {"resourceGroup": None}),
            (2, "networkManager", {"id": f"{NETWORK.replace(ENV, 'foreign')}/adminNetworkSecurityGroups/a"}),
            (2, "networkManager", {"id": f"{NETWORK}/networkManagers/a"}),
            (2, "networkManager", {"id": f"{NETWORK}/adminNetworkSecurityGroups/a/child"}),
            (2, "tagMap", {"AzurePlatformDNS": ["192.0.2.1/32"]}),
            (2, "tagMap", {"UnknownTag": []}),
        ):
            with self.subTest(layer=layer, where=where, changes=changes), self.assertRaises(ValueError):
                response = cli_response_for("a", PINS)
                item = response["value"][layer]
                fields = (item["networkSecurityGroup"] if where == "nsg" else item["tagMap"] if where == "tagMap"
                          else item["association"][where])
                fields.update(changes)
                check_effective_nsg(response, role="a", endpoint_ips=PINS)

    def test_dual_stack_wildcard_cannot_replace_pinned_or_inconsistent_selectors(self):
        for layer, name, changes in (
            (0, "DenyOtherInbound", {"sourceAddressPrefixes": ["::/0"]}),
            (0, "DenyOtherInbound", {"sourceAddressPrefixes": ["0.0.0.0/0", "::/1"]}),
            (0, "DenyOtherInbound", {"sourceAddressPrefix": "::/0"}),
            (1, "AllowPrivateEndpoint-db", {"destinationAddressPrefixes": ["0.0.0.0/0", "::/0"]}),
            (1, "AllowPrivateEndpoint-db", {"sourceAddressPrefixes": ["10.66.0.4/32", "::/0"]}),
        ):
            with self.subTest(layer=layer, name=name, changes=changes), self.assertRaises(ValueError):
                response = cli_response_for("a", PINS)
                _find(response["value"][layer]["effectiveSecurityRules"], name).update(changes)
                check_effective_nsg(response, role="a", endpoint_ips=PINS)

    def test_optional_defaults_must_match_documented_rules(self):
        response = response_for("b", PINS)
        defaults = [
            _default("AllowVnetInBound", "Inbound", 65000, "VirtualNetwork", "VirtualNetwork"),
            _default("AllowAzureLoadBalancerInBound", "Inbound", 65001, "AzureLoadBalancer"),
            _default("DenyAllInBound", "Inbound", 65500, access="Deny"),
            _default("AllowVnetOutBound", "Outbound", 65000, "VirtualNetwork", "VirtualNetwork"),
            _default("AllowInternetOutBound", "Outbound", 65001, dest="Internet"),
            _default("DenyAllOutBound", "Outbound", 65500, access="Deny"),
        ]
        defaults[0]["expandedSourceAddressPrefix"] = ["10.66.0.0/24"]
        defaults[4]["expandedDestinationAddressPrefix"] = ["13.104.0.0/13"]
        response["value"][0]["effectiveSecurityRules"].extend(defaults)
        response["value"][1]["effectiveSecurityRules"].append(deepcopy(defaults[4]))
        check_effective_nsg(response, role="b", endpoint_ips=PINS)

        for changes in ({"priority": 95}, {"priority": 65002}, {"destinationAddressPrefix": "*"},
                        {"name": "defaultSecurityRules/Other"}, {"direction": "Inbound"}):
            with self.subTest(changes=changes):
                altered = deepcopy(response)
                altered["value"][1]["effectiveSecurityRules"][-1].update(changes)
                with self.assertRaises(ValueError):
                    check_effective_nsg(altered, role="b", endpoint_ips=PINS)

    def test_rejects_duplicate_foreign_extra_and_incomplete_layers(self):
        subnet, nic = response_for("a", PINS)["value"]
        foreign_nic = response_for("b", PINS)["value"][1]
        for evidence in (
            None, {}, {"value": None}, {"value": [subnet, nic], "nextLink": "omitted page"},
            {"value": [subnet, nic], "nextLink": 0}, {"value": [subnet, nic], "error": {}},
            [nic], [subnet, subnet], [subnet, nic, foreign_nic], [subnet, foreign_nic], [subnet, None],
            [subnet, {**nic, "effectiveSecurityRules": {}}],
        ):
            with self.subTest(evidence=type(evidence).__name__), self.assertRaises(ValueError):
                check_effective_nsg(evidence, role="a", endpoint_ips=PINS)

    def test_rejects_missing_wrong_and_unexpected_associations_on_either_layer(self):
        subnet, nic = response_for("a", PINS)["value"]
        nic_ref = nic["association"]["networkInterface"]
        subnet_ref = subnet["association"]["subnet"]
        foreign_nic = {"id": nic_ref["id"].replace("-a-runner", "-b-runner")}
        foreign_subnet = {"id": SUBNET.replace("snet-runner", "snet-private-endpoint")}
        for layer, association in (
            (0, None), (0, {"networkInterface": nic_ref}), (1, {"subnet": subnet_ref}),
            (0, {"subnet": foreign_subnet}), (1, {"networkInterface": foreign_nic}),
            (0, {"subnet": subnet_ref, "networkInterface": foreign_nic}),
            (1, {"networkInterface": nic_ref, "subnet": foreign_subnet}),
            (0, {"subnet": subnet_ref, "networkManager": {"id": f"{NETWORK}/networkManagers/foreign"}}),
            (1, {"networkInterface": nic_ref, "applicationSecurityGroup": None}),
            (1, {"networkInterface": nic_ref["id"]}), (0, {"subnet": {"id": []}}),
        ):
            with self.subTest(layer=layer, association=association):
                altered = deepcopy([subnet, nic])
                altered[layer]["association"] = association
                with self.assertRaises(ValueError):
                    check_effective_nsg(altered, role="a", endpoint_ips=PINS)

    def test_rejects_missing_duplicate_and_install_rules_on_either_layer(self):
        for layer, allow in ((0, "AllowPrivateEndpointsHttps"), (1, "AllowPrivateEndpoint-db")):
            for name in (allow, "DenyOtherInbound", "DenyOtherOutbound",
                         "AllowInstallInternetHttps", "AllowRunCommandAzureHttps", "duplicate", "malformed"):
                with self.subTest(layer=layer, name=name):
                    response = response_for("a", PINS)
                    rules = response["value"][layer]["effectiveSecurityRules"]
                    if name.startswith(("AllowInstall", "AllowRun")):
                        rules.append(_rule(name, "Outbound", 160, dest="Internet", port="443"))
                    elif name == "duplicate":
                        rules.append({**rules[0], "name": rules[0]["name"].upper()})
                    elif name == "malformed":
                        rules.append(None)
                    else:
                        rules.remove(_find(rules, name))
                    with self.assertRaises(ValueError):
                        check_effective_nsg(response, role="a", endpoint_ips=PINS)

    def test_rejects_widened_or_wrong_allow_and_deny_selectors(self):
        cases = [
            (0, "DenyOtherOutbound", {"access": "Allow"}),
            (0, "DenyOtherInbound", {"priority": 110}),
            (0, "DenyObserverDataPlane", {"destinationAddressPrefix": PINS["db"]}),
            (0, "DenyObserverInstallHttps", {"destinationAddressPrefix": "VirtualNetwork"}),
            (0, "DenyObserverInstallHttps", {"expandedDestinationAddressPrefix": ["not-an-address"]}),
            (1, "AllowPrivateEndpoint-db", {"destinationAddressPrefix": PE_SUBNET}),
            (1, "AllowPrivateEndpoint-db", {"destinationAddressPrefix": PINS["blob"]}),
            (1, "AllowPrivateEndpoint-db", {"destinationAddressPrefix": None}),
            (1, "AllowPrivateEndpoint-db", {"destinationPortRange": "5432-5433"}),
            (1, "AllowPrivateEndpoint-db", {"sourcePortRange": "123"}),
            (1, "AllowPrivateEndpoint-db", {"destinationPortRanges": ["5432", "443"]}),
            (1, "AllowPrivateEndpoint-db", {"destinationAddressPrefixes": [PINS["bus"]]}),
            (1, "AllowPrivateEndpoint-db", {"expandedDestinationAddressPrefix": [PINS["db"], PE_SUBNET]}),
            (1, "AllowPrivateEndpoint-db", {"expandedSourceAddressPrefix": "*"}),
            (1, "AllowPrivateEndpoint-db", {"sourceApplicationSecurityGroups": [{"id": "foreign"}]}),
            (1, "AllowPrivateEndpoint-db", {"direction": "Inbound"}),
            (1, "AllowPrivateEndpoint-db", {"sourceAddressPrefix": "*"}),
            (1, "AllowPrivateEndpoint-db", {"protocol": "Udp"}),
            (1, "AllowPrivateEndpoint-db", {"priority": 110.0}),
            (1, "AllowPrivateEndpoint-blob", {"priority": 110}),
        ]
        for layer, name, changes in cases:
            with self.subTest(layer=layer, rule=name, changes=changes):
                response = response_for("a", PINS)
                _find(response["value"][layer]["effectiveSecurityRules"], name).update(changes)
                with self.assertRaises(ValueError):
                    check_effective_nsg(response, role="a", endpoint_ips=PINS)

    def test_rejects_role_rule_mismatch_and_global_index_on_filtered_observer(self):
        for changes in ({"priority": 112}, {"destinationAddressPrefix": PINS["blob"]}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                response = response_for("bus-observer", PINS)
                _find(response["value"][1]["effectiveSecurityRules"], "AllowPrivateEndpoint-bus").update(changes)
                check_effective_nsg(response, role="bus-observer", endpoint_ips=PINS)
        denied = response_for("b", PINS)
        denied["value"][1]["effectiveSecurityRules"].append(
            _rule("AllowPrivateEndpoint-db", "Outbound", 110, "10.66.0.6", PINS["db"], "5432")
        )
        with self.assertRaises(ValueError):
            check_effective_nsg(denied, role="b", endpoint_ips=PINS)

    def test_binds_valid_but_different_pins_to_the_readback(self):
        changed = {**PINS, "bus": "10.66.0.125"}
        with self.assertRaises(ValueError):
            check_effective_nsg(response_for("bus-observer", PINS), role="bus-observer", endpoint_ips=changed)
        self.assertIsNone(check_effective_nsg(
            response_for("bus-observer", changed), role="bus-observer", endpoint_ips=changed
        ))

    def test_invalid_roles_and_noncanonical_or_unusable_pins_fail(self):
        self.assertIsNone(validate_endpoint_ips(PINS))
        for pins in (None, {}, [*PINS.values()], {**PINS, "extra": "10.66.0.70"},
                     {**PINS, "db": PINS["blob"]}, {**PINS, "db": 172097604},
                     *({**PINS, "db": ip} for ip in ("10.66.0.67", "10.66.0.127", "10.66.0.068",
                                                     "10.66.0.68/32", "::ffff:10.66.0.68", "10.66.0.4"))):
            with self.subTest(pins=pins), self.assertRaises(ValueError):
                validate_endpoint_ips(pins)
        for role in ("A", "other", None, []):
            with self.subTest(role=role), self.assertRaises(ValueError):
                check_effective_nsg(response_for("a", PINS), role=role, endpoint_ips=PINS)


if __name__ == "__main__":
    unittest.main()
