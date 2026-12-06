#!/usr/bin/env python3
"""Install or verify the held host's root-only IPv4 IMDS egress guard."""

import argparse
import json
import os
import subprocess
import sys


_NFT = "/usr/sbin/nft"
_TABLE = {"family": "inet", "name": "edi_held_imds"}
_CHAIN = {"family": _TABLE["family"], "table": _TABLE["name"], "name": "output"}
_RULE = {"family": _CHAIN["family"], "table": _CHAIN["table"], "chain": _CHAIN["name"]}
_DESTINATION = {
    "match": {
        "left": {"payload": {"protocol": "ip", "field": "daddr"}},
        "op": "==",
        "right": "169.254.169.254",
    },
}
_EXPECTED = [
    {"table": _TABLE},
    {"chain": {**_CHAIN, "type": "filter", "hook": "output", "prio": 0, "policy": "accept"}},
    {"rule": {**_RULE, "expr": [
        _DESTINATION, {"match": {"left": {"meta": {"key": "skuid"}}, "op": "==", "right": 0}},
        {"return": None},
    ]}},
    {"rule": {**_RULE, "expr": [_DESTINATION, {"drop": None}]}},
]
_INSTALL = """\
create table inet edi_held_imds
add chain inet edi_held_imds output { type filter hook output priority 0; policy accept; }
add rule inet edi_held_imds output ip daddr 169.254.169.254 meta skuid 0 return
add rule inet edi_held_imds output ip daddr 169.254.169.254 drop
"""


class FirewallError(RuntimeError):
    pass


def _nft(*args, batch=None):
    try:
        result = subprocess.run(
            [_NFT, *args], input=batch, text=True, capture_output=True, check=True, timeout=5,
            cwd="/", env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"},
        )
    except (OSError, UnicodeError, subprocess.SubprocessError):
        raise FirewallError("nft command failed or timed out") from None
    return result.stdout


def _unique(items):
    result = {}
    for key, value in items:
        if key in result:
            raise FirewallError("invalid nft readback")
        result[key] = value
    return result


def _read(kind, *table):
    try:
        output = json.loads(_nft("--json", "--numeric", "list", kind, _TABLE["family"], *table),
                            object_pairs_hook=_unique)
        meta, *entries = output["nftables"]
        if type(meta["metainfo"]["json_schema_version"]) is not int or meta["metainfo"]["json_schema_version"] != 1:
            raise FirewallError("unsupported nft JSON schema")
        for entry in entries:
            if type(entry) is not dict or len(entry) != 1:
                raise FirewallError("invalid nft readback")
            value = next(iter(entry.values()))
            if type(value) is not dict:
                raise FirewallError("invalid nft readback")
            if "handle" in value and (type(value.pop("handle")) is not int):
                raise FirewallError("invalid nft readback")
        return entries
    except (KeyError, ValueError, TypeError, RecursionError):
        raise FirewallError("invalid nft readback") from None


def check_firewall(*, install=False):
    if sys.platform != "linux" or os.getresuid() != (0, 0, 0):
        raise FirewallError("requires Linux with real, effective and saved UID 0")
    if install:
        tables = _read("tables")
        names = set()
        for entry in tables:
            value = entry.get("table")
            if not isinstance(value, dict) or value.get("family") != _TABLE["family"] or type(value.get("name")) is not str:
                raise FirewallError("invalid nft table inventory")
            if value["name"] in names:
                raise FirewallError("invalid nft table inventory")
            names.add(value["name"])
        if _TABLE["name"] not in names:
            # Exclusive create in one transaction; never flush an existing table.
            _nft("--file", "-", batch=_INSTALL)
    if json.dumps(_read("table", _TABLE["name"]), sort_keys=True) != json.dumps(_EXPECTED, sort_keys=True):
        raise FirewallError("IMDS egress guard does not match the reviewed rules")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--install", action="store_true", help="create the guard if absent; never replace it")
    args = parser.parse_args(argv)
    try:
        check_firewall(install=args.install)
    except FirewallError as exc:
        parser.exit(1, f"held-imds-firewall: {exc}\n")
    print("held-imds-firewall: verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
