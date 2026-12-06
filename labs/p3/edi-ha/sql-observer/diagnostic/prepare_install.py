#!/usr/bin/env python3
"""Render a bounded, credential-free Run Command script for the install phase."""

import argparse
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import zlib


LAB = Path(__file__).resolve().parent
GUEST = LAB / "guest"
SQL_PIN = "33b6ee8b47bdbb48d337e17774e28ef372246b0f01a604ab84b477826d2ec1e8"
MAX_SCRIPT = 32 * 1024


def read(path, limit):
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if not 0 < len(raw) <= limit:
        raise ValueError("invalid input length")
    return raw


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def render(scope, ca, scope_pin, ca_pin, mirror_ipv4, challenge):
    ipv4 = ipaddress.IPv4Address(mirror_ipv4)
    if (not ipv4.is_global or ipv4.is_multicast or str(ipv4) != mirror_ipv4
            or not re.fullmatch(r"[a-f0-9]{32}", challenge)):
        raise ValueError("invalid mirror address or challenge")
    sql = read(LAB.parent / "managed" / "capability.sql", 4096)
    if (not 0 < len(scope) <= 4096 or not 0 < len(ca) <= 16384
            or (sha256(scope), sha256(ca), sha256(sql)) != (scope_pin, ca_pin, SQL_PIN)):
        raise ValueError("scope, CA or fixed SQL pin differs")
    launch = (f"SCOPE_SHA256={scope_pin}\nCA_SHA256={ca_pin}\n"
              f"SQL_SHA256={SQL_PIN}\nRESULT_CHALLENGE={challenge}\n").encode("ascii")
    assets = {"guest.py": read(GUEST / "guest.py", 65536), "ca.pem": ca,
              "capability.sql": sql, "scope.json": scope, "launch.env": launch}
    assets["guest.py"] = zlib.compress(assets["guest.py"], level=9)
    encoded = {name: base64.b64encode(raw).decode("ascii") for name, raw in assets.items()}
    unit = base64.b64encode(read(GUEST / "edi-sql-diagnostic.service", 4096)).decode("ascii")
    payload = {"assets": encoded, "unit": unit, "pins": {"scope": scope_pin, "ca": ca_pin, "sql": SQL_PIN},
               "packages": json.loads(read(GUEST / "client-packages.json", 4096)),
               "mirror_ipv4": mirror_ipv4, "challenge": challenge}
    script = (b"#!/bin/sh\nset -eu\numask 077\nexec /usr/bin/python3 -IB - <<'PY_SQL_INSTALL'\n"
              + read(GUEST / "install.py", 16384)
              + b"\nraise SystemExit(main(" + repr(payload).encode("ascii") + b"))\nPY_SQL_INSTALL\n")
    if len(script) > MAX_SCRIPT:
        raise ValueError("installer exceeds script size limit")
    return script


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--scope", type=Path, required=True)
    parser.add_argument("--scope-sha256", required=True)
    parser.add_argument("--ca", type=Path, required=True)
    parser.add_argument("--ca-sha256", required=True)
    parser.add_argument("--mirror-ipv4", required=True)
    parser.add_argument("--challenge", required=True)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        script = render(read(args.scope, 4096), read(args.ca, 16384), args.scope_sha256, args.ca_sha256,
                        args.mirror_ipv4, args.challenge)
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(script)
    except (OSError, ValueError) as err:
        parser.exit(1, f"SQL diagnostic install script rejected: {type(err).__name__}\n")
    print(f"p3-sqldiag-install-script size={len(script)} sha256={sha256(script)}")


if __name__ == "__main__":
    main()
