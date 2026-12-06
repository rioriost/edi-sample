#!/usr/bin/env python3
"""Project recovery suppression evidence from a bounded synthetic SQL inventory."""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

from verify_recovery import InvalidEvidence, fields, read, require


TENANTS = ("edi_tenant_a", "edi_tenant_b")
KEY = re.compile(r"[A-Za-z0-9_-]{1,64}")
ATTEMPT_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
MAX_ROWS = 64


def inventory_rows(value, width):
    require(type(value) is list and len(value) <= MAX_ROWS, "invalid or incomplete SQL inventory")
    for row in value:
        require(type(row) is list and len(row) == width, "invalid SQL inventory row")
        tenant, agreement, key, *detail = row
        require(tenant in TENANTS and agreement == "order-v1" and type(key) is str and KEY.fullmatch(key),
                "delivery is outside the synthetic inventory scope")
        yield (tenant, agreement, key), detail


def logical_id(key):
    framed = json.dumps(key, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return hashlib.sha256(framed).hexdigest()


def project(tables):
    fields(tables, "delivery delivery_attempt ack", "unexpected SQL inventory fields")
    deliveries, acknowledgments = {}, {}
    attempts, seen_attempts = set(), set()
    for key, (state,) in inventory_rows(tables["delivery"], 4):
        require(key not in deliveries, "duplicate delivery row")
        require(state in ("queued", "unknown", "transport_confirmed"), "invalid or active delivery state")
        deliveries[key] = state
    for key, (attempt,) in inventory_rows(tables["delivery_attempt"], 4):
        require(key in deliveries and key not in attempts and type(attempt) is str
                and ATTEMPT_ID.fullmatch(attempt) and attempt != "00000000-0000-0000-0000-000000000000"
                and attempt not in seen_attempts, "orphaned, malformed or duplicate delivery attempt")
        attempts.add(key)
        seen_attempts.add(attempt)
    for key, (kind, accepted) in inventory_rows(tables["ack"], 5):
        require(key in attempts and kind in ("transport", "functional", "business")
                and (key, kind) not in acknowledgments and type(accepted) is bool,
                "orphaned, malformed or duplicate acknowledgment")
        acknowledgments[key, kind] = accepted

    confirmed, held = [], []
    for key, state in deliveries.items():
        require((key in attempts) == (state != "queued"), "delivery state conflicts with its attempt")
        transport = acknowledgments.get((key, "transport"))
        if state == "transport_confirmed":
            require(transport is True, "confirmed delivery lacks an accepted transport acknowledgment")
            confirmed.append(logical_id(key))
        else:
            require(transport is None, "nonconfirmed delivery has a transport acknowledgment")
            if state == "unknown":
                held.append(logical_id(key))
    return {"heldUnknownDeliveries": sorted(held), "retainedConfirmedDeliveries": sorted(confirmed)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("tables", type=Path)
    args = parser.parse_args(argv)
    try:
        result = project(read(args.tables))
    except InvalidEvidence as exc:
        print(f"P3 suppression projection blocked: {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError, RecursionError):
        print("P3 suppression projection blocked: SQL inventory could not be read as JSON", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
