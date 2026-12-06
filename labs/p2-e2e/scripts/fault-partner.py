#!/usr/bin/env python3
"""Use the existing synthetic partner, withholding its post-journal reply."""

import importlib.util
from pathlib import Path
import sys
import time


ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("p2_partner", ROOT / "labs/p2-delivery/partner.py")
partner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(partner)


def hold_reply(conn, status, headers):
    if status == b"204 No Content":
        # The journal entry has already been fsynced. The harness kills the
        # dispatch process after seeing it, before the client request times out.
        time.sleep(8)
    else:
        original(conn, status, headers)


if __name__ == "__main__":
    original = partner.respond
    partner.respond = hold_reply
    raise SystemExit(partner.main([*sys.argv, "confirm"]))
