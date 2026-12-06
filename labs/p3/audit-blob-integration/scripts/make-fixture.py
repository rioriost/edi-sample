#!/usr/bin/env python3
"""Package only the synthetic P3 exporter lab files for guest Run Command."""

import argparse
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "labs/p2-e2e/scripts"))
from bundle import build


FILES = (
    "db/migrations/0001_p2_edi.sql",
    "db/migrations/_0001_edi_schema.sql",
    "labs/p3/audit-blob-integration/scripts/fixture.py",
    "labs/p3/audit-blob-integration/scripts/run-fixture.sh",
    "labs/p3/audit/capture/001_capture.sql",
    "labs/p3/audit/capture/_capture_objects.sql",
    "labs/p3/audit/capture/_capture_trigger.sql",
    "labs/p3/audit/export/db/002_export_ledger.sql",
    "labs/p3/audit/export/db/003_blob_target.sql",
    "labs/p3/audit/export/db/_export_ledger.sql",
    "labs/p3/audit/export/db/_blob_target.sql",
    "labs/p3/audit/export/export_batch.py",
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path, metavar="NEW_DIRECTORY")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        plan = build(ROOT, args.output, guest_root=Path("/var/lib/edi-p3-export"), source_files=FILES)
    except (OSError, ValueError):
        parser.exit(1, "cannot create private P3 fixture bundle\n")
    print(f"P3 fixture sha256={plan['archive']['sha256']} scripts={len(plan['scripts'])}")


if __name__ == "__main__":
    main()
