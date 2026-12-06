#!/usr/bin/env python3
"""Build only the source and SQL required by the isolated WORM guest."""

import argparse
import runpy
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
P2_BUNDLE = runpy.run_path(str(ROOT / "labs/p2-e2e/scripts/bundle.py"))
SOURCE_FILES = tuple(sorted((
    *(name for name in P2_BUNDLE["SOURCE_FILES"] if name.startswith(("Cargo.", "src/"))),
    "db/migrations/_0001_edi_schema.sql",
    "labs/p2-e2e/scripts/prepare-guest.sh",
    "labs/p3/audit-ddl/scripts/guest.py",
    "labs/p3/audit-ddl/scripts/statements.py",
    "labs/p3/audit-worm/scripts/probe.py",
    "labs/p3/audit-worm-horizondb/export/guest_run.py",
    "labs/p3/audit-worm-horizondb/export/worm_export.py",
    "labs/p3/audit-worm-horizondb/rust/orders.rs",
    "labs/p3/audit-worm-horizondb/sql/fixture.py",
    "labs/p3/audit-worm-horizondb/sql/guest.py",
    "labs/p3/audit-worm-horizondb/sql/install-checkpoint-body.sql",
    "labs/p3/audit-worm-horizondb/sql/managed.py",
    "labs/p3/audit/capture/_capture_objects.sql",
    "labs/p3/audit/capture/_capture_trigger.sql",
    "labs/p3/audit/export/checkpoint/_observation.sql",
    "labs/p3/audit/export/checkpoint/issue.py",
    "labs/p3/audit/export/checkpoint/observe-reader.sql",
    "labs/p3/audit/export/db/_blob_target.sql",
    "labs/p3/audit/export/db/_export_ledger.sql",
    "labs/p3/audit/export/db/_reconciliation.sql",
    "labs/p3/audit/export/export_batch.py",
)))


def build(output):
    return P2_BUNDLE["build"](ROOT, output, source_files=SOURCE_FILES)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args(argv)
    try:
        plan = build(args.output)
    except (OSError, ValueError):
        parser.exit(1, "WORM guest bundle rejected\n")
    print(f"WORM guest bundle sha256={plan['archive']['sha256']} scripts={len(plan['scripts'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
