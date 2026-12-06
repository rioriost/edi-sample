#!/usr/bin/env python3
"""Build the allowlisted source package for the isolated PITR runner."""

import argparse
from pathlib import Path
import runpy


ROOT = Path(__file__).resolve().parents[2]
SOURCE_FILES = tuple(sorted((
    "Cargo.lock",
    "Cargo.toml",
    "db/migrations/0001_p2_edi.sql",
    "db/migrations/_0001_edi_schema.sql",
    "exercises/p3-pitr/bootstrap.sql",
    "exercises/p3-pitr/connection.rs",
    "exercises/p3-pitr/fingerprint.sql",
    "exercises/p3-pitr/fixture.rs",
    "exercises/p3-pitr/main.rs",
    "exercises/p3-pitr/recovery.rs",
    "exercises/p3-pitr/schema.sql",
    "labs/p2-e2e/scripts/prepare-guest.sh",
    "labs/p3/edi-ha/sql-observer/inventory.sql",
    "labs/p3/ha-pitr/scripts/guest.py",
    "labs/p3/recovery/derive_checkpoints.py",
    "labs/p3/recovery/project_suppression.py",
    "labs/p3/recovery/verify_recovery.py",
    "src/broker.rs",
    "src/deployment_profile.rs",
    "src/domain.rs",
    "src/horizondb.rs",
    "src/lib.rs",
    "src/pipeline.rs",
    "src/raw.rs",
    "src/tenancy.rs",
)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    bundle = runpy.run_path(str(ROOT / "labs/p2-e2e/scripts/bundle.py"))
    try:
        plan = bundle["build"](ROOT, args.output, source_files=SOURCE_FILES)
    except (OSError, ValueError):
        parser.exit(1, "PITR guest bundle rejected\n")
    print(f"PITR guest bundle sha256={plan['archive']['sha256']} scripts={len(plan['scripts'])}")


if __name__ == "__main__":
    main()
