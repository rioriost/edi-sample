#!/usr/bin/env python3
"""Build an explicit, local source archive for the isolated EDI HA guest."""

import argparse
from pathlib import Path
import runpy


ROOT = Path(__file__).resolve().parents[3]
P2_BUNDLE = runpy.run_path(str(ROOT / "labs/p2-e2e/scripts/bundle.py"))
SOURCE_FILES = tuple(sorted((
    *P2_BUNDLE["SOURCE_FILES"],
    "src/bin/edi-p3-sql-observer.rs",
    "src/horizondb/p3_sql_observer.rs",
    *(
    f"labs/p3/edi-ha/{name}"
    for name in (
        "arm_observer.py", "attempt.py", "azure_reads.py", "blob_observer_reads.py", "blob_observer_results.py",
        "bus_observer_reads.py", "bus_observer_results.py", "bus_peek.py", "data_inventory_capture.py", "data_observer_access.py",
        "data_observer_results.py", "egress.py",
        "evidence_bridge.py", "guest_driver.py", "guest_preflight.py", "held_apply.py", "held_attempt.py", "held_broker.py",
        "held_credentials.py", "held_data_observer.py", "held_dispatch.py", "held_egress.py", "held_gateway.py",
        "held_partner.py", "held_partner_service.py", "held_sql_observer.py", "held_writer.py", "held_writer_leaf.py",
        "ingest_apply.py", "inventory.py",
        "inventory_source.py", "native_runtime.py",
        "p2_evidence.py", "prepare-sdk.sh", "private_calibration.py", "private_progress.py",
        "requirements-noble-amd64.lock", "sdk_runtime.py", "sql_reads.py", "watch.py",
        "sql-observer/inventory.sql", "observer_credential_channel.py", "observer_result_wire.py", "observer_runtime.py",
        "sql_observer_reads.py", "sql_observer_results.py",
        "worker_release.py", "worker_stop.py", "worker_task_gate.py", "writer_credential_channel.py",
    )
))))


def build(output):
    return P2_BUNDLE["build"](ROOT, output, source_files=SOURCE_FILES)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args(argv)
    try:
        plan = build(args.output)
    except (OSError, ValueError):
        parser.exit(1, "EDI HA bundle rejected\n")
    print(f"EDI HA bundle sha256={plan['archive']['sha256']} scripts={len(plan['scripts'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
