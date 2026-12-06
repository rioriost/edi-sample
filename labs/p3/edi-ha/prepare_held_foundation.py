#!/usr/bin/env python3
"""Render exact held foundation ARM inputs for review, without calling Azure."""

import argparse
from datetime import timedelta
import os
from pathlib import Path
import re
import subprocess

from verify_held_foundation import (
    ENVIRONMENT, SUBSCRIPTION, _GROUP, _LOCATION, _TEMPLATE_HASH, _inventory, _lifecycle, _parameter_scope,
)
from watch import P2, Rejected, check, decode, emit, evidence_directory, object_fields, seal_record, utc_now


_PARAM_FILE = Path(__file__).resolve().parent / "infra" / "main.bicepparam"
_COMPILER = re.compile(r"0\.49\.2\.[0-9]+")


def prepare(directory, bicep, run, expires, *, clock=utc_now, compile_params=subprocess.run):
    start, stop = _lifecycle(run, expires)

    def require_window():
        now = clock()
        check(now < stop and start <= now + timedelta(hours=8), "foundation-review-window")

    require_window()
    check(bicep.is_absolute() and not directory.exists(), "foundation-review-paths")
    env = {key: os.environ[key] for key in ("HOME", "PATH") if key in os.environ}
    env.update(AZURE_ENV_NAME=ENVIRONMENT, AZURE_LOCATION=_LOCATION, AZURE_P3_EDI_HA_TOPOLOGY="held",
               AZURE_P3_EDI_HA_STAGE="foundation", AZURE_P3_EDI_HA_RUN_ID=run, AZURE_P3_EDI_HA_EXPIRES_AT=expires)
    result = compile_params([bicep, "build-params", "--no-restore", "--stdout", _PARAM_FILE],
                            env=env, capture_output=True, timeout=30)
    check(result.returncode == 0 and not result.stderr, "foundation-review-compile")
    check(len(result.stdout) <= 4 * 1024 * 1024, "foundation-review-output")
    wrapper = decode(result.stdout)
    object_fields(wrapper, "templateJson", "parametersJson", "templateSpecId")
    check(wrapper["templateSpecId"] is None and type(wrapper["templateJson"]) is str
          and type(wrapper["parametersJson"]) is str, "foundation-review-output")
    template = wrapper["templateJson"].encode("ascii")
    parameters = wrapper["parametersJson"].encode("ascii")
    check(0 < len(template) <= 2 * 1024 * 1024 and 0 < len(parameters) <= 8192, "foundation-review-output")
    params = _parameter_scope(decode(parameters))
    check(params["runId"] == run and params["expiresAt"] == expires, "foundation-review-lifecycle")
    doc = decode(template)
    check(doc["$schema"] == "https://schema.management.azure.com/schemas/2018-05-01/subscriptionDeploymentTemplate.json#"
          and doc["contentVersion"] == "1.0.0.0", "foundation-review-template")
    generator = doc["metadata"]["_generator"]
    check(generator["name"] == "bicep" and _COMPILER.fullmatch(generator["version"])
          and _TEMPLATE_HASH.fullmatch(generator["templateHash"]), "foundation-review-compiler")
    require_window()

    directory.mkdir(mode=0o700)
    with evidence_directory(directory) as fd:
        seal_record(fd, "template.json", template)
        seal_record(fd, "parameters.json", parameters)

    return {"version": 1, "status": "held-foundation-inputs-for-review", "subscription_id": SUBSCRIPTION,
            "resource_group_id": _GROUP, "location": _LOCATION, "deployment_stage": "foundation",
            "run_id": run, "expires_at": expires, "expected_create_count": len(_inventory(params)),
            "template_hash": generator["templateHash"], "template_sha256": P2.digest(template),
            "parameters_sha256": P2.digest(parameters)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--bicep", required=True, type=Path)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--expires-at", required=True)
    args = parser.parse_args(argv)
    try:
        emit(prepare(args.directory, args.bicep, args.run_id, args.expires_at))
        return 0
    except Rejected as exc:
        emit({"version": 1, "status": "rejected", "step": str(exc)})
    except (OSError, ValueError, KeyError, TypeError, RecursionError, P2.Failure, subprocess.TimeoutExpired):
        emit({"version": 1, "status": "rejected", "step": "foundation-review-invalid-input"})
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
