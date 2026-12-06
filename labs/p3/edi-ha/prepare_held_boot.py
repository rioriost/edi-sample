#!/usr/bin/env python3
"""Render seven pinned held-boot install scripts without contacting Azure."""

import argparse
from pathlib import Path
import sys

import held_boot_install as install
from held_closed_readback import _scope, _vm_name
from watch import P2, Rejected, check, emit, evidence_directory, load_sealed, seal_record


_LAB = Path(__file__).resolve().parent
_MAX_SCRIPT = 32 * 1024
_PROLOGUE = b"#!/bin/sh\nset -eu\numask 077\nexec /usr/bin/python3 -IB - <<'PY_HELD_BOOT_INSTALL'\n"


def _read_source(path):
    with path.open("rb") as stream:
        raw = stream.read(_MAX_SCRIPT + 1)
    check(0 < len(raw) <= _MAX_SCRIPT, "install-source-size")
    return raw


def prepare(scope_path, scope_pin, output):
    scope, _, _ = _scope(load_sealed(scope_path, limit=8192), scope_pin)
    check(scope["version"] == 2, "install-requires-v2-scope")
    assets = {name: _read_source(_LAB / name) for name in install._FILES}
    installer = _read_source(_LAB / "held_boot_install.py")
    scripts, hosts = {}, {}
    for role, host in sorted(scope["hosts"].items()):
        args = (_vm_name(role), scope["not_before"], host["challenge"], scope_pin, assets)
        script = (_PROLOGUE + installer + b"\nraise SystemExit(install_main"
                  + repr(args).encode("ascii") + b")\nPY_HELD_BOOT_INSTALL\n")
        check(len(script) <= _MAX_SCRIPT and script.count(b"\nPY_HELD_BOOT_INSTALL\n") == 1,
              "install-script-size-or-framing")
        scripts[f"{role}.sh"] = script
        hosts[role] = {"vm_id": host["vm_id"], "size": len(script), "sha256": P2.digest(script)}
    manifest = {"version": 2, "scope_sha256": scope_pin, "deployment_run": scope["deployment_run"],
                "assets": {name: P2.digest(raw) for name, raw in assets.items()},
                "installer_sha256": P2.digest(installer), "hosts": hosts}
    output.mkdir(mode=0o700)
    with evidence_directory(output) as fd:
        for name, script in scripts.items():
            seal_record(fd, name, script)
        seal_record(fd, "manifest.json", P2.json_bytes(manifest) + b"\n")
    return manifest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("scope", type=Path)
    parser.add_argument("scope_sha256")
    parser.add_argument("output", type=Path)
    args = parser.parse_args(argv)
    try:
        emit(prepare(args.scope, args.scope_sha256, args.output))
        return 0
    except Rejected as exc:
        emit({"version": 2, "status": "rejected", "step": str(exc)})
    except (OSError, ValueError, KeyError, TypeError, RecursionError, P2.Failure):
        emit({"version": 2, "status": "rejected", "step": "install-scope-or-output"})
    return 1


if __name__ == "__main__":
    sys.exit(main())
