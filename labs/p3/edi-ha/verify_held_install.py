#!/usr/bin/env python3
"""Verify reviewed held install media and captured Action Run Command results offline."""

import argparse
from datetime import datetime, timezone
from pathlib import Path
import re

from held_boot_install import _FILES
from held_closed_readback import _group, _inventory, _scope, _vm, _vm_name
from prepare_held_boot import _MAX_SCRIPT
from watch import P2, Rejected, check, decode, emit, evidence_directory, load_sealed, object_fields, time_utc


_SHA = re.compile(r"[a-f0-9]{64}")
_STDOUT = "ComponentStatus/StdOut/succeeded"
_STDERR = "ComponentStatus/StdErr/succeeded"
_COMBINED = "ProvisioningState/succeeded"
_MODEL_LIMIT = 128 * 1024
_RESULT_LIMIT = 16 * 1024


def _digest(value):
    return isinstance(value, str) and bool(_SHA.fullmatch(value))


def _action(response, expected):
    check(isinstance(response, dict) and response.keys() <= {"value", "error"}
          and response.get("error") is None, "install-action-response")
    statuses = response.get("value")
    check(isinstance(statuses, list) and 1 <= len(statuses) <= 2 and all(
        isinstance(entry, dict) and entry.get("level") == "Info"
        and isinstance(entry.get("code"), str) and isinstance(entry.get("message"), str)
        for entry in statuses
    ), "install-action-status")
    messages = {entry["code"]: entry["message"] for entry in statuses}
    line = re.escape(expected)
    if len(statuses) == 2 and messages.keys() == {_STDOUT, _STDERR}:
        clean = re.fullmatch(line + r"(?:\r?\n)?", messages[_STDOUT]) and messages[_STDERR] == ""
    elif len(statuses) == 1 and messages.keys() == {_COMBINED}:
        clean = re.fullmatch(r"Enable succeeded: ?\r?\n(?:\r?\n)?\[stdout\]\r?\n" + line
                             + r"\r?\n(?:\r?\n)?\[stderr\](?:\r?\n)?", messages[_COMBINED])
    else:
        clean = False
    check(clean, "install-action-receipt")


def _manifest(doc, scope, scope_pin):
    object_fields(doc, "version", "scope_sha256", "deployment_run", "installer_sha256", "assets", "hosts")
    check(type(doc["version"]) is int and doc["version"] == 2
          and doc["scope_sha256"] == scope_pin and doc["deployment_run"] == scope["deployment_run"]
          and _digest(doc["installer_sha256"]), "install-manifest")
    object_fields(doc["assets"], *_FILES)
    check(all(map(_digest, doc["assets"].values())), "install-assets")
    object_fields(doc["hosts"], *scope["hosts"])
    for role, host in doc["hosts"].items():
        object_fields(host, "vm_id", "size", "sha256")
        check(host["vm_id"] == scope["hosts"][role]["vm_id"] and _digest(host["sha256"])
              and type(host["size"]) is int and 0 < host["size"] <= _MAX_SCRIPT, f"{role}:install-media")


def _running(vm, role, vm_id):
    _vm(vm, role, vm_id, power="running")
    codes = [item["code"].casefold() for item in vm["instanceView"]["statuses"]]
    check([code for code in codes if code.startswith("powerstate/")] == ["powerstate/running"]
          and [code for code in codes if code.startswith("provisioningstate/")] in
          ([], ["provisioningstate/succeeded"]), "install-vm-status-conflict")


def verify(directory, scope_pin, manifest_pin, install_pin):
    with evidence_directory(directory) as fd:
        def read(name, pin, limit):
            check(_digest(pin), "install-record-pin")
            raw = load_sealed(name, dir_fd=fd, limit=limit)
            check(P2.digest(raw) == pin, "install-record-digest")
            return raw

        scope, cutoff, _ = _scope(read("scope.json", scope_pin, 8192), scope_pin)
        check(scope["version"] == 2, "install-requires-v2-scope")
        manifest = decode(read("manifest.json", manifest_pin, 8192))
        _manifest(manifest, scope, scope_pin)
        install = decode(read("install.json", install_pin, 16384))
        object_fields(install, "version", "scope_sha256", "manifest_sha256", "baseline_at",
                      "group_sha256", "inventory_sha256", "hosts")
        check(type(install["version"]) is int and install["version"] == 2
              and install["scope_sha256"] == scope_pin and install["manifest_sha256"] == manifest_pin,
              "install-record-scope")
        run_minute = datetime.strptime(scope["deployment_run"], "p3-ediha-%Y%m%dt%H%Mz").replace(tzinfo=timezone.utc)
        baseline = time_utc(install["baseline_at"])
        check(run_minute <= baseline < cutoff, "install-baseline-window")
        _group(decode(read("group.json", install["group_sha256"], _MODEL_LIMIT)), scope, stage="install")
        _inventory(decode(read("inventory.json", install["inventory_sha256"], _MODEL_LIMIT)), scope)
        object_fields(install["hosts"], *scope["hosts"])

        verified = {}
        for role, host in scope["hosts"].items():
            try:
                record, media = install["hosts"][role], manifest["hosts"][role]
                times = ("before_at", "action_started_at", "action_returned_at", "after_at")
                object_fields(record, *times, "before_sha256", "response_sha256", "after_sha256",
                              "script_sha256", "exit_code")
                before, started, returned, after = (time_utc(record[field]) for field in times)
                check(baseline <= before < started < returned < after < cutoff, "install-action-window")
                check(type(record["exit_code"]) is int and record["exit_code"] == 0, "install-action-exit")
                check(record["script_sha256"] == media["sha256"]
                      and len(read(f"{role}.sh", media["sha256"], _MAX_SCRIPT)) == media["size"], "install-media")
                vm_id = host["vm_id"]
                for phase in ("before", "after"):
                    _running(decode(read(f"{role}.{phase}.json", record[f"{phase}_sha256"], _MODEL_LIMIT)), role, vm_id)
                response_pin = record["response_sha256"]
                line = f"p3-held-boot-install-ok host={_vm_name(role)} challenge={host['challenge']} scope_sha256={scope_pin}"
                _action(decode(read(f"{role}.result.json", response_pin, _RESULT_LIMIT)), line)
                verified[role] = {"vm_id": vm_id, "script_sha256": media["sha256"], "response_sha256": response_pin}
            except Rejected as exc:
                raise Rejected(f"{role}:{exc}") from None
            except (OSError, ValueError, KeyError, TypeError, RecursionError, P2.Failure):
                raise Rejected(f"{role}:install-capture") from None
    return {"version": 2, "status": "held-install-readbacks-verified", "deployment_run": scope["deployment_run"],
            "scope_sha256": scope_pin, "manifest_sha256": manifest_pin, "install_sha256": install_pin, "hosts": verified}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("directory", type=Path)
    parser.add_argument("scope_sha256")
    parser.add_argument("manifest_sha256")
    parser.add_argument("install_sha256")
    args = parser.parse_args(argv)
    try:
        emit(verify(args.directory, args.scope_sha256, args.manifest_sha256, args.install_sha256))
        return 0
    except Rejected as exc:
        emit({"version": 2, "status": "rejected", "step": str(exc)})
    except (OSError, ValueError, KeyError, TypeError, RecursionError, P2.Failure):
        emit({"version": 2, "status": "rejected", "step": "install-scope-or-capture"})
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
