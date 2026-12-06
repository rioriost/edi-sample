#!/usr/bin/env python3
"""Collect only readbacks for an independently operated, identity-free held boot."""

import argparse
import ast
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import timedelta
import os
from pathlib import Path
import subprocess
from threading import Event
import time

from held_closed_readback import (
    EFFECTIVE_LIMIT, ENVIRONMENT, LOG_LIMIT, SUBSCRIPTION, _COMPUTE, _MARKER,
    _baseline, _boot, _effective, _group, _inventory, _nic_id, _power_state, _scope, _timeline, _vm, _vm_name,
    verify,
)
from watch import P2, Rejected, check, decode, emit, evidence_directory, load_sealed, object_fields, seal_record, utc_now, wall_text


_GROUP_ARGS = ("--resource-group", f"rg-{ENVIRONMENT}")
_PHASES = ("before", "running", "deallocated")
_STOP_RESERVE = timedelta(seconds=120)
_JSON_LIMIT = 128 * 1024
_SERIAL_LIMIT = 4 * LOG_LIMIT + 16


def _read_az(command, target, *, timeout, limit, output):
    args = ("az", *command, *target, "--subscription", SUBSCRIPTION, "--only-show-errors", "--output", output)
    try:
        result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout, check=True)
    except (OSError, subprocess.SubprocessError):
        raise Rejected(f"closed-azure-{'-'.join(command)}") from None
    check(0 < len(result.stdout) <= limit, "closed-azure-output-size")
    return result.stdout


def _serial(raw):
    if raw.startswith((b"b'", b'b"')):
        try:
            literal = raw.rstrip(b"\r\n")
            check(b"\n" not in literal and b"\r" not in literal, "closed-serial-format")
            raw = ast.literal_eval(literal.decode("ascii"))
        except (ValueError, SyntaxError, RecursionError):
            raise Rejected("closed-serial-format") from None
    check(type(raw) is bytes and 0 < len(raw) <= LOG_LIMIT, "closed-serial-size")
    return raw


def _capture_host(phase, role, host, endpoint_ips, read, wait, seal, *, version=1):
    vm_target = ("--ids", f"{_COMPUTE}/{_vm_name(role)}")
    nic_target = ("--ids", _nic_id(role))
    times = {}

    def remember(suffix, raw, stamp=None, field=None):
        seal(f"{role}.{suffix}", raw)
        if field is not None:
            times[field] = wall_text(stamp)

    def vm(field, power):
        raw, stamp = read(("vm", "get-instance-view"), vm_target)
        _vm(decode(raw), role, host["vm_id"], power=power, allow_updating=(power == "running"))
        remember(f"{field.replace('_', '-')}.json", raw, stamp, field)

    def await_running():
        while True:
            raw, stamp = read(("vm", "get-instance-view"), vm_target)
            view = decode(raw)
            _vm(view, role, host["vm_id"], allow_updating=True)
            state = _power_state(view)
            if state == "PowerState/running":
                remember("running.json", raw, stamp, "running")
                return
            check(state in (None, "PowerState/deallocated", "PowerState/starting"),
                  "closed-vm-power")
            wait()

    def serial(cli_suffix):
        raw, stamp = read(("vm", "boot-diagnostics", "get-boot-log"), vm_target,
                          output="tsv", limit=_SERIAL_LIMIT)
        try:
            log = _serial(raw)
        except Rejected:
            remember(cli_suffix, raw)
            raise
        return raw, log, stamp

    try:
        if phase == "before":
            raw, log, stamp = serial("before.boot-cli.tsv")
            remember("before.boot.log", log, stamp, "serial_before")
            if raw != log:
                remember("before.boot-cli.tsv", raw)
            _baseline(log)
            vm("before", "deallocated")
        elif phase == "running":
            await_running()
            raw, stamp = read(("network", "nic", "list-effective-nsg"), nic_target, timeout=60, limit=EFFECTIVE_LIMIT)
            remember("effective-nsg.json", raw, stamp, "effective_nsg")
            _effective(raw, role, endpoint_ips)
            saved_first = False
            while True:
                raw, log, stamp = serial("boot-cli.tsv")
                if _MARKER in log:
                    remember("boot.log", log, stamp, "serial")
                    if raw != log:
                        remember("boot-cli.tsv", raw)
                    _boot(log, host["challenge"], version)
                    break
                if not saved_first:
                    remember("boot-first-cli.tsv", raw)
                    saved_first = True
                wait()
            vm("running_confirmed", "running")
        else:
            vm("deallocated", "deallocated")
    except Rejected as exc:
        raise Rejected(f"{role}:{exc}") from None
    except (ValueError, KeyError, TypeError, RecursionError, P2.Failure):
        raise Rejected(f"{role}:closed-capture") from None
    return times


def collect(phase, directory, scope_sha256, *, scope_path=None, az=_read_az, clock=utc_now,
            monotonic=time.monotonic, sleep=time.sleep):
    check(phase in _PHASES and (scope_path is not None) == (phase == "before"), "closed-collector-phase")
    pending = directory / "pending"
    if phase == "before":
        scope_raw = load_sealed(scope_path, limit=8192)
    else:
        with evidence_directory(pending) as fd:
            scope_raw = load_sealed("scope.json", dir_fd=fd, limit=8192)
    scope, start, stop = _scope(scope_raw, scope_sha256)
    wall_origin = clock()
    mono_origin = monotonic()
    cutoff = stop if phase == "deallocated" else stop - _STOP_RESERVE
    check(start <= wall_origin < cutoff, "closed-collector-window")
    cancelled = Event()

    def time_left():
        check(not cancelled.is_set(), "closed-collector-cancelled")
        stamp = clock()
        elapsed = monotonic() - mono_origin
        remaining = min((cutoff - stamp).total_seconds(), (cutoff - wall_origin).total_seconds() - elapsed)
        check(stamp >= wall_origin and elapsed >= 0 and remaining > 0, "closed-collector-cutoff")
        return remaining, stamp

    def read(command, target, *, timeout=25, limit=_JSON_LIMIT, output="json"):
        remaining, _ = time_left()
        raw = az(command, target, timeout=min(timeout, remaining), limit=limit, output=output)
        _, stamp = time_left()
        return raw, stamp

    def wait():
        sleep(min(2, time_left()[0]))

    if phase == "before":
        directory.mkdir(mode=0o700)
        pending.mkdir(mode=0o700)
    with evidence_directory(directory) as root_fd, evidence_directory(pending) as fd:
        if phase == "before":
            seal_record(fd, "scope.json", scope_raw)
        prior_times = {}
        for earlier in _PHASES[:_PHASES.index(phase)]:
            try:
                complete = load_sealed(f"{earlier}.complete.json", dir_fd=fd, limit=4096)
            except FileNotFoundError:
                raise Rejected(f"closed-{earlier}-capture-required") from None
            payload = decode(complete)
            object_fields(payload, *scope["hosts"])
            prior_times[earlier] = payload
        seal_record(fd, f"{phase}.attempted", (wall_text(wall_origin) + "\n").encode("ascii"))

        group, _ = read(("group", "show"), ("--name", f"rg-{ENVIRONMENT}"))
        _group(decode(group), scope)
        seal_record(fd, f"{phase}.group.json", group)
        inventory, _ = read(("vm", "list"), _GROUP_ARGS)
        _inventory(decode(inventory), scope, allow_updating=phase == "running")
        seal_record(fd, f"{phase}.inventory.json", inventory)

        def seal_host_record(name, raw):
            seal_record(fd, name, raw)

        times = {}
        with ThreadPoolExecutor(max_workers=len(scope["hosts"])) as threads:
            jobs = {threads.submit(_capture_host, phase, role, host, scope["endpoint_ips"], read, wait,
                                   seal_host_record, version=scope["version"]): role
                    for role, host in scope["hosts"].items()}
            try:
                for job in as_completed(jobs):
                    times[jobs[job]] = job.result()
            except BaseException:
                cancelled.set()
                raise

        if phase == "deallocated":
            for role in scope["hosts"]:
                timeline = {**prior_times["before"][role], **prior_times["running"][role], **times[role]}
                _timeline(timeline, start, stop)
                seal_record(fd, f"{role}.timeline.json", P2.json_bytes(timeline))
            result = verify(pending, scope_sha256)
            time_left()
            os.rename("pending", "verified", src_dir_fd=root_fd, dst_dir_fd=root_fd)
            os.fsync(root_fd)
            return result
        time_left()
        seal_record(fd, f"{phase}.complete.json", P2.json_bytes(times))
        return {"version": 1, "status": f"closed-{phase}-captured", "scope_sha256": scope_sha256}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("phase", choices=_PHASES)
    parser.add_argument("directory", type=Path)
    parser.add_argument("scope_sha256")
    parser.add_argument("--scope", type=Path, help="sealed scope input, required only for before")
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        emit(collect(args.phase, args.directory, args.scope_sha256, scope_path=args.scope))
        return 0
    except Rejected as exc:
        emit({"version": 1, "status": "rejected", "step": str(exc)})
    except FileExistsError:
        emit({"version": 1, "status": "rejected", "step": "closed-phase-already-attempted"})
    except (OSError, ValueError, KeyError, TypeError, RecursionError, P2.Failure):
        emit({"version": 1, "status": "rejected", "step": "closed-collector-input-or-response"})
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
