#!/usr/bin/env python3
"""Calibrate pre-terminal Azure VM Run Command output; never sends a write."""

import argparse
from datetime import timedelta
import re
import subprocess
import time

from arm_observer import ARM, RUN, SUBSCRIPTION, az_get, id_is, resource_props
from watch import P2, Parser, Rejected, check, decode, emit, time_utc, utc_now, wall_text


ENV = "edi-horizondb-p3-edi-ha"
GROUP_ID = f"/subscriptions/{SUBSCRIPTION}/resourceGroups/rg-{ENV}"
VM_ID = GROUP_ID + f"/providers/Microsoft.Compute/virtualMachines/vm-{ENV}-a"
API = "2024-11-01"
PREFIX = "edi-p3-edi-ha-cal/v1"
MAX_AGE = timedelta(seconds=4)
SPACING = 16
WARMUP = 10
POINTS = 3
MARKER = re.compile(rf"{re.escape(PREFIX)} ([0-9a-f-]{{36}}) ([1-3]) (\S+)")
WAITING = {"Unknown", "Pending"}


def command(nonce):
    check(P2.uuid_is_canonical(nonce), "calibration-nonce")
    return VM_ID + "/runCommands/p3-cal-" + nonce


def render(nonce):
    command(nonce)
    return f"""#!/bin/bash
set -euo pipefail
export LC_ALL=C
sleep {WARMUP}
for sample in 1 2 3; do
    printf '{PREFIX} {nonce} %s %s\\n' "$sample" "$(date -u '+%Y-%m-%dT%H:%M:%S.%6NZ')"
    sleep {SPACING}
done
"""


class Observation:
    def __init__(self, nonce):
        self.nonce, self.resource = nonce, command(nonce)
        self.points = {}
        self.last = None
        self.started = None

    def read(self, row, at):
        check(self.last is None or self.last < at, "calibration-clock")
        self.last = at
        p = resource_props(row, self.resource)
        check(row["location"] == "japaneast" and p["source"]["script"] == render(self.nonce)
              and p["asyncExecution"] is True and p["timeoutInSeconds"] == 75
              and not any(p.get(key) for key in ("outputBlobUri", "errorBlobUri", "runAsUser",
                                                 "parameters", "protectedParameters")),
              "calibration-command")
        view = p.get("instanceView") or {}
        state = view.get("executionState", "Unknown")
        output = view.get("output") or ""
        check(isinstance(output, str) and output.isascii() and len(output) <= 4096
              and not view.get("error"), "calibration-output")
        if state in WAITING:
            check(self.started is None and not output, "calibration-state")
            return None
        check(state in {"Running", "Succeeded"}, "calibration-state")
        started = time_utc(normalize_arm_time(view["startTime"]))
        check(started <= at and (self.started is None or self.started == started), "calibration-start")
        self.started = started
        lines = output.splitlines()
        observed = []
        for i, line in enumerate(lines, start=1):
            marker = MARKER.fullmatch(line)
            check(marker is not None and marker[1] == self.nonce and int(marker[2]) == i,
                  "calibration-marker")
            stamp = time_utc(marker[3])
            check(started <= stamp <= at and
                  (not observed or timedelta(seconds=SPACING - 1) <= stamp - observed[-1] <=
                   timedelta(seconds=SPACING + 2)), "calibration-marker-time")
            observed.append(stamp)
            if i not in self.points:
                self.points[i] = (stamp, at, state)
            check(self.points[i][0] == stamp, "calibration-marker-changed")
        check(len(observed) >= len(self.points), "calibration-marker-lost")
        if state == "Running":
            check(not view.get("endTime"), "calibration-state")
            return None
        end = time_utc(normalize_arm_time(view["endTime"]))
        check(type(view.get("exitCode")) is int and view["exitCode"] == 0
              and len(observed) == POINTS and observed[-1] + timedelta(seconds=SPACING - 1) <= end <= at,
              "calibration-terminal")
        qualified = all(status == "Running" and seen < end and seen - stamp <= MAX_AGE
                        for stamp, seen, status in self.points.values())
        return {"version": 1, "status": "qualified" if qualified else "not-qualified",
                "command_id": self.resource, "started_utc": wall_text(started), "ended_utc": wall_text(end),
                "max_age_ms": MAX_AGE // timedelta(milliseconds=1),
                "samples": [{"seq": seq, "emitted_utc": wall_text(stamp), "seen_utc": wall_text(seen),
                             "execution_state": status, "age_ms": (seen - stamp) // timedelta(milliseconds=1)}
                            for seq, (stamp, seen, status) in self.points.items()]}


def normalize_arm_time(value):
    parsed = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,7}))?(?:Z|\+00:00)", value)
    check(parsed is not None, "calibration-arm-time")
    return parsed[1] + "." + (parsed[2] or "").ljust(6, "0")[:6] + "Z"


def observe(nonce, deployment_run, *, clock=utc_now, monotonic=time.monotonic, pause=time.sleep):
    tracker = Observation(nonce)
    check(RUN.fullmatch(deployment_run), "calibration-deployment-run")
    group = az_get(GROUP_ID, "2025-04-01")
    vm = az_get(VM_ID, API)
    tags = group["tags"]
    expiry = time_utc(normalize_arm_time(tags["expiresAt"]))
    check(id_is(group["id"], GROUP_ID) and group["location"] == vm["location"] == "japaneast"
          and tags == {"azd-env-name": ENV, "workload": "edi-horizondb", "purpose": "p3-edi-ha-lab",
                       "runId": deployment_run, "expiresAt": tags["expiresAt"]}
          and vm["tags"] == tags and resource_props(vm, VM_ID)["provisioningState"] == "Succeeded"
          and clock() + timedelta(seconds=150) < expiry, "calibration-lab")
    until = monotonic() + 120
    while monotonic() < until:
        # This GET intentionally omits ARM output for any other Run Command and never logs raw fields.
        result = subprocess.run(
            ["az", "rest", "--method", "get", "--url",
             f"{ARM}{tracker.resource}?api-version={API}&$expand=instanceView",
             "--subscription", SUBSCRIPTION, "--only-show-errors", "--output", "json"],
            capture_output=True, timeout=min(8, max(0.01, until - monotonic())),
        )
        check(result.returncode == 0 and 0 < len(result.stdout) <= 32768
              and monotonic() < until, "calibration-read")
        receipt = tracker.read(decode(result.stdout), clock())
        if receipt is not None:
            return receipt
        pause(0.75)
    raise Rejected("calibration-timeout")


def main(argv=None):
    parser = Parser(description=__doc__)
    ops = parser.add_subparsers(dest="action", required=True, parser_class=argparse.ArgumentParser)
    ops.add_parser("render").add_argument("nonce")
    reader = ops.add_parser("observe")
    reader.add_argument("nonce")
    reader.add_argument("deployment_run")
    args = parser.parse_args(argv)
    try:
        if args.action == "render":
            print(render(args.nonce), end="")
            return 0
        receipt = observe(args.nonce, args.deployment_run)
        emit(receipt)
        return 0 if receipt["status"] == "qualified" else 1
    except (Rejected, KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError) as error:
        emit({"version": 1, "status": "rejected",
              "step": str(error) if isinstance(error, Rejected) else "calibration-response"})
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
