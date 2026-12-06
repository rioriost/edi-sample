#!/usr/bin/env python3
"""Return only the local notice checker status under a restricted SSH command."""

import json
import os
import re
import subprocess
import sys
import time

from evaluate_reconciliation import InvalidInput, report, require


ROLES = ("publish", "receive")
SQL_PUBLISH_ROLE = "sql-publish"
REQUEST = "edi-notice-health-v1"
MAX_AGE_US = 15_000_000
TIMER_PROPERTIES = ("SubState", "LastTriggerUSecMonotonic")
SERVICE_PROPERTIES = (
    "Result", "ExecMainCode", "ExecMainStatus",
    "ExecMainStartTimestampMonotonic", "ExecMainExitTimestampMonotonic",
)
COMMON_PROPERTIES = ("Id", "LoadState", "ActiveState", "NeedDaemonReload", "FragmentPath", "DropInPaths")
OUTCOMES = {
    "health_sample_current": "healthy",
    "health_timer_inactive": "alert",
    "health_sample_missing": "alert",
    "health_sample_overdue": "alert",
    "local_heartbeat_alert": "alert",
    "health_sample_pending": "unknown",
    "local_heartbeat_invalid": "unknown",
    "host_readback_invalid": "unknown",
}


def systemd_properties(raw, fields):
    require(0 < len(raw) <= 4096 and raw.endswith(b"\n")
            and all(byte == 10 or 32 <= byte <= 126 for byte in raw), "host_readback_invalid")
    values = {}
    for line in raw[:-1].decode("ascii").split("\n"):
        key, equals, value = line.partition("=")
        require(equals and key in fields and key not in values, "host_readback_invalid")
        values[key] = value
    require(values.keys() == set(fields), "host_readback_invalid")
    return values


def read_manager(command):
    try:
        result = subprocess.run(
            command,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, stdin=subprocess.DEVNULL,
            capture_output=True, timeout=1, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        raise InvalidInput("host_readback_invalid") from None
    require(not result.returncode and not result.stderr, "host_readback_invalid")
    return result.stdout


def show_unit(name, properties):
    trigger = "LastTriggerUSecMonotonic"
    fields = (*COMMON_PROPERTIES, *(field for field in properties if field != trigger))
    values = systemd_properties(read_manager(
        ["/usr/bin/systemctl", "--system", "--no-pager", "--no-ask-password", "show",
         "--all", f"--property={','.join(fields)}", "--", name],
    ), fields)
    if trigger in properties and values["ActiveState"] == "active":
        escaped = re.sub(r"[^a-zA-Z0-9]", lambda match: f"_{ord(match[0]):02x}", name)
        # systemctl formats the timer's timestamp as a duration, not raw microseconds.
        raw = read_manager(
            ["/usr/bin/busctl", "--system", "--no-pager", "get-property", "org.freedesktop.systemd1",
             f"/org/freedesktop/systemd1/unit/{escaped}", "org.freedesktop.systemd1.Timer", trigger],
        )
        value = re.fullmatch(rb"t (0|[1-9][0-9]{0,18})\n", raw)
        require(value is not None, "host_readback_invalid")
        values[trigger] = value[1].decode("ascii")
    return values


def check_unit(values, name):
    base, suffix = name.rsplit(".", 1)
    if "@" in base:
        base = base.split("@", 1)[0] + "@"
    pinned = {"Id": name, "LoadState": "loaded", "NeedDaemonReload": "no",
              "FragmentPath": f"/etc/systemd/system/{base}.{suffix}",
              "DropInPaths": ""}
    require(all(values[key] == expected for key, expected in pinned.items()), "host_readback_invalid")


def monotonic_value(value):
    require(re.fullmatch(r"0|[1-9][0-9]{0,18}", value), "host_readback_invalid")
    return int(value)


def sample(role, show, clock):
    base = "edi-notice-sql-health" if role == SQL_PUBLISH_ROLE else f"edi-notice-health@{role}"
    timer_name, service_name = base + ".timer", base + ".service"
    timer = show(timer_name, TIMER_PROPERTIES)
    check_unit(timer, timer_name)
    if timer["ActiveState"] == "inactive":
        return "health_timer_inactive"
    require(timer["ActiveState"] == "active" and timer["SubState"] in ("waiting", "running"),
            "host_readback_invalid")
    triggered = monotonic_value(timer["LastTriggerUSecMonotonic"])
    if not triggered:
        return "health_sample_missing"
    service = show(service_name, SERVICE_PROPERTIES)
    check_unit(service, service_name)
    start = monotonic_value(service["ExecMainStartTimestampMonotonic"])
    end = monotonic_value(service["ExecMainExitTimestampMonotonic"])
    now = clock()
    require(0 < triggered <= now and start <= now and end <= now, "host_readback_invalid")
    if now - triggered > MAX_AGE_US:
        return "health_sample_overdue"
    if not start or start < triggered or service["ActiveState"] == "activating":
        return "health_sample_pending"
    require(start <= end and service["ExecMainCode"] == "1", "host_readback_invalid")
    result = service["ActiveState"], service["Result"], service["ExecMainStatus"]
    if result == ("inactive", "success", "0"):
        return "health_sample_current"
    if result == ("failed", "exit-code", "1"):
        return "local_heartbeat_alert"
    if result == ("failed", "exit-code", "2"):
        return "local_heartbeat_invalid"
    raise InvalidInput("host_readback_invalid")


def monotonic_us():
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC) // 1_000


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    if (len(argv) != 1 or argv[0] not in (*ROLES, SQL_PUBLISH_ROLE) or os.getuid() == 0
            or os.environ.get("SSH_ORIGINAL_COMMAND") != REQUEST):
        return report("invalid", "invalid_health_probe_request")
    role = argv[0]
    try:
        reason = sample(role, show_unit, monotonic_us)
        if reason == "health_sample_pending":
            time.sleep(0.1)
            reason = sample(role, show_unit, monotonic_us)
    except InvalidInput:
        reason = "host_readback_invalid"
    print(json.dumps({"version": 1, "role": role, "reason": reason}, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
