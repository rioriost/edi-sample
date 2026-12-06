#!/usr/bin/python3
"""Emit local held-boot evidence from the reviewed, trusted-root installation."""

import argparse
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time


_GUARD = "edi-held-imds.service"
_NETWORKD = "systemd-networkd.service"
_GUARD_FRAGMENT = f"/etc/systemd/system/{_GUARD}"
_NETWORKD_FRAGMENT = f"/usr/lib/systemd/system/{_NETWORKD}"
_NETWORKD_DROP_IN = f"/etc/systemd/system/{_NETWORKD}.d/10-edi-held-imds.conf"
_NETWORKD_BINARY = "/usr/lib/systemd/systemd-networkd"
_ENV_FILE = Path("/opt/edi/held-host/boot-receipt.env")
_BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
_READBACK = ("/usr/bin/python3", "-IB", "/opt/edi/held-host/host_imds_firewall.py")
_HEX_ID = re.compile(r"[0-9a-f]{32}")
_BOOT_LINE = re.compile(rb"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\n")
_PROBE_UID = 65534
_PROBE_TIMEOUT = 7
_CONNECT_ONLY = """\
import os
import socket
import sys

uid = int(sys.argv[1])
if os.getresuid() != (uid,) * 3 or os.getresgid() != (uid,) * 3 or os.getgroups():
    sys.exit(4)
with open("/proc/self/status", encoding="ascii") as status:
    values = dict(line.rstrip("\\n").split(":\\t", 1) for line in status if ":\\t" in line)
if values.get("NoNewPrivs") != "1":
    sys.exit(4)
if uid and any(int(values[key], 16) for key in ("CapInh", "CapPrm", "CapEff", "CapAmb")):
    sys.exit(4)
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
    connection.settimeout(0.9)
    try:
        connection.connect(("169.254.169.254", 80))
    except TimeoutError:
        sys.exit(7)
    except OSError:
        sys.exit(5)
"""
_COMMON_PROPERTIES = (
    "Id", "LoadState", "ActiveState", "SubState", "Result", "NeedDaemonReload",
    "FragmentPath", "DropInPaths", "InvocationID", "NRestarts", "MainPID",
    "ExecStart", "ExecMainPID", "ExecMainCode", "ExecMainStatus",
    "InactiveEnterTimestampMonotonic", "InactiveExitTimestampMonotonic",
    "ActiveEnterTimestampMonotonic", "ActiveExitTimestampMonotonic",
    "ExecMainStartTimestampMonotonic", "ExecMainExitTimestampMonotonic",
)


class ReceiptError(RuntimeError):
    pass


def _hex_id(value):
    return _HEX_ID.fullmatch(value) and value != "0" * 32


def _boot_id():
    with _BOOT_ID.open("rb") as stream:
        raw = stream.read(38)
    if not _BOOT_LINE.fullmatch(raw) or raw == b"00000000-0000-0000-0000-000000000000\n":
        raise ReceiptError("invalid kernel boot ID")
    return raw[:-1].decode("ascii")


def _check_environment_file():
    # The manager reads this file before ExecStart; trusted root must stage it privately.
    info = _ENV_FILE.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
            or stat.S_IMODE(info.st_mode) not in (0o400, 0o600)):
        raise ReceiptError("boot-receipt.env must be a private root:root regular file")


def _run(argv, timeout, failure):
    try:
        result = subprocess.run(
            argv, cwd="/", env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"},
            stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        raise ReceiptError(failure) from None
    if result.returncode or result.stderr or not 0 < len(result.stdout) <= 8192:
        raise ReceiptError(failure)
    return result.stdout


def _show(unit, *extra):
    properties = (*_COMMON_PROPERTIES, *extra)
    reply = _run(
        ("/usr/bin/systemctl", "--system", "--no-pager", "--no-ask-password", "show",
         "--all", f"--property={','.join(properties)}", "--", unit),
        4, f"{unit}: systemctl show failed",
    )
    if not reply.endswith(b"\n") or any(byte != 10 and not 32 <= byte <= 126 for byte in reply):
        raise ReceiptError(f"{unit}: malformed systemctl reply")
    values = {}
    for line in reply[:-1].decode("ascii").split("\n"):
        key, sep, value = line.partition("=")
        if not sep or key not in properties or key in values:
            raise ReceiptError(f"{unit}: malformed systemctl properties")
        values[key] = value
    if values.keys() != set(properties):
        raise ReceiptError(f"{unit}: incomplete systemctl properties")
    return values


def _match(values, expected, failure):
    if any(values[key] != value for key, value in expected.items()):
        raise ReceiptError(failure)


def _positive(values, key):
    value = values[key]
    if not re.fullmatch(r"[1-9][0-9]{0,19}", value) or int(value) >= 2**64:
        raise ReceiptError(f"invalid {key}")
    return int(value)


def _check_invocation(values, unit, fragment, drop_in, command):
    _match(values, {
        "Id": unit, "LoadState": "loaded",
        "NeedDaemonReload": "no", "FragmentPath": fragment, "DropInPaths": drop_in,
    }, f"{unit}: unit not loaded as reviewed")
    _match(values, {
        "NRestarts": "0", "ActiveExitTimestampMonotonic": "0",
        "InactiveEnterTimestampMonotonic": "0",
    }, f"{unit}: previous stop or restart")
    _match(values, {
        "ActiveState": "active", "Result": "success", "ExecMainStatus": "0",
    }, f"{unit}: unit not active and successful")
    if not _hex_id(values["InvocationID"]):
        raise ReceiptError(f"{unit}: invalid invocation ID")
    exec_start = values["ExecStart"]
    prefix = f"{{ path={command[0]} ; argv[]={' '.join(command)} ; ignore_errors=no ; "
    if not exec_start.startswith(prefix) or exec_start.count("{") != 1 or not exec_start.endswith(" }"):
        raise ReceiptError(f"{unit}: unexpected ExecStart")
    left_inactive = _positive(values, "InactiveExitTimestampMonotonic")
    started = _positive(values, "ExecMainStartTimestampMonotonic")
    active = _positive(values, "ActiveEnterTimestampMonotonic")
    pid = _positive(values, "ExecMainPID")
    # systemd can fork ExecStart before publishing the inactive-to-activating transition.
    if max(left_inactive, started) > active or not 1 < pid < 2**31:
        raise ReceiptError(f"{unit}: stale main process status")
    return started, active, pid, left_inactive


def _snapshot():
    guard = _show(_GUARD, "Type", "RemainAfterExit")
    guard_start, guard_active, _, guard_left_inactive = _check_invocation(
        guard, _GUARD, _GUARD_FRAGMENT, "", (*_READBACK, "--install"),
    )
    _match(guard, {
        "Type": "oneshot", "RemainAfterExit": "yes", "SubState": "exited",
        "MainPID": "0", "ExecMainCode": "1",
    }, f"{_GUARD}: guard did not exit successfully")
    if not max(guard_start, guard_left_inactive) <= _positive(guard, "ExecMainExitTimestampMonotonic") <= guard_active:
        raise ReceiptError(f"{_GUARD}: stale exit status")

    networkd = _show(_NETWORKD, "Type", "RemainAfterExit", "Requires", "After")
    networkd_start, _, networkd_pid, _ = _check_invocation(
        networkd, _NETWORKD, _NETWORKD_FRAGMENT, _NETWORKD_DROP_IN, (_NETWORKD_BINARY,),
    )
    _match(networkd, {
        "Type": "notify-reload", "RemainAfterExit": "no", "SubState": "running",
        "MainPID": str(networkd_pid), "ExecMainCode": "0",
        "ExecMainExitTimestampMonotonic": "0",
    }, f"{_NETWORKD}: stock daemon is not running")
    if any(_GUARD not in networkd[key].split() for key in ("Requires", "After")):
        raise ReceiptError(f"{_NETWORKD}: missing guard dependency")
    if guard_active >= networkd_start:
        raise ReceiptError("guard activation did not precede networkd process start")
    return guard, networkd, guard_active, networkd_start


def _read_firewall():
    if _run(_READBACK, 8, "firewall readback failed") != b"held-imds-firewall: verified\n":
        raise ReceiptError("unexpected firewall readback")


def _connect_imds(uid, expected):
    try:
        result = subprocess.run(
            ("/usr/bin/python3", "-IB", "-c", _CONNECT_ONLY, str(uid)),
            user=uid, group=uid, extra_groups=(), cwd="/",
            env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"},
            stdin=subprocess.DEVNULL, capture_output=True, timeout=3, check=False,
        )
    except subprocess.TimeoutExpired:
        raise ReceiptError(f"IMDS TCP probe subprocess timed out (UID {uid})") from None
    except OSError as exc:
        raise ReceiptError(f"IMDS TCP probe subprocess failed (UID {uid}, errno {exc.errno})") from None
    if result.returncode == 4:
        raise ReceiptError(f"IMDS TCP probe could not establish verified credentials (UID {uid})")
    if result.returncode != expected or result.stdout or result.stderr:
        raise ReceiptError("IMDS TCP probe did not show root access and non-root timeout")


def _receipt(challenge, probe_imds=False):
    if sys.platform != "linux" or os.getresuid() != (0, 0, 0):
        raise ReceiptError("requires Linux with real, effective and saved UID 0")
    _check_environment_file()
    boot = _boot_id()
    before = _snapshot()
    _read_firewall()
    if probe_imds:
        _connect_imds(0, 0)
        _connect_imds(_PROBE_UID, _PROBE_TIMEOUT)
        _connect_imds(0, 0)
        probe_completed = time.monotonic_ns() // 1000
        _read_firewall()
    if _snapshot() != before or _boot_id() != boot:
        raise ReceiptError("unit invocation or kernel boot changed during readback")
    _, _, guard_active, networkd_start = before
    if probe_imds:
        if not networkd_start < probe_completed < 2**63:
            raise ReceiptError("IMDS TCP probe did not follow networkd start")
        return (f"p3-edi-held-boot-v2 {challenge} {boot} "
                f"{guard_active} {networkd_start} {probe_completed}\n").encode("ascii")
    return f"p3-edi-held-boot-v1 {challenge} {boot} {guard_active} {networkd_start}\n".encode("ascii")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--challenge", required=True, action="append")
    parser.add_argument("--probe-imds", action="store_true", help="opt in to connect-only root and non-root probes")
    args = parser.parse_args(argv)
    if len(args.challenge) != 1 or not _hex_id(args.challenge[0]):
        parser.error("supply one nonzero, lowercase, 32-hex-digit challenge")
    try:
        sys.stdout.buffer.write(_receipt(args.challenge[0], args.probe_imds))
        sys.stdout.buffer.flush()
    except ReceiptError as exc:
        print(f"held-boot-receipt: {exc}", file=sys.stderr)
        return 1
    except OSError:
        print("held-boot-receipt: local file or serial I/O failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
