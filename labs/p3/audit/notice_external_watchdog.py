#!/usr/bin/env python3
"""Check approved private host signals without accessing notice data."""

from datetime import timedelta
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import select
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

from blob_notice_runtime import SHA256, UTC, active_clock, directory, read_profile, utc_now
from evaluate_reconciliation import InvalidInput, decode_observation, report, require, timestamp
from notice_host_probe import OUTCOMES, REQUEST, ROLES, SQL_PUBLISH_ROLE
from oncall_ack import is_ed25519_public_key
from stage_local_reconciliation import check_state_mode, notice_state_path


COMMON_FIELDS = {"version", "expiresAt", "identityFile"}
BLOB_FIELDS = COMMON_FIELDS.union(ROLES)
SQL_FIELDS = COMMON_FIELDS | {SQL_PUBLISH_ROLE}
PRIVATE_NETWORKS = tuple(ipaddress.IPv4Network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
MAX_REPLY = 256
SSH_TIMEOUT = 7


class ProbeUnavailable(Exception):
    pass


def private_address(value):
    try:
        ip = ipaddress.IPv4Address(value) if type(value) is str else None
    except ValueError:
        ip = None
    require(ip is not None and str(ip) == value and any(ip in network for network in PRIVATE_NETWORKS),
            "invalid_notice_watchdog_address")
    return value


def approved_inputs(raw, digest, *, sql_only=False):
    require(type(raw) is bytes and 0 < len(raw) <= 4096 and type(digest) is str and SHA256.fullmatch(digest)
            and hashlib.sha256(raw).hexdigest() == digest, "notice_watchdog_approval_mismatch")
    config = decode_observation(raw)
    fields = (SQL_FIELDS,) if sql_only else (BLOB_FIELDS, SQL_FIELDS)
    require(type(config) is dict and config.keys() in fields and type(config["version"]) is int
            and config["version"] == 1, "invalid_notice_watchdog_approval")
    roles = (SQL_PUBLISH_ROLE,) if SQL_PUBLISH_ROLE in config else ROLES
    expiry = timestamp(config["expiresAt"], "invalid_notice_watchdog_approval", UTC)
    key_path = Path(directory(config["identityFile"]))
    require(not any(character in str(key_path) for character in "%$\r\n"), "invalid_notice_watchdog_identity")
    try:
        key_path = notice_state_path(key_path.parent, key_path.name)
        check_state_mode(key_path.lstat())
    except (InvalidInput, OSError):
        raise InvalidInput("invalid_notice_watchdog_identity") from None
    targets = {}
    for role in roles:
        host = config[role]
        require(type(host) is dict and host.keys() == {"address", "hostKey"}
                and is_ed25519_public_key(host["hostKey"]), "invalid_notice_watchdog_host")
        targets[role] = private_address(host["address"]), host["hostKey"]
    require(len({target[0] for target in targets.values()}) == len(roles)
            and len({target[1] for target in targets.values()}) == len(roles), "notice_watchdog_hosts_not_distinct")
    return targets, key_path, expiry


def read_bounded(child, deadline):
    reply = bytearray()
    while len(reply) <= MAX_REPLY:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([child.stdout], [], [], remaining)[0]:
            raise ProbeUnavailable
        chunk = os.read(child.stdout.fileno(), MAX_REPLY + 1 - len(reply))
        if not chunk:
            if child.wait(timeout=max(0, deadline - time.monotonic())) != 0:
                raise ProbeUnavailable
            return bytes(reply)
        reply.extend(chunk)
    raise InvalidInput("probe_reply_invalid")


def ssh_probe(target, identity):
    address, host_key = target
    try:
        with TemporaryDirectory(prefix="edi-notice-watchdog-", dir="/tmp") as work:
            known_hosts = Path(work) / "known_hosts"
            known_hosts.write_text(f"{address} {host_key}\n", encoding="ascii")
            command = [
                "/usr/bin/ssh", "-4", "-F", "/dev/null", "-T", "-a", "-x", "-p", "22", "-i", str(identity),
                "-oBatchMode=yes", "-oConnectionAttempts=1", "-oConnectTimeout=3",
                "-oIdentitiesOnly=yes", "-oIdentityAgent=none", "-oPreferredAuthentications=publickey",
                "-oStrictHostKeyChecking=yes", "-oHostKeyAlgorithms=ssh-ed25519", "-oUpdateHostKeys=no",
                "-oGlobalKnownHostsFile=/dev/null", f"-oUserKnownHostsFile={known_hosts}",
                "-oClearAllForwardings=yes", "--", f"edi-notice-probe@{address}", REQUEST,
            ]
            deadline = time.monotonic() + SSH_TIMEOUT
            with subprocess.Popen(
                command, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, cwd=work,
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            ) as child:
                try:
                    return read_bounded(child, deadline)
                finally:
                    if child.poll() is None:
                        child.kill()
    except (OSError, subprocess.TimeoutExpired):
        raise ProbeUnavailable from None


def checked_reply(role, raw):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_REPLY, "probe_reply_invalid")
    data = decode_observation(raw)
    require(type(data) is dict and data.keys() == {"version", "role", "reason"}
            and type(data["version"]) is int and data["version"] == 1 and data["role"] == role
            and type(data["reason"]) is str and data["reason"] in OUTCOMES, "probe_reply_invalid")
    reason = data["reason"]
    return {"status": OUTCOMES[reason], "reason": reason}


def evaluate(raw, digest, clock, probe=ssh_probe, *, sql_only=False):
    targets, identity, expiry = approved_inputs(raw, digest, sql_only=sql_only)
    checked_clock = active_clock(clock, expiry)
    outcomes = {}
    for role, target in targets.items():
        require(expiry - checked_clock() >= timedelta(seconds=SSH_TIMEOUT), "notice_watchdog_window_too_short")
        try:
            outcome = checked_reply(role, probe(target, identity))
        except ProbeUnavailable:
            outcome = {"status": "unknown", "reason": "probe_unavailable"}
        except InvalidInput:
            outcome = {"status": "unknown", "reason": "probe_reply_invalid"}
        checked_clock()
        outcomes[role] = outcome
    return {"status": "healthy" if all(item["status"] == "healthy" for item in outcomes.values()) else "alert",
            "roles": outcomes}


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    try:
        sql_only = len(argv) == 3 and argv[0] == "--sql-publish"
        require(len(argv) == 2 or sql_only, "invalid_arguments")
        path, digest = argv[-2:]
        result = evaluate(read_profile(path, reason="unsafe_notice_watchdog_approval"), digest, utc_now,
                          sql_only=sql_only)
    except InvalidInput as exc:
        return report("invalid", str(exc))
    print(json.dumps(result, separators=(",", ":")))
    return 0 if result["status"] == "healthy" else 1


if __name__ == "__main__":
    sys.exit(main())
