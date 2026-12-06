#!/usr/bin/env python3
"""Run one scoped publisher or monitor poll using an independently pinned profile."""

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sys

from blob_reconciliation_notices import (
    identity, monitor_binding, notice_blob_target, publish_blob_once, publisher_scope, receive_blob_once,
)
from check_local_reconciliation_heartbeat import evaluate_heartbeat
from evaluate_reconciliation import (
    MAX_BYTES, UTC_SECONDS, InvalidInput, decode_observation, report, require, timestamp,
)
from export.export_batch import ExportError
from notice_poll_progress import RECIPIENT_FILE, read_poll_success
from stage_local_reconciliation import check_state_mode
from transfer_reconciliation_notices import read_publisher_progress


UTC = re.compile(UTC_SECONDS + "Z")
SHA256 = re.compile(r"[0-9a-f]{64}")
IMDS_OVERRIDES = {
    "IDENTITY_ENDPOINT", "IDENTITY_HEADER", "IDENTITY_SERVER_THUMBPRINT", "MSI_ENDPOINT", "MSI_SECRET",
    "IMDS_ENDPOINT", "AZURE_POD_IDENTITY_AUTHORITY_HOST", "AZURE_AUTHORITY_HOST", "AZURE_FEDERATED_TOKEN_FILE",
}
COMMON_FIELDS = {"version", "mode", "target", "expiresAt"}
ROLE_FIELDS = {
    "publish": {"publisherClientId", "readbackClientId", "sourceDir", "journalDir"},
    "receive": {"monitorClientId", "inboxDir"},
}
HEARTBEAT_LIMIT = timedelta(seconds=60)


def utc_now():
    return datetime.now(timezone.utc)


def read_profile(filename, *, reason="unsafe_notice_runtime_profile"):
    require(Path(filename).is_absolute() and os.getuid() != 0, reason)
    try:
        fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            check_state_mode(os.fstat(stream.fileno()))
            return stream.read(MAX_BYTES + 1)
    except (OSError, ValueError):
        raise InvalidInput(reason) from None


def directory(value):
    require(type(value) is str and "\0" not in value and Path(value).is_absolute(), "invalid_notice_runtime_directory")
    return value


def approved_profile(mode, raw, expected_sha256):
    require(mode in ROLE_FIELDS, "invalid_notice_runtime_mode")
    require(type(raw) is bytes and 0 < len(raw) <= MAX_BYTES and type(expected_sha256) is str
            and SHA256.fullmatch(expected_sha256) and hashlib.sha256(raw).hexdigest() == expected_sha256,
            "notice_runtime_profile_mismatch")
    profile = decode_observation(raw)
    require(type(profile) is dict and profile.keys() == COMMON_FIELDS | ROLE_FIELDS[mode]
            and type(profile["version"]) is int and profile["version"] == 1 and profile["mode"] == mode,
            "invalid_notice_runtime_profile")
    target = notice_blob_target(profile["target"])
    expiry = timestamp(profile["expiresAt"], "invalid_notice_runtime_expiry", UTC)
    return profile, target, expiry


def active_clock(clock, expiry):
    last = None

    def checked_clock():
        nonlocal last
        now = clock()
        require(isinstance(now, datetime) and now.utcoffset() == timedelta(0), "invalid_notice_runtime_clock")
        require(now < expiry, "notice_runtime_expired")
        require(last is None or now >= last, "notice_runtime_clock_regressed")
        last = now
        return now

    return checked_clock


def publisher_roles(profile):
    writer, reader = identity(profile["publisherClientId"]), identity(profile["readbackClientId"])
    require(writer != reader, "invalid_notice_blob_identity")
    return writer, reader


def run(mode, raw, expected_sha256, clock, env):
    profile, _, expiry = approved_profile(mode, raw, expected_sha256)
    require(not IMDS_OVERRIDES.intersection(env), "notice_runtime_identity_override")
    checked_clock = active_clock(clock, expiry)
    started = checked_clock()
    target = profile["target"]
    if mode == "publish":
        return publish_blob_once(directory(profile["sourceDir"]), directory(profile["journalDir"]),
                                 target, *publisher_roles(profile), started, guard=checked_clock)
    return receive_blob_once(target, identity(profile["monitorClientId"]), directory(profile["inboxDir"]), checked_clock)


def health(mode, raw, expected_sha256, clock):
    profile, target, expiry = approved_profile(mode, raw, expected_sha256)
    checked_clock = active_clock(clock, expiry)
    checked_clock()
    if mode == "publish":
        scope = publisher_scope(target, *publisher_roles(profile))
        latest = read_publisher_progress(directory(profile["sourceDir"]), directory(profile["journalDir"]), scope)
    else:
        binding = monitor_binding(target, identity(profile["monitorClientId"]))
        state = directory(profile["inboxDir"])

        def verify_binding(db):
            rows = db.execute("SELECT singleton, source_path, file_identity FROM main.source_binding LIMIT 2").fetchall()
            require(rows == [(1, *binding)], "notice_heartbeat_binding_mismatch")

        latest = read_poll_success(state, RECIPIENT_FILE, verify_binding=verify_binding)
    return evaluate_heartbeat(latest, checked_clock(), HEARTBEAT_LIMIT)


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    try:
        probe = len(argv) == 4 and argv[0] == "health"
        require(probe or len(argv) == 3, "invalid_arguments")
        mode, filename, digest = argv[-3:]
        require(mode in ROLE_FIELDS, "invalid_notice_runtime_mode")
        raw = read_profile(filename)
        if probe:
            return report(*health(mode, raw, digest, utc_now))
        result = run(mode, raw, digest, utc_now, os.environ)
    except InvalidInput as exc:
        return report("invalid", str(exc))
    except ExportError:
        return report("invalid", "notice_runtime_blob_failed")
    print(json.dumps(result, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
