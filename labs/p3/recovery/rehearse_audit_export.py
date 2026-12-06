#!/usr/bin/env python3
"""Export and reread audit objects for the disposable P3 regional DR test."""

import argparse
from contextlib import suppress
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys

P3 = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(P3 / "audit" / "export"))
import export_batch as canonical

SOCKET_DIR = re.compile(r"edi-local\.[A-Za-z0-9]{8}")
OBJECT_NAME = re.compile(r"batch-([0-9]{19})-([0-9a-f]{64})\.json")
SHARED = ("edi_tenant_a", "order-v1", "restore-shared")
LATE = ("edi_tenant_a", "order-v1", "restore-late")
EXPORT_SCOPES = (
    {SHARED},
    {LATE, ("edi_tenant_a", "order-v1", "restore-queued"),
     ("edi_tenant_b", "order-v1", "restore-shared")},
)
EVENTS = {"received", "applied"}
TUPLE_FIELDS = (*canonical.KEY_FIELDS, "actor_role", "message_sha256", "occurred_at")

GUARD_SQL = r"""
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;
SELECT current_database() = :'database'
   AND current_user = session_user AND session_user = 'edi_bootstrap'
   AND current_setting('is_superuser') = 'on'
   AND current_setting('server_version_num')::integer / 10000 = 17
   AND inet_server_addr() IS NULL AND current_setting('listen_addresses') = ''
   AND current_setting('unix_socket_permissions') = '0700'
   AND current_setting('unix_socket_directories') IN (:'socket', :'real_socket')
   AND current_setting('data_directory') IN (:'socket' || '/data', :'real_socket' || '/data')
   AND EXISTS (
       SELECT FROM pg_database d JOIN pg_roles r ON r.oid = d.datdba
       WHERE d.datname = current_database() AND r.rolname = 'p3_observer_fixture_owner'
         AND r.rolcanlogin AND r.rolcreaterole AND NOT (r.rolsuper OR r.rolbypassrls)
   )
   AND (SELECT count(*) FROM pg_class WHERE oid IN (to_regclass('edi.audit'), to_regclass('edi.inbox'))
          AND relkind = 'r' AND relowner = to_regrole('p3_observer_fixture_owner')
          AND relrowsecurity AND relforcerowsecurity) = 2
   AND to_regrole('edi_runtime') IS NOT NULL AS fixture \gset
\if :fixture
\else
DO $$ BEGIN RAISE EXCEPTION 'not the disposable P3 regional DR PostgreSQL fixture'; END $$;
\endif
"""

# The canonical entrypoints require a different database owner; the object SQL is unchanged.
SETUP_SQL = r"""
DO $$
BEGIN
    PERFORM pg_advisory_xact_lock(3041701);
    PERFORM pg_advisory_xact_lock(3041702);
    IF EXISTS (SELECT FROM edi.audit)
       OR to_regnamespace('edi_p3_audit') IS NOT NULL
       OR to_regnamespace('edi_p3_audit_export') IS NOT NULL THEN
        RAISE EXCEPTION 'regional DR audit setup requires a fresh P2 fixture';
    END IF;
END $$;

CREATE ROLE edi_p3_audit_owner NOLOGIN;
CREATE ROLE edi_p3_audit_collector NOLOGIN;
CREATE ROLE edi_p3_audit_export_owner NOLOGIN;
CREATE ROLE edi_p3_audit_export_executor NOLOGIN;
CREATE ROLE edi_p3_export_runner LOGIN INHERIT;

\i audit/capture/_capture_objects.sql
\i audit/capture/_capture_trigger.sql

GRANT USAGE ON SCHEMA edi_p3_audit TO edi_p3_audit_export_owner;
GRANT SELECT ON edi_p3_audit.events TO edi_p3_audit_export_owner;
GRANT CONNECT ON DATABASE edi_p2 TO edi_p3_audit_export_executor;
GRANT edi_p3_audit_export_executor TO edi_p3_export_runner WITH INHERIT TRUE, SET FALSE;
CREATE SCHEMA edi_p3_audit_export AUTHORIZATION edi_p3_audit_export_owner;
SET LOCAL ROLE edi_p3_audit_export_owner;
\i audit/export/db/_export_ledger.sql
"""


def fixture_socket(socket):
    target = P3.parents[1] / "target"
    canonical.require(socket.parent == target and socket.resolve() == socket
                      and SOCKET_DIR.fullmatch(socket.name),
                      "expected the checkout's isolated target/edi-local.XXXXXXXX socket directory")
    canonical.require_private_directory(socket.lstat())
    info = (socket / ".s.PGSQL.5432").lstat()
    canonical.require(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.geteuid()
                      and stat.S_IMODE(info.st_mode) == 0o700, "expected the private fixture socket")
    return socket


def fixture_query(socket, database, sql):
    psql = shutil.which("psql")
    canonical.require(psql is not None, "psql is required")
    result = subprocess.run(
        [os.path.abspath(psql), "-XqAtw", "--host", str(socket), "--port", "5432", "--dbname", database,
         "--username", "edi_bootstrap", "--set", "ON_ERROR_STOP=1",
         "--set", f"database={database}", "--set", f"socket={socket}",
         "--set", f"real_socket={socket.resolve()}", "--file", "-"],
        cwd=P3, input=(GUARD_SQL + sql + "\nCOMMIT;\n").encode("ascii"),
        env={"LC_ALL": "C", "PGCLIENTENCODING": "UTF8", "PGCONNECT_TIMEOUT": "5",
             "PGOPTIONS": "-c statement_timeout=5000 -c client_min_messages=warning"},
        capture_output=True, timeout=10,
    )
    canonical.require(result.returncode == 0, "fixture SQL failed: " +
                      result.stderr.decode("utf-8", errors="replace").strip())


def load_objects(dir_fd):
    batch_ids, records = set(), {}
    with os.scandir(dir_fd) as entries:
        for entry in entries:
            match = OBJECT_NAME.fullmatch(entry.name)
            canonical.require(match and len(batch_ids) < len(EXPORT_SCOPES), "unexpected audit sink object")
            with os.fdopen(os.open(entry.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                                   dir_fd=dir_fd), "rb") as stream:
                canonical.require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode),
                                  "audit object is not a regular file")
                payload = stream.read(canonical.MAX_RESPONSE + 1)
            canonical.require(0 < len(payload) <= canonical.MAX_RESPONSE
                              and hashlib.sha256(payload).hexdigest() == match[2], "audit object digest differs")
            batch = json.loads(payload)
            batch_id, encoded = canonical.encode_batch(batch)
            canonical.require(batch_id == int(match[1]) and payload == encoded and batch_id not in batch_ids,
                              "noncanonical, wrongly named or duplicate audit batch")
            batch_ids.add(batch_id)
            for row in batch["records"]:
                key = tuple(row[field] for field in canonical.KEY_FIELDS)
                canonical.require(key not in records, "duplicate captured audit event across batches")
                records[key] = row
    return batch_ids, records.values()


def group_events(records):
    groups = {}
    for row in records:
        key = tuple(row[field] for field in canonical.KEY_FIELDS)
        scope, event = key[:-1], key[-1]
        canonical.require(any(scope in allowed for allowed in EXPORT_SCOPES), "audit event outside the DR fixture")
        groups.setdefault(scope, {})[event] = row
    for events in groups.values():
        canonical.require(events.keys() == EVENTS and
                          len({row["message_sha256"] for row in events.values()}) == 1,
                          "incomplete or conflicting DR audit events")
    return groups


def read_checkpoints(records):
    groups = group_events(records)
    canonical.require(not groups or SHARED in groups, "audit readback lacks the initial checkpoint")
    checkpoints = []
    for sequence, scope in enumerate((SHARED, LATE), 1):
        if scope in groups:
            events = groups[scope]
            tuples = [tuple(events[event][field] for field in TUPLE_FIELDS) for event in sorted(events)]
            encoded = json.dumps(tuples, separators=(",", ":"), ensure_ascii=True).encode("ascii")
            checkpoints.append({"sequence": sequence, "digest": hashlib.sha256(encoded).hexdigest()})
    return checkpoints


def export(socket, dir_fd, batch_ids, records):
    count = len(batch_ids)
    prior_scopes = set(group_events(records))
    canonical.require(count < len(EXPORT_SCOPES) and prior_scopes == set().union(*EXPORT_SCOPES[:count]),
                      "audit sink is not at an exportable DR fixture step")
    fixture_query(socket, "edi_local", "")
    ledger = canonical.LabLedger(socket)
    ledger.command[ledger.command.index("--dbname") + 1] = "edi_local"
    staged = None

    def publish(batch_id, payload):
        nonlocal staged
        scopes = group_events(json.loads(payload)["records"])
        canonical.require(scopes.keys() == EXPORT_SCOPES[count] and batch_id > max(batch_ids, default=0),
                          "claimed audit batch does not match the next DR fixture group")
        stem = f"batch-{batch_id:019d}"
        staged = (f"{stem}.json", f"{stem}-{hashlib.sha256(payload).hexdigest()}.json")
        canonical.publish_file(dir_fd, staged[0], payload)

    try:
        canonical.require(canonical.transfer_once(ledger, publish), "no audit batch for the DR fixture group")
        original, verified = staged
        # Expose the checksum-bearing object only once the real ledger verified that hash.
        os.link(original, verified, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    finally:
        if staged is not None:
            with suppress(FileNotFoundError):
                os.unlink(staged[0], dir_fd=dir_fd)
            os.fsync(dir_fd)
    return [verified]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("setup").add_argument("socket", type=Path)
    transfer = commands.add_parser("export")
    transfer.add_argument("socket", type=Path)
    transfer.add_argument("sink", type=Path)
    commands.add_parser("read").add_argument("sink", type=Path)
    args = parser.parse_args(argv)
    try:
        socket = fixture_socket(args.socket) if args.command != "read" else None
        if args.command == "setup":
            fixture_query(socket, "edi_p2", SETUP_SQL)
            return 0
        dir_fd = os.open(args.sink, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            canonical.require_private_directory(os.fstat(dir_fd))
            batch_ids, records = load_objects(dir_fd)
            result = (export(socket, dir_fd, batch_ids, records) if args.command == "export"
                      else read_checkpoints(records))
        finally:
            os.close(dir_fd)
        print(json.dumps(result))
        return 0
    except (OSError, ValueError, RecursionError, subprocess.TimeoutExpired) as exc:
        print(f"P3 regional DR audit stopped: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
