#!/usr/bin/env python3
"""Collect and evaluate one aggregate from the disposable socket-only P3 lab."""

from datetime import datetime, timezone
import os
from pathlib import Path
import stat
import subprocess
import sys

from evaluate_reconciliation import InvalidInput, decode_observation, evaluate, parse_seconds_limit, report, require


RECONCILER = "edi_p3_reconcile_runner"
DATABASE = "edi_p2"
PORT = "5432"
QUERY = f"""\
BEGIN READ ONLY;
SELECT CASE WHEN session_user = '{RECONCILER}' AND current_user = session_user
                 AND current_database() = '{DATABASE}' AND inet_server_addr() IS NULL
                 AND current_setting('server_version_num')::integer / 10000 = 17
            THEN jsonb_build_object(
                'observedAtUtc', to_char(statement_timestamp() AT TIME ZONE 'UTC',
                                         'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
                'aggregate', edi_p3_audit_export.reconciliation_health()
            )
       END;
ROLLBACK;
""".encode("ascii")


def local_socket_dir(value):
    directory = Path(value)
    require(directory.is_absolute() and os.getuid() != 0, "invalid_socket_directory")
    try:
        directory = directory.resolve(strict=True)
        info = directory.stat()
    except (OSError, RuntimeError, ValueError):
        raise InvalidInput("invalid_socket_directory") from None
    require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700 and info.st_uid == os.getuid(),
            "invalid_socket_directory")
    socket = directory / f".s.PGSQL.{PORT}"
    require("," not in str(directory) and len(os.fsencode(socket)) < 104, "invalid_socket_directory")
    try:
        info = socket.lstat()
    except OSError:
        raise InvalidInput("collection_socket_unavailable") from None
    require(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid(), "collection_socket_unavailable")
    return directory


def collect(psql, directory):
    passfile = directory / ".collector-no-pgpass"
    require(not os.path.lexists(passfile), "unexpected_password_file")
    try:
        result = subprocess.run(
            [psql, "-X", "-w", "-qAt", "--host", str(directory), "--port", PORT,
             "--username", RECONCILER, "--dbname", DATABASE, "-v", "ON_ERROR_STOP=1", "-f", "-"],
            env={"LC_ALL": "C", "PGCLIENTENCODING": "UTF8", "PGPASSFILE": str(passfile), "PGCONNECT_TIMEOUT": "3",
                 "PGOPTIONS": "-c search_path=pg_catalog -c statement_timeout=5000 -c lock_timeout=2000"},
            input=QUERY, capture_output=True, timeout=8, check=False,
        )
    except subprocess.TimeoutExpired:
        raise InvalidInput("collection_timeout") from None
    except (OSError, ValueError):
        raise InvalidInput("collection_failed") from None
    require(result.returncode == 0 and not result.stderr, "collection_failed")
    require(result.stdout.endswith(b"\n") and result.stdout.count(b"\n") == 1 and len(result.stdout) > 1,
            "invalid_collection_output")
    return decode_observation(result.stdout)


def arguments(argv):
    require(len(argv) == 3, "invalid_arguments")
    psql, socket_path, age = argv
    require(Path(psql).is_absolute(), "invalid_psql_path")
    return psql, socket_path, parse_seconds_limit(age, "invalid_backlog_limit")


def collect_status(psql, socket_path, backlog_limit):
    try:
        observation = collect(psql, local_socket_dir(socket_path))
        return evaluate(observation, datetime.now(timezone.utc), backlog_limit)
    except InvalidInput as exc:
        return "invalid", str(exc)


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    try:
        status, reason = collect_status(*arguments(argv))
    except InvalidInput as exc:
        status, reason = "invalid", str(exc)
    return report(status, reason)


if __name__ == "__main__":
    sys.exit(main())
