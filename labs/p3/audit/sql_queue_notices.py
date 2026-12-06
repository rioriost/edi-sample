#!/usr/bin/env python3
"""Queue collection, publishing, health checking, and receipt handling."""
from datetime import datetime, timezone
import json
import os
import secrets
import stat
import subprocess
import sys

from check_local_reconciliation_heartbeat import evaluate_heartbeat
from evaluate_reconciliation import (
    InvalidInput, decode_observation, evaluate, parse_seconds_limit, report, require, timestamp,
)
from read_local_reconciliation_notices import NOTICE_ID
from stage_local_reconciliation import record, state_path
from transfer_reconciliation_notices import publish_next, read_publisher_progress


OBSERVE = """BEGIN READ ONLY;
SELECT jsonb_build_object(
    'observedAtUtc', to_char(statement_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
    'aggregate', edi_p3_audit_export.reconciliation_health());
COMMIT;"""

RECEIPT = """BEGIN READ ONLY;
SELECT json_build_object(
    'version', 1, 'queueId', :'queue'::uuid, 'notificationId', notification_id,
    'reason', reason, 'receivedAtUtc',
    to_char(received_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'))
FROM edi_notice.read_receipt(:'queue', :'id');
COMMIT;"""


def query(sql, **variables):
    # libpq supplies connection and authentication from the operator's environment.
    connection_options = (
        "sslmode=verify-full ssl_min_protocol_version=TLSv1.3 gssencmode=disable connect_timeout=3 "
        "options='-c statement_timeout=5000 -c lock_timeout=2000 -c search_path=pg_catalog'"
    )
    command = ["psql", "-X", "-w", "-qAt", "--dbname", connection_options, "-v", "ON_ERROR_STOP=1"]
    for key, value in variables.items():
        command.extend(["-v", f"{key}={value}"])
    try:
        result = subprocess.run(command, input=sql.encode(), capture_output=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        raise InvalidInput("queue_connection_failed") from None
    require(result.returncode == 0, "queue_query_failed")
    return result.stdout.strip()


def queue_scope(queue_id):
    require(NOTICE_ID.fullmatch(queue_id), "invalid_queue_id")
    return "postgres:" + queue_id


def read_receipt(queue_id, notice_id):
    queue_scope(queue_id)
    require(NOTICE_ID.fullmatch(notice_id), "invalid_notice_id")
    receipt = query(RECEIPT, queue=queue_id, id=notice_id)
    require(receipt, "queue_receipt_missing")
    return decode_observation(receipt)


def save_receipt(destination, payload):
    directory, name = os.path.split(destination)
    require(os.path.isabs(directory) and name and not {".", ".."}.intersection(destination.split("/"))
            and os.getuid() != 0, "unsafe_queue_receipt_path")
    try:
        parent = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            info = os.fstat(parent)
            require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700,
                    "unsafe_queue_receipt_path")
            temporary = ".receipt-" + secrets.token_hex(16)
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=parent)
            try:
                with os.fdopen(fd, "wb") as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    stream.write(payload)
                    stream.flush()
                    os.fsync(stream.fileno())
                try:
                    os.link(temporary, name, src_dir_fd=parent, dst_dir_fd=parent)
                except FileExistsError:
                    raise InvalidInput("queue_receipt_exists") from None
            finally:
                os.unlink(temporary, dir_fd=parent)
            os.fsync(parent)
        finally:
            os.close(parent)
    except OSError:
        raise InvalidInput("queue_receipt_save_failed") from None


def main(args):
    try:
        if args and args[0] == "read-receipt":
            save = len(args) == 5 and args[3] == "--output"
            require(len(args) == 3 or save, "invalid_arguments")
            payload = json.dumps(read_receipt(*args[1:3]), separators=(",", ":")) + "\n"
            if save:
                save_receipt(args[4], payload.encode("ascii"))
            else:
                print(payload, end="")
            return 0

        if len(args) == 5 and args[0] == "publisher-health":
            _, source, journal, queue_id, seconds = args
            limit = parse_seconds_limit(seconds, "invalid_heartbeat_limit")
            latest = read_publisher_progress(source, journal, queue_scope(queue_id))
            return report(*evaluate_heartbeat(latest, datetime.now(timezone.utc), limit))

        if len(args) == 3 and args[0] == "collect":
            limit = parse_seconds_limit(args[2], "invalid_backlog_limit")
            path = state_path(args[1])
            started = datetime.now(timezone.utc)
            try:
                observation = decode_observation(query(OBSERVE))
                require(type(observation) is dict and "observedAtUtc" in observation, "invalid_envelope")
                # The synchronous, bounded SQL read measures age at the DB snapshot, not against the host clock.
                observed = timestamp(observation["observedAtUtc"], "invalid_observation_time")
                status, reason = evaluate(observation, observed, limit)
            except InvalidInput as exc:
                status, reason = "invalid", str(exc)
            record(path, status, reason, started)
            return report(status, reason)

        require((len(args) == 4 and args[0] == "publish") or
                (len(args) == 2 and args[0] == "receive"), "invalid_arguments")
        queue_id = args[-1]
        scope = queue_scope(queue_id)
        if args[0] == "publish":
            def accept(_previous, notice):
                result = query("SELECT edi_notice.enqueue(:'queue', :'id', :'reason');",
                               queue=queue_id, id=notice["notificationId"], reason=notice["reason"])
                require(result == b"t", "queue_acceptance_unconfirmed")

            def confirm_empty():
                result = query("""SELECT edi_notice.check_queue(:'queue')
                    AND current_setting('transaction_read_only') = 'off'
                    AND has_function_privilege('edi_notice.enqueue(uuid,uuid,text)', 'EXECUTE');""",
                               queue=queue_id)
                require(result == b"t", "queue_writer_unconfirmed")

            count, more = publish_next(args[1], args[2], scope,
                                       datetime.now(timezone.utc), accept, confirm_empty=confirm_empty)
            result = {"published": count, "hasMore": more}
        else:
            row = query("SELECT row_to_json(r) FROM edi_notice.receive(:'queue') r;", queue=queue_id)
            result = {"receipt": json.loads(row) if row else None}
        print(json.dumps(result, separators=(",", ":")))
        return 0
    except InvalidInput as exc:
        return report("invalid", str(exc))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
