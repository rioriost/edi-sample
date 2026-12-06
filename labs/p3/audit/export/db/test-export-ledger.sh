#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../../../../.."
export LC_ALL=C
db_dir=labs/p3/audit/export/db
blob_migration=$db_dir/003_blob_target.sql
reconcile_migration=$db_dir/004_reconciliation.sql
capture=labs/p3/audit/capture
runner=edi_p3_export_runner
executor=edi_p3_audit_export_executor
reconcile_runner=edi_p3_reconcile_runner
reconciler=edi_p3_audit_export_reconciler
case "${1-}:$#" in
  :0|--worker:1|--non-superuser:1) mode=${1-} ;;
  *) echo "Usage: $0 [--worker | --non-superuser]" >&2; exit 2 ;;
esac

die() { printf '%s\n' "$*" >&2; exit 1; }
for tool in initdb pg_ctl postgres; do
  command -v "${PG_BIN:+$PG_BIN/}$tool" >/dev/null || die "Set PG_BIN to PostgreSQL 17 tools."
done
psql_bin=$(command -v "${PG_BIN:+$PG_BIN/}psql" || command -v psql) ||
  die 'psql is required in PG_BIN or on PATH.'
[[ $("${PG_BIN:+$PG_BIN/}postgres" --version) =~ \(PostgreSQL\)\ 17\. ]] ||
  die 'Use PostgreSQL 17 for the P3 export lab.'

umask 077
work="$PWD/$db_dir/.work.$$"
socket_dir=${PG_LAB_SOCKET_DIR:-$work}
socket="$socket_dir/.s.PGSQL.5432"
[[ ${#socket} -lt 104 && $socket_dir = /* && $socket_dir != *"'"* && $socket_dir != *","* ]] ||
  die 'Use a short absolute socket path without apostrophes or commas.'
if [[ $socket_dir != "$work" ]]; then
  python3 -I -B - "$socket_dir" <<'PY' || die 'PG_LAB_SOCKET_DIR must be an existing private directory you own.'
import os
import stat
import sys

info = os.stat(sys.argv[1])
assert stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700 and info.st_uid == os.getuid()
PY
  [[ ! -e $socket && ! -e $socket.lock ]] || die 'PG_LAB_SOCKET_DIR already contains a port 5432 socket or lock.'
fi
mkdir -- "$work"
cleanup() {
  exec 3>&- 4>&-
  if "${PG_BIN:+$PG_BIN/}pg_ctl" -D "$work/data" status >/dev/null 2>&1; then
    if ! "${PG_BIN:+$PG_BIN/}pg_ctl" -D "$work/data" -m fast -w stop >/dev/null; then
      printf 'Failed to stop PostgreSQL; retained %s.\n' "$work" >&2
      return 1
    fi
  fi
  wait
  rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

"${PG_BIN:+$PG_BIN/}initdb" -D "$work/data" --username=edi_bootstrap \
  --auth-local=trust --auth-host=reject --locale=C --encoding=UTF8 >/dev/null
start_lab() {
  if ! "${PG_BIN:+$PG_BIN/}pg_ctl" -D "$work/data" -l "$work/postgres.log" \
    -o "-p 5432 -c listen_addresses='' -k '$socket_dir' -c unix_socket_permissions=0700" -w start >/dev/null; then
    cat "$work/postgres.log" >&2
    exit 1
  fi
  [[ -S $socket ]]
}
start_lab

psql_lab() {
  env -i "PATH=$PATH" LC_ALL=C PGTZ=UTC PGCONNECT_TIMEOUT=5 \
    'PGOPTIONS=-c client_min_messages=warning -c statement_timeout=30000' \
    "$psql_bin" -X -qAt --no-password --host "$socket_dir" --port 5432 \
    --set ON_ERROR_STOP=1 --set VERBOSITY=verbose "$@"
}
db() {
  local role=$1
  shift
  psql_lab -U "$role" -d edi_p2 "$@"
}
admin() { db edi_bootstrap "$@"; }
expect_error() {
  local pattern=$1 output
  shift
  if output=$("$@" 2>&1) || ! grep -Eq "$pattern" <<<"$output"; then
    die "Expected PostgreSQL error matching $pattern, got: $output"
  fi
}
expect() {
  local expected=$1 actual
  shift
  actual=$("$@")
  [[ $actual == "$expected" ]] || die "Expected: $expected; actual: $actual"
}
wait_for() {
  local attempt
  for ((attempt=0; attempt<100; attempt++)); do
    if [[ $(admin -c "SELECT EXISTS ($1)") == t ]]; then
      return
    fi
    sleep 0.05
  done
  die "Timed out waiting for: $1"
}
checks=0
pass() {
  checks=$((checks + 1))
  printf 'ok %s - %s\n' "$checks" "$1"
}

receipts_sql() {
  cat <<'SQL'
WITH inserted AS (
    INSERT INTO edi.inbox (tenant_id, agreement_id, message_key, raw_hash)
    SELECT session_user, 'order-v1',
        CASE WHEN :n = 1 THEN :'key' ELSE :'key' || lpad(i::text, 3, '0') END,
        repeat(right(session_user, 1), 64)
    FROM generate_series(1, :n) AS i
    RETURNING tenant_id, agreement_id, message_key
)
INSERT INTO edi.audit (tenant_id, agreement_id, message_key, event)
SELECT tenant_id, agreement_id, message_key, 'received' FROM inserted;
SQL
}
receipt() {
  {
    printf "BEGIN;\nSELECT set_config('edi.tenant_id', session_user, true) AS tenant \\\\gset\n"
    receipts_sql
    printf '%s;\n' "${4:-COMMIT}"
  } | db "$1" --set key="$2" --set n="${3:-1}" -f -
}
claim_sql='SELECT edi_p3_audit_export.claim_batch(100)'
claim() { db "$runner" -c "$claim_sql"; }
batch_id() {
  db "$runner" --set batch="$1" -f - <<'SQL'
SELECT (:'batch'::jsonb->>'batchId')::bigint
WHERE jsonb_typeof(:'batch'::jsonb->'batchId') = 'number';
SQL
}
ack() {
  db "$runner" --set id="$1" --set digest="$2" -f - <<'SQL'
SELECT edi_p3_audit_export.mark_verified(:'id'::bigint, :'digest');
SQL
}
bind_blob() {
  admin --set blob_account="$1" -c "SET application_name = 'p3_blob_bind'" -f "$blob_migration" >/dev/null
}
blob_sql='SELECT edi_p3_audit_export.blob_target()'
blob_absent() {
  admin -c "SELECT to_regclass('edi_p3_audit_export.blob_destination') IS NULL
                   AND to_regprocedure('edi_p3_audit_export.blob_target()') IS NULL"
}
health_sql='SELECT edi_p3_audit_export.reconciliation_health()'
collect_health() {
  PGHOSTADDR=192.0.2.1 PGSERVICE=untrusted PGOPTIONS='-c search_path=public' \
    python3 -EsB labs/p3/audit/collect_local_reconciliation.py "$psql_bin" "$socket_dir" 0
}
stage_health() {
  local expected_status=$1 expected_verdict=$2 result=0 verdict
  verdict=$(python3 -EsB labs/p3/audit/stage_local_reconciliation.py "$work" "$psql_bin" "$socket_dir" 0) || result=$?
  [[ $result == "$expected_status" && $verdict == "$expected_verdict" ]] ||
    die "Unexpected staged verdict (exit $result): $verdict"
}
notice_counts() {
  python3 -I -B - "$work/reconciliation-notices.sqlite3" <<'PY'
from contextlib import closing
from pathlib import Path
import sqlite3
import sys

with closing(sqlite3.connect(Path(sys.argv[1]).as_uri() + "?mode=ro", uri=True)) as db:
    for reason, count, active in db.execute("""SELECT reason, count(*), sum(closed_utc IS NULL)
            FROM notices GROUP BY reason ORDER BY reason"""):
        print(f"{reason}|{count}|{active}")
PY
}
health_expected() {
  local oldest=null
  if [[ -n ${8-} ]]; then
    oldest=$(admin --set key="$8" -f - <<'SQL'
SELECT to_jsonb(to_char(occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'))
FROM edi_p3_audit.events WHERE message_key = :'key';
SQL
)
  fi
  admin --set expected="{\"schemaVersion\":1,\"sourceEvents\":$1,\"unassignedEvents\":$2,
    \"pendingEvents\":$3,\"verifiedEvents\":$4,\"inconsistentEvents\":$5,
    \"orphanedAssignments\":$6,\"inconsistentBatches\":$7,\"oldestUnverifiedEventAtUtc\":$oldest}" -f - <<'SQL'
SELECT :'expected'::jsonb;
SQL
}
expect_health() {
  local expected
  expected=$(health_expected "$@")
  expect "$expected" db "$reconcile_runner" -c "SET TIME ZONE 'America/Los_Angeles'" -c "$health_sql"
}

psql_lab -U edi_bootstrap -d postgres -c 'CREATE DATABASE edi_p2'
psql_lab -U edi_bootstrap -d postgres <<'SQL'
CREATE ROLE edi_tenant_a LOGIN;
CREATE ROLE edi_tenant_b LOGIN;
CREATE ROLE edi_p3_export_runner LOGIN;
CREATE ROLE edi_p3_reconcile_runner LOGIN;
CREATE ROLE edi_capture_reader LOGIN;
CREATE ROLE edi_unrelated LOGIN;
SQL
admin -f db/migrations/0001_p2_edi.sql
if [[ $mode == --non-superuser ]]; then
  # shellcheck source=labs/p3/audit/export/db/test-non-superuser.sh
  source "$db_dir/test-non-superuser.sh"
  printf '%s P3 non-superuser export checks passed (disposable PostgreSQL 17).\n' "$checks"
  exit
fi
expect_error 'requires a direct owner login' \
  psql_lab -U edi_bootstrap -d postgres -f "$db_dir/002_export_ledger.sql"
expect_error 'requires a direct owner login' \
  psql_lab -U edi_bootstrap -d postgres --set blob_account=auditacct01 -f "$blob_migration"
expect_error 'requires a direct owner login' \
  psql_lab -U edi_bootstrap -d postgres -f "$reconcile_migration"
expect_error 'requires the P3 audit capture view' admin -f "$db_dir/002_export_ledger.sql"
expect_error 'requires the P3 export ledger' bind_blob auditacct01
expect_error 'requires the P3 export ledger' admin -f "$reconcile_migration"
admin -f "$capture/001_capture.sql" >/dev/null
admin -f "$db_dir/002_export_ledger.sql" >/dev/null
admin -c "GRANT $executor TO $runner WITH INHERIT TRUE, SET FALSE"
admin -c 'GRANT edi_p3_audit_collector TO edi_capture_reader'
expect_error 'requires a direct owner login' db "$runner" -f "$reconcile_migration"
admin -f "$reconcile_migration" >/dev/null
admin -c "GRANT $reconciler TO $reconcile_runner WITH INHERIT TRUE, SET FALSE"
expect null claim
for bad_limit in 0 101 NULL; do
  expect_error '22023:' db "$runner" -c "SELECT edi_p3_audit_export.claim_batch($bad_limit)"
done
expect_error '25000:.*READ COMMITTED' db "$runner" -c 'BEGIN ISOLATION LEVEL REPEATABLE READ' -c "$claim_sql"
pass 'local installation guards; empty JSON null, bounded limits and READ COMMITTED requirement'
expect_health 0 0 0 0 0 0 0
pass 'reconciliation guards the socket lab and reports the exact empty JSON contract'

expect_error 'permission denied for database "edi_p2"' db edi_unrelated -c 'SELECT 1'
for role in edi_tenant_a edi_tenant_b edi_capture_reader; do
  expect_error '42501:' db "$role" -c "$claim_sql"
  expect_error '42501:' db "$role" -c "SELECT edi_p3_audit_export.mark_verified(1, repeat('a', 64))"
done
for sql in 'SELECT * FROM edi_p3_audit.events' 'SELECT * FROM edi_p3_audit.capture' \
           'SELECT * FROM edi.audit' 'SELECT * FROM edi.inbox' \
           'SELECT * FROM edi_p3_audit_export.batches' 'SELECT * FROM edi_p3_audit_export.claimed_events' \
           'DELETE FROM edi_p3_audit_export.claimed_events' 'UPDATE edi_p3_audit_export.batches SET records = NULL' \
           "SELECT nextval('edi_p3_audit_export.batches_batch_id_seq')" \
           'CREATE TABLE edi_p3_audit_export.unauthorized (id int)' 'SET ROLE edi_p3_audit_export_owner' \
           'SET ROLE edi_p3_audit_owner' 'SET ROLE edi_runtime' "SET ROLE $executor"; do
  expect_error '42501:' db "$runner" -c "$sql"
done
for sql in 'SELECT * FROM edi_p3_audit.capture' 'SELECT * FROM edi.inbox' 'DELETE FROM edi_p3_audit.events'; do
  expect_error '42501:' admin -c 'SET ROLE edi_p3_audit_export_owner' -c "$sql"
done
pass 'fixture login has function-only privileges; export owner can read only the source view'
for role in "$runner" edi_tenant_a edi_tenant_b edi_capture_reader; do
  expect_error '42501:' db "$role" -c "$health_sql"
done
for sql in "$claim_sql" 'SELECT edi_p3_audit_export.mark_verified(1, NULL)' \
           'SELECT * FROM edi_p3_audit.events' 'SELECT * FROM edi_p3_audit.capture' \
           'SELECT * FROM edi.audit' 'SELECT * FROM edi_p3_audit_export.batches' \
           'SELECT * FROM edi_p3_audit_export.claimed_events' \
           'DELETE FROM edi_p3_audit_export.claimed_events' 'UPDATE edi_p3_audit_export.batches SET records = NULL' \
           'CREATE TABLE edi_p3_audit_export.unauthorized (id int)' \
           'SET ROLE edi_p3_audit_export_owner' "SET ROLE $executor" "SET ROLE $reconciler"; do
  expect_error '42501:' db "$reconcile_runner" -c "$sql"
done
pass 'dedicated reconciler has no raw reads, ledger writes, executor functions, or privileged role switches'

# Keep a pristine copy while the existing lab continues testing the unbound ledger.
psql_lab -U edi_bootstrap -d postgres -c 'CREATE DATABASE edi_p2_fresh TEMPLATE edi_p2'

mkfifo -- "$work/older.in" "$work/claim.in"
db edi_tenant_a --set key=older-commit --set n=1 -f - <"$work/older.in" >"$work/older.out" &
older_pid=$!
exec 3>"$work/older.in"
{
  printf "SET application_name = 'p3_older_source';\nBEGIN;\n"
  printf "SELECT set_config('edi.tenant_id', session_user, true) AS tenant \\\\gset\n"
  receipts_sql
} >&3
wait_for "SELECT FROM pg_stat_activity WHERE application_name = 'p3_older_source'
          AND state = 'idle in transaction' AND query LIKE 'WITH inserted%'"

receipt edi_tenant_a a-shared
receipt edi_tenant_b A-shared
receipt edi_tenant_b reconcile-rolled-back 1 ROLLBACK
expect_health 2 2 0 0 0 0 0 a-shared
pass 'reconciliation sees two committed source events and excludes open and rolled-back writes'
receipt edi_tenant_a A-shared
db edi_tenant_a --set key=A-shared --set order_id=shared-order --set commit=true -f "$capture/apply-case.sql"
db "$runner" -c 'BEGIN' -c "$claim_sql" >/dev/null
expect '0|0' admin -c 'SELECT (SELECT count(*) FROM edi_p3_audit_export.batches),
                              (SELECT count(*) FROM edi_p3_audit_export.claimed_events)'
pass 'connection interrupted before commit leaves neither batch nor assignments'

db "$runner" -f - 3>&- <"$work/claim.in" >"$work/first" &
owner_pid=$!
exec 4>"$work/claim.in"
printf "SET application_name = 'p3_first_claimant';\nSET TIME ZONE 'America/Los_Angeles';\nBEGIN;\n%s;\n" "$claim_sql" >&4
wait_for "SELECT FROM pg_stat_activity WHERE application_name = 'p3_first_claimant'
          AND state = 'idle in transaction' AND query LIKE '$claim_sql%'"
expect_health 4 4 0 0 0 0 0 a-shared
db "$runner" -c "SET application_name = 'p3_waiting_claimant'" -c "$claim_sql" 3>&- 4>&- >"$work/second" &
waiter_pid=$!
wait_for "SELECT FROM pg_stat_activity waiter JOIN pg_stat_activity leader
            ON leader.pid = ANY(pg_blocking_pids(waiter.pid))
          WHERE waiter.application_name = 'p3_waiting_claimant' AND waiter.wait_event_type = 'Lock'
            AND leader.application_name = 'p3_first_claimant'"
expect_error '55000:.*no claimed or acknowledged batches' bind_blob auditacct01 3>&- 4>&- &
binder_pid=$!
wait_for "SELECT FROM pg_stat_activity waiter JOIN pg_stat_activity leader
            ON leader.pid = ANY(pg_blocking_pids(waiter.pid))
          WHERE waiter.application_name = 'p3_blob_bind' AND waiter.wait_event_type = 'Lock'
            AND leader.application_name = 'p3_first_claimant'"
printf 'COMMIT;\n' >&4
exec 4>&-
wait "$owner_pid" "$waiter_pid"
wait "$binder_pid"
cmp "$work/first" "$work/second"
expect_health 4 0 4 0 0 0 0 a-shared
first=$(cat "$work/first")
id=$(batch_id "$first")
[[ $id =~ ^[1-9][0-9]*$ ]]

expected=$'edi_tenant_a|A-shared|applied\nedi_tenant_a|A-shared|received\nedi_tenant_a|a-shared|received\nedi_tenant_b|A-shared|received'
expect "$expected" admin --set batch="$first" -f - <<'SQL'
WITH b AS (SELECT :'batch'::jsonb AS envelope)
SELECT src.tenant_id, src.message_key, src.event
FROM b CROSS JOIN jsonb_array_elements(b.envelope->'records') WITH ORDINALITY AS j(record, position)
JOIN edi_p3_audit.events src ON
    (src.tenant_id, src.agreement_id, src.message_key, src.event)
    = (record->>'tenant_id', record->>'agreement_id', record->>'message_key', record->>'event')
WHERE b.envelope - ARRAY['batchId', 'records'] = '{}'::jsonb
  AND jsonb_array_length(b.envelope->'records') = 4
  AND record = jsonb_build_object('tenant_id', src.tenant_id, 'agreement_id', src.agreement_id,
      'message_key', src.message_key, 'event', src.event, 'actor_role', src.actor_role::text,
      'message_sha256', src.message_sha256, 'occurred_at', record->>'occurred_at')
  AND record->>'occurred_at' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z$'
  AND (record->>'occurred_at')::timestamptz = src.occurred_at
ORDER BY position;
SQL
pass 'overlapping claimers block and return identical serialized, ordered seven-field records'
expect t blob_absent
pass 'Blob binding waits for a manual claim and rejects the committed pending batch'

receipt edi_tenant_b newer-commit
printf 'COMMIT;\n' >&3
exec 3>&-
wait "$older_pid"
expect t admin -c "SELECT occurred_at < (SELECT min(occurred_at) FROM edi_p3_audit.events
    WHERE message_key <> 'older-commit')
    FROM edi_p3_audit.events WHERE message_key = 'older-commit'"
expect "$first" db "$runner" -c "SET TIME ZONE 'Pacific/Auckland'" -c "$claim_sql"
sha_a=$(printf '%064d' 0 | tr 0 a)
sha_b=$(printf '%064d' 0 | tr 0 b)
expect_error '22023:' ack "$id" "$(printf '%064d' 0 | tr 0 A)"
expect_error '22023:' ack "$id" "$sha_a"$'\n'
expect_error '22023:' db "$runner" -c "SELECT edi_p3_audit_export.mark_verified($id, NULL)"
expect f ack 9223372036854775807 "$sha_a"
expect "$first" claim
expect_health 6 2 4 0 0 0 0 older-commit
expect t ack "$id" "$sha_a"
expect t ack "$id" "$sha_a"
expect f ack "$id" "$sha_b"
expect_health 6 2 0 4 0 0 0 older-commit
alert_status=0
alert=$(collect_health) || alert_status=$?
[[ $alert_status == 1 && $alert == '{"status":"alert","reason":"backlog_age_exceeded"}' ]] ||
  die "Restricted PostgreSQL observation did not produce the expected age alert (exit $alert_status): $alert"
pass 'restricted socket collector ignores ambient libpq settings and emits only the backlog verdict'
stage_health 1 "$alert"
stage_health 1 "$alert"
expect 'backlog_age_exceeded|1|1' notice_counts
second=$(claim)
second_id=$(batch_id "$second")
[[ $second_id != "$id" ]]
expect $'older-commit\nnewer-commit' admin --set batch="$second" -f - <<'SQL'
SELECT item->>'message_key'
FROM jsonb_array_elements(:'batch'::jsonb->'records') WITH ORDINALITY AS j(item, position)
ORDER BY position;
SQL
pass 'pending batch survives retry and intervening commits; old timestamp committed late is selected next'
pass 'reconciliation distinguishes pending replay from verified records and age includes an earlier late commit'

expect_health 6 0 2 4 0 0 0 older-commit
admin -f "$db_dir/002_export_ledger.sql" >/dev/null
admin -c "ALTER FUNCTION edi_p3_audit_export.reconciliation_health() OWNER TO edi_bootstrap"
expect_error 'Unexpected P3 reconciliation function ownership' admin -f "$reconcile_migration"
admin -c "ALTER FUNCTION edi_p3_audit_export.reconciliation_health() OWNER TO edi_p3_audit_export_owner"
admin -c "GRANT $reconciler TO $runner WITH INHERIT TRUE, SET FALSE"
expect_error 'requires a separate caller' admin -f "$reconcile_migration"
admin -c "REVOKE $reconciler FROM $runner"
admin -f "$reconcile_migration" >/dev/null
expect_health 6 0 2 4 0 0 0 older-commit
expect "$second" claim
expect t ack "$id" "$sha_a"
expect f ack "$id" "$sha_b"
expect t ack "$second_id" "$sha_b"
expect null claim
expect_health 6 0 0 6 0 0 0
expect '{"status":"healthy","reason":"within_limits"}' collect_health
admin -c "REVOKE $reconciler FROM $reconcile_runner"
collection_status=0
verdict=$(collect_health) || collection_status=$?
[[ $collection_status == 2 && $verdict == '{"status":"invalid","reason":"collection_failed"}' ]] ||
  die "Restricted collector did not report the failed SQL read (exit $collection_status): $verdict"
stage_health 2 "$verdict"
stage_health 2 "$verdict"
expect $'backlog_age_exceeded|1|1\ncollector_unavailable|1|1' notice_counts
expect '{"status":"healthy","reason":"heartbeat_current"}' \
  python3 -EsB labs/p3/audit/check_local_reconciliation_heartbeat.py "$work" 60
notice_page=(python3 -EsB labs/p3/audit/read_local_reconciliation_notices.py "$work")
page=$("${notice_page[@]}")
cursor=$(python3 -I -B - "$page" <<'PY'
import json
import sys

page = json.loads(sys.argv[1])
assert not page["hasMore"]
assert [item["reason"] for item in page["notices"]] == ["backlog_age_exceeded", "collector_unavailable"]
assert all(item.keys() == {"notificationId", "reason"} for item in page["notices"])
assert page["after"] == page["notices"][-1]["notificationId"]
print(page["after"])
PY
)
admin -c "GRANT $reconciler TO $reconcile_runner WITH INHERIT TRUE, SET FALSE"
pass 'drained ledger is healthy; loss of aggregate read permission is undetermined'
stage_health 0 '{"status":"healthy","reason":"within_limits"}'
expect $'backlog_age_exceeded|1|0\ncollector_unavailable|1|0' notice_counts
pass 'staged notices deduplicate; denied collection preserves backlog despite a current heartbeat'
expect "$page" "${notice_page[@]}"
expect "{\"notices\":[],\"after\":\"$cursor\",\"hasMore\":false}" "${notice_page[@]}" --after "$cursor"
pass 'read-only handoff retains both notice IDs after recovery and advances by the last ID'
inbox_dir="$work/recipient"
mkdir -m 700 -- "$inbox_dir"
receive=(python3 -EsB labs/p3/audit/receive_local_reconciliation_notices.py "$work" "$inbox_dir")
expect '{"received":2,"hasMore":false}' "${receive[@]}"
expect '{"received":0,"hasMore":false}' "${receive[@]}"
check_notice_receipts() {
  python3 -I -B - "$1/reconciliation-inbox.sqlite3" "$page" <<'PY'
from contextlib import closing
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import sys

with closing(sqlite3.connect(Path(sys.argv[1]).as_uri() + "?mode=ro", uri=True)) as db:
    rows = db.execute("SELECT notification_id, reason, received_utc FROM received ORDER BY sequence").fetchall()
assert [{"notificationId": ident, "reason": reason} for ident, reason, _ in rows] == json.loads(sys.argv[2])["notices"]
assert all(datetime.fromisoformat(at) <= datetime.now(timezone.utc) for _, _, at in rows)
PY
}
check_notice_receipts "$inbox_dir"
expect "$page" "${notice_page[@]}"
pass 'separate recipient commits matching local receipt IDs once without mutating staged notices'
# Run the sample SQL queue with separate publisher and receiver logins.
db edi_bootstrap -c 'CREATE ROLE notice_publisher LOGIN; CREATE ROLE notice_receiver LOGIN;
    GRANT CONNECT ON DATABASE edi_p2 TO notice_publisher, notice_receiver'
queue_id=$(db edi_bootstrap -v publisher=notice_publisher -v receiver=notice_receiver \
  -f labs/p3/audit/sql-queue/install.sql)
db edi_bootstrap -c 'CREATE ROLE notice_receipt_reader LOGIN;
    GRANT CONNECT ON DATABASE edi_p2 TO notice_receipt_reader;
    GRANT USAGE ON SCHEMA edi_notice TO notice_receipt_reader;
    GRANT EXECUTE ON FUNCTION edi_notice.read_receipt(uuid, uuid) TO notice_receipt_reader'
queue_command() {
  local actor=$1
  shift
  PATH="$(dirname "$psql_bin"):$PATH" PGHOST="$socket_dir" PGPORT=5432 PGDATABASE=edi_p2 PGUSER="$actor" \
    python3 -EsB labs/p3/audit/sql_queue_notices.py "$@"
}
expect_queue_failure() {
  local reason=$1 output code=0
  shift
  output=$("$@") || code=$?
  [[ $code == 2 && $output == "{\"status\":\"invalid\",\"reason\":\"$reason\"}" ]] ||
    die "Expected SQL queue command to report $reason (2), got: $code $output"
}
queue_read_receipt() { queue_command notice_receipt_reader read-receipt "$queue_id" "$@"; }
mkdir -m 700 -- "$work/queue-journal" "$work/queue-collector"
expect '{"status":"healthy","reason":"within_limits"}' queue_command "$reconcile_runner" collect "$work/queue-collector" 60
if queue_command notice_publisher collect "$work/queue-collector" 60; then die 'unexpected collector grant'; fi
expect collector_unavailable python3 -c 'import sqlite3,sys
print(sqlite3.connect(sys.argv[1]).execute("select reason from notices").fetchone()[0])' \
  "$work/queue-collector/reconciliation-notices.sqlite3"
queue_publish() { queue_command notice_publisher publish "$work" "$work/queue-journal" "$queue_id"; }
expect '{"published":1,"hasMore":true}' queue_publish
expect '{"published":1,"hasMore":false}' queue_publish
expect '{"published":0,"hasMore":false}' queue_publish
expect_error '42501:' db notice_publisher -c "SELECT * FROM edi_notice.receive('$queue_id')"
expect_error '42501:' db notice_receiver -c "SELECT * FROM edi_notice.notices"
first_notice=$(admin -c 'SELECT notification_id FROM edi_notice.notices ORDER BY queued_at LIMIT 1')
second_notice=$(admin -c "SELECT notification_id FROM edi_notice.notices WHERE notification_id <> '$first_notice'")
expect t db notice_publisher -c "SELECT edi_notice.enqueue('$queue_id', '$first_notice', 'backlog_age_exceeded')"
expect_error 'Conflicting notice ID' db notice_publisher -c \
  "SELECT edi_notice.enqueue('$queue_id', '$first_notice', 'collector_unavailable')"
expect_error 'Queue identity mismatch' db notice_receiver -c 'SELECT * FROM edi_notice.receive(gen_random_uuid())'
mkfifo -- "$work/queue-receive.in"
db notice_receiver -f - <"$work/queue-receive.in" >"$work/queue-receive.out" &
receiver_pid=$!
exec 3>"$work/queue-receive.in"
receive_sql="SELECT notification_id FROM edi_notice.receive('$queue_id')"
printf "SET application_name = 'p3_queue_uncommitted_receipt';\nBEGIN;\n%s;\n" "$receive_sql" >&3
wait_for "SELECT FROM pg_stat_activity WHERE application_name = 'p3_queue_uncommitted_receipt'
          AND state = 'idle in transaction' AND query LIKE 'SELECT notification_id FROM edi_notice.receive%'"
expect_queue_failure queue_receipt_missing queue_read_receipt "$first_notice"
printf 'ROLLBACK;\n' >&3
exec 3>&-
wait "$receiver_pid"
expect "$first_notice" cat "$work/queue-receive.out"
expect_queue_failure queue_receipt_missing queue_read_receipt "$first_notice" --output "$work/rolled-back-receipt.json"
[[ ! -e "$work/rolled-back-receipt.json" ]] || die 'Rolled-back receipt was saved.'
receipt1=$(queue_command notice_receiver receive "$queue_id")
receipt2=$(queue_command notice_receiver receive "$queue_id")
expect '{"receipt":null}' queue_command notice_receiver receive "$queue_id"
python3 -I -B - "$page" "$receipt1" "$receipt2" <<'PYQUEUE'
import json, sys
expected = [(n["notificationId"], n["reason"]) for n in json.loads(sys.argv[1])["notices"]]
actual = [json.loads(arg)["receipt"] for arg in sys.argv[2:]]
assert all(n["received_at"] for n in actual)
assert [(n["notification_id"], n["reason"]) for n in actual] == expected
PYQUEUE
pass 'SQL notice queue preserves staged IDs, rejects conflicts and crosses a rolled-back receipt exactly once'

wrong_queue=$(admin -c 'SELECT gen_random_uuid()')
expect_queue_failure queue_query_failed queue_command notice_receipt_reader read-receipt "$wrong_queue" "$first_notice"
expect_queue_failure queue_receipt_missing queue_read_receipt "$wrong_queue"
for actor in notice_publisher notice_receiver "$reconcile_runner"; do
  expect_queue_failure queue_query_failed queue_command "$actor" read-receipt "$queue_id" "$first_notice"
done
expect_error '42501:' db notice_receipt_reader -c 'SELECT * FROM edi_notice.notices'
expect_error '42501:' db notice_receipt_reader -c 'SELECT * FROM edi_notice.queue_identity'
expect_error '42501:' db notice_receipt_reader -c "SELECT edi_notice.check_queue('$queue_id')"
expect_error '42501:' db notice_receipt_reader -c "UPDATE edi_notice.notices SET received_at = NULL WHERE notification_id = '$first_notice'"
expect_error '42501:' db notice_receipt_reader -c "SELECT edi_notice.enqueue('$queue_id', '$first_notice', 'backlog_age_exceeded')"
expect_error '42501:' db notice_receipt_reader -c "SELECT * FROM edi_notice.receive('$queue_id')"
for notice_id in "$first_notice" "$second_notice"; do
  receipt_path="$work/sql-receipt-$notice_id.json"
  expect '' queue_read_receipt "$notice_id" --output "$receipt_path"
  queue_command edi_bootstrap read-receipt "$queue_id" "$notice_id" | cmp - "$receipt_path"
done
receipt_path="$work/sql-receipt-$first_notice.json"
expect_queue_failure queue_receipt_exists queue_read_receipt "$second_notice" --output "$receipt_path"
ln -s "$receipt_path" "$work/sql-receipt-link.json"
expect_queue_failure queue_receipt_exists queue_read_receipt "$second_notice" --output "$work/sql-receipt-link.json"
[[ -L "$work/sql-receipt-link.json" ]] || die 'The receipt path symlink was replaced.'
queue_read_receipt "$first_notice" | cmp - "$receipt_path"
mkdir -m 755 -- "$work/receipt-public"
expect_queue_failure unsafe_queue_receipt_path queue_read_receipt "$first_notice" --output "$work/receipt-public/receipt.json"
[[ ! -e "$work/receipt-public/receipt.json" ]] || die 'Receipt was saved in a nonprivate directory.'
ln -s "$work" "$work/receipt-directory-link"
expect_queue_failure queue_receipt_save_failed queue_read_receipt "$first_notice" --output "$work/receipt-directory-link/receipt.json"
[[ ! -e "$work/receipt.json" ]] || die 'Receipt was saved through a symlinked directory.'

queue_health() { queue_command notice_publisher publisher-health "$work" "$work/queue-journal" "$@"; }
queue_checkpoint() {
  python3 -I -B - "$work/queue-journal/reconciliation-publisher.sqlite3" <<'PY'
import json
from pathlib import Path
import sqlite3
import sys

with sqlite3.connect(Path(sys.argv[1]).as_uri() + "?mode=ro", uri=True) as db:
    print(json.dumps(db.execute("SELECT accepted_id, started_utc FROM checkpoint JOIN successful_poll USING (singleton)").fetchone()))
PY
}
checkpoint=$(queue_checkpoint)
receipts=$(admin -c 'SELECT notification_id, reason, received_at FROM edi_notice.notices ORDER BY queued_at')
"${PG_BIN:+$PG_BIN/}pg_ctl" -D "$work/data" -m fast -w stop >/dev/null
expect_queue_failure queue_query_failed queue_read_receipt "$first_notice"
expect_queue_failure queue_query_failed queue_read_receipt "$first_notice" --output "$work/failed-receipt.json"
[[ ! -e "$work/failed-receipt.json" ]] || die 'Failed readback created an evidence file.'
python3 -I -B - "$work" "$queue_id" "$receipt1" "$receipt2" <<'PY'
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from uuid import uuid4

work = Path(sys.argv[1])
key = work / "sql-fixture-signer"
subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True, timeout=5)

def stamp(value, precision):
    return value.isoformat(timespec=precision).replace("+00:00", "Z")

run_id, signer_id = str(uuid4()), str(uuid4())
proofs = {}
for envelope in sys.argv[3:]:
    expected = json.loads(envelope)["receipt"]
    notice_id = expected["notification_id"]
    receipt_path = work / f"sql-receipt-{notice_id}.json"
    receipt_raw = receipt_path.read_bytes()
    receipt = json.loads(receipt_raw)
    received_at = datetime.fromisoformat(expected["received_at"]).astimezone(timezone.utc)
    assert receipt == {
        "version": 1, "queueId": sys.argv[2], "notificationId": notice_id, "reason": expected["reason"],
        "receivedAtUtc": stamp(received_at, "microseconds"),
    }
    now = datetime.now(timezone.utc)
    approval_path, ack_path, signature_path = (
        work / f"sql-ack-{notice_id}-{suffix}" for suffix in ("approval", "body", "signature")
    )
    receipt_digest = hashlib.sha256(receipt_raw).hexdigest()
    approval = {
        "version": 1, "runId": run_id, "queueId": receipt["queueId"], "receiptSha256": receipt_digest,
        "notificationId": notice_id, "reason": receipt["reason"], "signerId": signer_id,
        "signerPublicKey": " ".join(key.with_suffix(".pub").read_text().split()[:2]),
        "notBefore": stamp(received_at - timedelta(seconds=1), "seconds"),
        "expiresAt": stamp(now + timedelta(minutes=1), "seconds"),
    }
    approval_raw = json.dumps(approval).encode("ascii")
    approval_digest = hashlib.sha256(approval_raw).hexdigest()
    ack = {
        "version": 1, "approvalSha256": approval_digest, "notificationId": notice_id,
        "reason": receipt["reason"], "receivedAtUtc": receipt["receivedAtUtc"],
        "acknowledgedAtUtc": stamp(now, "microseconds"),
    }
    ack_raw = (json.dumps(ack, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
    signature = subprocess.check_output(
        ["/usr/bin/ssh-keygen", "-Y", "sign", "-q", "-f", key, "-n", "edi-p3-audit-oncall-ack-sql"],
        input=ack_raw, timeout=5,
    )
    for path, raw in ((approval_path, approval_raw), (ack_path, ack_raw), (signature_path, signature)):
        path.write_bytes(raw)
    command = [sys.executable, "-EsB", "labs/p3/audit/oncall_ack.py", "--sql-receipt", approval_path,
               approval_digest, ack_path, signature_path]
    verified = json.loads(subprocess.check_output([*command, receipt_path], timeout=10))
    assert verified == {
        "status": "verified", "queueId": receipt["queueId"], "receiptSha256": receipt_digest,
        "notificationId": notice_id, "receivedAtUtc": receipt["receivedAtUtc"],
        "acknowledgedAtUtc": ack["acknowledgedAtUtc"], "approvalSha256": approval_digest,
        "signatureSha256": hashlib.sha256(signature).hexdigest(),
    }
    assert receipt_path.read_bytes() == receipt_raw
    proofs[receipt["reason"]] = (command, (approval_path, ack_path, signature_path, receipt_path), verified)

def reject(command, reason):
    result = subprocess.run(command, capture_output=True, timeout=10)
    assert result.returncode == 2 and not result.stderr, result
    assert json.loads(result.stdout) == {"status": "invalid", "reason": reason}

reasons = ("backlog_age_exceeded", "collector_unavailable")
for reason, other in zip(reasons, reversed(reasons)):
    reject([*proofs[reason][0], proofs[other][1][-1]], "oncall_ack_receipt_digest_mismatch")

scope = {
    "version": 1, "runId": run_id, "queueId": sys.argv[2],
    "notices": {reason: {key: proofs[reason][2][key] for key in ("notificationId", "approvalSha256")}
                for reason in reasons},
}
command = [sys.executable, "-EsB", "labs/p3/audit/oncall_ack.py", "--sql-run"]
scope_path = work / "sql-ack-run-approval.json"
def write_scope(body):
    raw = json.dumps(body).encode("ascii")
    scope_path.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()

scope_digest = write_scope(scope)
backlog, collector = (proofs[reason][1] for reason in reasons)
prefix = [*command, scope_path, scope_digest]
combined = json.loads(subprocess.check_output([*prefix, *backlog, *collector], timeout=15))
assert combined == {
    "status": "verified", "runId": run_id, "queueId": sys.argv[2], "scopeSha256": scope_digest,
    "notices": {reason: {key: value for key, value in proofs[reason][2].items()
                        if key not in {"status", "queueId"}} for reason in reasons},
}
reject([*prefix, *backlog], "invalid_arguments")
reject([*prefix, *collector, *backlog], "oncall_ack_approval_mismatch")
reject([*prefix, *backlog, *collector[:-1], backlog[-1]], "oncall_ack_receipt_digest_mismatch")
for field in ("runId", "queueId"):
    wrong_digest = write_scope(scope | {field: str(uuid4())})
    reject([*prefix, *backlog, *collector], "oncall_ack_run_approval_mismatch")
    reject([*command, scope_path, wrong_digest, *backlog, *collector], "oncall_ack_run_scope_mismatch")
duplicate = scope["notices"][reasons[0]]
wrong_digest = write_scope(scope | {"notices": dict.fromkeys(reasons, duplicate)})
reject([*command, scope_path, wrong_digest, *backlog, *collector], "invalid_oncall_ack_run_approval")
PY
pass 'private SQL receipts anchor both signed ACKs to one approved run with PostgreSQL stopped'

expect_queue_failure queue_query_failed queue_publish
expect "$checkpoint" queue_checkpoint
health_code=0
health=$(queue_health "$queue_id" 0) || health_code=$?
[[ $health_code == 1 && $health == '{"status":"alert","reason":"heartbeat_overdue"}' ]] ||
  die "Expected expired publisher heartbeat during shutdown, got: $health_code $health"
start_lab
for notice_id in "$first_notice" "$second_notice"; do
  queue_read_receipt "$notice_id" | cmp - "$work/sql-receipt-$notice_id.json"
done
expect_queue_failure notice_heartbeat_binding_mismatch queue_health "$wrong_queue" 60
mkdir -m 700 -- "$work/queue-unbound" "$work/queue-quiet"
expect '{"status":"healthy","reason":"within_limits"}' queue_command "$reconcile_runner" collect "$work/queue-quiet" 60
expect_queue_failure queue_query_failed queue_command notice_publisher publish "$work/queue-quiet" "$work/queue-unbound" "$wrong_queue"
expect_error '42501:' db notice_receiver -c "SELECT edi_notice.check_queue('$queue_id')"
admin -c 'ALTER ROLE notice_publisher IN DATABASE edi_p2 SET default_transaction_read_only = on'
expect_queue_failure queue_writer_unconfirmed queue_publish
expect "$checkpoint" queue_checkpoint
admin -c 'ALTER ROLE notice_publisher IN DATABASE edi_p2 RESET default_transaction_read_only'
admin -c 'REVOKE EXECUTE ON FUNCTION edi_notice.enqueue(uuid, uuid, text) FROM notice_publisher'
expect 't|off' db notice_publisher -c "SELECT edi_notice.check_queue('$queue_id'), current_setting('transaction_read_only')"
expect_queue_failure queue_writer_unconfirmed queue_publish
expect "$checkpoint" queue_checkpoint
admin -c 'GRANT EXECUTE ON FUNCTION edi_notice.enqueue(uuid, uuid, text) TO notice_publisher'
expect '{"published":0,"hasMore":false}' queue_publish
expect '{"status":"healthy","reason":"heartbeat_current"}' queue_health "$queue_id" 60
python3 -I -B - "$checkpoint" "$(queue_checkpoint)" <<'PY'
import json
import sys

before, after = map(json.loads, sys.argv[1:])
assert before[0] == after[0] and before[1] < after[1]
PY
expect "$receipts" admin -c 'SELECT notification_id, reason, received_at FROM edi_notice.notices ORDER BY queued_at'
pass 'idle SQL publishing requires the correct writable queue and enqueue permission, without altering receipts'

feed_dir="$work/notice-feed"
feed_journal="$work/notice-feed-journal"
mkdir -m 700 -- "$feed_dir" "$feed_journal"
pull=(python3 -EsB labs/p3/audit/pull_reconciliation_notices.py)
expect '{"published":1,"hasMore":true}' "${pull[@]}" publish "$work" "$feed_journal" "$feed_dir"
expect '{"published":1,"hasMore":false}' "${pull[@]}" publish "$work" "$feed_journal" "$feed_dir"
expect '{"published":0,"hasMore":false}' "${pull[@]}" publish "$work" "$feed_journal" "$feed_dir"
feed_page=$("${pull[@]}" read "$feed_dir")
feed_cursor=$(python3 -I -B - "$page" "$feed_page" <<'PY'
import json
import sys

source, feed = (json.loads(value) for value in sys.argv[1:])
assert feed["notices"] == source["notices"] and not feed["hasMore"]
assert feed["after"] == [item["notificationId"] for item in source["notices"]]
print(json.dumps(feed["after"], separators=(",", ":")))
PY
)
expect "{\"notices\":[],\"after\":$feed_cursor,\"hasMore\":false}" \
  "${pull[@]}" read "$feed_dir" --after "$feed_cursor"
feed_inbox="$work/notice-feed-inbox"
mkdir -m 700 -- "$feed_inbox"
expect '{"received":2,"hasMore":false}' "${pull[@]}" receive "$feed_dir" "$feed_inbox"
expect '{"received":0,"hasMore":false}' "${pull[@]}" receive "$feed_dir" "$feed_inbox"
check_notice_receipts "$feed_inbox"
check_heartbeat=(python3 -EsB labs/p3/audit/check_local_reconciliation_heartbeat.py)
expect '{"status":"healthy","reason":"heartbeat_current"}' "${check_heartbeat[@]}" --publisher "$feed_journal" 60
expect '{"status":"healthy","reason":"heartbeat_current"}' "${check_heartbeat[@]}" --recipient "$feed_inbox" 60
expect "$page" "${notice_page[@]}"
pass 'direct notice feed commits both original PostgreSQL receipt IDs once without a broker or source mutation'
if [[ -n ${P3_NOTICE_BLOB_PYTHON-} ]]; then
  [[ $P3_NOTICE_BLOB_PYTHON = /* && -x $P3_NOTICE_BLOB_PYTHON ]] ||
    die 'Set P3_NOTICE_BLOB_PYTHON to the absolute path of a Python with the pinned Blob SDK.'
  "$P3_NOTICE_BLOB_PYTHON" -EsB labs/p3/audit/rehearse_blob_notice_delivery.py "$work" "$page"
  expect "$page" "${notice_page[@]}"
  pass 'original PostgreSQL IDs survive Blob SDK retry and independent signed ACK rehearsal'
fi
python3 -I -B - "$work" "$page" <<'PY'
from contextlib import closing
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import sys

sys.path.insert(0, str(Path("labs/p3/audit").resolve()))
from transfer_reconciliation_notices import INBOX_FILE, publish_once, settle_notice

source = Path(sys.argv[1])
journal, inbox = source / "publisher", source / "broker-recipient"
for directory in (journal, inbox):
    directory.mkdir(mode=0o700)
expected = [(notice["notificationId"], notice["reason"])
            for notice in json.loads(sys.argv[2])["notices"]]
now = datetime.now(timezone.utc)
namespace = "fixture-audit.servicebus.windows.net"
messages, completed = [], []
for count, more in ((1, True), (1, False), (0, False)):
    assert publish_once(source, journal, namespace, now, lambda *m: messages.append(m)) == {
        "brokerAccepted": count, "hasMore": more,
    }
for (ident, body), outcome in zip([messages[0], *messages], ["stored", "duplicate", "stored"], strict=True):
    assert settle_notice(inbox, namespace, ident, body, now, lambda: completed.append(ident)) == outcome
with closing(sqlite3.connect((inbox / INBOX_FILE).as_uri() + "?mode=ro", uri=True)) as db:
    assert db.execute("SELECT notification_id, reason FROM received ORDER BY rowid").fetchall() == expected
assert completed == [expected[0][0], *[ident for ident, _ in expected]]
PY
expect "$page" "${notice_page[@]}"
pass 'in-memory broker redelivery settles the original PostgreSQL notice IDs with one receipt each'
expect_error '55000:.*no claimed or acknowledged batches' bind_blob auditacct01
expect t blob_absent
pass 'repeat migration retains pending assignments and verified digest history'
pass 'reconciliation reapply checks ownership and caller separation and preserves mixed ledger state'
pass 'Blob binding also rejects a ledger containing only acknowledged batches'

expect "$(health_expected 6 1 0 0 5 1 2 older-commit)" admin --set first_id="$id" -f - <<'SQL'
BEGIN;
UPDATE edi_p3_audit_export.batches
SET records = jsonb_set(records, '{0,message_key}', '"wrong-record-key"')
WHERE batch_id = :first_id;
UPDATE edi_p3_audit_export.claimed_events
SET message_key = 'orphan-assignment' WHERE message_key = 'newer-commit';
SET LOCAL ROLE edi_p3_audit_export_reconciler;
SELECT edi_p3_audit_export.reconciliation_health();
ROLLBACK;
SQL
expect_health 6 0 0 6 0 0 0
pass 'incorrect record membership and orphaned assignment downgrade affected verified batches; lab mutations roll back'

receipt edi_tenant_b range- 101
limited=$(claim)
expect '100|range-001|range-100' admin --set batch="$limited" -f - <<'SQL'
SELECT jsonb_array_length(r), r->0->>'message_key', r->99->>'message_key'
FROM (SELECT :'batch'::jsonb->'records' AS r) AS batch;
SQL
expect t ack "$(batch_id "$limited")" "$sha_a"
remaining=$(claim)
expect '1|range-101' admin --set batch="$remaining" -f - <<'SQL'
SELECT jsonb_array_length(r), r->0->>'message_key'
FROM (SELECT :'batch'::jsonb->'records' AS r) AS batch;
SQL
expect t ack "$(batch_id "$remaining")" "$sha_b"
expect null claim
expect '107|107|0' admin -c 'SELECT (SELECT count(*) FROM edi_p3_audit.events),
     (SELECT count(*) FROM edi_p3_audit_export.claimed_events),
     (SELECT count(*) FROM edi_p3_audit_export.batches WHERE verified_sha256 IS NULL)'
pass '101 committed events drain as 100 plus 1 with one durable assignment per event'

if [[ $mode == --worker ]]; then
  PATH="$(dirname "$psql_bin"):$PATH"
  export PATH
  private_sink="$work/sink"
  mkdir -- "$private_sink"
  receipt edi_tenant_a worker-a
  receipt edi_tenant_b worker-b
  admin -c "REVOKE EXECUTE ON FUNCTION edi_p3_audit_export.mark_verified(bigint, text) FROM $executor"
  transfer() {
    python3 -I -B labs/p3/audit/export/export_batch.py --socket "$socket_dir" --sink "$private_sink"
  }
  if transfer; then
    die 'Worker unexpectedly succeeded with acknowledgement revoked.'
  fi
  pending=$(admin -c "SELECT jsonb_build_object('batchId', batch_id, 'records', records)
    FROM edi_p3_audit_export.batches WHERE verified_sha256 IS NULL")
  pending_id=$(batch_id "$pending")
  [[ $pending_id =~ ^[1-9][0-9]*$ ]]
  expect_health 109 0 2 107 0 0 0 worker-a
  snapshot_file() {
    python3 -I -B - "$private_sink" "$pending_id" "$pending" <<'PY'
import hashlib
import json
import stat
import sys
from pathlib import Path

files = list(Path(sys.argv[1]).iterdir())
assert len(files) == 1 and files[0].name == f"batch-{int(sys.argv[2]):019d}.json"
info = files[0].lstat()
assert stat.S_ISREG(info.st_mode)
payload = files[0].read_bytes()
assert json.loads(payload) == json.loads(sys.argv[3])
print(info.st_dev, info.st_ino)
print(payload.hex())
print(hashlib.sha256(payload).hexdigest())
PY
  }
  before=$(snapshot_file)
  admin -c "GRANT EXECUTE ON FUNCTION edi_p3_audit_export.mark_verified(bigint, text) TO $executor"
  transfer
  expect "$before" snapshot_file
  expect "${before##*$'\n'}" admin -c "SELECT verified_sha256 FROM edi_p3_audit_export.batches
      WHERE batch_id = $pending_id"
  expect null claim
  expect_health 109 0 0 109 0 0 0
  pass 'worker publishes before denied acknowledgement and retries without changing file bytes or inode'
fi

# The guard checks the database name. Template cloning does not copy database-level ACLs.
psql_lab -U edi_bootstrap -d postgres <<'SQL'
ALTER DATABASE edi_p2 RENAME TO edi_p2_unbound;
ALTER DATABASE edi_p2_fresh RENAME TO edi_p2;
REVOKE CONNECT ON DATABASE edi_p2 FROM PUBLIC;
GRANT CONNECT ON DATABASE edi_p2 TO edi_runtime, edi_p3_audit_collector, edi_p3_audit_export_executor;
SQL
blob_account=abcdefghijklmnopqrstuv01
expect_error 'requires a direct owner login' \
  db "$runner" --set blob_account="$blob_account" -f "$blob_migration"
admin -c 'ALTER SCHEMA edi_p3_audit_export OWNER TO edi_bootstrap'
expect_error 'Unexpected P3 export schema ownership' bind_blob "$blob_account"
admin -c 'ALTER SCHEMA edi_p3_audit_export OWNER TO edi_p3_audit_export_owner'
expect_error '22023:.*blob_account' admin -f "$blob_migration"
for bad_account in '' ab Auditacct01 audit-acct01 'abcdefghijklmnopqrstuvwxy' $'auditacct01\n'; do
  expect_error '22023:.*blob_account' bind_blob "$bad_account"
done
expect t blob_absent
pass 'Blob binding requires the lab owner, expected schema owner, and an explicit valid account'

db "$runner" -f - <"$work/claim.in" >"$work/blob-check" &
owner_pid=$!
exec 4>"$work/claim.in"
printf "SET application_name = 'p3_worker_target_check';\nBEGIN;\nSELECT pg_advisory_xact_lock(3041702);\n" >&4
wait_for "SELECT FROM pg_stat_activity WHERE application_name = 'p3_worker_target_check'
          AND state = 'idle in transaction' AND query LIKE 'SELECT pg_advisory_xact_lock%'"
bind_blob "$blob_account" 4>&- &
binder_pid=$!
wait_for "SELECT FROM pg_stat_activity waiter JOIN pg_stat_activity leader
            ON leader.pid = ANY(pg_blocking_pids(waiter.pid))
          WHERE waiter.application_name = 'p3_blob_bind' AND waiter.wait_event = 'advisory'
            AND leader.application_name = 'p3_worker_target_check'"
printf "SELECT to_regprocedure('edi_p3_audit_export.blob_target()') IS NULL;\nCOMMIT;\n" >&4
exec 4>&-
wait "$owner_pid"
wait "$binder_pid"
expect t tail -n 1 "$work/blob-check"
pass 'Blob binding waits for the worker advisory lock before exposing the target'

target=$(db "$runner" -c "$blob_sql")
expect t admin --set target="$target" --set account="$blob_account" -f - <<'SQL'
SELECT :'target'::jsonb = jsonb_build_object('account', :'account', 'ledgerId', j->>'ledgerId')
    AND jsonb_typeof(j->'ledgerId') = 'string'
    AND j->>'ledgerId' ~ '^[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}$'
FROM (SELECT :'target'::jsonb AS j) AS target;
SQL
expect_error '55000:.*already bound to another Blob account' bind_blob auditacct01
expect "$target" db "$runner" -c "$blob_sql"
receipt edi_tenant_a bound-ledger
bound=$(claim)
expect t ack "$(batch_id "$bound")" "$sha_a"
bind_blob "$blob_account"
expect "$target" db "$runner" -c "$blob_sql"
expect 1 admin -c 'SELECT count(*) FROM edi_p3_audit_export.blob_destination'
pass 'the target returns the exact worker envelope with a stable random ledger ID and rejects rebinding'

for sql in 'SELECT * FROM edi_p3_audit_export.blob_destination' \
           "UPDATE edi_p3_audit_export.blob_destination SET account = 'auditacct01'" \
           'TRUNCATE edi_p3_audit_export.blob_destination'; do
  expect_error '42501:' db "$runner" -c "$sql"
done
admin -c 'GRANT USAGE ON SCHEMA edi_p3_audit_export TO edi_capture_reader'
expect_error '42501:.*permission denied for function blob_target' db edi_capture_reader -c "$blob_sql"
admin -f "$reconcile_migration" >/dev/null
expect_error '42501:.*permission denied for function reconciliation_health' db edi_capture_reader -c "$health_sql"
expect_error '42501:.*permission denied for function blob_target' db "$reconcile_runner" -c "$blob_sql"
expect_error '42501:' db "$reconcile_runner" -c 'SELECT * FROM edi_p3_audit_export.blob_destination'
expect_health 1 0 0 1 0 0 0
pass 'only the export executor can read the Blob target through the function; no direct table access'

if [[ $mode == --worker ]]; then
  receipt edi_tenant_a blob-worker-a
  receipt edi_tenant_b blob-worker-b
  expect_error 'destination changed or local publication is forbidden' transfer
  expect 1 admin -c 'SELECT count(*) FROM edi_p3_audit_export.batches'
  verified=$(python3 -I -B - "$socket_dir" "$target" <<'PY'
import hashlib
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

sys.path.insert(0, str(Path("labs/p3/audit/export").resolve()))
from export_batch import BlobSink, LabLedger, transfer_once
from test_export_batch import AzureFailure, HttpFailure

ledger = LabLedger(Path(sys.argv[1]))
target = ledger.bind_for_blob()
assert target == json.loads(sys.argv[2])
writer, reader = Mock(), Mock()
stored = {}
etag = '"0x1234"'


def new_object(key):
    def create(payload, **_kwargs):
        assert not stored
        stored[key] = payload
        return {"etag": etag}
    return SimpleNamespace(upload_blob=create)


def existing_object(key):
    def read(**_kwargs):
        if key not in stored:
            raise HttpFailure(404, "BlobNotFound")
        payload = stored[key]
        return SimpleNamespace(properties=SimpleNamespace(etag=etag, blob_type="BlockBlob"),
                               size=len(payload), readall=lambda: payload)
    return SimpleNamespace(download_blob=read)


writer.get_blob_client.side_effect = new_object
reader.get_blob_client.side_effect = existing_object
sink = BlobSink(target["ledgerId"], writer, reader, AzureFailure, HttpFailure, None)
assert transfer_once(ledger, sink.publish)
assert not transfer_once(ledger, sink.publish)
key, payload = next(iter(stored.items()))
batch = json.loads(payload)
assert key == f"{target['ledgerId']}/batch-{batch['batchId']:019d}.json"
assert [item["message_key"] for item in batch["records"]] == ["blob-worker-a", "blob-worker-b"]
print(f"{batch['batchId']}|{hashlib.sha256(payload).hexdigest()}")
PY
)
  expect "$verified" admin -c 'SELECT batch_id, verified_sha256 FROM edi_p3_audit_export.batches ORDER BY batch_id DESC LIMIT 1'
  pass 'bound worker refuses the local sink and acknowledges two real source rows only after Blob-model readback'
fi

printf '%s P3 export checks passed (disposable PostgreSQL 17).\n' "$checks"
