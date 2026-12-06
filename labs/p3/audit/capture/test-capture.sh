#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../../../.."
export LC_ALL=C
capture=labs/p3/audit/capture
if [[ $# -gt 1 || ( $# -eq 1 && $1 != --non-superuser ) ]]; then
  echo "Usage: bash $capture/test-capture.sh [--non-superuser]" >&2
  exit 1
fi
rehearsal=${1:-}
for tool in initdb pg_ctl postgres; do
  command -v "${PG_BIN:+$PG_BIN/}$tool" >/dev/null ||
    { printf 'PostgreSQL 17 %s is required; set PG_BIN.\n' "$tool" >&2; exit 1; }
done
psql_bin=$(command -v "${PG_BIN:+$PG_BIN/}psql" || command -v psql) ||
  { echo 'psql is required in PG_BIN or on PATH.' >&2; exit 1; }
[[ $("${PG_BIN:+$PG_BIN/}postgres" --version) =~ \(PostgreSQL\)\ 17\. ]] ||
  { echo 'Use PostgreSQL 17 for the P3 capture lab.' >&2; exit 1; }

umask 077
work="$PWD/$capture/.work.$$"
socket="$work/.s.PGSQL.5432"
if [[ ${#socket} -ge 104 || $work == *"'"* || $work == *'"'* || $work == *,* ]]; then
  echo 'Use a checkout path short enough for a UNIX socket and without quotes or commas.' >&2
  exit 1
fi
mkdir -- "$work"
cleanup() {
  if "${PG_BIN:+$PG_BIN/}pg_ctl" -D "$work/data" status >/dev/null 2>&1; then
    if ! "${PG_BIN:+$PG_BIN/}pg_ctl" -D "$work/data" -m fast -w stop >/dev/null; then
      printf 'Failed to stop PostgreSQL; retained %s.\n' "$work" >&2
      return 1
    fi
  fi
  rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

"${PG_BIN:+$PG_BIN/}initdb" -D "$work/data" --username=edi_bootstrap \
  --auth-local=trust --auth-host=reject --locale=C --encoding=UTF8 >/dev/null
if ! "${PG_BIN:+$PG_BIN/}pg_ctl" -D "$work/data" -l "$work/postgres.log" \
  -o "-p 5432 -c listen_addresses='' -k '$work' -c unix_socket_permissions=0700" -w start >/dev/null; then
  cat "$work/postgres.log" >&2
  exit 1
fi
[[ -S $socket ]]

psql_lab() {
  env -i "PATH=$PATH" LC_ALL=C PGTZ=UTC 'PGOPTIONS=-c client_min_messages=warning' "$psql_bin" -X -qAt --no-password \
    --host "$work" --port 5432 --set ON_ERROR_STOP=1 --set VERBOSITY=verbose "$@"
}
db() {
  local role=$1
  shift
  psql_lab -U "$role" -d edi_p2 "$@"
}
expect_failure() {
  local pattern=$1 output
  shift
  if output=$("$@" 2>&1) || ! grep -Eq "$pattern" <<<"$output"; then
    printf 'Expected PostgreSQL error matching %s, got:\n%s\n' "$pattern" "$output" >&2
    exit 1
  fi
}
expect_result() {
  local expected=$1 actual
  shift
  actual=$("$@")
  if [[ $actual != "$expected" ]]; then
    printf 'Unexpected result.\nExpected:\n%s\nActual:\n%s\n' "$expected" "$actual" >&2
    exit 1
  fi
}
checks=0
pass() {
  checks=$((checks + 1))
  printf 'ok %s - %s\n' "$checks" "$1"
}

receipt() {
  db "$1" --set key="$2" --set digest="$3" <<'SQL'
BEGIN;
SELECT set_config('edi.tenant_id', session_user, true) AS tenant \gset
WITH new_inbox AS (
    INSERT INTO edi.inbox (tenant_id, agreement_id, message_key, raw_hash)
    VALUES (session_user, 'order-v1', :'key', repeat(:'digest', 64))
    ON CONFLICT DO NOTHING
    RETURNING tenant_id, agreement_id, message_key
)
INSERT INTO edi.audit (tenant_id, agreement_id, message_key, event)
SELECT tenant_id, agreement_id, message_key, 'received' FROM new_inbox;
COMMIT;
SQL
}
apply_order() {
  db "$1" --set key="$2" --set order_id="$3" --set commit="$4" -f "$capture/apply-case.sql"
}

reader=edi_p3_capture_reader
installer=edi_p3_capture_installer
snapshot() {
  db "$reader" -c 'SELECT * FROM edi_p3_audit.events ORDER BY tenant_id, agreement_id, message_key, event'
}
as_manager() {
  psql_lab -U edi_p3_capture_manager -d postgres "$@"
}
rehearsal_sql="$capture/rehearse-non-superuser.sql"
apply_capture() {
  if [[ -z $rehearsal ]]; then
    db edi_bootstrap -f "$capture/001_capture.sql" >/dev/null
    return
  fi

  expect_failure 'P0001:.*Unexpected P3 capture rehearsal membership' db "$installer" -f "$rehearsal_sql"
  as_manager -c 'GRANT edi_p3_audit_owner TO edi_p3_capture_installer
                 WITH ADMIN FALSE, INHERIT FALSE, SET TRUE GRANTED BY edi_p3_capture_manager'
  local status=0
  db "$installer" -f "$rehearsal_sql" >/dev/null || status=$?
  as_manager -c 'REVOKE edi_p3_audit_owner FROM edi_p3_capture_installer GRANTED BY edi_p3_capture_manager'
  if [[ $status -ne 0 ]]; then
    return "$status"
  fi

  expect_failure '42501:.*permission denied to set role' db "$installer" -c 'SET ROLE edi_p3_audit_owner'
  expect_failure '42501:' db "$installer" -c 'GRANT edi_p3_audit_owner TO edi_p3_capture_installer'
  expect_failure '42501:.*permission denied to set role' as_manager -c 'SET ROLE edi_p3_audit_owner'
  expect_result 'edi_p3_audit_collector|edi_p3_capture_manager|edi_bootstrap|t|f|f
edi_p3_audit_collector|edi_p3_capture_reader|edi_p3_capture_manager|f|t|f
edi_p3_audit_owner|edi_p3_capture_manager|edi_bootstrap|t|f|f' db "$installer" <<'SQL'
WITH fixture_roles AS (
    SELECT oid FROM pg_roles WHERE rolname IN ('edi_p3_audit_owner', 'edi_p3_audit_collector',
        'edi_p3_capture_installer', 'edi_p3_capture_manager', 'edi_p3_capture_reader')
)
SELECT roleid::regrole::text, member::regrole::text, grantor::regrole::text, admin_option, inherit_option, set_option
FROM pg_auth_members
WHERE EXISTS (SELECT FROM fixture_roles WHERE oid IN (roleid, member, grantor))
ORDER BY 1, 2, 3;
SQL
  expect_result 'edi_p3_capture_installer|f|f|f|f
edi_p3_capture_manager|f|f|f|f
edi_p3_capture_reader|t|f|f|t
edi_tenant_a|f|f|f|f
edi_tenant_b|f|f|f|f
agreement_id,message_key,raw_hash,tenant_id|f|f' db edi_bootstrap <<'SQL'
SELECT rolname, has_schema_privilege(oid, 'edi_p3_audit', 'USAGE'),
    has_function_privilege(oid, 'edi_p3_audit.capture_event()', 'EXECUTE'),
    has_table_privilege(oid, 'edi_p3_audit.capture', 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER'),
    has_table_privilege(oid, 'edi_p3_audit.events', 'SELECT')
FROM pg_roles WHERE rolname IN ('edi_p3_capture_installer', 'edi_p3_capture_manager', 'edi_p3_capture_reader',
                               'edi_tenant_a', 'edi_tenant_b')
ORDER BY rolname;
SELECT string_agg(attname::text, ',' ORDER BY attname::text),
    has_table_privilege('edi_p3_audit_owner', 'edi.inbox', 'SELECT'),
    has_table_privilege('edi_p3_audit_owner', 'edi.audit', 'TRIGGER')
FROM pg_attribute WHERE attrelid = 'edi.inbox'::regclass
    AND attnum > 0 AND NOT attisdropped
    AND has_column_privilege('edi_p3_audit_owner', attrelid, attnum, 'SELECT');
SQL
}

psql_lab -U edi_bootstrap -d postgres -c 'CREATE DATABASE edi_p2'
psql_lab -U edi_bootstrap -d postgres <<'SQL'
CREATE ROLE edi_tenant_a LOGIN;
CREATE ROLE edi_tenant_b LOGIN;
CREATE ROLE edi_p3_capture_reader LOGIN;
CREATE ROLE edi_unrelated LOGIN;
SQL
db edi_bootstrap -f db/migrations/0001_p2_edi.sql
receipt edi_tenant_a legacy-omitted a
expect_failure 'P3 capture requires a direct owner login' \
  psql_lab -U edi_bootstrap -d postgres -f "$capture/001_capture.sql"
if [[ -n $rehearsal ]]; then
  db edi_bootstrap <<'SQL'
CREATE ROLE edi_p3_capture_installer LOGIN;
CREATE ROLE edi_p3_capture_manager LOGIN CREATEROLE;
ALTER DATABASE edi_p2 OWNER TO edi_p3_capture_installer;
ALTER SCHEMA edi OWNER TO edi_p3_capture_installer;
ALTER TABLE edi.inbox OWNER TO edi_p3_capture_installer;
ALTER TABLE edi.audit OWNER TO edi_p3_capture_installer;
SQL
  as_manager <<'SQL'
SET createrole_self_grant = '';
CREATE ROLE edi_p3_audit_owner NOLOGIN;
CREATE ROLE edi_p3_audit_collector NOLOGIN;
SQL
  db edi_bootstrap -c 'ALTER ROLE edi_p3_capture_manager NOCREATEROLE'
  as_manager -c 'GRANT edi_p3_audit_collector TO edi_p3_capture_reader
                 WITH ADMIN FALSE, INHERIT TRUE, SET FALSE GRANTED BY edi_p3_capture_manager'

  expect_failure 'P0001:.*P3 capture requires a direct owner login' db "$installer" -f "$capture/001_capture.sql"
  expect_failure 'P0001:.*requires the private PostgreSQL 17 socket fixture' db edi_bootstrap -f "$rehearsal_sql"
  as_manager -c 'GRANT edi_p3_audit_owner TO edi_p3_capture_installer
                 WITH ADMIN FALSE, INHERIT TRUE, SET TRUE GRANTED BY edi_p3_capture_manager'
  expect_failure 'P0001:.*Unexpected P3 capture rehearsal membership' db "$installer" -f "$rehearsal_sql"
  as_manager -c 'REVOKE edi_p3_audit_owner FROM edi_p3_capture_installer GRANTED BY edi_p3_capture_manager'
  pass 'stock and rehearsal guards reject the wrong login or out-of-scope delegation'
fi
apply_capture
if [[ -z $rehearsal ]]; then
  db edi_bootstrap -c "GRANT edi_p3_audit_collector TO $reader"
fi
expect_result '' snapshot
expect_result 1 db edi_bootstrap -c "SELECT count(*) FROM edi.audit WHERE message_key = 'legacy-omitted'"
pass 'guarded additive installation does not backfill old rows'

for tenant in edi_tenant_a edi_tenant_b; do
  digest=${tenant##*_}
  receipt "$tenant" shared-key "$digest"
  apply_order "$tenant" shared-key shared-order true
done
receipt edi_tenant_b rejected-key c
apply_order edi_tenant_b rejected-key shared-order true
expected=$(while read -r tenant key event digest; do
  printf '%s|order-v1|%s|%s|%s|' "$tenant" "$key" "$event" "$tenant"
  printf '%064d\n' 0 | tr 0 "$digest"
done <<'ROWS'
edi_tenant_a shared-key applied a
edi_tenant_a shared-key received a
edi_tenant_b rejected-key received c
edi_tenant_b rejected-key rejected c
edi_tenant_b shared-key applied b
edi_tenant_b shared-key received b
ROWS
)
expect_result "$expected" db "$reader" -c \
  'SELECT tenant_id, agreement_id, message_key, event, actor_role, message_sha256
   FROM edi_p3_audit.events ORDER BY tenant_id, message_key, event'
expect_result 2 db edi_bootstrap -c \
  "SELECT count(*) FROM edi.orders o
   JOIN edi.effect_ledger l USING (tenant_id, agreement_id, message_key)
   JOIN edi.outbox b USING (tenant_id, agreement_id, message_key)
   JOIN edi.inbox i USING (tenant_id, agreement_id, message_key)
   JOIN edi.audit a USING (tenant_id, agreement_id, message_key)
   JOIN edi_p3_audit.events p USING (tenant_id, agreement_id, message_key, event, occurred_at)
   WHERE o.message_key = 'shared-key' AND i.state = 'applied' AND event = 'applied'"
expect_result 1 db edi_bootstrap -c \
  "SELECT count(*) FROM edi.inbox
   WHERE message_key = 'rejected-key' AND state = 'rejected'
     AND NOT EXISTS (SELECT FROM edi.outbox WHERE message_key = 'rejected-key')"
pass 'two tenants commit receipts, apply/reject outcomes and audit metadata'

receipt edi_tenant_a rolled-back a
before=$(snapshot)
apply_order edi_tenant_a rolled-back rolled-back-order false
expect_result "$before" snapshot
expect_result 'leased|0|0|0|0' db edi_bootstrap -c \
  "SELECT state,
      (SELECT count(*) FROM edi.orders WHERE message_key = 'rolled-back'),
      (SELECT count(*) FROM edi.effect_ledger WHERE message_key = 'rolled-back'),
      (SELECT count(*) FROM edi.outbox WHERE message_key = 'rolled-back'),
      (SELECT count(*) FROM edi.audit WHERE message_key = 'rolled-back' AND event = 'applied')
   FROM edi.inbox WHERE message_key = 'rolled-back'"
pass 'rolling back after the audit insert preserves the prior receipt and lease only'

expect_failure '23514:.*capture_message_key_check' receipt edi_tenant_a 'bad key' a
expect_result 0 db edi_bootstrap -c "SELECT count(*) FROM edi.inbox WHERE message_key = 'bad key'"
expect_failure '23514:.*native transaction timestamp' db edi_tenant_a <<'SQL'
BEGIN;
SELECT set_config('edi.tenant_id', session_user, true) AS tenant \gset
INSERT INTO edi.audit (tenant_id, agreement_id, message_key, event, occurred_at)
VALUES (session_user, 'order-v1', 'shared-key', 'rejected', '2000-01-01 UTC');
COMMIT;
SQL
expect_result "$before" snapshot
pass 'invalid key or caller-chosen timestamp fails closed'

expect_failure 'permission denied for database "edi_p2"' db edi_unrelated -c 'SELECT 1'
for tenant in edi_tenant_a edi_tenant_b; do
  expect_result "$tenant" db "$tenant" <<'SQL'
BEGIN;
SELECT set_config('edi.tenant_id', session_user, true) AS tenant \gset
SELECT string_agg(DISTINCT tenant_id, ',') FROM edi.audit WHERE message_key = 'shared-key';
COMMIT;
SQL
  expect_failure '42501:' db "$tenant" -c 'SELECT * FROM edi_p3_audit.events'
  expect_failure '42501:' db "$tenant" -c 'INSERT INTO edi_p3_audit.capture DEFAULT VALUES'
  expect_failure '42501:' db "$tenant" -c 'DELETE FROM edi.audit'
done
expect_failure '42501:.*row-level security' db edi_tenant_a <<'SQL'
BEGIN;
SELECT set_config('edi.tenant_id', 'edi_tenant_b', true) AS tenant \gset
INSERT INTO edi.audit (tenant_id, agreement_id, message_key, event)
VALUES ('edi_tenant_b', 'order-v1', 'shared-key', 'rejected');
COMMIT;
SQL
for sql in 'SELECT * FROM edi_p3_audit.capture' 'SELECT * FROM edi.audit' 'SELECT * FROM edi.inbox' \
           'DELETE FROM edi_p3_audit.events' 'TRUNCATE edi_p3_audit.capture' \
           'SET ROLE edi_p3_audit_owner' 'SET ROLE edi_runtime'; do
  expect_failure '42501:' db "$reader" -c "$sql"
done
pass 'native tenant isolation and projection-only collector privileges'

apply_capture
receipt edi_tenant_a shared-key a
receipt edi_tenant_b shared-key b
expect_result "$before" snapshot
receipt edi_tenant_b after-repeat b
expect_result 1 db "$reader" -c \
  "SELECT count(*) FROM edi_p3_audit.events WHERE message_key = 'after-repeat' AND event = 'received'"
pass 'reinstallation and duplicate receipts preserve the ordered projection; new receipts still capture'
if [[ -n $rehearsal ]]; then
  expect_failure '42501:.*permission denied to set role' db "$reader" -c 'SET ROLE edi_p3_audit_collector'
  pass 'neither install nor reapply leaves an installer SET edge or trigger access'
fi
printf '%s P3 capture checks passed (disposable PostgreSQL 17).\n' "$checks"
