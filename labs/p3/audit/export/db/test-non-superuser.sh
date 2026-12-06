# Local fixture and focused checks, sourced by test-export-ledger.sh.
installer=edi_p3_export_installer
manager=edi_p3_export_manager
owner=edi_p3_audit_export_owner
capture_installer=edi_p3_capture_installer
capture_reader=edi_p3_capture_reader
rehearsal=$db_dir/rehearse-non-superuser.sql

capture_manager() { psql_lab -U edi_p3_capture_manager -d postgres "$@"; }
export_manager() { psql_lab -U "$manager" -d postgres "$@"; }
grant_owner() {
  export_manager -c "GRANT $owner TO $installer
      WITH ADMIN FALSE, INHERIT $1, SET TRUE GRANTED BY $manager"
}
revoke_owner() {
  export_manager -c "REVOKE $owner FROM $installer GRANTED BY $manager"
}
rehearse() {
  local status=0
  grant_owner FALSE || return
  db "$installer" "$@" -f "$rehearsal" -c 'SELECT current_user = session_user' || status=$?
  revoke_owner || return
  return "$status"
}

# Bootstrap is only needed for P2, creating the fixture logins, and assigning database/source ownership.
admin <<'SQL'
CREATE ROLE edi_p3_capture_installer LOGIN;
CREATE ROLE edi_p3_capture_manager LOGIN NOINHERIT CREATEROLE;
CREATE ROLE edi_p3_capture_reader LOGIN;
CREATE ROLE edi_p3_export_installer LOGIN;
CREATE ROLE edi_p3_export_manager LOGIN NOINHERIT CREATEROLE;
ALTER DATABASE edi_p2 OWNER TO edi_p3_capture_installer;
ALTER SCHEMA edi OWNER TO edi_p3_capture_installer;
ALTER TABLE edi.inbox OWNER TO edi_p3_capture_installer;
ALTER TABLE edi.audit OWNER TO edi_p3_capture_installer;
SQL
capture_manager <<'SQL'
SET createrole_self_grant = '';
CREATE ROLE edi_p3_audit_owner NOLOGIN;
CREATE ROLE edi_p3_audit_collector NOLOGIN;
SQL
export_manager <<'SQL'
SET createrole_self_grant = '';
CREATE ROLE edi_p3_audit_export_owner NOLOGIN;
CREATE ROLE edi_p3_audit_export_executor NOLOGIN;
CREATE ROLE edi_p3_audit_export_reconciler NOLOGIN;
SQL
admin -c 'ALTER ROLE edi_p3_capture_manager NOCREATEROLE' \
  -c 'ALTER ROLE edi_p3_export_manager NOCREATEROLE'
capture_manager <<'SQL'
GRANT edi_p3_audit_collector TO edi_p3_capture_reader
    WITH ADMIN FALSE, INHERIT TRUE, SET FALSE GRANTED BY edi_p3_capture_manager;
GRANT edi_p3_audit_owner TO edi_p3_capture_installer
    WITH ADMIN FALSE, INHERIT FALSE, SET TRUE GRANTED BY edi_p3_capture_manager;
SQL
db "$capture_installer" -f "$capture/rehearse-non-superuser.sql" >/dev/null
db "$capture_installer" <<'SQL'
BEGIN;
SET LOCAL ROLE edi_p3_audit_owner;
GRANT USAGE ON SCHEMA edi_p3_audit TO edi_p3_audit_export_owner;
GRANT SELECT ON edi_p3_audit.events TO edi_p3_audit_export_owner;
COMMIT;
SQL
capture_manager -c 'REVOKE edi_p3_audit_owner FROM edi_p3_capture_installer GRANTED BY edi_p3_capture_manager'
admin -c "ALTER DATABASE edi_p2 OWNER TO $installer"
export_manager <<'SQL'
GRANT edi_p3_audit_export_executor TO edi_p3_export_runner
    WITH ADMIN FALSE, INHERIT TRUE, SET FALSE GRANTED BY edi_p3_export_manager;
GRANT edi_p3_audit_export_reconciler TO edi_p3_reconcile_runner
    WITH ADMIN FALSE, INHERIT TRUE, SET FALSE GRANTED BY edi_p3_export_manager;
SQL

for migration in "$db_dir/002_export_ledger.sql" "$blob_migration" "$reconcile_migration"; do
  expect_error 'requires a direct owner login' db "$installer" -f "$migration"
done
expect_error 'requires the private PostgreSQL 17 socket fixture' admin -f "$rehearsal"
expect_error 'Unexpected P3 export rehearsal membership' db "$installer" -f "$rehearsal"
grant_owner TRUE
expect_error 'Unexpected P3 export rehearsal membership' db "$installer" -f "$rehearsal"
revoke_owner
pass 'stock guards remain strict; rehearsal rejects the wrong login, absent SET, and inherited ownership'

expect_error '22023:.*blob_account' rehearse --set blob_account=invalid!
expect t db "$installer" -c "SELECT to_regnamespace('edi_p3_audit_export') IS NULL"
expect t rehearse
expect t db "$installer" -c "SELECT NOT EXISTS (
    SELECT FROM pg_proc WHERE pronamespace = 'edi_p3_audit_export'::regnamespace AND proname = 'blob_target')"
expect null claim
pass 'invalid binding rolls back ledger creation; unbound ledger and reconciliation install without a superuser'

# This label is only stored in PostgreSQL; nothing connects to Azure.
label=rehearsalonly
expect t rehearse --set blob_account="$label"
target=$(db "$runner" -c "$blob_sql")
expect t db "$runner" --set target="$target" --set label="$label" -f - <<'SQL'
SELECT :'target'::jsonb = jsonb_build_object('account', :'label', 'ledgerId', j->>'ledgerId')
    AND j->>'ledgerId' ~ '^[0-9a-f]{32}$'
FROM (SELECT :'target'::jsonb AS j) AS t;
SQL
pass 'temporary ownership installs the shared Blob binding with a synthetic label'

role_edges() {
  db "$installer" <<'SQL'
WITH fixture_roles AS (
    SELECT oid FROM pg_roles WHERE rolname IN (
        'edi_p3_audit_export_owner', 'edi_p3_audit_export_executor', 'edi_p3_audit_export_reconciler',
        'edi_p3_export_installer', 'edi_p3_export_manager', 'edi_p3_export_runner', 'edi_p3_reconcile_runner')
)
SELECT roleid::regrole::text, member::regrole::text, grantor::regrole::text,
       admin_option, inherit_option, set_option
FROM pg_auth_members
WHERE EXISTS (SELECT FROM fixture_roles WHERE oid IN (roleid, member, grantor))
ORDER BY 1, 2, 3;
SQL
}
expected_edges='edi_p3_audit_export_executor|edi_p3_export_manager|edi_bootstrap|t|f|f
edi_p3_audit_export_executor|edi_p3_export_runner|edi_p3_export_manager|f|t|f
edi_p3_audit_export_owner|edi_p3_export_manager|edi_bootstrap|t|f|f
edi_p3_audit_export_reconciler|edi_p3_export_manager|edi_bootstrap|t|f|f
edi_p3_audit_export_reconciler|edi_p3_reconcile_runner|edi_p3_export_manager|f|t|f'
expect "$expected_edges" role_edges
for role in "$owner" "$executor" "$reconciler"; do
  expect_error '42501:.*permission denied to set role' export_manager -c "SET ROLE $role"
  expect_error '42501:.*permission denied to set role' db "$installer" -c "SET ROLE $role"
done
expect_error '42501:' db "$installer" -c "GRANT $owner TO $installer"
expect_error '42501:' db "$installer" -c 'ALTER FUNCTION edi_p3_audit_export.claim_batch(integer) VOLATILE'
expect t db "$installer" <<'SQL'
SELECT bool_and(CASE WHEN n.nspname = 'edi_p3_audit' AND c.relname = 'events'
    THEN has_schema_privilege('edi_p3_audit_export_owner', n.oid, 'USAGE')
      AND has_table_privilege('edi_p3_audit_export_owner', c.oid, 'SELECT')
      AND NOT has_table_privilege('edi_p3_audit_export_owner', c.oid, 'SELECT WITH GRANT OPTION, INSERT, UPDATE, DELETE')
    ELSE NOT has_any_column_privilege('edi_p3_audit_export_owner', c.oid, 'SELECT, INSERT, UPDATE')
    END)
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE (n.nspname, c.relname) IN (('edi_p3_audit', 'events'), ('edi_p3_audit', 'capture'),
                                 ('edi', 'inbox'), ('edi', 'audit'));
SQL
pass 'installer loses SET after DDL, managers retain only ADMIN, and owner source access is view-only'

for role in "$runner" "$reconcile_runner"; do
  for sql in 'SELECT * FROM edi_p3_audit.events' 'SELECT * FROM edi_p3_audit.capture' \
             'SELECT * FROM edi_p3_audit_export.batches' 'SELECT * FROM edi_p3_audit_export.claimed_events' \
             'SELECT * FROM edi_p3_audit_export.blob_destination' \
             'DELETE FROM edi_p3_audit_export.claimed_events' \
             "SELECT nextval('edi_p3_audit_export.batches_batch_id_seq')" \
             "SET ROLE $owner" "SET ROLE $executor" "SET ROLE $reconciler"; do
    expect_error '42501:' db "$role" -c "$sql"
  done
done
for role in "$capture_reader" "$reconcile_runner" edi_tenant_a; do
  expect_error '42501:' db "$role" -c "$claim_sql"
  expect_error '42501:' db "$role" -c 'SELECT edi_p3_audit_export.mark_verified(1, NULL)'
  expect_error '42501:' db "$role" -c "$blob_sql"
done
for role in "$runner" "$capture_reader" edi_tenant_a; do
  expect_error '42501:' db "$role" -c "$health_sql"
done
pass 'executor and reconciler are distinct function-only callers, separate from tenants and capture readers'

claimed_records() {
  db "$runner" --set batch="$1" -f - <<'SQL'
SELECT :'batch'::jsonb->'records';
SQL
}
source_record() {
  db "$capture_reader" --set key="$1" -f - <<'SQL'
SELECT jsonb_build_array(to_jsonb(e) || jsonb_build_object(
    'occurred_at', to_char(e.occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')))
FROM edi_p3_audit.events e WHERE message_key = :'key';
SQL
}
digest() {
  db "$runner" --set batch="$1" -f - <<'SQL'
SELECT encode(sha256(convert_to(:'batch', 'UTF8')), 'hex');
SQL
}
health_counts() {
  db "$reconcile_runner" -c "SELECT h->>'sourceEvents', h->>'unassignedEvents', h->>'pendingEvents',
      h->>'verifiedEvents', h->>'inconsistentEvents', h->>'orphanedAssignments', h->>'inconsistentBatches'
      FROM ($health_sql AS h) AS observed"
}

receipt edi_tenant_a rehearsal-first
receipt edi_tenant_b rehearsal-second
expect '2|2|0|0|0|0|0' health_counts
first=$(db "$runner" -c 'SELECT edi_p3_audit_export.claim_batch(1)')
first_id=$(batch_id "$first")
first_digest=$(digest "$first")
expect "$(source_record rehearsal-first)" claimed_records "$first"
expect t ack "$first_id" "$first_digest"
pending=$(claim)
pending_id=$(batch_id "$pending")
[[ $first_id =~ ^[1-9][0-9]*$ && $pending_id =~ ^[1-9][0-9]*$ && $first_id != "$pending_id" ]]
expect "$(source_record rehearsal-second)" claimed_records "$pending"
expect '2|0|1|1|0|0|0' health_counts
pass 'native tenant capture feeds bounded claims, real SHA-256 acknowledgement, and aggregate health'

expect_error '55000:.*already bound to another Blob account' rehearse --set blob_account=anotherfixture
expect t rehearse --set blob_account="$label"
expect "$expected_edges" role_edges
expect "$target" db "$runner" -c "$blob_sql"
expect '2|0|1|1|0|0|0' health_counts
expect "$pending" claim
expect t ack "$first_id" "$first_digest"
expect f ack "$first_id" "$(digest "$pending")"
expect t ack "$pending_id" "$(digest "$pending")"
expect null claim
expect '2|0|0|2|0|0|0' health_counts
pass 'non-superuser reapply preserves Blob ID, pending bytes, verified digest, health, and role edges'
