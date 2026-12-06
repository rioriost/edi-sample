#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
cargo_args=()
usage() {
  echo 'Usage: bash scripts/test-edi-local.sh [--service-bus | --lean | --p2-schema | --p2-delivery | --p3-recovery | --stamp-schema | --tenancy-contract]' >&2
  exit 2
}
case $#:${1:-} in
  0:) rust_test_args=(
        --skip lean_oracle_matches_rust_and_postgres
        --skip lean_ledger_trace_matches_postgres
        --skip lean_delivery_trace_matches_postgres
        --skip restored_ledger_suppresses_restarts_and_exposes_late_confirmation
      ) ;;
  1:--lean)
    if ! "${LEAN_BIN:-lean}" --version | grep -Eq 'version 4\.19\.0(,| )'; then
      echo 'Lean 4.19.0 is required for --lean; set LEAN_BIN to the pinned binary.' >&2
      exit 1
    fi
    export LEAN_BIN=${LEAN_BIN:-lean}
    rust_test_args=(--skip restored_ledger_suppresses_restarts_and_exposes_late_confirmation)
    ;;
  1:--service-bus|1:--p2-delivery)
    if ! command -v python3 >/dev/null; then
      printf 'Python 3 is required for %s.\n' "$1" >&2
      exit 1
    fi
    if [[ $1 == --service-bus ]]; then
      cargo_args=(--features service-bus)
      # The CLI scans the entire queue for a tenant, so its fixture needs an empty database.
      rust_test_args=(--exact service_bus::broker_cli_keeps_state_consistent_when_send_and_complete_responses_are_lost)
    else
      cargo_args=(--features partner-https)
      rust_test_args=(--exact https::synthetic_delivery_correlates_ack_and_never_resends_on_lost_response)
    fi
    ;;
  1:--p3-recovery)
    command -v python3 >/dev/null || { echo 'Python 3 is required for --p3-recovery.' >&2; exit 1; }
    command -v "${PG_BIN:+$PG_BIN/}pg_basebackup" >/dev/null || command -v pg_basebackup >/dev/null ||
      { echo 'pg_basebackup is required in PG_BIN or on PATH.' >&2; exit 1; }
    cargo_args=(--features partner-https)
    rust_test_args=(--exact recovery::restore_suppression::restored_ledger_suppresses_restarts_and_exposes_late_confirmation --show-output)
    ;;
  1:--p2-schema|1:--stamp-schema) ;;
  1:--tenancy-contract)
    bash scripts/test-edi-local.sh --p2-schema --tenancy-contract
    exec bash scripts/test-edi-local.sh --stamp-schema --tenancy-contract
    ;;
  2:--p2-schema|2:--stamp-schema) [[ $2 == --tenancy-contract ]] || usage ;;
  *) usage ;;
esac
for command in initdb pg_ctl postgres; do
  if [[ -n ${PG_BIN:-} ]]; then
    [[ -x "$PG_BIN/$command" ]] || { printf 'Missing %s in PG_BIN.\n' "$command" >&2; exit 1; }
  else
    command -v "$command" >/dev/null || { printf 'PostgreSQL 17 is required: %s not found; set PG_BIN.\n' "$command" >&2; exit 1; }
  fi
done
for command in psql openssl curl; do
  command -v "$command" >/dev/null || { printf '%s is required on PATH.\n' "$command" >&2; exit 1; }
done
[[ $("${PG_BIN:+$PG_BIN/}postgres" --version) =~ \(PostgreSQL\)\ 17\. ]] ||
  { echo 'Use PostgreSQL 17 for the P2 local test.' >&2; exit 1; }

unset PGHOST PGHOSTADDR PGPORT PGDATABASE PGUSER PGSERVICE PGSERVICEFILE PGOPTIONS PGPASSWORD PGPASSFILE PGSSLMODE
unset EDI_RECOVERY_RAW_ROOT EDI_FIXTURE_ROUTE_READBACK_EPOCHS
umask 077
[[ ! -L target ]] || { echo 'The local harness requires a real target directory.' >&2; exit 1; }
mkdir -p target
scratch=$(printf 'target/edi-local.%04x%04x' "$RANDOM" "$RANDOM")
work="$(pwd -P)/$scratch"
mkdir -m 700 -- "$scratch"
started=false
cleanup() {
  if "${PG_BIN:+$PG_BIN/}pg_ctl" -D "$work/pitr-data" status >/dev/null 2>&1; then
    if ! "${PG_BIN:+$PG_BIN/}pg_ctl" -D "$work/pitr-data" -m fast -w stop >/dev/null; then
      printf 'Failed to stop the restored database; kept its isolated data at %s\n' "$work" >&2
      return 1
    fi
  fi
  if [[ $started == true ]]; then
    if ! "${PG_BIN:+$PG_BIN/}pg_ctl" -D "$work/data" -m fast -w stop >/dev/null; then
      printf 'Failed to stop local PostgreSQL; kept its isolated data at %s\n' "$work" >&2
      return 1
    fi
  fi
  if [[ $scratch == target/edi-local.???????? && ! -L target && -d $scratch && ! -L $scratch ]]; then
    rm -rf -- "$scratch"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
export TMPDIR="$work"

"${PG_BIN:+$PG_BIN/}initdb" -D "$work/data" --username=edi_bootstrap \
  --auth-local=trust --auth-host=reject --locale=C --encoding=UTF8 >/dev/null
socket_dir=${work//\\/\\\\}
socket_dir=${socket_dir//\'/\'\'}
printf "\nlisten_addresses = ''\nport = 5432\nunix_socket_directories = '%s'\nunix_socket_permissions = 0700\n" \
  "$socket_dir" >> "$scratch/data/postgresql.conf"
if [[ ${1:-} == --p3-recovery ]]; then
  mkdir -m 700 -- "$work/wal"
  cat >> "$scratch/data/postgresql.conf" <<'CONF'
track_commit_timestamp = on
archive_mode = on
archive_command = 'test ! -e "../wal/%f" && /bin/cp "%p" "../wal/%f"'
CONF
fi
if "${PG_BIN:+$PG_BIN/}pg_ctl" -D "$work/data" -l "$work/postgres.log" -w start >/dev/null; then
  started=true
else
  cat "$work/postgres.log" >&2
  if "${PG_BIN:+$PG_BIN/}pg_ctl" -D "$work/data" status >/dev/null; then started=true; fi
  exit 1
fi

psql_lab() {
  psql -X --no-password --host "$work" --port 5432 --set ON_ERROR_STOP=1 "$@"
}

expect_psql_failure() {
  local expected=$1
  shift
  if psql_lab "$@" >"$work/negative.log" 2>&1 || ! grep -Fq "$expected" "$work/negative.log"; then
    cat "$work/negative.log" >&2
    printf 'Expected PostgreSQL error: %s\n' "$expected" >&2
    exit 1
  fi
}

run_tenancy_contract() {
  local test_name=horizondb::tests::managed_edi_contract_on_pg17
  EDI_PG_SOCKET="$work" EDI_TENANCY_MODE="$1" \
    cargo test --locked --features horizondb --lib "$test_name" -- --ignored --exact |
    tee "$work/rust-tests.log"
  if ! grep -Eq '^test result: ok\. 1 passed; 0 failed;' "$work/rust-tests.log"; then
    printf 'Expected tenancy contract test did not pass under %s.\n' "$1" >&2
    exit 1
  fi
}

if [[ ${1:-} == --p2-schema ]]; then
  migration=db/migrations/0001_p2_edi.sql
  psql_lab -U edi_bootstrap -d postgres -q -c 'CREATE DATABASE edi_p2'
  expect_psql_failure 'P2 migration requires database edi_p2' \
    -U edi_bootstrap -d postgres -q -f "$migration"
  expect_psql_failure 'requires existing non-admin LOGIN INHERIT role' \
    -U edi_bootstrap -d edi_p2 -q -f "$migration"
  psql_lab -U edi_bootstrap -d edi_p2 -q <<'SQL'
CREATE ROLE edi_tenant_a LOGIN;
CREATE ROLE edi_tenant_b LOGIN;
CREATE ROLE edi_unrelated LOGIN;
SQL
  psql_lab -U edi_bootstrap -d edi_p2 -q -f "$migration"
  expect_psql_failure 'database "edi_dbt_a" does not exist' \
    -U edi_tenant_a -d edi_dbt_a -q -c 'SELECT 1'
  expect_psql_failure 'permission denied for database "edi_p2"' \
    -U edi_unrelated -d edi_p2 -q -c 'SELECT 1'
  for tenant in edi_tenant_a edi_tenant_b; do
    psql_lab -U "$tenant" -d edi_p2 -q <<'SQL'
BEGIN;
SELECT set_config('edi.tenant_id', session_user, true) AS tenant \gset
INSERT INTO edi.inbox (tenant_id, agreement_id, message_key, raw_hash)
VALUES (session_user, 'order-v1', 'shared-key', repeat('a', 64));
COMMIT;
SQL
  done
  for tenant in edi_tenant_a edi_tenant_b; do
    visible=$(psql_lab -U "$tenant" -d edi_p2 -qAt <<'SQL'
BEGIN;
SELECT set_config('edi.tenant_id', session_user, true) AS tenant \gset
SELECT tenant_id FROM edi.inbox WHERE message_key = 'shared-key';
COMMIT;
SQL
    )
    [[ $visible == "$tenant" ]] || { echo 'The P2 schema did not isolate the tenant rows.' >&2; exit 1; }
  done
  echo 'P2 schema preflight, database ACL, and tenant RLS passed (disposable PostgreSQL).'
  if [[ ${2:-} == --tenancy-contract ]]; then run_tenancy_contract shared_rls; fi
  exit 0
fi

if [[ ${1:-} == --stamp-schema ]]; then
  bootstrap=db/migrations/0001_stamp_databases.sql
  migration=db/migrations/0001_stamp_edi.sql
  stamp=deployments/database-per-tenant
  registration="$stamp/scripts/register-principals.sql"
  installation="$stamp/scripts/install-schema.sql"
  psql_lab -U edi_bootstrap -d postgres -q -f "$stamp/tests/mock-principal-api.sql"
  stamp_login='stamp-admin@example.test'
  admin=(-U "$stamp_login" -d postgres -q)
  ids=(-v "bootstrap=$stamp_login" -v bootstrap_type=user -v bootstrap_oid=00000000-0000-0000-0000-000000000001
       -v tenant_id=00000000-0000-0000-0000-000000000002
       -v a_oid=00000000-0000-0000-0000-000000000003 -v b_oid=00000000-0000-0000-0000-000000000004)
  expect_psql_failure 'requires the inputs supplied by register-principals.py' "${admin[@]}" -f "$bootstrap"
  expect_psql_failure 'unsupported HorizonDB principal API' "${admin[@]}" "${ids[@]}" -f "$registration"
  expect_psql_failure 'unsupported HorizonDB principal API' "${admin[@]}" "${ids[@]}" -f "$bootstrap"
  # In the isolated fixture, change only the extension identity check. Never expose a bypass in the live script.
  fixture="$work/stamp"
  mkdir -p "$fixture/$stamp/scripts" "$fixture/db/migrations"
  sed "s/x.extname = 'pgaadauth'/x.extname = 'plpgsql'/" "$registration" > "$fixture/$registration"
  cp "$stamp/scripts/_principal-bindings.sql" "$installation" "$fixture/$stamp/scripts/"
  cp "$bootstrap" "$migration" db/migrations/_0001_edi_schema.sql "$fixture/db/migrations/"
  bootstrap="$fixture/$bootstrap"
  installation="$fixture/$installation"
  register=("${admin[@]}" "${ids[@]}")
  register_file=(-f "$fixture/$registration")
  binding_required='stamp verification requires two exact existing tenant principal bindings'
  expect_psql_failure "$binding_required" "${register[@]}" -f "$bootstrap"
  expect_psql_failure 'schema installation requires both dedicated databases' "${register[@]}" \
    -v stamp_schema_db=edi_dbt_a -f "$installation"
  expect_psql_failure 'requires the approved direct admin login' "${register[@]}" -d template1 "${register_file[@]}"
  expect_psql_failure 'canonical, nonzero and distinct' "${register[@]}" \
    -v b_oid=00000000-0000-0000-0000-000000000003 "${register_file[@]}"
  expect_psql_failure 'stamp admin principal binding mismatch' "${register[@]}" \
    -v bootstrap_oid=00000000-0000-0000-0000-000000000009 "${register_file[@]}"
  expect_psql_failure 'stamp admin principal binding mismatch' "${register[@]}" \
    -v bootstrap_type=service "${register_file[@]}"
  psql_lab "${admin[@]}" -c "INSERT INTO public.stamp_test_principals VALUES
    ('other_login', 'service', '00000000-0000-0000-0000-000000000003',
     '00000000-0000-0000-0000-000000000002', 0, 0)"
  expect_psql_failure 'binding mismatch or partial registration' "${register[@]}" "${register_file[@]}"
  psql_lab "${admin[@]}" -c "DELETE FROM public.stamp_test_principals WHERE rolname = 'other_login'"
  psql_lab "${admin[@]}" -c "SELECT pg_catalog.pgaadauth_create_principal_with_oid(
    'edi_tenant_a', '00000000-0000-0000-0000-000000000003', 'service', false, false)" >/dev/null
  expect_psql_failure 'binding mismatch or partial registration' "${register[@]}" "${register_file[@]}"
  expect_psql_failure "$binding_required" "${register[@]}" -f "$bootstrap"
  psql_lab -U edi_bootstrap -d postgres -q <<'SQL'
DELETE FROM public.stamp_test_principals WHERE rolname = 'edi_tenant_a';
DROP ROLE edi_tenant_a;
SQL
  expect_psql_failure 'fixture failure during the second registration' "${register[@]}" \
    -c "SET edi_fixture.failure = 'second-write'" "${register_file[@]}"
  expect_psql_failure 'tenant principal readback mismatch' "${register[@]}" \
    -c "SET edi_fixture.failure = 'wrong-readback'" "${register_file[@]}"
  intact=$(psql_lab "${admin[@]}" -At -c "
    SELECT to_regrole('edi_tenant_a') IS NULL AND to_regrole('edi_tenant_b') IS NULL
      AND (SELECT count(*) FROM public.stamp_test_principals) = 1")
  [[ $intact == t ]] || { echo 'Failed registration left a tenant role or registry row.' >&2; exit 1; }
  psql_lab "${register[@]}" "${register_file[@]}"
  psql_lab "${register[@]}" -c "SET edi_fixture.failure = 'second-write'" "${register_file[@]}"
  swapped=(-v a_oid=00000000-0000-0000-0000-000000000004 -v b_oid=00000000-0000-0000-0000-000000000003)
  expect_psql_failure 'binding mismatch or partial registration' "${register[@]}" "${swapped[@]}" "${register_file[@]}"
  expect_psql_failure "$binding_required" "${register[@]}" "${swapped[@]}" -f "$bootstrap"
  psql_lab -U edi_bootstrap -d postgres -q -c 'CREATE ROLE edi_unrelated LOGIN; GRANT edi_tenant_a TO edi_unrelated'
  expect_psql_failure 'binding mismatch or partial registration' "${register[@]}" "${register_file[@]}"
  expect_psql_failure "$binding_required" "${register[@]}" -f "$bootstrap"
  psql_lab -U edi_bootstrap -d postgres -q -c 'REVOKE edi_tenant_a FROM edi_unrelated'
  echo 'Stamp Entra registration rehearsal passed (mock API, no Azure).'

  intact=$(psql_lab "${admin[@]}" -At -c "
    SELECT to_regrole('edi_runtime') IS NULL
      AND NOT EXISTS (SELECT FROM pg_database WHERE datname IN ('edi_dbt_a', 'edi_dbt_b'))")
  [[ $intact == t ]] || { echo 'Registration or a refused creation left Stamp databases or a runtime role.' >&2; exit 1; }
  locked=$(psql_lab "${register[@]}" -At -v stamp_verify_only=on "${register_file[@]}" \
    -c 'SELECT pg_advisory_unlock(761530284680)')
  [[ $locked == t ]] || { echo 'Binding verification did not hold the bootstrap lock through COMMIT.' >&2; exit 1; }
  expect_psql_failure 'requires a direct owner login to a dedicated' \
    "${admin[@]}" -f "$migration"
  psql_lab "${register[@]}" -f "$bootstrap"
  expect_psql_failure 'requires a fresh dedicated cluster' "${register[@]}" "${register_file[@]}"
  expect_psql_failure 'requires a fresh dedicated cluster' "${register[@]}" -f "$bootstrap"
  expect_psql_failure "$binding_required" "${register[@]}" "${swapped[@]}" \
    -v stamp_schema_db=edi_dbt_a -f "$installation"
  expect_psql_failure 'requires the target verified by register-principals.py' \
    -U "$stamp_login" -d edi_dbt_a -q -f "$migration"
  expect_psql_failure 'schema target or tenant SQL roles changed' \
    -U "$stamp_login" -d edi_dbt_a -q -v stamp_schema_db=edi_dbt_a -v stamp_database_oid=1 \
    -v stamp_role_a_oid=1 -v stamp_role_b_oid=1 -f "$migration"
  sed '/^COMMIT;$/d' "$migration" > "$fixture/$migration"
  cat >> "$fixture/$migration" <<'SQL'
DO $$ BEGIN RAISE EXCEPTION 'fixture failure before schema commit'; END $$;
COMMIT;
SQL
  expect_psql_failure 'fixture failure before schema commit' "${register[@]}" \
    -v stamp_schema_db=edi_dbt_a -f "$installation"
  intact=$(psql_lab -U "$stamp_login" -d edi_dbt_a -qAt -c "
    SELECT to_regnamespace('edi') IS NULL AND NOT has_database_privilege('edi_tenant_a', 'edi_dbt_a', 'CONNECT')")
  [[ $intact == t ]] || { echo 'Failed schema installation left objects or tenant access.' >&2; exit 1; }
  cp "$migration" "$fixture/$migration"
  for slot in a b; do
    tenant="edi_tenant_$slot"
    database="edi_dbt_$slot"
    expect_psql_failure "permission denied for database \"$database\"" -U "$tenant" -d "$database" -q -c 'SELECT 1'
    psql_lab "${register[@]}" -v stamp_schema_db="$database" -f "$installation"
    expect_psql_failure "permission denied for database \"$database\"" -U edi_unrelated -d "$database" -q -c 'SELECT 1'
    expect_psql_failure 'row-level security policy' -U "$tenant" -d "$database" -q \
      -c "SET edi.tenant_id = 'edi_unrelated';
          INSERT INTO edi.inbox (tenant_id, agreement_id, message_key, raw_hash)
          VALUES ('edi_unrelated', 'order-v1', 'forged', repeat('a', 64));"
    visible=$(psql_lab -U "$tenant" -d "$database" -qAt <<'SQL'
BEGIN;
SELECT set_config('edi.tenant_id', session_user, true) AS tenant \gset
INSERT INTO edi.inbox (tenant_id, agreement_id, message_key, raw_hash)
VALUES (session_user, 'order-v1', 'shared-key', repeat('a', 64));
SELECT tenant_id FROM edi.inbox WHERE message_key = 'shared-key';
COMMIT;
SQL
    )
    [[ $visible == "$tenant" ]] || { echo 'The stamp database did not preserve the EDI tenant contract.' >&2; exit 1; }
  done
  expect_psql_failure 'requires a fresh database with owner-only access' "${register[@]}" \
    -v stamp_schema_db=edi_dbt_a -f "$installation"
  expect_psql_failure 'permission denied for database "edi_dbt_b"' -U edi_tenant_a -d edi_dbt_b -q -c 'SELECT 1'
  expect_psql_failure 'permission denied for database "edi_dbt_a"' -U edi_tenant_b -d edi_dbt_a -q -c 'SELECT 1'
  expect_psql_failure 'database "edi_p2" does not exist' -U edi_tenant_a -d edi_p2 -q -c 'SELECT 1'
  # A mistaken CONNECT grant must still not enable another tenant to write there.
  psql_lab -U edi_bootstrap -d postgres -q -c 'GRANT CONNECT ON DATABASE edi_dbt_a TO edi_tenant_b'
  expect_psql_failure 'row-level security policy' -U edi_tenant_b -d edi_dbt_a -q \
    -c "SET edi.tenant_id = 'edi_tenant_b';
        INSERT INTO edi.inbox (tenant_id, agreement_id, message_key, raw_hash)
        VALUES ('edi_tenant_b', 'order-v1', 'forged', repeat('a', 64));"
  psql_lab -U edi_bootstrap -d postgres -q -c 'REVOKE CONNECT ON DATABASE edi_dbt_a FROM edi_tenant_b'
  echo 'Stamp bootstrap, cross-database ACL, and tenant RLS passed (disposable PostgreSQL).'
  if [[ ${2:-} == --tenancy-contract ]]; then run_tenancy_contract database_per_tenant; fi
  exit 0
fi

if [[ ${1:-} == --p3-recovery ]]; then
  observer=labs/p3/edi-ha/sql-observer
  owner=p3_observer_fixture_owner
  psql_lab -U edi_bootstrap -d postgres -q -f "$observer/fixture-roles.sql"
  psql_lab -U "$owner" -d edi_p2 -q -f db/migrations/0001_p2_edi.sql
  psql_lab -U edi_bootstrap -d edi_p2 -q -f "$observer/fixture-public.sql"
  psql_lab -U "$owner" -d edi_p2 -q -f "$observer/001_observer.sql"
  python3 -EsB labs/p3/recovery/rehearse_audit_export.py setup "$work"
  psql_lab -U edi_bootstrap -d postgres -q -c 'ALTER DATABASE edi_p2 RENAME TO edi_local'
else
  psql_lab -U edi_bootstrap -d postgres -c 'CREATE DATABASE edi_local' >/dev/null
  psql_lab -U edi_bootstrap -d edi_local -f db/migrations/0001_local_edi.sql >/dev/null
fi
EDI_PG_SOCKET="$work" cargo test --locked ${cargo_args[@]+"${cargo_args[@]}"} --test local_edi -- \
  --ignored --test-threads=1 ${rust_test_args[@]+"${rust_test_args[@]}"} | tee "$work/rust-tests.log"
if [[ ${rust_test_args[0]:-} == --exact ]] &&
  ! grep -Fxq "test ${rust_test_args[1]} ... ok" "$work/rust-tests.log"; then
  printf 'Expected test did not pass: %s\n' "${rust_test_args[1]}" >&2
  exit 1
fi
