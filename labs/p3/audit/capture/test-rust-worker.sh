#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../../../.."
export LC_ALL=C
capture=labs/p3/audit/capture
for tool in initdb pg_ctl postgres; do
  command -v "${PG_BIN:+$PG_BIN/}$tool" >/dev/null ||
    { printf 'PostgreSQL 17 %s is required; set PG_BIN.\n' "$tool" >&2; exit 1; }
done
psql_bin=$(command -v "${PG_BIN:+$PG_BIN/}psql" || command -v psql) ||
  { echo 'psql is required in PG_BIN or on PATH.' >&2; exit 1; }
[[ $("${PG_BIN:+$PG_BIN/}postgres" --version) =~ \(PostgreSQL\)\ 17\. ]] ||
  { echo 'Use PostgreSQL 17 for the P3 worker capture test.' >&2; exit 1; }

umask 077
work="$PWD/$capture/.worker.$$"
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
export TMPDIR="$work"

"${PG_BIN:+$PG_BIN/}initdb" -D "$work/data" --username=edi_bootstrap \
  --auth-local=trust --auth-host=reject --locale=C --encoding=UTF8 >/dev/null
if ! "${PG_BIN:+$PG_BIN/}pg_ctl" -D "$work/data" -l "$work/postgres.log" \
  -o "-p 5432 -c listen_addresses='' -k '$work' -c unix_socket_permissions=0700" -w start >/dev/null; then
  cat "$work/postgres.log" >&2
  exit 1
fi
[[ -S $socket ]]

psql_lab() {
  env -i "PATH=$PATH" LC_ALL=C PGCONNECT_TIMEOUT=5 'PGOPTIONS=-c client_min_messages=warning' \
    "$psql_bin" -XqAtw --host "$work" --port 5432 --set ON_ERROR_STOP=1 -U edi_bootstrap "$@"
}
psql_lab -d postgres <<'SQL'
CREATE DATABASE edi_p2;
CREATE ROLE edi_tenant_a LOGIN;
CREATE ROLE edi_tenant_b LOGIN;
CREATE ROLE edi_p3_capture_reader LOGIN;
SQL
psql_lab -d edi_p2 -f db/migrations/0001_p2_edi.sql \
  -f "$capture/001_capture.sql" -f "$capture/002_delivery_ack_capture.sql" \
  -c 'GRANT edi_p3_audit_collector TO edi_p3_capture_reader' >/dev/null
# The migrations require edi_p2; the Rust socket constructor requires edi_local.
psql_lab -d postgres -c 'ALTER DATABASE edi_p2 RENAME TO edi_local'

P3_CAPTURE_SOCKET="$work" CARGO_TARGET_DIR="$PWD/target" \
  cargo test --offline --locked --test p3_audit_capture -- --ignored --nocapture
