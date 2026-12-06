#!/usr/bin/env bash
set -euo pipefail
umask 077
export LC_ALL=C
unset PGHOST PGPORT PGUSER PGDATABASE PGSERVICE PGSERVICEFILE PGPASSFILE PGOPTIONS

[[ $# -ge 3 && $# -le 5 && $1 =~ ^stp3exp[a-z0-9]{13}$ && $EUID != 0 ]]
[[ $(uname -s) == Linux && $(uname -m) == x86_64 ]]
cd "$(dirname "$0")/../../../.."
export PATH=/usr/lib/postgresql/17/bin:/usr/bin:/bin
worker=/opt/edi-p3-export/venv/bin/python
[[ $(postgres --version) == 'postgres (PostgreSQL) 17.'* && -x $worker ]]

stage=postgres-start
work=$(mktemp -d /var/tmp/edi-p3-db.XXXXXXXX)
cleanup() {
    local status=$?
    if pg_ctl -D "$work/data" status >/dev/null 2>&1; then
        if ! pg_ctl -D "$work/data" -m fast -w stop >/dev/null 2>&1; then
            printf 'P3_EXPORT_GUEST_FAIL stage=postgres-stop\n' >&2
            return 1
        fi
    fi
    rm -rf -- "$work"
    if (( status != 0 )); then
        printf 'P3_EXPORT_GUEST_FAIL stage=%s\n' "$stage" >&2
    fi
    return "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
initdb -D "$work/data" --username=edi_bootstrap --auth-local=trust --auth-host=reject \
    --locale=C --encoding=UTF8 >"$work/setup.log" 2>&1
pg_ctl -D "$work/data" -l "$work/server.log" \
    -o "-p 5432 -c listen_addresses='' -k '$work' -c unix_socket_permissions=0700" -w start \
    >>"$work/setup.log" 2>&1
psql_lab() {
    psql -XqAtw --host "$work" --port 5432 --set ON_ERROR_STOP=1 \
        --set VERBOSITY=terse "$@"
}
stage=migrations
{
    psql_lab -U edi_bootstrap -d postgres <<'SQL'
CREATE DATABASE edi_p2;
CREATE ROLE edi_tenant_a LOGIN;
CREATE ROLE edi_tenant_b LOGIN;
CREATE ROLE edi_p3_export_runner LOGIN;
SQL
    export_dir=labs/p3/audit/export/db
    psql_lab -U edi_bootstrap -d edi_p2 \
        -f db/migrations/0001_p2_edi.sql \
        -f labs/p3/audit/capture/001_capture.sql \
        -f "$export_dir/002_export_ledger.sql" \
        --set blob_account="$1" -f "$export_dir/003_blob_target.sql" \
        -c 'GRANT edi_p3_audit_export_executor TO edi_p3_export_runner WITH INHERIT TRUE, SET FALSE'
} >>"$work/setup.log" 2>&1

stage=blob-fixture
"$worker" -I -B labs/p3/audit-blob-integration/scripts/fixture.py "$work" "$@"
