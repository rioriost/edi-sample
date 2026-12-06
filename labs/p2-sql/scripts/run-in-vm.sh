#!/bin/bash
set +x +v +a
set -euo pipefail
exec 2>/dev/null
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
unset SSLKEYLOGFILE bootstrap_response bootstrap_token token_a token_b secret result
umask 077
ulimit -c 0

step=arguments
work=
finish() {
    local status=$?
    if [[ -n $work ]]; then
        if ! rm -f -- "$work/ubuntu.sources" "$work/horizondb.pem" "$work/untrusted.pem" ||
            ! rmdir -- "$work"; then
            status=1
            step=cleanup
        fi
    fi
    if (( status != 0 )); then
        printf 'p2-sql FAIL step=%s utc=%s\n' "$step" "$(date -u +%FT%TZ)"
    else
        printf 'p2-sql PASS utc=%s\n' "$(date -u +%FT%TZ)"
    fi
    exit "$status"
}
trap finish EXIT

[[ $# == 11 ]]
fqdn=$1 pe_ip=$2 bootstrap=$3 bootstrap_client=$4
tenant_a=$5 a_client=$6 a_oid=$7 tenant_b=$8 b_client=$9 b_oid=${10} resource=${11}
[[ $fqdn =~ ^azhdp2sql[a-z0-9]{13}\.rw\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.japaneast\.horizondb\.azure\.com$ ]]
[[ $bootstrap == id-edi-horizondb-p2-sql-bootstrap &&
   $tenant_a == id-edi-horizondb-p2-sql-tenant-a &&
   $tenant_b == id-edi-horizondb-p2-sql-tenant-b ]]
uuid='^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
for value in "$bootstrap_client" "$a_client" "$a_oid" "$b_client" "$b_oid"; do
    [[ $value =~ $uuid && $value != 00000000-0000-0000-0000-000000000000 ]]
done
[[ $(printf '%s\n' "$bootstrap_client" "$a_client" "$a_oid" "$b_client" "$b_oid" | sort -u | wc -l) -eq 5 ]]
[[ $pe_ip =~ ^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$ ]]
first=${BASH_REMATCH[1]} second=${BASH_REMATCH[2]} third=${BASH_REMATCH[3]} fourth=${BASH_REMATCH[4]}
(( third <= 255 && fourth <= 255 &&
   ((first == 10 && second <= 255) || (first == 172 && second >= 16 && second <= 31) ||
    (first == 192 && second == 168)) ))
step=unsupported-token-resource
[[ $resource == https://ossrdbms-aad.database.windows.net ]]

step=ubuntu-runner
[[ $EUID == 0 ]]
grep -qx 'ID=ubuntu' /etc/os-release
grep -qx 'VERSION_ID="24.04"' /etc/os-release

step=private-dns
resolved=$(timeout 15 getent ahostsv4 "$fqdn" | awk '{print $1}' | sort -u)
[[ $resolved == "$pe_ip" ]]

step=workspace
directory=./.p2-sql-run-$$-$RANDOM
mkdir -- "$directory"
work=$directory

step=client-packages
psql=/usr/lib/postgresql/16/bin/psql
if [[ ! -x $psql ]] || ! command -v curl >/dev/null || ! command -v openssl >/dev/null ||
   ! command -v python3 >/dev/null; then
    cat > "$work/ubuntu.sources" <<'APT'
Types: deb
URIs: https://archive.ubuntu.com/ubuntu
Suites: noble noble-updates
Components: main
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg

Types: deb
URIs: https://security.ubuntu.com/ubuntu
Suites: noble-security
Components: main
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
APT
    apt_options=(
        -o "Dir::Etc::sourcelist=$PWD/$work/ubuntu.sources" -o Dir::Etc::sourceparts=-
        -o Acquire::https::Proxy=DIRECT -o Acquire::https::Verify-Peer=true
        -o Acquire::https::Verify-Host=true -o Acquire::https::AllowRedirect=false
        -o Acquire::https::Timeout=15 -o Acquire::ForceIPv4=true
        -o Acquire::Retries=1 -o Acquire::AllowInsecureRepositories=false
        -o APT::Update::Error-Mode=any -o APT::Get::List-Cleanup=false
    )
    [[ -s /etc/ssl/certs/ca-certificates.crt ]]
    env -i PATH="$PATH" DEBIAN_FRONTEND=noninteractive apt-get "${apt_options[@]}" update >/dev/null
    env -i PATH="$PATH" DEBIAN_FRONTEND=noninteractive apt-get "${apt_options[@]}" \
        install -y --no-install-recommends postgresql-client-16 curl openssl python3 ca-certificates >/dev/null
fi

step=official-ca-roots
download_ca() {
    local url=$1 encoding=$2 pin=$3 pem fingerprint
    pem=$(env -i PATH="$PATH" curl --disable --fail --silent --noproxy '*' \
        --proto '=https' --connect-timeout 10 --max-time 25 \
        --cacert /etc/ssl/certs/ca-certificates.crt "$url" |
        openssl x509 -inform "$encoding" -outform PEM) || return 1
    fingerprint=$(printf '%s\n' "$pem" | openssl x509 -noout -fingerprint -sha256) || return 1
    [[ ${fingerprint#*=} == "$pin" ]] || return 1
    printf '%s\n' "$pem"
}
ca="$work/horizondb.pem"
download_ca 'https://www.microsoft.com/pkiops/certs/Microsoft%20RSA%20Root%20Certificate%20Authority%202017.crt' DER \
    C7:41:F7:0F:4B:2A:8D:88:BF:2E:71:C1:41:22:EF:53:EF:10:EB:A0:CF:A5:E6:4C:FA:20:F4:18:85:30:73:E0 > "$ca"
download_ca 'https://cacerts.digicert.com/DigiCertGlobalRootG2.crt.pem' PEM \
    CB:3C:CB:B7:60:31:E5:E0:13:8F:8D:D3:9A:23:F9:DE:47:FF:C3:5E:43:C1:14:4C:EA:27:D4:6A:5A:B1:CB:5F >> "$ca"
wrong_ca="$work/untrusted.pem"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=P2 SQL intentionally untrusted root' \
    -keyout /dev/null -out "$wrong_ca" >/dev/null

# Give libpq a clean environment; the token crosses an anonymous pipe, never argv.
pg() {
    local secret=$1 username=$2 host=$3 root=$4
    shift 4
    env -i PATH="$PATH" LC_ALL=C \
        PGHOST="$host" PGHOSTADDR="$pe_ip" PGPORT=5432 PGUSER="$username" PGDATABASE=postgres \
        PGPASSFILE=/dev/null PGSSLCERT="$work/no-client-cert" PGSSLKEY="$work/no-client-key" \
        PGSSLMODE=verify-full PGSSLROOTCERT="$root" PGSSLMINPROTOCOLVERSION=TLSv1.2 PGGSSENCMODE=disable \
        PGCONNECT_TIMEOUT=8 PGAPPNAME=p2-sql-verification \
        PGOPTIONS='-c search_path=pg_catalog -c statement_timeout=15000 -c lock_timeout=5000 -c client_min_messages=warning' \
        /bin/bash -c '
            IFS= read -r PGPASSWORD <&3 || exit 90
            export PGPASSWORD
            exec 3<&-
            exec "$@"
        ' -- "$psql" -X -w -qAt -v ON_ERROR_STOP=1 "$@" 3< <(printf '%s\n' "$secret")
}

reject_connection() {
    local username=$1 host=$2 root=$3 expected=$4 result status=0
    result=$(pg '' "$username" "$host" "$root" -c 'SELECT 1' 2>&1) || status=$?
    [[ $status == 2 && $result == *"$expected"* ]]
}

client_tls() {
    local line protocol='' matches=0
    while IFS= read -r line; do
        if [[ $line =~ ^SSL\ connection\ \(protocol:\ (TLSv1\.[23]), ]]; then
            protocol=${BASH_REMATCH[1]}
            matches=$((matches + 1))
        fi
    done <<< "$1"
    [[ $matches == 1 ]] || return 1
    printf '%s\n' "$protocol"
}

token_parser='
import base64, json, re, sys, time

client, oid, tenant, audience = sys.argv[1:]
try:
    response = json.loads(sys.stdin.buffer.read(32769))
    token = response["access_token"]
    if (response["token_type"].lower() != "bearer" or len(token) > 16000
            or not re.fullmatch(r"[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+){2}", token)):
        raise ValueError()
    payload = token.split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    got_oid, got_tenant = claims["oid"], claims["tid"]
    uuid = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    app = [claims[k] for k in ("appid", "azp") if k in claims]
    if (claims["aud"] != audience or not app or any(v != client for v in app)
            or not re.fullmatch(uuid, got_oid) or not re.fullmatch(uuid, got_tenant)
            or (oid and got_oid != oid) or (tenant and got_tenant != tenant)
            or type(claims["exp"]) is not int or claims["exp"] <= time.time() + 60):
        raise ValueError()
except (KeyError, ValueError, TypeError, AttributeError):
    sys.exit(1)
if oid:
    print(token)
else:
    print(token, got_oid, got_tenant)
'
imds_token() {
    env -i PATH="$PATH" curl --disable --fail --silent --noproxy '*' --proto '=http' \
        --connect-timeout 3 --max-time 10 --retry 2 --retry-max-time 25 \
        --header 'Metadata: true' --get --data-urlencode 'api-version=2018-02-01' \
        --data-urlencode "resource=$resource" --data-urlencode "client_id=$1" \
        http://169.254.169.254/metadata/identity/oauth2/token |
        env -i PATH="$PATH" python3 -I -c "$token_parser" "$1" "$2" "$3" "$resource"
}

step='bootstrap-imds-claims'
bootstrap_response=$(imds_token "$bootstrap_client" '' '')
IFS=' ' read -r bootstrap_token bootstrap_oid entra_tid < <(printf '%s\n' "$bootstrap_response")
unset bootstrap_response
[[ $bootstrap_oid != "$a_oid" && $bootstrap_oid != "$b_oid" ]]

step='bootstrap-verify-full'
if result=$(pg "$bootstrap_token" "$bootstrap" "$fqdn" "$ca" -v expected="$bootstrap" 2>&1 <<'SQL'
\conninfo
SELECT CASE
  WHEN current_database() <> 'postgres' THEN 'bootstrap-database-mismatch'
  WHEN SESSION_USER <> :'expected' THEN 'bootstrap-role-mismatch'
  WHEN CURRENT_USER <> SESSION_USER THEN 'bootstrap-current-role-mismatch'
  WHEN current_setting('server_version_num')::int / 10000 <> 17 THEN 'bootstrap-version-mismatch'
  ELSE 'bootstrap-ready'
END;
SQL
); then
    step='bootstrap-session-mismatch'
else
    case "$result" in
        *'does not match host name'*) step='bootstrap-tls-hostname' ;;
        *'certificate verify failed'*) step='bootstrap-tls-certificate' ;;
        *'SSL error:'*|*'SSL SYSCALL'*) step='bootstrap-tls-handshake' ;;
        *'no pg_hba.conf entry'*) step='bootstrap-access-rejected' ;;
        *'authentication failed'*|*'FATAL:'*) step='bootstrap-server-rejected' ;;
        *'timeout expired'*|*'Connection timed out'*) step='bootstrap-connect-timeout' ;;
        *'Connection refused'*) step='bootstrap-connect-refused' ;;
        *'ERROR:'*) step='bootstrap-query-error' ;;
    esac
    exit 1
fi
case "${result##*$'\n'}" in
    bootstrap-ready) ;;
    bootstrap-database-mismatch|bootstrap-role-mismatch|bootstrap-current-role-mismatch|bootstrap-version-mismatch)
        step=${result##*$'\n'}; exit 1 ;;
    *) exit 1 ;;
esac

step='bootstrap-client-tls'
protocol=$(client_tls "$result")
step=tls-wrong-hostname
reject_connection "$bootstrap" wrong-name.invalid "$ca" 'does not match host name'
step=tls-untrusted-ca
reject_connection "$bootstrap" "$fqdn" "$wrong_ca" 'certificate verify failed'
printf 'p2-sql PASS private-dns verify-full tls-negative-controls protocol=%s\n' "$protocol"

step=tenant-imds-claims
token_a=$(imds_token "$a_client" "$a_oid" "$entra_tid")
token_b=$(imds_token "$b_client" "$b_oid" "$entra_tid")

step=fixture-initialization
result=$(pg "$bootstrap_token" "$bootstrap" "$fqdn" "$ca" \
    -v bootstrap="$bootstrap" -v tenant_a="$tenant_a" -v tenant_b="$tenant_b" \
    -v bootstrap_oid="$bootstrap_oid" -v a_oid="$a_oid" -v b_oid="$b_oid" -v tenant_id="$entra_tid" \
    -v VERBOSITY=verbose 2>&1 <<'SQL'
BEGIN READ ONLY;
-- HorizonDB exposes the documented five-argument call through two trailing defaults.
WITH expected(function_name, signature, result, input_names, default_count, defaults) AS (
  VALUES ('pgaadauth_create_principal_with_oid',
          'pg_catalog.pgaadauth_create_principal_with_oid(text,text,text,boolean,boolean,text,boolean)',
          'text', ARRAY['rolename','objectid','objecttype','isadmin','ismfa','tenantid','skipvalidation'],
          2, 'NULL::text, false'),
         ('pgaadauth_list_principals', 'pg_catalog.pgaadauth_list_principals(boolean)',
          'table(rolname name, principaltype text, objectid text, tenantid text, ismfa integer, isadmin integer)',
          ARRAY['isadminvalue'], 0, NULL)
)
SELECT count(*) = 2 AND count(*) FILTER (WHERE
    p.prokind = 'f' AND p.provariadic = 0 AND p.pronargdefaults = e.default_count
    AND p.proargnames[1:p.pronargs] = e.input_names
    AND pg_get_expr(p.proargdefaults, 0) IS NOT DISTINCT FROM e.defaults
    AND p.proretset = (e.result <> 'text') AND l.lanname = 'plpgsql'
    AND p.proowner = n.nspowner AND owner.rolsuper AND NOT p.prosecdef
    AND lower(replace(pg_get_function_result(p.oid), '"', '')) = e.result
    AND has_function_privilege(p.oid, 'EXECUTE')
    AND EXISTS (
      SELECT FROM pg_depend d JOIN pg_extension x ON x.oid = d.refobjid
      WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid
        AND d.refclassid = 'pg_extension'::regclass AND d.deptype = 'e' AND x.extname = 'pgaadauth')
  ) = 2
  AND NOT has_schema_privilege('pg_catalog', 'CREATE')
  AND (SELECT count(*) = 2 FROM pg_proc p
       WHERE p.pronamespace = 'pg_catalog'::regnamespace
         AND p.proname IN (SELECT function_name FROM expected)) AS supported
FROM expected e JOIN pg_proc p ON p.oid = to_regprocedure(e.signature)
JOIN pg_language l ON l.oid = p.prolang
JOIN pg_namespace n ON n.oid = p.pronamespace
JOIN pg_roles owner ON owner.oid = p.proowner
\gset
\if :supported
\else
  \echo unsupported-horizondb-principal-api
  \quit
\endif
WITH principals AS MATERIALIZED (
  SELECT * FROM pg_catalog.pgaadauth_list_principals(false) AS p(rolename, principaltype, objectid, tenantid, ismfa, isadmin)
)
SELECT SESSION_USER = :'bootstrap' AND CURRENT_USER = SESSION_USER AND count(*) = 1 AND bool_and(
    rolename = :'bootstrap' AND lower(objectid) = :'bootstrap_oid'
    AND lower(tenantid) = :'tenant_id' AND principaltype = 'service' AND isadmin = 1
  ) AS bootstrap_ok
FROM principals WHERE rolename = :'bootstrap' OR lower(objectid) = :'bootstrap_oid'
\gset
\if :bootstrap_ok
\else
  \echo bootstrap-principal-mismatch
  \quit
\endif
COMMIT;

BEGIN;
SELECT pg_advisory_xact_lock(761530284678) IS NOT NULL AS locked \gset
SELECT NOT EXISTS (SELECT FROM pg_roles WHERE rolname = :'tenant_a') AS a_missing,
       NOT EXISTS (SELECT FROM pg_roles WHERE rolname = :'tenant_b') AS b_missing,
       to_regnamespace('edi_p2_sql_fixture') IS NULL AS schema_missing
\gset
SELECT NOT EXISTS (
    SELECT FROM pg_catalog.pgaadauth_list_principals(false) AS p(rolename, principaltype, objectid)
    WHERE (lower(p.objectid) = :'a_oid' AND p.rolename <> :'tenant_a')
       OR (lower(p.objectid) = :'b_oid' AND p.rolename <> :'tenant_b')
  ) AS bindings_available
\gset
\if :bindings_available
\else
  \echo tenant-principal-mismatch
  \quit
\endif
\if :schema_missing
\else
  \if :a_missing
    \echo fixture-role-missing
    \quit
  \endif
  \if :b_missing
    \echo fixture-role-missing
    \quit
  \endif
\endif
\if :a_missing
  SELECT pg_catalog.pgaadauth_create_principal_with_oid(:'tenant_a'::text, :'a_oid'::text,
                                                         'service'::text, false, false) AS created \gset
\endif
\if :b_missing
  SELECT pg_catalog.pgaadauth_create_principal_with_oid(:'tenant_b'::text, :'b_oid'::text,
                                                         'service'::text, false, false) AS created \gset
\endif
WITH expected(rolename, objectid) AS (VALUES (:'tenant_a', :'a_oid'), (:'tenant_b', :'b_oid')),
principals AS MATERIALIZED (
  SELECT * FROM pg_catalog.pgaadauth_list_principals(false) AS p(rolename, principaltype, objectid, tenantid, ismfa, isadmin)
)
SELECT count(*) = 2 AND bool_and(
    r.rolcanlogin AND NOT (r.rolsuper OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication)
    AND NOT EXISTS (SELECT FROM pg_auth_members m WHERE m.member = r.oid)
    AND NOT has_schema_privilege(r.oid, 'public', 'CREATE')
    AND (
        SELECT count(*) = 1 AND bool_and(p.rolename = r.rolname AND lower(p.objectid) = e.objectid
          AND lower(p.tenantid) = :'tenant_id' AND p.principaltype = 'service' AND p.ismfa = 0 AND p.isadmin = 0)
        FROM principals p WHERE p.rolename = r.rolname OR lower(p.objectid) = e.objectid
    )
  ) AS tenants_ok
FROM expected e JOIN pg_roles r ON r.rolname = e.rolename
\gset
\if :tenants_ok
\else
  \echo tenant-principal-mismatch
  \quit
\endif

\if :schema_missing
  CREATE SCHEMA edi_p2_sql_fixture;
  CREATE TABLE edi_p2_sql_fixture.synthetic_row (
    tenant_key text PRIMARY KEY CHECK (tenant_key IN ('a', 'b')),
    payload text NOT NULL
  );
  ALTER TABLE edi_p2_sql_fixture.synthetic_row ENABLE ROW LEVEL SECURITY;
  ALTER TABLE edi_p2_sql_fixture.synthetic_row FORCE ROW LEVEL SECURITY;
  CREATE POLICY tenant_only ON edi_p2_sql_fixture.synthetic_row
    TO :"tenant_a", :"tenant_b"
    USING (CURRENT_USER = SESSION_USER
      AND tenant_key = current_setting('edi_p2_sql.tenant', true)
      AND ((tenant_key = 'a' AND SESSION_USER = :'tenant_a')
        OR (tenant_key = 'b' AND SESSION_USER = :'tenant_b')))
    WITH CHECK (CURRENT_USER = SESSION_USER
      AND tenant_key = current_setting('edi_p2_sql.tenant', true)
      AND ((tenant_key = 'a' AND SESSION_USER = :'tenant_a')
        OR (tenant_key = 'b' AND SESSION_USER = :'tenant_b')));
  GRANT USAGE ON SCHEMA edi_p2_sql_fixture TO :"tenant_a", :"tenant_b";
  GRANT SELECT, INSERT (tenant_key, payload), UPDATE (payload)
    ON edi_p2_sql_fixture.synthetic_row TO :"tenant_a", :"tenant_b";
\endif

-- Reuse an existing fixture only with the same ownership, RLS and exact limited grants.
WITH principals AS (
  SELECT to_regrole(:'bootstrap')::oid AS owner, to_regrole(:'tenant_a')::oid AS a,
         to_regrole(:'tenant_b')::oid AS b
), obj AS (
  SELECT t.oid, p.owner, p.a, p.b, n.nspacl, t.relacl,
         n.nspowner = p.owner AND t.relowner = p.owner AND t.relkind = 'r'
         AND t.relrowsecurity AND t.relforcerowsecurity AND NOT t.relispartition AS guarded
  FROM pg_namespace n JOIN pg_class t ON t.relnamespace = n.oid CROSS JOIN principals p
  WHERE n.nspname = 'edi_p2_sql_fixture' AND t.relname = 'synthetic_row'
), acl_sources AS (
  SELECT 'schema' AS target, nspacl AS acl FROM obj UNION ALL
  SELECT 'table', relacl FROM obj UNION ALL
  SELECT attname::text, attacl FROM obj JOIN pg_attribute ON attrelid = oid WHERE attnum > 0
), actual AS (
  SELECT s.target, a.grantee, a.grantor, a.privilege_type, a.is_grantable
  FROM acl_sources s CROSS JOIN LATERAL aclexplode(s.acl) a CROSS JOIN principals p
  WHERE a.grantee <> p.owner
), expected AS (
  SELECT target, g.grantee, p.owner, privilege, false
  FROM (VALUES ('schema','USAGE'), ('table','SELECT'), ('tenant_key','INSERT'),
               ('payload','INSERT'), ('payload','UPDATE')) v(target, privilege)
  CROSS JOIN principals p CROSS JOIN LATERAL (VALUES (p.a), (p.b)) g(grantee)
)
SELECT COALESCE((SELECT guarded FROM obj), false)
  AND NOT EXISTS ((TABLE actual EXCEPT TABLE expected) UNION ALL (TABLE expected EXCEPT TABLE actual))
  AND (SELECT count(*) = 1 AND bool_and(polname = 'tenant_only' AND polcmd = '*' AND polpermissive
         AND polroles @> ARRAY[a, b] AND cardinality(polroles) = 2
         AND pg_get_expr(polqual, polrelid) = pg_get_expr(polwithcheck, polrelid)
         AND pg_get_expr(polqual, polrelid) =
           $policy$((CURRENT_USER = SESSION_USER) AND (tenant_key = current_setting('edi_p2_sql.tenant'::text, true)) AND (((tenant_key = 'a'::text) AND (SESSION_USER = 'id-edi-horizondb-p2-sql-tenant-a'::name)) OR ((tenant_key = 'b'::text) AND (SESSION_USER = 'id-edi-horizondb-p2-sql-tenant-b'::name))))$policy$)
       FROM pg_policy JOIN obj ON polrelid = obj.oid)
  AND (SELECT count(*) = 2 AND bool_and(attnotnull AND atttypid = 'text'::regtype
         AND NOT (attisdropped OR atthasdef) AND attname IN ('tenant_key','payload'))
       FROM pg_attribute JOIN obj ON attrelid = obj.oid WHERE attnum > 0)
  AND NOT EXISTS (SELECT FROM pg_trigger JOIN obj ON tgrelid = obj.oid)
  AND NOT EXISTS (SELECT FROM pg_rewrite JOIN obj ON ev_class = obj.oid)
  AND NOT EXISTS (SELECT FROM pg_inherits JOIN obj ON obj.oid IN (inhparent, inhrelid))
  AND (SELECT count(*) = 1 FROM pg_index JOIN obj ON indrelid = obj.oid)
  AND (SELECT count(*) = 2 AND count(*) FILTER (WHERE contype = 'p'
         AND pg_get_constraintdef(pg_constraint.oid) = 'PRIMARY KEY (tenant_key)') = 1
         AND count(*) FILTER (WHERE contype = 'c' AND convalidated
         AND pg_get_constraintdef(pg_constraint.oid) =
             'CHECK ((tenant_key = ANY (ARRAY[''a''::text, ''b''::text])))') = 1
       FROM pg_constraint JOIN obj ON conrelid = obj.oid) AS fixture_ok
\gset
\if :fixture_ok
\else
  \echo fixture-acl-or-structure-drift
  \quit
\endif
COMMIT;
\echo fixture-ready
SQL
) || {
    while IFS= read -r line; do
        if [[ $line =~ ^(psql:[^[:blank:]]+[[:blank:]]+)?(ERROR|FATAL):[[:blank:]]+([0-9A-Z]{5}): ]]; then
            step="fixture-sqlstate-${BASH_REMATCH[3]}"
        fi
    done <<< "$result"
    exit 1
}
unset bootstrap_token
case "${result##*$'\n'}" in
    fixture-ready) ;;
    unsupported-horizondb-principal-api|bootstrap-principal-mismatch|fixture-role-missing|tenant-principal-mismatch|fixture-acl-or-structure-drift)
        step=${result##*$'\n'}; exit 1 ;;
    *) exit 1 ;;
esac
printf 'p2-sql PASS scoped-principal-registration fixture-acl\n'

tenant_sql() {
    local secret=$1 role=$2 tenant_key=$3 action=$4 result
    result=$(
        {
            cat <<'SQL'
\conninfo
SELECT SESSION_USER = :'expected' AND CURRENT_USER = SESSION_USER AS session_ok
\gset
\if :session_ok
\else
  \quit
\endif
SQL
            if [[ $action == seed ]]; then
                cat <<'SQL'
BEGIN;
SELECT set_config('edi_p2_sql.tenant', :'tenant_key', true) AS context \gset
INSERT INTO edi_p2_sql_fixture.synthetic_row (tenant_key, payload)
  VALUES (:'tenant_key', 'fixture-' || :'tenant_key') ON CONFLICT (tenant_key) DO NOTHING;
COMMIT;
SQL
            else
                cat <<'SQL'
BEGIN;
DO $probe$
DECLARE
  own text := CASE SESSION_USER
    WHEN 'id-edi-horizondb-p2-sql-tenant-a' THEN 'a'
    WHEN 'id-edi-horizondb-p2-sql-tenant-b' THEN 'b' END;
  other text := CASE own WHEN 'a' THEN 'b' ELSE 'a' END;
  context text;
  target text;
  affected int;
BEGIN
  IF own IS NULL OR nullif(current_setting('edi_p2_sql.tenant', true), '') IS NOT NULL THEN
    RAISE EXCEPTION 'unexpected initial tenant context';
  END IF;
  FOREACH context IN ARRAY ARRAY[NULL::text, own, other] LOOP
    IF context IS NOT NULL THEN
      PERFORM set_config('edi_p2_sql.tenant', context, true);
    END IF;
    target := CASE WHEN context IS NULL THEN own ELSE other END;
    IF (SELECT count(*) FROM edi_p2_sql_fixture.synthetic_row) <>
         (CASE WHEN context = own THEN 1 ELSE 0 END) THEN
      RAISE EXCEPTION 'wrong visible row count';
    END IF;
    UPDATE edi_p2_sql_fixture.synthetic_row SET payload = 'denied' WHERE tenant_key = target;
    GET DIAGNOSTICS affected = ROW_COUNT;
    IF affected <> 0 THEN
      RAISE EXCEPTION 'denied update had an effect';
    END IF;
    BEGIN
      INSERT INTO edi_p2_sql_fixture.synthetic_row (tenant_key, payload) VALUES (target, 'denied');
      RAISE EXCEPTION 'insert should have failed with SQLSTATE 42501';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
  END LOOP;

  PERFORM set_config('edi_p2_sql.tenant', own, true);
  IF NOT EXISTS (SELECT FROM edi_p2_sql_fixture.synthetic_row
      WHERE tenant_key = own AND payload = 'fixture-' || own) THEN
    RAISE EXCEPTION 'own synthetic row missing or changed';
  END IF;
  UPDATE edi_p2_sql_fixture.synthetic_row SET payload = 'positive-update' WHERE tenant_key = own;
  GET DIAGNOSTICS affected = ROW_COUNT;
  IF affected <> 1 OR NOT EXISTS (SELECT FROM edi_p2_sql_fixture.synthetic_row
      WHERE tenant_key = own AND payload = 'positive-update') THEN
    RAISE EXCEPTION 'own update did not affect exactly one row';
  END IF;
  BEGIN
    DELETE FROM edi_p2_sql_fixture.synthetic_row WHERE tenant_key = own;
    RAISE EXCEPTION 'delete should have failed with SQLSTATE 42501';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
END
$probe$;
ROLLBACK;

BEGIN READ ONLY;
SELECT set_config('edi_p2_sql.tenant', :'tenant_key', true) AS context \gset
SELECT count(*) = 1 AND bool_and(tenant_key = :'tenant_key' AND payload = 'fixture-' || :'tenant_key')
       AS unchanged FROM edi_p2_sql_fixture.synthetic_row
\gset
\if :unchanged
\else
  \quit
\endif
COMMIT;
SQL
            fi
            printf '\\echo expected-tenant-result\n'
        } | pg "$secret" "$role" "$fqdn" "$ca" -v expected="$role" -v tenant_key="$tenant_key"
    ) || return 1
    [[ ${result##*$'\n'} == expected-tenant-result ]] && client_tls "$result" >/dev/null
}

step=tenant-a-entra-seed
tenant_sql "$token_a" "$tenant_a" a seed
step=tenant-b-entra-seed
tenant_sql "$token_b" "$tenant_b" b seed
step=tenant-a-rls-and-denial
tenant_sql "$token_a" "$tenant_a" a probe
step=tenant-b-rls-and-denial
tenant_sql "$token_b" "$tenant_b" b probe
unset token_a token_b

step=no-token
reject_connection "$tenant_a" "$fqdn" "$ca" 'no password supplied'
reject_connection "$tenant_b" "$fqdn" "$ca" 'no password supplied'
printf 'p2-sql PASS entra-two-tenants no-token rls zero-cross-tenant-effects denied-delete\n'
