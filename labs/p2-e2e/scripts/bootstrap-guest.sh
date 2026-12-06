#!/bin/bash
# Run from the unpacked workspace on the dedicated Ubuntu 24.04 bootstrap VM:
# EDI_DEPLOYMENT_PROFILE=production-like bash labs/p2-e2e/scripts/bootstrap-guest.sh \
#   WRITER_FQDN EXPECTED_DB_PE_IPV4 BOOTSTRAP_UAMI_CLIENT_ID TENANT_A_OBJECT_ID TENANT_B_OBJECT_ID
#
# Guest preparation must provide Bash, GNU coreutils (env, head, mkdir, rm, rmdir, sort,
# timeout), getent, awk, curl, OpenSSL, Python 3, psql (16 on Noble), and
# /etc/ssl/certs/ca-certificates.crt. IMDS, private DNS/5432, and the two CA URLs must be reachable.
# The workspace must be writable and contain these bootstrap SQL files and db/migrations.
# Use the ARM-reported writer FQDN and endpoint IPv4; only the bootstrap UAMI is attached.
# Fresh only: any existing edi_p2 or edi_runtime is a failure, even after a successful run.
# CREATE DATABASE and the migration cannot be atomic. If a run fails after creating the
# database, stop for separate operator review; this script never repairs or drops it.
# P3 EDI HA requires explicit --p3-edi-ha before those five arguments, then the
# attested bootstrap object ID and Entra tenant ID. It uses preinstalled CA roots
# and TLS 1.3 only, after independently verifying closed install egress.
# Output is one line: p2-e2e-bootstrap PASS database=edi_p2 migration=0001_p2_edi,
# or p2-e2e-bootstrap FAIL step=<one of the following>:
# arguments, deployment-profile, dependencies, workspace, private-dns, protected-state, official-ca-roots,
# bootstrap-imds-claims, register-tls, register-tls-timeout, register, register-timeout,
# bootstrap-session-or-capabilities,
# unsupported-horizondb-principal-api, bootstrap-principal-mismatch, bootstrap-busy,
# fresh-database-required, tenant-principal-mismatch, migrate-tls, migrate-tls-timeout, migrate, migrate-timeout,
# migration-preflight, migration-postflight, signal, cleanup.

set +x +v +a
set -euo pipefail
exec 2>/dev/null
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
unset PGPASSWORD SSLKEYLOGFILE bootstrap_identity bootstrap_token result
umask 077

step=arguments
work=
marker=p2-e2e-bootstrap
finish() {
    local status=$?
    unset bootstrap_identity bootstrap_token
    if [[ -n $work ]]; then
        if ! rm -f -- "$work/horizondb.pem" || ! rmdir -- "$work"; then
            status=1
            step=cleanup
        fi
    fi
    if (( status == 0 )); then
        printf '%s PASS database=edi_p2 migration=0001_p2_edi\n' "$marker"
    else
        printf '%s FAIL step=%s\n' "$marker" "$step"
    fi
    exit "$status"
}
trap finish EXIT
trap 'step=signal; exit 1' HUP INT TERM

expected_bootstrap='' expected_tenant='' tls_min=TLSv1.2
if [[ ${1-} == --p3-edi-ha ]]; then
    marker=p3-edi-ha-bootstrap
    [[ $# == 8 ]]
    shift
    expected_bootstrap=$6 expected_tenant=$7 tls_min=TLSv1.3
else
    [[ $# == 5 ]]
fi
step=deployment-profile
[[ ${EDI_DEPLOYMENT_PROFILE-} == production-like ]]
step=arguments
fqdn=$1 pe_ip=$2 bootstrap_client=$3 a_oid=$4 b_oid=$5
bootstrap=id-edi-horizondb-p2-e2e-bootstrap
resource=https://ossrdbms-aad.database.windows.net
uuid='^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
if [[ $marker == p3-edi-ha-bootstrap ]]; then
    bootstrap=id-edi-horizondb-p3-edi-ha-bootstrap
    [[ $fqdn =~ ^azhdp3ediha[a-z0-9]{13}\.rw\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.japaneast\.horizondb\.azure\.com$ ]]
    [[ $expected_bootstrap =~ $uuid && $expected_tenant =~ $uuid &&
       $expected_bootstrap != 00000000-0000-0000-0000-000000000000 &&
       $expected_tenant != 00000000-0000-0000-0000-000000000000 ]]
else
    [[ $fqdn =~ ^azhdp2e2e[a-z0-9]{13}\.rw\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.japaneast\.horizondb\.azure\.com$ ]]
fi
for value in "$bootstrap_client" "$a_oid" "$b_oid"; do
    [[ $value =~ $uuid && $value != 00000000-0000-0000-0000-000000000000 ]]
done
[[ $a_oid != "$b_oid" && $bootstrap_client != "$a_oid" && $bootstrap_client != "$b_oid" ]]
[[ $pe_ip =~ ^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$ ]]
first=${BASH_REMATCH[1]} second=${BASH_REMATCH[2]} third=${BASH_REMATCH[3]} fourth=${BASH_REMATCH[4]}
(( third <= 255 && fourth <= 255 &&
   ((first == 10 && second <= 255) || (first == 172 && second >= 16 && second <= 31) ||
    (first == 192 && second == 168)) ))
if [[ $marker == p3-edi-ha-bootstrap ]]; then
    (( first == 10 && second == 66 && third == 0 && fourth >= 68 && fourth < 127 ))
fi

step=dependencies
ulimit -c 0
for tool in awk curl env getent head mkdir openssl psql python3 rm rmdir sort timeout; do
    command -v "$tool" >/dev/null
done
system_ca=/etc/ssl/certs/ca-certificates.crt
[[ -r $system_ca && -s $system_ca ]]

step=workspace
script_dir=./labs/p2-e2e/scripts
for file in "$script_dir"/bootstrap-{register,tenants,migrate}.sql \
    ./db/migrations/{0001_p2_edi,_0001_edi_schema}.sql; do
    [[ -f $file && -r $file && -s $file && ! -L $file ]]
done

step=private-dns
resolved=$(timeout --kill-after=2s 15s getent ahostsv4 "$fqdn" | awk '{print $1}' | sort -u)
[[ $resolved == "$pe_ip" ]]

step=protected-state
directory="$PWD/.p2-e2e-bootstrap-$$-$RANDOM"
mkdir -- "$directory"
work=$directory
ca="$work/horizondb.pem"

step=official-ca-roots
download_ca() {
    local url=$1 encoding=$2 pin=$3 pem fingerprint
    pem=$(env -i PATH="$PATH" timeout --kill-after=2s 25s curl --disable --fail --silent --noproxy '*' \
        --proto '=https' --connect-timeout 10 --max-time 25 --max-filesize 32768 \
        --cacert "$system_ca" "$url" | openssl x509 -inform "$encoding" -outform PEM) || return 1
    fingerprint=$(printf '%s\n' "$pem" | openssl x509 -noout -fingerprint -sha256) || return 1
    [[ ${fingerprint#*=} == "$pin" ]] || return 1
    printf '%s\n' "$pem"
}
if [[ $marker == p3-edi-ha-bootstrap ]]; then
    [[ $EUID == 0 && $(pwd -P) =~ ^/var/lib/edi-p2-e2e/[a-f0-9]{64}/workspace$ &&
       -f .p2-guest/horizondb.pem && ! -L .p2-guest && ! -L .p2-guest/horizondb.pem ]]
    cp -- .p2-guest/horizondb.pem "$ca"
    python3 -I -B -c '
from pathlib import Path
import runpy, sys
runpy.run_path("labs/p2-e2e/scripts/tenant-flow.py")["verify_ca"](Path(sys.argv[1]).absolute())
' "$ca"
else
    download_ca 'https://www.microsoft.com/pkiops/certs/Microsoft%20RSA%20Root%20Certificate%20Authority%202017.crt' DER \
        C7:41:F7:0F:4B:2A:8D:88:BF:2E:71:C1:41:22:EF:53:EF:10:EB:A0:CF:A5:E6:4C:FA:20:F4:18:85:30:73:E0 > "$ca"
    download_ca 'https://cacerts.digicert.com/DigiCertGlobalRootG2.crt.pem' PEM \
        CB:3C:CB:B7:60:31:E5:E0:13:8F:8D:D3:9A:23:F9:DE:47:FF:C3:5E:43:C1:14:4C:EA:27:D4:6A:5A:B1:CB:5F >> "$ca"
fi

step='bootstrap-imds-claims'
bootstrap_identity=$(
    env -i PATH="$PATH" timeout --kill-after=2s 30s curl --disable --fail --silent --noproxy '*' \
        --proto '=http' --connect-timeout 3 --max-time 10 --retry 2 --retry-max-time 25 --max-filesize 32768 \
        --header 'Metadata: true' --get --data-urlencode 'api-version=2018-02-01' \
        --data-urlencode "resource=$resource" --data-urlencode "client_id=$bootstrap_client" \
        http://169.254.169.254/metadata/identity/oauth2/token |
    env -i PATH="$PATH" python3 -I -c '
import base64, json, re, sys, time

client, audience, tenant_a, tenant_b = sys.argv[1:]
uuid = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
zero = "00000000-0000-0000-0000-000000000000"
try:
    data = sys.stdin.buffer.read(32769)
    if len(data) > 32768:
        raise ValueError()
    response = json.loads(data)
    token = response["access_token"]
    if (response["token_type"].lower() != "bearer" or len(token) > 16000
            or not re.fullmatch(r"[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+){2}", token)):
        raise ValueError()
    payload = token.split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    oid, tenant = claims["oid"], claims["tid"]
    apps = [claims[k] for k in ("appid", "azp") if k in claims]
    if (claims["aud"] != audience or not apps or any(app != client for app in apps)
            or not re.fullmatch(uuid, oid) or oid in (zero, tenant_a, tenant_b)
            or not re.fullmatch(uuid, tenant) or tenant == zero
            or type(claims["exp"]) is not int or claims["exp"] <= time.time() + 120):
        raise ValueError()
except (KeyError, ValueError, TypeError, AttributeError):
    sys.exit(1)
print(token, oid, tenant)
' "$bootstrap_client" "$resource" "$a_oid" "$b_oid"
)
IFS=' ' read -r bootstrap_token bootstrap_oid tenant_id < <(printf '%s\n' "$bootstrap_identity")
unset bootstrap_identity
if [[ $marker == p3-edi-ha-bootstrap ]]; then
    [[ $bootstrap_oid == "$expected_bootstrap" && $tenant_id == "$expected_tenant" ]]
fi

# Give libpq only the pinned address, canonical TLS name, and IMDS token; never put the token in argv.
pg() {
    local deadline=$1 database=$2
    shift 2
    env -i PATH="$PATH" LC_ALL=C HOME="$work" \
        PGHOST="$fqdn" PGHOSTADDR="$pe_ip" PGPORT=5432 PGUSER="$bootstrap" PGDATABASE="$database" \
        PGPASSFILE=/dev/null PGSSLCERT="$work/no-client-cert" PGSSLKEY="$work/no-client-key" \
        PGSSLMODE=verify-full PGSSLROOTCERT="$ca" PGSSLMINPROTOCOLVERSION="$tls_min" \
        PGSSLMAXPROTOCOLVERSION=TLSv1.3 PGGSSENCMODE=disable \
        PGCONNECT_TIMEOUT=8 PGAPPNAME=p2-e2e-bootstrap \
        PGOPTIONS='-c search_path=pg_catalog -c statement_timeout=30000 -c lock_timeout=5000 -c client_min_messages=warning' \
        timeout --kill-after=2s "$deadline" /bin/bash -c '
            IFS= read -r PGPASSWORD <&3 || exit 90
            export PGPASSWORD
            exec 3<&-
            exec "$@"
        ' -- psql -X -w -qAt -v ON_ERROR_STOP=1 -v bootstrap="$bootstrap" "$@" \
        3< <(printf '%s\n' "$bootstrap_token")
}

capture_sql() {
    local status
    if result=$(pg "$@" | { head -c 1024 && printf .; }); then
        [[ ${#result} -lt 1025 && $result == *$'\n.' ]] || return 1
        result=${result%$'\n.'}
        return 0
    else
        status=$?
    fi
    if [[ $status == 124 || $status == 137 ]]; then
        step="${step}-timeout"
    fi
    return 1
}

# HorizonDB can terminate TLS before the backend. Probe from the same client configuration
# used for writes; verify-full and the version range are enforced by libpq on every connection.
verify_client_tls() {
    local line legacy=0 connection=0 protocol=0
    capture_sql 15s "$1" -c '\conninfo' || return 1
    while IFS= read -r line; do
        case "$line" in
            'SSL connection ('*)
                [[ $line =~ ^SSL\ connection\ \(protocol:\ TLSv1\.[23], ]] || return 1
                legacy=$((legacy + 1)) ;;
            'SSL Connection|'*)
                [[ $line == 'SSL Connection|true' ]] || return 1
                connection=$((connection + 1)) ;;
            'SSL Protocol|'*)
                [[ $line == 'SSL Protocol|TLSv1.'[23] ]] || return 1
                protocol=$((protocol + 1)) ;;
        esac
    done <<< "$result"
    [[ ( $legacy == 1 && $connection == 0 && $protocol == 0 ) ||
       ( $legacy == 0 && $connection == 1 && $protocol == 1 ) ]]
}

step=register-tls
verify_client_tls postgres
step=register
capture_sql 60s postgres -f "$script_dir/bootstrap-register.sql" \
    -v bootstrap_oid="$bootstrap_oid" -v tenant_id="$tenant_id" -v a_oid="$a_oid" -v b_oid="$b_oid"
case "$result" in
    bootstrap-session-or-capabilities|unsupported-horizondb-principal-api|bootstrap-principal-mismatch|\
    bootstrap-busy|fresh-database-required|tenant-principal-mismatch)
        step=$result; exit 1 ;;
esac
[[ $result =~ ^db-created\ ([1-9][0-9]{0,9})$ ]]
database_oid=${BASH_REMATCH[1]}

step=migrate-tls
verify_client_tls edi_p2
step=migrate
capture_sql 60s edi_p2 -f "$script_dir/bootstrap-migrate.sql" -v database_oid="$database_oid"
unset bootstrap_token
case "$result" in
    migration-ready) ;;
    migration-preflight|migration-postflight) step=$result; exit 1 ;;
    *) exit 1 ;;
esac
