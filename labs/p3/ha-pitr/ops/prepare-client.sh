#!/bin/bash
set +x +v +a
set -euo pipefail
exec 2>/dev/null
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
umask 077
ulimit -c 0

step=guest
work=
finish() {
    local status=$?
    if [[ -n $work ]]; then
        if ! rm -f -- "$work/ubuntu.sources" "$work/horizondb.pem" || ! rmdir -- "$work"; then
            status=1
            step=cleanup
        fi
    fi
    if (( status != 0 )); then
        printf 'P3_HA_PREPARE_FAIL step=%s\n' "$step"
    fi
    exit "$status"
}
trap finish EXIT

[[ $# == 0 && $EUID == 0 && $(uname -m) == x86_64 ]]
grep -qx 'ID=ubuntu' /etc/os-release
grep -qx 'VERSION_ID="24.04"' /etc/os-release
[[ $(dpkg --print-architecture) == amd64 ]]

step=private-directory
state=/etc/edi-horizondb-p3-ha-pitr
if [[ ! -e $state ]]; then mkdir -m 700 -- "$state"; fi
[[ -d $state && ! -L $state && $(stat -c '%u:%a' -- "$state") == 0:700 ]]
[[ ! -L $state/client.lock ]]
exec 9>"$state/client.lock"
flock -n 9
work=$(mktemp -d "$state/client.XXXXXXXX")

step=ubuntu-packages
ca=/etc/ssl/certs/ca-certificates.crt
[[ -s $ca ]]
psql=/usr/lib/postgresql/16/bin/psql
missing=()
for package in postgresql-client-16 curl openssl python3 ca-certificates; do
    if [[ $(dpkg-query -W -f='${db:Status-Status}' "$package" || true) != installed ]]; then
        missing+=("$package")
    fi
done
if (( ${#missing[@]} )); then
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
    options=(
        -o "Dir::Etc::sourcelist=$work/ubuntu.sources" -o Dir::Etc::sourceparts=-
        -o Acquire::https::Proxy=DIRECT -o Acquire::https::Verify-Peer=true
        -o Acquire::https::Verify-Host=true -o Acquire::https::AllowRedirect=false
        -o Acquire::https::Timeout=15 -o Acquire::ForceIPv4=true -o Acquire::Retries=1
        -o Acquire::AllowInsecureRepositories=false -o APT::Update::Error-Mode=any
        -o APT::Get::List-Cleanup=false -o DPkg::Lock::Timeout=30
    )
    env -i PATH="$PATH" DEBIAN_FRONTEND=noninteractive \
        timeout --kill-after=15s 150s apt-get "${options[@]}" update >/dev/null
    env -i PATH="$PATH" DEBIAN_FRONTEND=noninteractive \
        timeout --kill-after=15s 240s apt-get "${options[@]}" \
            install -y --no-install-recommends "${missing[@]}" >/dev/null
fi
[[ -x $psql && $("$psql" --version) == 'psql (PostgreSQL) 16.'* ]]

step=official-database-ca
root_pem() {
    local pem fingerprint
    pem=$(env -i PATH="$PATH" curl --disable --fail --silent --noproxy '*' --proto '=https' \
        --cacert "$ca" --connect-timeout 10 --max-time 25 --max-filesize 32768 "$1" |
        openssl x509 -inform "$2" -outform PEM) || return 1
    fingerprint=$(printf '%s\n' "$pem" | openssl x509 -noout -fingerprint -sha256) || return 1
    [[ ${fingerprint#*=} == "$3" ]] || return 1
    printf '%s\n' "$pem"
}
{
    root_pem 'https://www.microsoft.com/pkiops/certs/Microsoft%20RSA%20Root%20Certificate%20Authority%202017.crt' DER \
        C7:41:F7:0F:4B:2A:8D:88:BF:2E:71:C1:41:22:EF:53:EF:10:EB:A0:CF:A5:E6:4C:FA:20:F4:18:85:30:73:E0 || exit 1
    root_pem 'https://cacerts.digicert.com/DigiCertGlobalRootG2.crt.pem' PEM \
        CB:3C:CB:B7:60:31:E5:E0:13:8F:8D:D3:9A:23:F9:DE:47:FF:C3:5E:43:C1:14:4C:EA:27:D4:6A:5A:B1:CB:5F \
        || exit 1
} > "$work/horizondb.pem"
mv -T -- "$work/horizondb.pem" "$state/horizondb.pem"
printf 'P3_HA_PREPARE_PASS client=16 roots=2\n'
