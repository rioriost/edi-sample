#!/bin/bash
set +x +v +a
set -euo pipefail
exec 2>/dev/null
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
umask 077
ulimit -c 0

# Install on the dedicated runner before delivering any source or fixtures.
step=arguments
apt_tmp=
finish() {
    local status=$?
    if [[ -n $apt_tmp ]]; then
        rm -rf -- "$apt_tmp" || status=1
    fi
    if (( status != 0 )); then
        printf 'P3_EXPORT_GUEST_PREPARE_FAIL step=%s\n' "$step"
    fi
    exit "$status"
}
trap finish EXIT

identity_pin=1.27.0
blob_pin=12.31.1
requirements=$(printf 'azure-identity==%s\nazure-storage-blob==%s' "$identity_pin" "$blob_pin")
[[ $# == 0 || ( $# == 1 && ( $1 == "$requirements" || $1 == "$requirements"$'\n' ) ) ]]

step=ubuntu-noble-amd64
[[ $EUID == 0 && $(uname -s) == Linux && $(uname -m) == x86_64 ]]
grep -qx 'ID=ubuntu' /etc/os-release
grep -qx 'VERSION_ID="24.04"' /etc/os-release
[[ $(dpkg --print-architecture) == amd64 && -d /run/systemd/system ]]
cd /

step=private-workspace
prefix=/opt/edi-p3-export
work="$prefix/.prepare"
venv="$prefix/venv"
pg_bin=/usr/lib/postgresql/17/bin
ca_bundle=/etc/ssl/certs/ca-certificates.crt
ubuntu_keyring=/usr/share/keyrings/ubuntu-archive-keyring.gpg

owned_dir() {
    [[ -d $1 && ! -L $1 && $(stat -c '%u:%a' -- "$1") == "0:$2" ]]
}
ensure_dir() {
    if [[ ! -e $1 && ! -L $1 ]]; then
        mkdir -m "$2" -- "$1"
    fi
    owned_dir "$1" "$2"
}
owned_dir /opt 755
ensure_dir "$prefix" 755
ensure_dir "$work" 700
[[ ! -L $work/prepare.lock ]]
exec 9>"$work/prepare.lock"
flock -n 9
ensure_dir "$work/home" 700
ensure_dir "$work/tmp" 700

clean() {
    env -i PATH="$PATH" LC_ALL=C HOME="$work/home" TMPDIR="$work/tmp" "$@"
}
as_postgres() {
    clean runuser -u postgres -- env -i PATH="$PATH" LC_ALL=C HOME=/var/lib/postgresql "$@"
}
installed() {
    [[ $(clean dpkg-query -W -f="\${db:Status-Status}" "$1" || :) == installed ]]
}
no_postgres() {
    local rc clusters
    if clean pgrep -x 'postgres|postmaster' >/dev/null; then
        return 1
    else
        rc=$?
    fi
    [[ $rc == 1 ]] || return 1
    if [[ -x /usr/bin/pg_lsclusters ]]; then
        clusters=$(clean pg_lsclusters --no-header) || return 1
        [[ -z $clusters ]] || return 1
    fi
}

step=postgresql-service-guard
no_postgres
pg_units=(postgresql.service postgresql@.service)
services_masked() {
    local unit
    for unit in "${pg_units[@]}"; do
        [[ $(clean systemctl is-enabled "$unit" || :) == masked ]] || return 1
    done
}
if ! services_masked; then
    clean systemctl --quiet mask "${pg_units[@]}"
    services_masked
fi

setup_apt() {
    local sandbox_group
    [[ -z $apt_tmp ]] || return 0
    [[ -s $ca_bundle && -s $ubuntu_keyring ]]
    # apt-key/gpgv also need temporary files as the sandboxed _apt user.
    sandbox_group=$(clean id -g _apt)
    [[ $sandbox_group =~ ^[1-9][0-9]*$ ]]
    ensure_dir "$prefix/.apt-tmp" 1770
    apt_tmp="$prefix/.apt-tmp"
    chgrp -- "$sandbox_group" "$apt_tmp"
    cat > "$work/apt.conf" <<APT
Dir::Etc::main "/dev/null";
Dir::Etc::parts "-";
Dir::Etc::sourcelist "$work/install.sources";
Dir::Etc::sourceparts "-";
Dir::Etc::preferences "/dev/null";
Dir::Etc::preferencesparts "-";
Acquire::https::Proxy "DIRECT";
Acquire::https::Verify-Peer "true";
Acquire::https::Verify-Host "true";
Acquire::https::CaInfo "$ca_bundle";
Acquire::https::AllowRedirect "false";
Acquire::https::Timeout "15";
Acquire::ForceIPv4 "true";
Acquire::Retries "1";
Acquire::Languages "none";
Acquire::AllowInsecureRepositories "false";
Acquire::AllowDowngradeToInsecureRepositories "false";
APT::Get::AllowUnauthenticated "false";
APT::Get::List-Cleanup "false";
APT::Update::Error-Mode "any";
DPkg::Lock::Timeout "30";
APT
    cat > "$work/install.sources" <<APT
Types: deb
URIs: https://archive.ubuntu.com/ubuntu
Suites: noble noble-updates
Components: main universe
Signed-By: $ubuntu_keyring

Types: deb
URIs: https://security.ubuntu.com/ubuntu
Suites: noble-security
Components: main universe
Signed-By: $ubuntu_keyring
APT
}
apt_run() {
    env -i PATH="$PATH" LC_ALL=C HOME="$work/home" TMPDIR="$apt_tmp" \
        APT_CONFIG="$work/apt.conf" DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l \
        timeout --kill-after=15s "$1" apt-get "${@:2}" >/dev/null
}

step=ubuntu-packages
missing=()
for package in ca-certificates curl gpg python3 python3.12-venv; do
    if ! installed "$package"; then
        missing+=("$package")
    fi
done
if (( ${#missing[@]} )); then
    setup_apt
    apt_run 150s update
    apt_run 240s install -y --no-install-recommends "${missing[@]}"
fi
clean /usr/bin/python3 -I -B -c 'import sys; assert sys.version_info[:2] == (3, 12)'

step=pgdg-packages
if ! installed postgresql-client-17 || ! installed postgresql-17 || ! installed postgresql-common; then
    step=pgdg-signing-key
    setup_apt
    ensure_dir "$work/gpg" 700
    clean curl --disable --fail --silent --noproxy '*' --proto '=https' \
        --cacert "$ca_bundle" --connect-timeout 10 --max-time 25 --max-filesize 32768 \
        https://www.postgresql.org/media/keys/ACCC4CF8.asc > "$work/pgdg.asc"
    fingerprint=$(clean timeout --kill-after=5s 20s gpg --no-options --homedir "$work/gpg" \
        --batch --no-tty --no-autostart --with-colons --with-fingerprint --show-keys "$work/pgdg.asc" |
        awk -F: '$1=="pub" {count++; primary=1; next} $1=="fpr" && primary {print $10; primary=0}
                 END {if (count != 1) exit 1}')
    [[ $fingerprint == B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8 ]]
    cat >> "$work/install.sources" <<'APT'

Types: deb
URIs: https://apt.postgresql.org/pub/repos/apt
Suites: noble-pgdg
Components: main
Architectures: amd64
Signed-By:
APT
    sed -e 's/^$/./' -e 's/^/ /' "$work/pgdg.asc" >> "$work/install.sources"
    step=pgdg-index
    apt_run 150s update
    step=postgresql-common
    apt_run 240s install -y --no-install-recommends postgresql-common/noble-pgdg
fi

step=postgresql-no-default-cluster
cluster_conf=/etc/postgresql-common/createcluster.conf
cluster_dropin=/etc/postgresql-common/createcluster.d
[[ -f $cluster_conf && ! -L $cluster_conf ]]
ensure_dir "$cluster_dropin" 755
printf 'create_main_cluster = off\n' > "$work/no-default-cluster.conf"
install -m 0644 -- "$work/no-default-cluster.conf" "$cluster_dropin/99-edi-p3-no-default-cluster.conf"
[[ $(clean pg_conftool "$cluster_conf" show -bs create_main_cluster) == off ]]
services_masked
no_postgres

step=postgresql-tools
if ! installed postgresql-client-17 || ! installed postgresql-17; then
    apt_run 300s install -y --no-install-recommends postgresql-17/noble-pgdg postgresql-client-17/noble-pgdg
fi
pg_server_version=$(clean dpkg-query -W -f="\${Version}" postgresql-17)
pg_client_version=$(clean dpkg-query -W -f="\${Version}" postgresql-client-17)
[[ $pg_server_version == 17.*.pgdg24.04+* && $pg_server_version == "$pg_client_version" ]]
[[ $(clean id -u postgres) =~ ^[1-9][0-9]*$ ]]
for tool in postgres initdb pg_ctl psql pg_dump pg_restore; do
    [[ $(as_postgres "$pg_bin/$tool" --version) == "$tool (PostgreSQL) 17."* ]]
done
[[ $(clean pg_conftool "$cluster_conf" show -bs create_main_cluster) == off ]]
services_masked
no_postgres

step=python-sdk
lock="$work/sdk.lock"
# PyPI wheel SHA-256s for this runner's CPython 3.12 amd64 platform.
cat > "$lock" <<LOCK
azure-core==1.41.0 --hash=sha256:522b4011e8180b1a3dcd2024396a4e7fe9ac37fb8597db47163d230b5efe892d
azure-identity==$identity_pin --hash=sha256:92fd2a93c0d2f777dac6c04e5fd7d5734f6643582b983544ef66b4575844e46d
azure-storage-blob==$blob_pin --hash=sha256:9e012d5f4ab658b7cb8a4581329d7a7aa2bf5f39b4d63baeefaae7f9e90fe6f0
certifi==2026.11.20 --hash=sha256:7422df25243767b9877031a2248cb14d09ddac9beee846f4cef3d5c9191d488f
cffi==2.1.1 --hash=sha256:c1453022f490d2459a11819d83ad1d586e9ff65a12ac3e705ffebd46d3685dcf
charset-normalizer==3.5.3 --hash=sha256:e5e4785d8a0adeadfbdf75f4efc357911842674651cbafd7e97f69b11ec3cbc6
cryptography==50.0.2 --hash=sha256:9dab55f57c74c3cad24c323bacbbd04be4705ba6eb0d92e920b1fc4837ed5079
idna==3.20 --hash=sha256:ab7ae7122974553370f0bdb919e1a960b2cd1bc1ef0276416d896db81c14582c
isodate==0.7.2 --hash=sha256:28009937d8031054830160fce6d409ed342816b543597cece116d966c6d99e15
msal==1.39.0 --hash=sha256:2d2577886906cd7293850dffa2da29119966c213bfc6ec0cecf8bf7621e1ca77
msal-extensions==1.3.1 --hash=sha256:96d3de4d034504e969ac5e85bae8106c8373b5c6568e4c8fa7af2eca9dbe6bca
pycparser==3.12 --hash=sha256:a076f3f489b39b43ed13563a1dafe42447445bec2e294154ec5c57fcdda4c85e
PyJWT==2.15.1 --hash=sha256:42d59d631f7768a1028a64c7ff581a9bf7519804daf91fc5b6c56e30eec5e193
requests==2.34.2 --hash=sha256:2a0d60c172f83ac6ab31e4554906c0f3b3588d37b5cb939b1c061f4907e278e0
typing-extensions==4.16.0 --hash=sha256:481caa481374e813c1b176ada14e97f1f67a4539ce9cfeb3f350d78d6370c2e8
urllib3==2.8.0 --hash=sha256:0cf3cae568d36aa9576b28dfb35f11328f1cb974ca7647d9475ebb86c75ac6e3
LOCK
pip_run() {
    clean env PIP_CONFIG_FILE=/dev/null timeout --kill-after=10s 150s \
        "$venv/bin/python" -I -B -m pip --isolated --disable-pip-version-check "$@" >/dev/null
}
if ! owned_dir "$venv" 755 || ! cmp -s -- "$lock" "$work/sdk.ready"; then
    rm -f -- "$work/sdk.ready"
    if [[ -e $venv || -L $venv ]]; then
        owned_dir "$venv" 700 || owned_dir "$venv" 755
        rm -rf -- "$venv"
    fi
    mkdir -m 700 -- "$venv"
    clean timeout --kill-after=10s 60s /usr/bin/python3 -I -B -m venv "$venv"
    wheels="$work/wheels"
    if [[ -e $wheels || -L $wheels ]]; then
        owned_dir "$wheels" 700
        rm -rf -- "$wheels"
    fi
    ensure_dir "$wheels" 700
    pip_options=(--only-binary=:all: --require-hashes --no-input --no-cache-dir)
    step=python-wheel-download
    pip_run download "${pip_options[@]}" --index-url https://pypi.org/simple --cert "$ca_bundle" \
        --timeout 20 --retries 1 -r "$lock" --dest "$wheels"
    step=python-wheel-install
    pip_run install "${pip_options[@]}" --no-index --find-links "$wheels" -r "$lock"
    chmod -R u=rwX,go=rX -- "$venv"
    rm -rf -- "$wheels"
fi

step=python-sdk-verify
owned_dir "$venv" 755
as_postgres env PIP_CONFIG_FILE=/dev/null "$venv/bin/python" -I -B -m pip \
    --isolated --disable-pip-version-check check >/dev/null
python_version=$(awk '{print $1}' "$lock" | as_postgres "$venv/bin/python" -I -B -c '
import importlib.metadata
import platform
import sys

from azure.core.pipeline.transport import RequestsTransport
from azure.identity import ManagedIdentityCredential
from azure.storage.blob import BlobServiceClient

assert sys.version_info[:2] == (3, 12) and sys.prefix != sys.base_prefix
for line in sys.stdin:
    name, version = line.strip().split("==")
    assert importlib.metadata.version(name) == version
print(platform.python_version())
')
cp -- "$lock" "$work/sdk.ready"

step=cleanup
if [[ -n $apt_tmp ]]; then
    rm -rf -- "$apt_tmp"
    apt_tmp=
fi
printf 'P3_EXPORT_GUEST_PACKAGES postgresql-17=%s postgresql-client-17=%s python=%s azure-identity=%s azure-storage-blob=%s\n' \
    "$pg_server_version" "$pg_client_version" "$python_version" "$identity_pin" "$blob_pin"
printf 'P3_EXPORT_GUEST_PREPARE_OK\n'
