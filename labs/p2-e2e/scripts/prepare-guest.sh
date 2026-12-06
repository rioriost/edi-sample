#!/bin/bash
set +x +v +a
set -euo pipefail
exec 2>/dev/null
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
umask 077
ulimit -c 0

step=arguments
finish() {
    local status=$?
    if (( status != 0 )); then
        printf 'P2_GUEST_PREPARE_FAIL step=%s\n' "$step"
    fi
}
trap finish EXIT

[[ $# == 1 && ( $1 == bootstrap || $1 == tenant || $1 == ha-bootstrap || $1 == worm-orders || $1 == pitr-fixture ) ]]
mode=$1
step=ubuntu-noble-x64
[[ $EUID == 0 && $(uname -s) == Linux && $(uname -m) == x86_64 ]]
grep -qx 'ID=ubuntu' /etc/os-release
grep -qx 'VERSION_ID="24.04"' /etc/os-release
[[ $(dpkg --print-architecture) == amd64 ]]

step=private-workspace
workspace=$(pwd -P)
[[ $workspace =~ ^/var/lib/edi-p2-e2e/[a-f0-9]{64}/workspace$ ]]
private_dir() {
    [[ -d $1 && ! -L $1 && $(stat -c '%u:%a' -- "$1") == '0:700' ]]
}
for directory in /var/lib/edi-p2-e2e "${workspace%/workspace}" "$workspace"; do
    private_dir "$directory"
done
[[ -f bundle-manifest.json && ! -L bundle-manifest.json ]]
work="$workspace/.p2-guest"
mkdir -p -- "$work"
private_dir "$work"
[[ ! -L $work/prepare.lock ]]
exec 9>"$work/prepare.lock"
flock -n 9
for directory in "$work/home" "$work/tmp"; do
    mkdir -p -- "$directory"
    private_dir "$directory"
done
export TMPDIR="$work/tmp"

step=ubuntu-packages
packages=(ca-certificates curl openssl postgresql-client-16 python3)
if [[ $mode == tenant ]]; then
    packages+=(build-essential cmake pkg-config python3.12-venv xz-utils)
elif [[ $mode == worm-orders || $mode == pitr-fixture ]]; then
    packages+=(build-essential cmake pkg-config xz-utils)
fi
missing=()
for package in "${packages[@]}"; do
    if [[ $(dpkg-query -W -f='${db:Status-Status}' "$package" || true) != installed ]]; then
        missing+=("$package")
    fi
done
if (( ${#missing[@]} )); then
    cat > "$work/ubuntu.sources" <<'APT'
Types: deb
URIs: https://archive.ubuntu.com/ubuntu
Suites: noble noble-updates
Components: main universe
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg

Types: deb
URIs: https://security.ubuntu.com/ubuntu
Suites: noble-security
Components: main universe
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
APT
    apt_options=(
        -o "Dir::Etc::sourcelist=$work/ubuntu.sources" -o Dir::Etc::sourceparts=-
        -o Acquire::https::Proxy=DIRECT -o Acquire::https::Verify-Peer=true
        -o Acquire::https::Verify-Host=true -o Acquire::https::AllowRedirect=false
        -o Acquire::https::Timeout=15 -o Acquire::ForceIPv4=true
        -o Acquire::Retries=1 -o Acquire::AllowInsecureRepositories=false
        -o APT::Update::Error-Mode=any -o APT::Get::List-Cleanup=false
        -o DPkg::Lock::Timeout=30
    )
    env -i PATH="$PATH" DEBIAN_FRONTEND=noninteractive \
        timeout --kill-after=15s 150s apt-get "${apt_options[@]}" update >/dev/null
    env -i PATH="$PATH" DEBIAN_FRONTEND=noninteractive \
        timeout --kill-after=15s 240s apt-get "${apt_options[@]}" \
        install -y --no-install-recommends "${missing[@]}" >/dev/null
fi
psql --version >/dev/null
[[ -x /usr/lib/postgresql/16/bin/psql && -s /etc/ssl/certs/ca-certificates.crt ]]
/usr/bin/python3 -I -B -c 'import sys; assert sys.version_info[:2] == (3, 12)'
if [[ $mode == bootstrap ]]; then
    printf 'P2_GUEST_PREPARE_OK mode=bootstrap\n'
    exit 0
fi

clean() {
    env -i PATH="$PATH" LC_ALL=C HOME="$work/home" TMPDIR="$work/tmp" "$@"
}

public_download() {
    clean curl --disable --fail --silent --noproxy '*' --proto '=https' \
        --cacert /etc/ssl/certs/ca-certificates.crt --connect-timeout 10 \
        --max-time "$2" --max-filesize "$3" "$1"
}

step=official-database-ca
download_ca() {
    local pem fingerprint
    pem=$(public_download "$1" 25 32768 | openssl x509 -inform "$2" -outform PEM) || return 1
    fingerprint=$(printf '%s\n' "$pem" | openssl x509 -noout -fingerprint -sha256) || return 1
    [[ ${fingerprint#*=} == "$3" ]] || return 1
    printf '%s\n' "$pem"
}
{
    download_ca 'https://www.microsoft.com/pkiops/certs/Microsoft%20RSA%20Root%20Certificate%20Authority%202017.crt' DER \
        C7:41:F7:0F:4B:2A:8D:88:BF:2E:71:C1:41:22:EF:53:EF:10:EB:A0:CF:A5:E6:4C:FA:20:F4:18:85:30:73:E0
    download_ca 'https://cacerts.digicert.com/DigiCertGlobalRootG2.crt.pem' PEM \
        CB:3C:CB:B7:60:31:E5:E0:13:8F:8D:D3:9A:23:F9:DE:47:FF:C3:5E:43:C1:14:4C:EA:27:D4:6A:5A:B1:CB:5F
} > "$work/horizondb.pem.part"
mv -T -- "$work/horizondb.pem.part" "$work/horizondb.pem"
if [[ $mode == ha-bootstrap ]]; then
    printf 'P2_GUEST_PREPARE_OK mode=ha-bootstrap\n'
    exit 0
fi

step=rust-toolchain
rust_version=1.100.0
rust_target=x86_64-unknown-linux-gnu
rust_prefix="$work/rust-$rust_version"
install_component() {
    local stem="$1-$rust_version-$rust_target" bytes=$2 hash=$3
    local archive="$install/$stem.tar.xz"
    public_download "https://static.rust-lang.org/dist/$stem.tar.xz" 120 "$bytes" > "$archive"
    [[ $(stat -c '%s' -- "$archive") == "$bytes" ]]
    printf '%s *%s\n' "$hash" "$archive" | sha256sum --status -c
    timeout --kill-after=10s 90s tar -xJf "$archive" --no-same-owner -C "$install"
    clean timeout --kill-after=10s 45s bash "$install/$stem/install.sh" \
        --prefix="$install/prefix" --disable-ldconfig >/dev/null
    rm -rf -- "${install:?}/$stem" "$archive"
}
if [[ ! -e $rust_prefix ]]; then
    install="$work/rust-staging"
    if [[ -e $install || -L $install ]]; then
        private_dir "$install"
        rm -rf -- "$install"
    fi
    mkdir -m 700 -- "$install" "$install/prefix"
    # SHA-256 from the official static.rust-lang.org release .sha256 files.
    install_component rustc 84955936 f1d0b1dec81dab6f523cd098507763487b0d4bd7fd2c87582f154128719be03b
    install_component rust-std 31283108 4591b6486594ded52ecd6135db95bf9355bbd3ca7a380888b141528bbcf9a5d4
    install_component cargo 10946408 7e29ce07d7c6e92d1826870575ba27d57fff6cb3e754aa57d99099cb88fab35d
    mv -T -- "$install/prefix" "$rust_prefix"
    rmdir -- "$install"
fi
private_dir "$rust_prefix"
[[ $(clean "$rust_prefix/bin/rustc" --version) == "rustc $rust_version "* ]]
[[ $(clean "$rust_prefix/bin/cargo" --version) == "cargo $rust_version "* ]]

step=locked-cargo
/usr/bin/python3 -I -B - <<'PY'
import re
import tomllib

with open("Cargo.lock", "rb") as stream:
    lock = tomllib.load(stream)
assert lock["version"] == 4
for package in lock["package"]:
    if package["name"] == "edi-local":
        assert "source" not in package
    else:
        assert package["source"] == "registry+https://github.com/rust-lang/crates.io-index"
        assert re.fullmatch(r"[a-f0-9]{64}", package["checksum"])
PY
for directory in / /var /var/lib /var/lib/edi-p2-e2e "${workspace%/workspace}" "$workspace"; do
    [[ ! -e ${directory%/}/.cargo && ! -L ${directory%/}/.cargo ]]
done
cargo_run() {
    clean env PATH="$rust_prefix/bin:$PATH" CARGO_HOME="$work/cargo" \
        CARGO_REGISTRIES_CRATES_IO_PROTOCOL=sparse CARGO_HTTP_TIMEOUT=20 CARGO_NET_RETRY=1 \
        "$@"
}
cargo_run timeout --kill-after=15s 180s cargo fetch --locked --target "$rust_target" >/dev/null
if [[ $mode == worm-orders || $mode == pitr-fixture ]]; then
    if [[ $mode == pitr-fixture ]]; then
        example=p3-pitr-fixture feature=p3-pitr-fixture
    else
        example=p3-audit-worm-orders feature=horizondb
    fi
    cargo_run timeout --kill-after=20s 900s cargo build --locked --offline \
        --no-default-features --features "$feature" --example "$example" --jobs 2 >/dev/null
    binary="target/debug/examples/$example"
    checksum="$work/$mode.sha256"
    [[ -x $binary && ! -L $binary ]]
    read -r digest _ < <(sha256sum -- "$binary")
    if [[ -e $checksum || -L $checksum ]]; then
        [[ -f $checksum && ! -L $checksum ]]
        printf '%s\n' "$digest" | cmp -s -- "$checksum" -
    else
        (set -o noclobber; printf '%s\n' "$digest" > "$checksum")
    fi
    printf 'P2_GUEST_PREPARE_OK mode=%s rust=%s\n' "$mode" "$rust_version"
    exit 0
fi
cargo_run timeout --kill-after=20s 900s cargo build --locked --offline \
    --no-default-features --features p3-edi-ha-diagnostics,partner-https,service-bus --bins --jobs 2 >/dev/null
for binary in edi-local-gateway edi-p2-apply edi-p2-broker edi-p2-dispatch; do
    [[ -x target/debug/$binary && ! -L target/debug/$binary ]]
done

step=python-sdk
requirements=adapters/servicebus/requirements.txt
awk 'NF && $1 !~ /^#/ {print}' "$requirements" |
    cmp - <(printf '%s\n' aiohttp==3.14.5 azure-identity==1.27.0 azure-servicebus==7.15.0) >/dev/null
venv="$workspace/venv"
pip_run() {
    clean env PIP_CONFIG_FILE=/dev/null timeout --kill-after=10s 180s \
        "$venv/bin/python" -I -B -m pip --disable-pip-version-check "$@" >/dev/null
}
if [[ ! -f $work/venv.ready ]]; then
    if [[ -e $venv || -L $venv ]]; then
        private_dir "$venv"
        rm -rf -- "$venv"
    fi
    mkdir -m 700 -- "$venv"
    clean timeout --kill-after=10s 60s /usr/bin/python3 -I -B -m venv "$venv"
    private_dir "$venv"
    wheels="$work/sdk-wheels"
    if [[ -e $wheels || -L $wheels ]]; then
        private_dir "$wheels"
        rm -rf -- "$wheels"
    fi
    mkdir -m 700 -- "$wheels"
    # Official PyPI wheel hashes for the top-level pins. Transitive wheels
    # are resolved from official PyPI, not represented by this lock.
    cat > "$work/sdk-direct.lock" <<'LOCK'
aiohttp==3.14.5 --hash=sha256:20f085697d7e911f1f73c43ed03fafbed1e7121797e2eb5428efa80398060584
azure-identity==1.27.0 --hash=sha256:92fd2a93c0d2f777dac6c04e5fd7d5734f6643582b983544ef66b4575844e46d
azure-servicebus==7.15.0 --hash=sha256:7d60ad0956d7d9a7b75a0dad0b9eea0d182564e48911c11af9cd47f65a1d6584
azure-storage-blob==12.31.1 --hash=sha256:9e012d5f4ab658b7cb8a4581329d7a7aa2bf5f39b4d63baeefaae7f9e90fe6f0
LOCK
    pip_options=(--index-url https://pypi.org/simple --only-binary=:all: --no-input --no-cache-dir --retries 1 --timeout 20)
    pip_run download "${pip_options[@]}" --no-deps --require-hashes \
        -r "$work/sdk-direct.lock" --dest "$wheels"
    pip_run install "${pip_options[@]}" "$wheels"/*.whl
fi
pip_run check
clean "$venv/bin/python" -I -B - <<'PY'
import importlib.metadata
import sys

import aiohttp
from azure.identity.aio import ManagedIdentityCredential
from azure.servicebus.aio import ServiceBusClient
from azure.storage.blob.aio import BlobClient

assert sys.version_info[:2] == (3, 12)
for name, version in (("aiohttp", "3.14.5"), ("azure-identity", "1.27.0"),
                      ("azure-servicebus", "7.15.0"), ("azure-storage-blob", "12.31.1")):
    assert importlib.metadata.version(name) == version
PY
clean "$venv/bin/python" -I -B -m pip --disable-pip-version-check freeze > "$work/sdk-resolved.txt"
touch -- "$work/venv.ready"
printf 'P2_GUEST_PREPARE_OK mode=tenant rust=%s python=3.12\n' "$rust_version"
