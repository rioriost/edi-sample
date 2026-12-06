#!/bin/bash
set +x +v +a
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
umask 077
ulimit -c 0

step=arguments
finish() {
    local status=$?
    if (( status != 0 )); then
        printf 'P3_SDK_PREPARE_FAIL step=%s\n' "$step" >&2
    fi
}
trap finish EXIT

[[ $# == 2 && $EUID == 0 ]]
step=ubuntu-noble-amd64
[[ $(uname -s) == Linux && $(uname -m) == x86_64 && $(dpkg --print-architecture) == amd64 ]]
grep -qx 'ID=ubuntu' /etc/os-release
grep -qx 'VERSION_ID="24.04"' /etc/os-release
/usr/bin/python3 -I -B -c 'import sys; assert sys.version_info[:2] == (3, 12)'

step=media
private_dir() {
    local path=$1 mode
    [[ $1 =~ ^/[a-zA-Z0-9._/-]+$ && -d $1 && $(realpath -e -- "$1") == "$1" &&
        $(stat -c '%u:%a' -- "$1") == '0:700' ]] || return 1
    while [[ $path != / ]]; do
        path=$(dirname -- "$path")
        mode=$(stat -c '%u:%a' -- "$path") || return 1
        [[ $mode =~ ^0:([0-7]{3,4})$ ]] || return 1
        (( (8#${BASH_REMATCH[1]} & 022) == 0 )) || return 1
    done
}
wheelhouse=$1
stage=$2
private_dir "$wheelhouse"
private_dir "$stage"
[[ $wheelhouse != "$stage" ]]
lock="$(dirname -- "${BASH_SOURCE[0]}")/requirements-noble-amd64.lock"
[[ -f $lock && ! -L $lock && $(stat -c '%u:%a:%h' -- "$lock") == '0:600:1' ]]
shopt -s nullglob
files=("$wheelhouse"/* "$wheelhouse"/.[!.]* "$wheelhouse"/..?*)
for file in "${files[@]}"; do
    [[ $file == *.whl && -f $file && ! -L $file &&
        $(stat -c '%u:%a:%h' -- "$file") == '0:600:1' ]]
done

step=staging
# The staging parent is private; never repair or reuse a partial environment.
mkdir -- "$stage/venv"
mkdir -- "$stage/tmp"
clean() {
    env -i PATH="$PATH" LC_ALL=C HOME="$stage" TMPDIR="$stage/tmp" PIP_CONFIG_FILE=/dev/null "$@"
}

step=lock
# Give pip only validated requirement lines, never options or URLs from the input.
requirements="$stage/tmp/sdk-requirements.txt"
lock_data=$(clean timeout --kill-after=5s 20s /usr/bin/python3 -I -B - "$lock" "$requirements" <<'PY'
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

with Path(sys.argv[1]).open("rb") as stream:
    raw = stream.read(16 * 1024 + 1)
if len(raw) > 16 * 1024 or any(byte != 10 and not 32 <= byte <= 126 for byte in raw):
    raise SystemExit("invalid SDK package lock")
expected, lines = {}, []
for line in raw.decode("ascii").split("\n"):
    if not line or line.startswith("#"):
        continue
    entry = re.fullmatch(r"([a-z0-9]+(?:-[a-z0-9]+)*)==([0-9]+(?:\.[0-9]+)*) --hash=sha256:[a-f0-9]{64}", line)
    if entry is None:
        raise SystemExit("invalid SDK package lock")
    name, version = entry.groups()
    if name == "pip" or name in expected:
        raise SystemExit("unexpected or duplicate SDK package")
    expected[name] = version
    lines.append(line)
if not lines:
    raise SystemExit("empty SDK package lock")
with Path(sys.argv[2]).open("x", encoding="ascii") as stream:
    stream.write("\n".join(lines) + "\n")
print(sha256(raw).hexdigest(), json.dumps(expected, separators=(",", ":"), sort_keys=True))
PY
)
read -r lock_digest expected <<< "$lock_data"

step=venv
# ensurepip compiles its bundled packages even though the locked wheel install does not.
clean SOURCE_DATE_EPOCH=0 timeout --kill-after=5s 90s /usr/bin/python3 -I -B -m venv --copies "$stage/venv"
python="$stage/venv/bin/python"
step=wheel-install
clean timeout --kill-after=5s 120s "$python" -I -B -m pip --isolated --disable-pip-version-check \
    install --no-input --no-index --no-cache-dir --no-compile --only-binary=:all: \
    --require-hashes --find-links "$wheelhouse" -r "$requirements" >/dev/null
step=dependency-check
clean timeout --kill-after=5s 20s "$python" -I -B -m pip --isolated --disable-pip-version-check check >/dev/null
clean timeout --kill-after=5s 20s "$python" -I -B - "$expected" <<'PY'
from importlib.metadata import distributions
import json
import re
import sys

from aiohttp import TCPConnector
from azure.identity.aio import ManagedIdentityCredential
from azure.servicebus.aio import ServiceBusClient
from azure.storage.blob.aio import BlobClient
from cryptography.hazmat.bindings._rust import openssl

def canonical(name):
    return re.sub(r"[-_.]+", "-", name).lower()

expected = json.loads(sys.argv[1])
installed = [(canonical(row.metadata["Name"]), row.version) for row in distributions()]
installed = [(name, version) for name, version in installed if name != "pip"]
if len(installed) != len(expected) or dict(installed) != expected:
    raise SystemExit("SDK package set differs from lock")
PY
step=prepared-receipt
(set -o noclobber; printf '%s\n' "$lock_digest" > "$stage/tmp/sdk-prepared.sha256")
printf 'P3_SDK_PREPARE_OK platform=ubuntu-24.04-amd64 python=3.12 lock_sha256=%s\n' \
    "$lock_digest"
