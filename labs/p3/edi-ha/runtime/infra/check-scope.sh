#!/bin/bash
set -euo pipefail

fail() {
    printf 'P3 EDI runtime preprovision: %s\n' "$1" >&2
    exit 1
}

env_name=edi-horizondb-p3-edi-runtime
sub=67c417f3-5a13-446c-afb9-40cd87f2fdb7
rg="rg-$env_name"
run=${AZURE_P3_RUNTIME_RUN_ID-}
expiry=${AZURE_P3_RUNTIME_EXPIRES_AT-}
key=${AZURE_P3_RUNTIME_SSH_PUBLIC_KEY-}
mode=${AZURE_P3_RUNTIME_PROBE_MODE-}
public_key='^ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}$'
[[ ${AZURE_ENV_NAME-} == "$env_name" && ${AZURE_SUBSCRIPTION_ID-} == "$sub" &&
   ${AZURE_LOCATION-} == japaneast && ${AZURE_RESOURCE_GROUP:-$rg} == "$rg" &&
   $run =~ ^p3-runtime-[0-9]{8}t[0-9]{4}z$ && $key =~ $public_key &&
   ( $mode == compatibility || $mode == trace-records ) ]] ||
    fail 'unexpected environment, subscription, resource group, location, tags, SSH public key, or probe mode.'
python3 -I -B - "$expiry" <<'PY' || fail 'expiry is invalid or not within the next hour.'
from datetime import datetime, timedelta, timezone
import re
import sys

text = sys.argv[1]
if not re.fullmatch(r"20\d\d-\d\d-\d\dT\d\d:\d\d:\d\dZ", text):
    sys.exit(1)
expiry = datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
now = datetime.now(timezone.utc)
sys.exit(not now < expiry <= now + timedelta(hours=1))
PY

azure() { az group "$@" --name "$rg" --subscription "$sub" --only-show-errors --output json; }
exists=$(azure exists) || fail 'cannot verify exact runtime lab scope.'
[[ $exists == false ]] && exit 0
[[ $exists == true ]] || fail 'ambiguous group presence.'
azure show | jq -e --arg id "/subscriptions/$sub/resourceGroups/$rg" \
    --arg env "$env_name" --arg run "$run" --arg exp "$expiry" --arg mode "$mode" '
      (.id | ascii_downcase) == ($id | ascii_downcase) and .location == "japaneast"
      and .tags == {"azd-env-name":$env,workload:"edi-horizondb",purpose:"p3-edi-runtime",runId:$run,expiresAt:$exp,probeMode:$mode}
    ' > /dev/null || fail 'existing resource group is not this lab run.'
