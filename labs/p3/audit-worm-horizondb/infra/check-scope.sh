#!/bin/bash
set -euo pipefail

fail() {
    printf 'P3 audit WORM DB preprovision: %s\n' "$1" >&2
    exit 1
}

environment=edi-horizondb-p3-audit-worm-db
group="rg-$environment"
subscription=${AZURE_SUBSCRIPTION_ID-}
stage=${AZURE_P3_AUDIT_WORM_DB_STAGE-}
run_id=${AZURE_LAB_RUN_ID-}
expires=${AZURE_LAB_EXPIRES_AT-}
bootstrap=${AZURE_P3_AUDIT_WORM_DB_BOOTSTRAP_OBJECT_ID-}
key=${AZURE_P3_AUDIT_WORM_DB_SSH_PUBLIC_KEY-}
install=${AZURE_P3_AUDIT_WORM_DB_ALLOW_INSTALL_HTTPS-false}
uuid='^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$'
zero=00000000-0000-0000-0000-000000000000

[[ ${AZURE_ENV_NAME-} == "$environment" && ${AZURE_LOCATION-} == japaneast &&
   ${AZURE_RESOURCE_GROUP:-$group} == "$group" && $subscription =~ $uuid &&
   $subscription != "$zero" && $subscription == "${AZURE_P3_AUDIT_WORM_DB_EXPECTED_SUBSCRIPTION_ID-}" ]] ||
    fail 'unexpected environment, subscription, resource group, or location.'
[[ $stage == identities || $stage == full ]] || fail 'invalid deployment stage.'
[[ $run_id =~ ^p3-[a-z0-9][a-z0-9-]{0,44}$ && $expires =~ ^20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]] ||
    fail 'invalid lifecycle tags.'
python3 -I -B - "$expires" <<'PY' || fail 'expiry is invalid or outside the next four hours.'
from datetime import datetime, timedelta, timezone
import sys

now = datetime.now(timezone.utc)
try:
    expiry = datetime.strptime(sys.argv[1], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
except ValueError:
    sys.exit(1)
sys.exit(not now < expiry <= now + timedelta(hours=4))
PY
[[ $install == true || $install == false ]] || fail 'invalid install-egress flag.'

if [[ $stage == identities ]]; then
    [[ -z $bootstrap && -z $key && $install == false ]] || fail 'identities must not include full-stage parameters.'
else
    public_key='^ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}$'
    [[ $bootstrap =~ $uuid && $bootstrap != "$zero" && $key =~ $public_key ]] ||
        fail 'full requires the bootstrap object ID and a throwaway ed25519 public key without a comment.'
fi

azure() { az "$@" --subscription "$subscription" --only-show-errors --output json; }

exists=$(azure group exists --name "$group") || fail 'cannot verify exact lab scope.'
if [[ $stage == identities && $exists == false ]]; then
    exit 0
fi
[[ $exists == true ]] || fail 'full requires an existing identities stage.'
group_id="/subscriptions/$subscription/resourceGroups/$group"
tags=$(jq -cn --arg env "$environment" --arg run "$run_id" --arg expires "$expires" \
    '{"azd-env-name":$env,workload:"edi-horizondb",purpose:"p3-audit-worm-db-lab",runId:$run,expiresAt:$expires}')
azure group show --name "$group" | jq -e --arg id "$group_id" --argjson tags "$tags" '
    (.id | ascii_downcase) == ($id | ascii_downcase) and .location == "japaneast" and .tags == $tags
' > /dev/null || fail 'existing resource group is not this lab run.'
[[ $stage == full ]] || exit 0

azure identity list --resource-group "$group" | jq -e \
    --arg id "$group_id" --arg env "$environment" --arg boot "$bootstrap" \
    --arg uuid "$uuid" --arg zero "$zero" --argjson tags "$tags" '
    def valid_uuid: type == "string" and test($uuid) and . != $zero;
    ([.[] | .name] | sort) ==
        (["bootstrap","manager","installer","tenant-a","tenant-b","exporter","reconciler","checkpoint","blob-reader","blob-probe"]
         | map("id-\($env)-\(.)") | sort)
    and all(.[]; .location == "japaneast" and .tags == $tags and
        (.id | ascii_downcase) == "\($id | ascii_downcase)/providers/microsoft.managedidentity/userassignedidentities/\(.name)")
    and ([.[] | .principalId,.clientId] | length == (unique | length) and all(.[]; valid_uuid))
    and ([.[] | select(.name == "id-\($env)-bootstrap") | .principalId] == [$boot])
' > /dev/null || fail 'identity stage inventory or bootstrap principal differs.'
