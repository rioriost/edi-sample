#!/bin/bash
set -euo pipefail

fail() {
    printf 'P2-SQL preprovision: %s\n' "$1" >&2
    exit 1
}

environment=${AZURE_ENV_NAME-}
subscription=${AZURE_SUBSCRIPTION_ID-}
stage=${AZURE_P2_SQL_STAGE-}
uuid='^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
[[ $environment == edi-horizondb-p2-sql && ${AZURE_LOCATION-} == japaneast && $subscription =~ $uuid ]] ||
    fail 'unexpected environment, subscription, or location.'

case "$stage" in
    identities) exit 0 ;;
    sql) ;;
    *) fail 'invalid deployment stage.' ;;
esac

bootstrap=${AZURE_P2_SQL_BOOTSTRAP_PRINCIPAL_ID-}
[[ $bootstrap =~ $uuid && $bootstrap != 00000000-0000-0000-0000-000000000000 ]] ||
    fail 'the SQL stage requires the previously provisioned bootstrap object ID.'

identities=$(az identity list --subscription "$subscription" --resource-group "rg-$environment" \
    --query '[].{name:name,principalId:principalId}' --only-show-errors --output json) ||
    fail 'could not read the lab identities.'
if ! jq -e --arg prefix "id-$environment-" --arg bootstrap "$bootstrap" '
    (map(.name) | sort) == [$prefix+"bootstrap", $prefix+"tenant-a", $prefix+"tenant-b"]
    and any(.[]; .name == ($prefix+"bootstrap") and .principalId == $bootstrap)
' <<< "$identities" >/dev/null; then
    fail 'the lab identity names or bootstrap object ID do not match ARM.'
fi
