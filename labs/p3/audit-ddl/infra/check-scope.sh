#!/bin/bash
set -euo pipefail

fail() {
    printf 'P3 audit DDL preprovision: %s\n' "$1" >&2
    exit 1
}

environment=${AZURE_ENV_NAME-}
case "$environment" in
    edi-horizondb-p3-audit-ddl|edi-horizondb-p3-notice-sql) ;;
    *) fail 'unexpected environment.' ;;
esac
subscription='67c417f3-5a13-446c-afb9-40cd87f2fdb7'
[[ ${AZURE_LOCATION-} == japaneast && ${AZURE_SUBSCRIPTION_ID-} == "$subscription" ]] ||
    fail 'unexpected environment, subscription, or location.'
[[ ${AZURE_LAB_RUN_ID-} =~ ^p3-ddl-[0-9]{8}t[0-9]{4}z$ &&
    ${AZURE_LAB_EXPIRES_AT-} =~ ^20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]] ||
    fail 'missing lifecycle tag.'

stage=${AZURE_P3_AUDIT_DDL_STAGE-}
if [[ $environment == edi-horizondb-p3-notice-sql ]]; then
    now=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
    [[ $now < "$AZURE_LAB_EXPIRES_AT" &&
        ${AZURE_RESOURCE_GROUP:-rg-$environment} == "rg-$environment" ]] ||
        fail 'notice trial expired or unexpected resource group.'
    if [[ $stage == identities ]]; then
        exists=$(az group exists --subscription "$subscription" --name "rg-$environment" \
            --output tsv --only-show-errors) || fail 'could not check resource group absence.'
        [[ $exists == false ]] || fail 'the notice trial will not adopt an existing resource group.'
    elif [[ $stage == sql ]]; then
        trial=$(az group show --subscription "$subscription" --name "rg-$environment" \
            --query "join(' ', [location,tags.purpose,tags.runId,tags.expiresAt])" \
            --output tsv --only-show-errors) || fail 'could not read notice trial ownership.'
        [[ $trial == "japaneast p3-notice-sql-lab $AZURE_LAB_RUN_ID $AZURE_LAB_EXPIRES_AT" ]] ||
            fail 'resource group ownership or trial expiry does not match.'
    fi
fi

case "$stage" in
    identities) exit 0 ;;
    sql) ;;
    *) fail 'invalid deployment stage.' ;;
esac
case "${AZURE_P3_AUDIT_DDL_ALLOW_INSTALL_HTTPS-false}" in
    true|false) ;;
    *) fail 'invalid temporary HTTPS flag.' ;;
esac
key_pattern='^ssh-ed25519 [A-Za-z0-9+/]+={0,2}$'
[[ ${AZURE_P3_AUDIT_DDL_SSH_PUBLIC_KEY-} =~ $key_pattern ]] ||
    fail 'expected a throwaway SSH public key without a comment.'
id=${AZURE_P3_AUDIT_DDL_BOOTSTRAP_OBJECT_ID-}
uuid='^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
[[ $id =~ $uuid && $id != 00000000-0000-0000-0000-000000000000 ]] ||
    fail 'invalid bootstrap object ID.'
actual=$(az identity show --subscription "$subscription" --resource-group "rg-$environment" \
    --name "id-$environment-bootstrap" --query principalId --output tsv --only-show-errors) ||
    fail 'could not read the lab bootstrap identity.'
[[ $actual == "$id" ]] || fail 'the bootstrap object ID does not match ARM.'
