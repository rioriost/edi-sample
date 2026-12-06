#!/bin/bash
set -euo pipefail

fail() {
    printf 'P3 HA source preprovision: %s\n' "$1" >&2
    exit 1
}

environment='edi-horizondb-p3-ha-pitr'
subscription='67c417f3-5a13-446c-afb9-40cd87f2fdb7'
[[ ${AZURE_ENV_NAME-} == "$environment" && ${AZURE_LOCATION-} == japaneast &&
    ${AZURE_SUBSCRIPTION_ID-} == "$subscription" ]] ||
    fail 'unexpected environment, subscription, or location.'

case "${AZURE_P3_HA_PITR_STAGE-}" in
    identities) exit 0 ;;
    sql) ;;
    *) fail 'invalid deployment stage.' ;;
esac

case "${AZURE_P3_HA_PITR_ALLOW_INSTALL_HTTPS-false}" in
    false|true) ;;
    *) fail 'the installation HTTPS flag must be false or true.' ;;
esac
public_key='^(ssh-ed25519|ssh-rsa) [A-Za-z0-9+/]+={0,2}( [^[:cntrl:]]*)?$'
[[ ${AZURE_P3_HA_PITR_SSH_PUBLIC_KEY-} =~ $public_key ]] ||
    fail 'the SQL stage requires a throwaway OpenSSH public key.'

principal=${AZURE_P3_HA_PITR_BOOTSTRAP_PRINCIPAL_ID-}
uuid='^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
[[ $principal =~ $uuid && $principal != 00000000-0000-0000-0000-000000000000 ]] ||
    fail 'the SQL stage requires the previously provisioned bootstrap object ID.'

actual=$(az identity show --subscription "$subscription" --resource-group "rg-$environment" \
    --name "id-$environment-bootstrap" --query principalId --output tsv --only-show-errors) ||
    fail 'could not read the lab bootstrap identity.'
[[ $actual == "$principal" ]] || fail 'the bootstrap object ID does not match ARM.'
