#!/bin/bash
set -euo pipefail

fail() {
    printf 'P3 SQL diagnostic preprovision: %s\n' "$1" >&2
    exit 1
}

environment=edi-horizondb-p3-sql-diagnostic
subscription=67c417f3-5a13-446c-afb9-40cd87f2fdb7
tenant=16b3c013-d300-468d-ac64-7eda0820b6d3
group="rg-$environment"
group_id="/subscriptions/$subscription/resourceGroups/$group"
bootstrap_name=id-edi-horizondb-p3-edi-ha-bootstrap
bootstrap_id="$group_id/providers/Microsoft.ManagedIdentity/userAssignedIdentities/$bootstrap_name"
stage=${AZURE_P3_SQL_DIAGNOSTIC_STAGE-}
run_id=${AZURE_P3_SQL_DIAGNOSTIC_RUN_ID-}
expiry=${AZURE_P3_SQL_DIAGNOSTIC_EXPIRES_AT-}
principal=${AZURE_P3_SQL_DIAGNOSTIC_BOOTSTRAP_OBJECT_ID-}
client=${AZURE_P3_SQL_DIAGNOSTIC_BOOTSTRAP_CLIENT_ID-}
key=${AZURE_P3_SQL_DIAGNOSTIC_SSH_PUBLIC_KEY-}
cluster=${AZURE_P3_SQL_DIAGNOSTIC_CLUSTER_NAME-}
endpoint_ip=${AZURE_P3_SQL_DIAGNOSTIC_PE_IPV4-}
writer=${AZURE_P3_SQL_DIAGNOSTIC_WRITER_FQDN-}

case "$#:${1-}" in
    0:) ;;
    1:--verify-closed) [[ $stage == closed ]] || fail 'verification requires the closed stage.' ;;
    1:--verify-ready) [[ $stage == ready ]] || fail 'verification requires the ready stage.' ;;
    *) fail 'unexpected scope check arguments.' ;;
esac
[[ ${AZURE_ENV_NAME-} == "$environment" && ${AZURE_SUBSCRIPTION_ID-} == "$subscription" &&
   ${AZURE_RESOURCE_GROUP:-$group} == "$group" && ${AZURE_LOCATION-} == japaneast &&
   $run_id =~ ^p3-sqldiag-[0-9]{8}t[0-9]{4}z$ && $expiry =~ ^20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]] ||
    fail 'unexpected Azure scope or invalid lifecycle tags.'
python3 -I -B - "$expiry" <<'PY' || fail 'expiry is invalid or outside the next three hours.'
from datetime import datetime, timedelta, timezone
import sys

now = datetime.now(timezone.utc)
try:
    expiry = datetime.strptime(sys.argv[1], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
except ValueError:
    sys.exit(1)
sys.exit(not now < expiry <= now + timedelta(hours=3))
PY

uuid='^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$'
key_pattern='^ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}$'
case "$stage" in
    identity) ;;
    private | install | closed | ready)
        [[ $principal =~ $uuid && $client =~ $uuid && $principal != "$client" &&
           $principal != 00000000-0000-0000-0000-000000000000 &&
           $client != 00000000-0000-0000-0000-000000000000 ]] ||
            fail 'invalid approved bootstrap object or client ID.' ;;
    *) fail 'invalid deployment stage.' ;;
esac
if [[ $stage == install || $stage == ready ]]; then
    [[ $key =~ $key_pattern ]] || fail 'expected a throwaway ed25519 public key without a comment.'
fi
if [[ $stage == install || $stage == closed || $stage == ready ]]; then
    writer_pattern="^${cluster}\\.rw\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.japaneast\\.horizondb\\.azure\\.com$"
    [[ $cluster =~ ^azhdp3sqldiag[a-z0-9]{13}$ &&
       $endpoint_ip =~ ^10\.65\.0\.(6[89]|[7-9][0-9]|1[01][0-9]|12[0-6])$ && $writer =~ $writer_pattern ]] ||
        fail 'expected the pinned diagnostic cluster, canonical writer FQDN and usable private endpoint IPv4.'
fi

azure() { az "$@" --subscription "$subscription" --only-show-errors --output json; }
arm_get() { azure rest --method get --url "https://management.azure.com$1?api-version=$2"; }

exists=$(azure group exists --name "$group") || fail 'cannot verify exact diagnostic resource group.'
[[ $stage == identity && $exists == false ]] && exit 0
[[ $exists == true ]] || fail 'deployment requires the preceding diagnostic stage.'
previous=$(azure group show --name "$group" | jq -er \
    --arg id "$group_id" --arg env "$environment" --arg run "$run_id" --arg expiry "$expiry" '
      select((.id | ascii_downcase) == ($id | ascii_downcase) and .location == "japaneast"
        and (.tags | del(.sqlDiagnosticStage)) == {
          "azd-env-name":$env,workload:"edi-horizondb",purpose:"p3-sql-diagnostic",runId:$run,expiresAt:$expiry})
      | .tags.sqlDiagnosticStage
    ') || fail 'the resource group is not pinned to this diagnostic run.'
if [[ ${1-} == --verify-closed && $previous != closed ]]; then
    fail 'the closed stage must already be applied.'
fi
if [[ ${1-} == --verify-ready && $previous != ready ]]; then
    fail 'the ready stage must already be applied.'
fi
case "$previous/$stage" in
    identity/identity | identity/private | private/private | private/install | install/install | \
    install/closed | closed/closed | closed/ready | ready/ready) ;;
    *) fail 'stage transition is not permitted; cannot skip or reopen isolation.' ;;
esac

azure identity list --resource-group "$group" | jq -e --arg id "$bootstrap_id" \
    --arg tenant "$tenant" --arg principal "$principal" --arg client "$client" --arg stage "$stage" '
      length == 1 and (.[0] | (.id | ascii_downcase) == ($id | ascii_downcase)
        and .location == "japaneast" and .tenantId == $tenant
        and ($stage == "identity" or (.principalId == $principal and .clientId == $client)))
    ' > /dev/null || fail 'bootstrap identity inventory or approved IDs differ.'

vm_id="$group_id/providers/Microsoft.Compute/virtualMachines/vm-$environment"
vms=$(azure vm list --resource-group "$group") || fail 'cannot verify diagnostic VM inventory.'
if [[ $previous == identity || $previous == private ]]; then
    jq -e '. == []' <<<"$vms" > /dev/null || fail 'the preceding stage must not have a VM.'
else
    jq -e --arg vm "$vm_id" --arg bootstrap "$bootstrap_id" --arg previous "$previous" \
      --arg principal "$principal" --arg client "$client" '
      def id_is($expected): (. | ascii_downcase) == ($expected | ascii_downcase);
      length == 1 and (.[0] | (.id | id_is($vm)) and .location == "japaneast"
        and .provisioningState == "Succeeded"
        and (if $previous == "ready" then .identity.type == "UserAssigned" and
          (.identity.userAssignedIdentities | to_entries | length == 1 and (.[0] |
            (.key | id_is($bootstrap)) and (.value == {} or (.value.principalId == $principal and .value.clientId == $client))))
        else (.identity.type // "None") == "None" and (.identity.userAssignedIdentities // {}) == {}
          and (.identity.principalId // "") == "" end))
    ' <<<"$vms" > /dev/null || fail 'unexpected diagnostic VM or identity assignment.'
    vm_generation=$(jq -er '.[0].vmId | ascii_downcase' <<<"$vms") || fail 'missing diagnostic VM UUID.'
    [[ $vm_generation =~ $uuid && $vm_generation != 00000000-0000-0000-0000-000000000000 ]] ||
        fail 'invalid diagnostic VM UUID.'
    azure vm get-instance-view --ids "$vm_id" | jq -e --arg vm "$vm_id" --arg generation "$vm_generation" '
      (.id | ascii_downcase) == ($vm | ascii_downcase) and (.vmId | ascii_downcase) == $generation
      and [.instanceView.statuses[].code | select(startswith("PowerState/"))] == ["PowerState/deallocated"]
    ' > /dev/null || fail 'the same diagnostic VM must be deallocated before reapply or transition.'
fi
[[ $stage == identity || $stage == private ]] && exit 0

db="$group_id/providers/Microsoft.HorizonDb/clusters/$cluster"
pool="$db/pools/defaultpool"
db_endpoint="$db/endpoints/$cluster"
arm_get "$db" 2026-10-01-preview | jq -e --arg id "$db" --arg pool "$pool" '
    (.id | ascii_downcase) == ($id | ascii_downcase) and .location == "japaneast"
    and (.properties | .provisioningState == "Succeeded" and .state == "Ready"
      and .postgreSqlVersion == "17" and .network.publicAccess == "Disabled"
      and (.readWritePool.designatedPoolResourceId | ascii_downcase) == ($pool | ascii_downcase))
' > /dev/null || fail 'diagnostic HorizonDB is not a provisioned private PG17 cluster.'
arm_get "$pool" 2026-10-01-preview | jq -e --arg id "$pool" '
    (.id | ascii_downcase) == ($id | ascii_downcase)
    and (.properties | .provisioningState == "Succeeded" and .state == "Ready"
      and .nodeCount == 1 and .highAvailability.mode == "Disabled"
      and (.computeModel | .type == "Provisioned" and .computeProcessor == "Intel"
        and .computeGeneration == 1 and .vCores == 2))
' > /dev/null || fail 'diagnostic HorizonDB is not the expected single two-vCore pool.'
arm_get "$db_endpoint" 2026-10-01-preview | jq -e --arg id "$db_endpoint" --arg db "$db" --arg writer "$writer" '
    (.id | ascii_downcase) == ($id | ascii_downcase)
    and (.properties | .role == "ReadWrite" and .scope == "Cluster"
      and (.associatedResourceId | ascii_downcase) == ($db | ascii_downcase)
      and (.fullyQualifiedDomainName | ascii_downcase | rtrimstr(".")) == $writer)
' > /dev/null || fail 'HorizonDB canonical writer differs from the approved endpoint.'
arm_get "$db/microsoftEntraAdministrators/$principal" 2026-10-01-preview | jq -e \
    --arg id "$db/microsoftEntraAdministrators/$principal" --arg name "$bootstrap_name" '
      (.id | ascii_downcase) == ($id | ascii_downcase)
      and (.properties | .principalName == $name and .principalType == "ServicePrincipal")
    ' > /dev/null || fail 'HorizonDB bootstrap administrator differs.'
arm_get "$db/authentications/passwordMethod" 2026-10-01-preview | jq -e '.properties.state == "Disabled"' > /dev/null ||
    fail 'HorizonDB password authentication is not disabled.'
arm_get "$db/authentications/microsoftEntra" 2026-10-01-preview | jq -e '.properties.state == "Enabled"' > /dev/null ||
    fail 'HorizonDB Entra authentication is not enabled.'

network="$group_id/providers/Microsoft.Network"
vnet="$network/virtualNetworks/vnet-$environment"
nsg="$network/networkSecurityGroups/nsg-$environment-runner"
nat="$network/natGateways/nat-$environment"
subnet="$vnet/subnets/snet-runner"
pe_subnet="$vnet/subnets/snet-private-endpoint"
endpoint="$network/privateEndpoints/pe-$environment"
pe_nic="$network/networkInterfaces/nic-$environment-pe"
runner_nic="$network/networkInterfaces/nic-$environment-runner"
dns="$network/privateDnsZones/privatelink.horizondb.azure.com"
private_label=${writer#"$cluster".}
private_label=${private_label%.horizondb.azure.com}
dns_record="$dns/A/$private_label"
dns_link="$dns/virtualNetworkLinks/link-$environment"

arm_get "$vnet" 2025-05-01 | jq -e --arg id "$vnet" --arg nsg "$nsg" --arg nat "$nat" '
    def id_is($expected): (. | ascii_downcase) == ($expected | ascii_downcase);
    (.id | id_is($id)) and .location == "japaneast" and (.properties |
      .provisioningState == "Succeeded" and .addressSpace.addressPrefixes == ["10.65.0.0/25"]
      and (.virtualNetworkPeerings // []) == [] and (.dhcpOptions.dnsServers // []) == []
      and (.subnets | length == 2 and all(.[]; .name as $name | (.id | id_is($id + "/subnets/" + $name))
        and (.properties | .provisioningState == "Succeeded" and .defaultOutboundAccess == false
          and .routeTable == null and (.serviceEndpoints // []) == []))
        and any(.[]; .name == "snet-runner" and (.properties | .addressPrefix == "10.65.0.0/26"
          and (.networkSecurityGroup.id | id_is($nsg)) and (.natGateway.id | id_is($nat))))
        and any(.[]; .name == "snet-private-endpoint" and (.properties | .addressPrefix == "10.65.0.64/26"
          and .privateEndpointNetworkPolicies == "Disabled" and .natGateway == null and .networkSecurityGroup == null))))
' > /dev/null || fail 'the runner/endpoint subnets or isolation attachments differ.'
arm_get "$endpoint" 2025-05-01 | jq -e --arg id "$endpoint" --arg db "$db" \
    --arg db_name "$cluster" --arg nic "$pe_nic" --arg subnet "$pe_subnet" '
      def id_is($expected): (. | ascii_downcase) == ($expected | ascii_downcase);
      (.id | id_is($id)) and .location == "japaneast" and (.properties |
        .provisioningState == "Succeeded" and (.subnet.id | id_is($subnet))
        and [.networkInterfaces[].id | ascii_downcase] == [$nic | ascii_downcase]
        and (.manualPrivateLinkServiceConnections // []) == []
        and (.privateLinkServiceConnections | length == 1 and (.[0].properties |
          (.privateLinkServiceId | id_is($db)) and .groupIds == [$db_name]
          and .privateLinkServiceConnectionState.status == "Approved")))
    ' > /dev/null || fail 'the approved HorizonDB private endpoint differs.'
arm_get "$pe_nic" 2025-05-01 | jq -e --arg id "$pe_nic" --arg endpoint "$endpoint" \
    --arg subnet "$pe_subnet" --arg ip "$endpoint_ip" '
      def id_is($expected): (. | ascii_downcase) == ($expected | ascii_downcase);
      (.id | id_is($id)) and .location == "japaneast" and (.properties |
        .provisioningState == "Succeeded" and (.privateEndpoint.id | id_is($endpoint))
        and (.ipConfigurations | length == 1 and (.[0].properties |
          .provisioningState == "Succeeded" and (.subnet.id | id_is($subnet))
          and .privateIPAddress == $ip and .privateIPAddressVersion == "IPv4" and .publicIPAddress == null)))
    ' > /dev/null || fail 'the private endpoint NIC does not confirm the pinned address.'
arm_get "$endpoint/privateDnsZoneGroups/default" 2025-05-01 | jq -e --arg dns "$dns" '
    .properties | .provisioningState == "Succeeded"
    and [.privateDnsZoneConfigs[].properties.privateDnsZoneId | ascii_downcase] == [$dns | ascii_downcase]
' > /dev/null || fail 'the diagnostic private DNS zone group differs.'
arm_get "$dns_link" 2024-06-01 | jq -e --arg id "$dns_link" --arg vnet "$vnet" '
    (.id | ascii_downcase) == ($id | ascii_downcase) and (.properties |
      .provisioningState == "Succeeded" and .virtualNetworkLinkState == "Completed" and .registrationEnabled == false
      and (.virtualNetwork.id | ascii_downcase) == ($vnet | ascii_downcase))
' > /dev/null || fail 'the diagnostic private DNS link differs.'
arm_get "$dns_record" 2024-06-01 | jq -e --arg id "$dns_record" --arg ip "$endpoint_ip" '
    (.id | ascii_downcase) == ($id | ascii_downcase) and (.properties |
      (.ttl | type == "number" and . > 0) and .aRecords == [{ipv4Address:$ip}])
' > /dev/null || fail 'the diagnostic private DNS A record does not confirm the pinned address.'

if [[ $previous != private ]]; then
    arm_get "$runner_nic" 2025-05-01 | jq -e --arg id "$runner_nic" --arg vm "$vm_id" --arg subnet "$subnet" '
        def id_is($expected): (. | ascii_downcase) == ($expected | ascii_downcase);
        (.id | id_is($id)) and .location == "japaneast" and (.properties |
          .provisioningState == "Succeeded" and (.virtualMachine.id | id_is($vm))
          and .networkSecurityGroup == null and .enableIPForwarding == false
          and (.ipConfigurations | length == 1 and (.[0].properties |
            .provisioningState == "Succeeded" and (.subnet.id | id_is($subnet))
            and .privateIPAddress == "10.65.0.4" and .privateIPAllocationMethod == "Static"
            and .privateIPAddressVersion == "IPv4" and .publicIPAddress == null)))
    ' > /dev/null || fail 'the VM NIC is not private and pinned to the guarded subnet.'
    jq -e --arg nic "$runner_nic" '
      [.[0].networkProfile.networkInterfaces[].id | ascii_downcase] == [$nic | ascii_downcase]
    ' <<<"$vms" >/dev/null || fail 'the diagnostic VM has an unexpected NIC.'
fi

arm_get "$nsg" 2025-09-01 | jq -e --arg id "$nsg" --arg ip "$endpoint_ip" --arg previous "$previous" '
    def rule($name;$direction;$priority;$protocol;$source;$destination;$port;$access):
      {name:$name,properties:{direction:$direction,priority:$priority,protocol:$protocol,
        sourceAddressPrefix:$source,sourcePortRange:"*",destinationAddressPrefix:$destination,
        destinationPortRange:$port,access:$access}};
    (.id | ascii_downcase) == ($id | ascii_downcase) and .location == "japaneast" and (.properties |
      .provisioningState == "Succeeded" and
      all(.securityRules[].properties;
        (.sourceAddressPrefixes // []) == [] and (.destinationAddressPrefixes // []) == []
        and (.sourcePortRanges // []) == [] and (.destinationPortRanges // []) == []
        and (.sourceApplicationSecurityGroups // []) == [] and (.destinationApplicationSecurityGroups // []) == []) and
      ([.securityRules[] | {name, properties:(.properties |
        {direction,priority,protocol,sourceAddressPrefix,sourcePortRange,destinationAddressPrefix,destinationPortRange,access})}]
      | sort_by(.name)) == ([
        rule("DenyAllInbound";"Inbound";100;"*";"*";"*";"*";"Deny"),
        rule("DenyOtherOutbound";"Outbound";4096;"*";"*";"*";"*";"Deny"),
        if $previous != "install" then rule("DenyPlatformDns";"Outbound";200;"*";"*";"AzurePlatformDNS";"*";"Deny") else empty end,
        if $previous != "private" then rule("AllowExactHorizonDbEndpoint";"Outbound";110;"Tcp";"10.65.0.4";$ip;"5432";"Allow") else empty end,
        if $previous == "install" then rule("AllowInstallAzureHttps";"Outbound";150;"Tcp";"10.65.0.4";"AzureCloud";"443";"Allow") else empty end
      ] | sort_by(.name)))
' > /dev/null || fail 'the previous-stage NSG policy differs; refusing to attach or reopen.'

if [[ $stage == ready ]]; then
    directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd) || fail 'cannot locate the evidence verifier.'
    challenge=${AZURE_P3_SQL_DIAGNOSTIC_RESULT_CHALLENGE-}
    result=${AZURE_P3_SQL_DIAGNOSTIC_INSTALL_RESULT-}
    effective=${AZURE_P3_SQL_DIAGNOSTIC_EFFECTIVE_NSG-}
    log=${AZURE_P3_SQL_DIAGNOSTIC_CLOSED_BOOT_LOG-}
    [[ $challenge =~ ^[0-9a-f]{32}$ ]] || fail 'a fresh diagnostic evidence challenge is required.'
    if [[ $result != /* ]] ||
        ! python3 -EsB "$directory/verify_azure_readback.py" install "$result" "$challenge" >/dev/null; then
        fail 'the exact install receipt is required before attaching identity.'
    fi
    if [[ $effective != /* || $log != /* ]] ||
        ! python3 -EsB "$directory/verify_azure_readback.py" closed --verified-boot "$vm_generation" \
            "$effective" "$log" "$endpoint_ip" "$challenge" >/dev/null; then
        fail 'the exact closed-network evidence is required before attaching identity.'
    fi
fi

if [[ $# == 1 ]]; then
    printf '%s\n' "$vm_generation"
fi
