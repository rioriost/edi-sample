#!/bin/bash
set -euo pipefail

fail() {
    printf 'P3 EDI HA preprovision: %s\n' "$1" >&2
    exit 1
}

environment=edi-horizondb-p3-edi-ha
subscription=67c417f3-5a13-446c-afb9-40cd87f2fdb7
group="rg-$environment"
group_id="/subscriptions/$subscription/resourceGroups/$group"
namespace="sb-$environment-${subscription:0:8}"
bus_id="$group_id/providers/Microsoft.ServiceBus/namespaces/$namespace"
stage=${AZURE_P3_EDI_HA_STAGE-}
topology=${AZURE_P3_EDI_HA_TOPOLOGY-legacy}
run_id=${AZURE_P3_EDI_HA_RUN_ID-}
expires=${AZURE_P3_EDI_HA_EXPIRES_AT-}
bootstrap=${AZURE_P3_EDI_HA_BOOTSTRAP_OBJECT_ID-}
key=${AZURE_P3_EDI_HA_SSH_PUBLIC_KEY-}
zones=${AZURE_P3_EDI_HA_BUS_DNS_ZONES-'[]'}
install=${AZURE_P3_EDI_HA_ALLOW_INSTALL_HTTPS-false}
empty_ips='{"db":"","blob":"","bus":""}'
endpoint_ips=${AZURE_P3_EDI_HA_PE_IPS-$empty_ips}
principal_ids=${AZURE_P3_EDI_HA_PRINCIPAL_IDS-'{}'}

[[ ${AZURE_ENV_NAME-} == "$environment" && ${AZURE_SUBSCRIPTION_ID-} == "$subscription" &&
   ${AZURE_LOCATION-} == japaneast && ${AZURE_RESOURCE_GROUP:-$group} == "$group" ]] ||
    fail 'unexpected environment, subscription, resource group, or location.'
[[ $topology == legacy || $topology == held ]] || fail 'invalid topology.'
[[ $stage == foundation || $stage == full || ( $topology == held && ( $stage == dependencies || $stage == closed ) ) ]] ||
    fail 'invalid deployment stage for topology.'
if [ "$topology/$stage" != held/closed ]; then
    profile=${EDI_DEPLOYMENT_PROFILE-development-test}
    if [ "$profile" = development-test ]; then
        fail 'managed stages require EDI_DEPLOYMENT_PROFILE=production-like.'
    fi
    [ "$profile" = production-like ] ||
        fail 'invalid EDI_DEPLOYMENT_PROFILE; expected exactly development-test or production-like.'
fi
[[ $run_id =~ ^p3-ediha-[0-9]{8}t[0-9]{4}z$ && $expires =~ ^20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]] ||
    fail 'invalid lifecycle tags.'
require_lifecycle() {
    local reason='expiry is invalid or outside the next eight hours.'
    if [[ $topology/$stage == held/foundation ]]; then
        reason='held foundation must be within its run window of at most eight hours.'
    fi
    python3 -I -B - "$expires" "$run_id" "$topology/$stage" <<'PY' || fail "$reason"
from datetime import datetime, timedelta, timezone
import sys

now = datetime.now(timezone.utc)
limit = timedelta(hours=8)
try:
    expiry = datetime.strptime(sys.argv[1], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    if sys.argv[3] == "held/foundation":
        start = datetime.strptime(sys.argv[2], "p3-ediha-%Y%m%dt%H%Mz").replace(tzinfo=timezone.utc)
        sys.exit(not start <= now < expiry <= start + limit)
except ValueError:
    sys.exit(1)
sys.exit(not now < expiry <= now + limit)
PY
}
require_lifecycle
[[ $install == true || $install == false ]] || fail 'invalid install-egress flag.'
case "$topology/$stage/$install" in
    held/full/false) fail 'held full requires install egress; use the closed stage to close.' ;;
    held/closed/true) fail 'held closed requires install egress disabled.' ;;
esac
jq -en --argjson zones "$zones" '
  $zones | type == "array" and length <= 2 and length == (unique | length)
  and all(.[]; . == "privatelink.servicebus.windows.net" or . == "privatelink.servicebus.azure.net")
' > /dev/null || fail 'invalid Service Bus DNS zones.'

if [[ $stage == foundation ]]; then
    [[ -z $bootstrap && -z $key && $install == false ]] || fail 'foundation must not include full-stage parameters.'
    jq -e 'length == 0' <<<"$zones" > /dev/null || fail 'foundation must not include DNS zones.'
else
    uuid='^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$'
    if [[ ! $bootstrap =~ $uuid || $bootstrap == 00000000-0000-0000-0000-000000000000 ]]; then
        [[ $stage != closed ]] || fail 'closed requires the bootstrap object ID.'
        fail 'dependencies and full require the bootstrap object ID.'
    fi
    if [[ $stage == dependencies ]]; then
        [[ -z $key && $install == false ]] || fail 'dependencies cannot admit runners or install egress.'
    else
        public_key='^ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}$'
        [[ $key =~ $public_key ]] || fail "$stage requires a throwaway ed25519 public key."
    fi
fi

if [[ $topology == held && ( $stage == full || $stage == closed ) ]]; then
    jq -e '
      keys == ["blob","bus","db"] and ([.[]] | unique | length) == 3
      and all(.[]; type == "string" and test("^10\\.66\\.0\\.(6[89]|[7-9][0-9]|1[01][0-9]|12[0-6])$"))
    ' <<<"$endpoint_ips" > /dev/null || fail "$stage requires three distinct IPv4 pins within the usable PE subnet."
elif ! jq -e --argjson empty "$empty_ips" '. == $empty' <<<"$endpoint_ips" > /dev/null; then
    [[ $topology != held ]] || fail 'endpoint pins are only allowed for held full or closed.'
    fail 'endpoint pins are only allowed for held full.'
fi

if [[ $topology == held && $stage != foundation ]]; then
    jq -e 'type == "object" and length == 10' <<<"$principal_ids" > /dev/null ||
        fail 'held stages require the ten foundation role-assignment object IDs.'
else
    jq -e '. == {}' <<<"$principal_ids" > /dev/null || fail 'principal pins are only allowed after held foundation.'
fi

azure() { az "$@" --subscription "$subscription" --only-show-errors --output json; }

exists=$(azure group exists --name "$group") || fail 'cannot verify exact lab scope.'
if [[ $stage == foundation && $exists == false ]]; then
    [[ $topology != held ]] || require_lifecycle
    exit 0
fi
[[ $exists == true ]] || fail 'deployment requires a verified foundation.'
previous=$(azure group show --name "$group" | jq -er --arg id "$group_id" --arg env "$environment" --arg run "$run_id" --arg exp "$expires" --arg topology "$topology" '
  select((.id | ascii_downcase) == ($id | ascii_downcase) and .location == "japaneast"
    and (.tags | del(.ediHaStage)) == ({"azd-env-name":$env,workload:"edi-horizondb",purpose:"p3-edi-ha-lab",runId:$run,expiresAt:$exp}
      + if $topology == "held" then {topology:"held"} else {} end))
  | if .tags | has("ediHaStage") then
      select($topology == "held" and (.tags.ediHaStage | IN("dependencies","install","closed"))) | .tags.ediHaStage
    else "foundation" end
') || fail 'existing resource group is not this lab run and topology.'

case "$topology/$stage/$install/$previous" in
    held/foundation/false/foundation) require_lifecycle; exit 0 ;;
    */foundation/false/foundation) exit 0 ;;
    legacy/full/*/foundation | held/dependencies/false/foundation | held/dependencies/false/dependencies | \
    held/full/true/dependencies | held/full/true/install | held/closed/false/install | held/closed/false/closed) ;;
    *) fail 'unapproved stage transition; cannot skip or reopen held install.' ;;
esac

azure identity list --resource-group "$group" | jq -e --arg id "$group_id" --arg env "$environment" --arg boot "$bootstrap" \
  --arg topology "$topology" --argjson principals "$principal_ids" '
  (["bootstrap", (("db","blob-writer","blob-reader","bus-sender","bus-receiver") as $role | ("a","b") | "\($role)-\(.)")]
    + if $topology == "held" then ["sql-observer-a","blob-observer-a","bus-observer-a"] else [] end
    | map("id-\($env)-\(.)") | sort) as $expected
  | (map(.name) | sort) == $expected
  and all(.[]; .location == "japaneast" and
    ((.id | ascii_downcase) == "\($id | ascii_downcase)/providers/microsoft.managedidentity/userassignedidentities/\(.name)"))
  and ([.[] | .principalId,.clientId] | length == (unique | length)
    and all(.[]; test("^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$") and . != "00000000-0000-0000-0000-000000000000"))
  and ([.[] | select(.name == "id-\($env)-bootstrap") | .principalId] == [$boot])
  and (if $topology == "held" then
    map(select(.name | test("^id-\($env)-(blob-(writer|reader)|bus-(sender|receiver))-[ab]$|^id-\($env)-(blob|bus)-observer-a$"))
      | {key: .name, value: .principalId}) | from_entries == $principals
    else true end)
' > /dev/null || fail 'foundation identity inventory, bootstrap ID or principal pins differ.'

arm_get() { azure rest --method get --url "https://management.azure.com$1?api-version=$2"; }
bus_get() { arm_get "$bus_id$1" 2024-01-01; }
bus_get '' | jq -e --arg id "$bus_id" '
  (.id | ascii_downcase) == ($id | ascii_downcase) and .location == "japaneast"
  and .sku.name == "Premium" and .sku.capacity == 1
  and (.properties | .publicNetworkAccess == "Disabled" and .disableLocalAuth == true
    and .premiumMessagingPartitions == 1 and .minimumTlsVersion == "1.2")
' > /dev/null || fail 'private namespace settings differ.'
bus_get /networkRuleSets/default | jq -e '
  .properties | .publicNetworkAccess == "Disabled" and .trustedServiceAccessEnabled == false
  and .ipRules == [] and .virtualNetworkRules == []
' > /dev/null || fail 'private namespace exceptions differ.'
bus_get /privateLinkResources | jq -e --argjson zones "$zones" '
  (.nextLink == null) and (.value | length == 1 and .[0].properties.groupId == "namespace"
    and ($zones | length) >= 1 and (.[0].properties.requiredZoneNames | sort) == ($zones | sort))
' > /dev/null || fail 'provided DNS zones do not match ARM requiredZoneNames.'

if [[ $topology == held ]]; then
    if [[ $stage == dependencies || $stage == full ]]; then
        # Accept either empty diagnostics or the exact organization-policy MCAPSGovernance setting.
        arm_get "$bus_id/providers/Microsoft.Insights/diagnosticSettings" 2021-05-01-preview |
            jq -es --arg bus "$bus_id" --arg sub "$subscription" '
              def id_is($expected): type == "string" and (ascii_downcase == ($expected | ascii_downcase));
              def policy_diag:
                type == "object"
                and .name == "setByPolicy-MCAPSGovernance"
                and (.id | id_is($bus + "/providers/Microsoft.Insights/diagnosticSettings/setByPolicy-MCAPSGovernance"))
                and (.type | id_is("Microsoft.Insights/diagnosticSettings"))
                and (.properties | type == "object"
                  and (.workspaceId | id_is("/subscriptions/" + $sub + "/resourceGroups/McapsGovernance/providers/Microsoft.OperationalInsights/workspaces/mcaps446cafb940cd87f2fdb7-la"))
                  and .storageAccountId == null and .serviceBusRuleId == null
                  and .eventHubAuthorizationRuleId == null and .eventHubName == null
                  and (.logAnalyticsDestinationType == null or .logAnalyticsDestinationType == "AzureDiagnostics")
                  and (.logs | type == "array" and ([.[] | select(.enabled == true) | (.categoryGroup // .category)] == ["allLogs"]))
                  and (.metrics | type == "array" and all(.[]; .enabled == false)));
              length == 1 and (.[0] | type == "object" and (keys - ["nextLink", "value"]) == []
                and .nextLink == null and (.value == [] or (.value | length == 1 and (.[0] | policy_diag))))
            ' > /dev/null ||
            fail 'held Service Bus diagnostics must be verified empty or match the organization policy setting before progressing.'
    fi

    vms=$(azure vm list --resource-group "$group" --show-details) || fail 'cannot verify held VM state.'
    jq -e --arg id "$group_id" --arg env "$environment" --arg stage "$stage" --arg previous "$previous" '
      (["bootstrap","a","b","observer","sql-observer","blob-observer","bus-observer"] | map("vm-\($env)-\(.)")) as $names
      | type == "array" and (map(.name) | length == (unique | length))
        and all(.[]; .name as $name | ($names | index($name)) != null
          and (.id | ascii_downcase) == "\($id | ascii_downcase)/providers/microsoft.compute/virtualmachines/\($name)"
          and .location == "japaneast" and .powerState == "VM deallocated")
        and (if $stage == "dependencies" or $previous == "dependencies" then length == 0
          elif $stage == "closed" then length == ($names | length) and all(.[]; .provisioningState == "Succeeded")
          else true end)
    ' <<<"$vms" > /dev/null || fail 'held provisioning requires all existing lab VMs deallocated and closed requires exactly seven succeeded lab VMs.'
    jq -e '
      all(.[]; .identity == null or (.identity | type == "object"
        and .type == "None"
        and (.userAssignedIdentities == null or .userAssignedIdentities == {})
        and (.principalId == null or .principalId == "")
        and (.tenantId == null or .tenantId == "")))
    ' <<<"$vms" > /dev/null || fail 'held provisioning cannot run with a VM identity attached.'
    if [[ $stage == closed ]]; then
        jq -e 'all(.[]; .diagnosticsProfile.bootDiagnostics | .enabled == true and .storageUri == null)' \
            <<<"$vms" > /dev/null || fail 'held closure requires existing managed boot diagnostics on all seven VMs.'
    fi

    [[ $stage != dependencies ]] || exit 0
    if [[ $stage == closed ]]; then
        jq -e --arg key "$key" '
          all(.[]; .osProfile.linuxConfiguration.ssh.publicKeys ==
            [{path:"/home/labrunner/.ssh/authorized_keys", keyData:$key}])
        ' <<<"$vms" > /dev/null || fail 'held closed requires the existing VM SSH public key.'
    fi

    network="$group_id/providers/Microsoft.Network"
    vnet="$network/virtualNetworks/vnet-$environment"
    arm_get "$vnet" 2025-05-01 | jq -e --arg vnet "$vnet" \
      --arg nsg "$network/networkSecurityGroups/nsg-$environment-runner" \
      --arg ep_nsg "$network/networkSecurityGroups/vnet-$environment-snet-private-endpoint-nsg-japaneast" \
      --arg nat "$network/natGateways/nat-$environment" '
      def id_is($expected): (. | ascii_downcase) == ($expected | ascii_downcase);
      (.id | id_is($vnet)) and .location == "japaneast"
      and (.properties | .provisioningState == "Succeeded" and .addressSpace.addressPrefixes == ["10.66.0.0/24"]
        and (.virtualNetworkPeerings // []) == [] and (.subnets | length == 2
          and all(.[]; .name as $name | (.id | id_is($vnet + "/subnets/" + $name))
            and (.properties | .provisioningState == "Succeeded" and .defaultOutboundAccess == false
              and .routeTable == null and (.serviceEndpoints // []) == []
              and .privateEndpointNetworkPolicies == "Disabled"))
          and any(.[]; .name == "snet-private-endpoint" and (.properties | .addressPrefix == "10.66.0.64/26"
            and (.networkSecurityGroup == null or (.networkSecurityGroup.id | id_is($ep_nsg))) and .natGateway == null))
          and any(.[]; .name == "snet-runner" and (.properties | .addressPrefix == "10.66.0.0/26"
            and (.networkSecurityGroup.id | id_is($nsg)) and (.natGateway.id | id_is($nat))))))
    ' > /dev/null || fail 'held runner or endpoint subnet differs from the dependency stage.'

    check_endpoint() {
        local role=$1 target=$2 group_name=$3 expected_zones=$4
        local name="pe-$environment-$role"
        local endpoint="$network/privateEndpoints/$name"
        local nic="$network/networkInterfaces/nic-$name"
        local subnet="$vnet/subnets/snet-private-endpoint"
        local ip
        ip=$(jq -er --arg role "$role" '.[$role]' <<<"$endpoint_ips") || return 1
        arm_get "$endpoint" 2025-05-01 | jq -e --arg id "$endpoint" --arg name "$name" --arg target "$target" \
          --arg group "$group_name" --arg nic "$nic" --arg subnet "$subnet" '
          (.id | ascii_downcase) == ($id | ascii_downcase) and .location == "japaneast" and
          (.properties | .provisioningState == "Succeeded" and
            (.subnet.id | ascii_downcase) == ($subnet | ascii_downcase) and
            [.networkInterfaces[].id | ascii_downcase] == [$nic | ascii_downcase] and
            (.manualPrivateLinkServiceConnections // []) == [] and
            (.privateLinkServiceConnections | length == 1 and (.[0] | .name == $name and
              (.properties | (.privateLinkServiceId | ascii_downcase) == ($target | ascii_downcase)
                and .groupIds == [$group] and .privateLinkServiceConnectionState.status == "Approved"))))
        ' > /dev/null || return 1
        arm_get "$nic" 2025-05-01 | jq -e --arg id "$nic" --arg endpoint "$endpoint" --arg ip "$ip" --arg subnet "$subnet" '
          (.id | ascii_downcase) == ($id | ascii_downcase) and .location == "japaneast" and
          (.properties | .provisioningState == "Succeeded" and .virtualMachine == null and
            (.privateEndpoint.id | ascii_downcase) == ($endpoint | ascii_downcase) and
            (.ipConfigurations | length == 1 and (.[0].properties | .provisioningState == "Succeeded"
              and .privateIPAddress == $ip and .privateIPAddressVersion == "IPv4" and .publicIPAddress == null
              and (.subnet.id | ascii_downcase) == ($subnet | ascii_downcase))))
        ' > /dev/null || return 1
        arm_get "$endpoint/privateDnsZoneGroups/default" 2025-05-01 |
          jq -e --arg id "$endpoint/privateDnsZoneGroups/default" --arg prefix "$network/privateDnsZones/" --argjson zones "$expected_zones" '
          (.id | ascii_downcase) == ($id | ascii_downcase) and
          (.properties | .provisioningState == "Succeeded" and
            ([.privateDnsZoneConfigs[].properties.privateDnsZoneId | ascii_downcase] | sort) ==
            ($zones | map(($prefix | ascii_downcase) + .) | sort))
        ' > /dev/null
    }

    # Fixed ARM names for this subscription, environment and location; match the exact dependency preview.
    cluster=azhdp3edihadgekhhryqiet2
    storage=stp3edihadgekhhryqiet2
    check_endpoint db "$group_id/providers/Microsoft.HorizonDb/clusters/$cluster" "$cluster" '["privatelink.horizondb.azure.com"]' ||
        fail 'HorizonDB private endpoint or IPv4 pin differs from ARM.'
    check_endpoint blob "$group_id/providers/Microsoft.Storage/storageAccounts/$storage" blob '["privatelink.blob.core.windows.net"]' ||
        fail 'Blob private endpoint or IPv4 pin differs from ARM.'
    check_endpoint bus "$bus_id" namespace "$zones" || fail 'Service Bus private endpoint or IPv4 pin differs from ARM.'

    if [[ $install == true ]]; then
        azure network nsg list --resource-group "$group" | jq -e --arg id "$group_id" --arg env "$environment" --arg previous "$previous" '
          def policy_ep_nsg:
            .name == "vnet-\($env)-snet-private-endpoint-nsg-japaneast"
            and (.id | ascii_downcase) == "\($id | ascii_downcase)/providers/microsoft.network/networksecuritygroups/vnet-\($env)-snet-private-endpoint-nsg-japaneast"
            and .location == "japaneast" and .provisioningState == "Succeeded" and (.securityRules // []) == [];
          [.[] | select(policy_ep_nsg | not)] as $nsgs
          | all($nsgs[]; .name != "vnet-\($env)-snet-private-endpoint-nsg-japaneast")
          and ([.[] | select(.name == "nsg-\($env)-runner")] | length == 1 and
            ((.[0].id | ascii_downcase) == "\($id | ascii_downcase)/providers/microsoft.network/networksecuritygroups/nsg-\($env)-runner"
             and .[0].provisioningState == "Succeeded")
          and (if $previous == "dependencies" then ($nsgs | length == 1) and
                 all(.[0].securityRules[]; .name != "AllowInstallInternetHttps" and .name != "AllowRunCommandAzureHttps")
               else any(.[0].securityRules[]; .name == "AllowInstallInternetHttps" and .access == "Allow"
               and .direction == "Outbound" and .protocol == "Tcp" and .priority == 160
               and .sourceAddressPrefix == "*" and .sourcePortRange == "*"
               and .destinationAddressPrefix == "Internet" and .destinationPortRange == "443") end))
        ' > /dev/null || fail 'held install egress cannot reopen after closure.'
    fi
fi
