#!/usr/bin/env bash
# jq filter variables must not expand in Bash.
# shellcheck disable=SC2016
set +x
set -euo pipefail

usage() {
  printf '%s\n' \
    'Usage: bash scripts/verify-horizondb-lab.sh SUBSCRIPTION_ID RESOURCE_GROUP CLUSTER_NAME POOL_NAME PRIVATE_ENDPOINT_NAME VIRTUAL_NETWORK_NAME ADMIN_OBJECT_ID' \
    'Exit codes: 2 invalid arguments; 3 local tooling error; 4 ARM GET failed; 5 verification failed.'
}

fail() {
  printf 'HorizonDB lab verification: %s\n' "$2" >&2
  exit "$1"
}

if [[ $# == 1 && ${1-} == --help ]]; then
  usage
  exit 0
fi
if [[ $# != 7 ]]; then
  usage >&2
  exit 2
fi

export LC_ALL=C
guid='^[[:xdigit:]]{8}(-[[:xdigit:]]{4}){3}-[[:xdigit:]]{12}$'
group_name='^[a-zA-Z0-9._()-]+$'
resource_name='^[a-zA-Z0-9._-]+$'
cluster_name_pattern='^[a-z0-9]([-a-z0-9]*[a-z0-9])?$'
[[ $1 =~ $guid && $7 =~ $guid ]] || fail 2 'SUBSCRIPTION_ID and ADMIN_OBJECT_ID must be GUIDs.'
[[ $2 =~ $group_name && $3 =~ $cluster_name_pattern && $4 =~ $resource_name &&
   $5 =~ $resource_name && $6 =~ $resource_name ]] || fail 2 'Invalid lab resource name.'

for tool in az jq shasum tr; do
  command -v "$tool" >/dev/null || fail 3 "Required command not found: $tool."
done

subscription=$1
cluster_name=$3
admin_object_id=$7
scope="/subscriptions/$subscription/resourceGroups/$2/providers"
cluster_id="$scope/Microsoft.HorizonDb/clusters/$cluster_name"
pool_id="$cluster_id/pools/$4"
endpoint_id="$scope/Microsoft.Network/privateEndpoints/$5"
vnet_id="$scope/Microsoft.Network/virtualNetworks/$6"
zone_id="$scope/Microsoft.Network/privateDnsZones/privatelink.horizondb.azure.com"
horizon_api=2026-10-01-preview
endpoint_api=2024-05-01
dns_api=2024-06-01

arm_check() {
  local label=$1 path=$2 api=$3 expectation=$4 filter=$5 response result
  shift 5

  # ARM/CLI errors can include the request URL or identity details.
  response=$(AZURE_CORE_COLLECT_TELEMETRY=no AZURE_CORE_ENABLE_LOG_FILE=no \
    az rest --method get --url "https://management.azure.com$path?api-version=$api" \
      --subscription "$subscription" --only-show-errors --output json 2>/dev/null) ||
    fail 4 "ARM GET failed for $label. Check Azure CLI login, read access, and resource existence."

  result=$(printf '%s\n' "$response" | jq -cers --arg armPath "$path" "$@" '
    def arm_id: if type == "string" then ascii_downcase else "" end;
    def same_id($expected): arm_id == ($expected | arm_id);
    def child_id($parent; $child_type):
      (($parent + "/" + $child_type + "/") | arm_id) as $prefix
      | arm_id | startswith($prefix) and (ltrimstr($prefix) | test("^[^/]+$"));
    def succeeded: .properties.provisioningState == "Succeeded";
    def complete_list: (.value | type) == "array" and (.nextLink == null or .nextLink == "");
    def optional_array:
      if . == null then [] elif type == "array" then . else error("invalid collection") end;
    select(length == 1) | .[0] | '"$filter" 2>/dev/null) ||
    fail 5 "$label: expected $expectation (or invalid ARM response)."
  printf '%s\n' "$result"
}

# HorizonDB management schema: https://learn.microsoft.com/rest/api/horizondb/
cluster=$(arm_check 'cluster' "$cluster_id" "$horizon_api" \
  'Succeeded, PostgreSQL 17, public access and geo backup disabled, and the designated read-write pool' '
    select((.id | same_id($armPath)) and succeeded) | .properties
    | select(.postgreSqlVersion == "17" and .network.publicAccess == "Disabled"
        and .backup.geoRedundancy == "Disabled" and
        (.readWritePool.designatedPoolResourceId | same_id($poolId)))
    | {provisioningState, postgreSqlVersion, publicAccess: .network.publicAccess,
      geoRedundancy: .backup.geoRedundancy}' --arg poolId "$pool_id") || exit "$?"

pool=$(arm_check 'pool' "$pool_id" "$horizon_api" \
  'Succeeded, Provisioned Intel generation 1, 2 vCores, one node, and HA disabled' '
    select((.id | same_id($armPath)) and succeeded) | .properties
    | (.computeModel | {type, computeProcessor, computeGeneration, vCores}) as $compute
    | select($compute == {"type":"Provisioned","computeProcessor":"Intel","computeGeneration":1,"vCores":2}
        and .nodeCount == 1 and .highAvailability.mode == "Disabled")
    | {provisioningState, computeModel: $compute, nodeCount, highAvailabilityMode: .highAvailability.mode}') || exit "$?"

check_auth() {
  local name=$1 method=$2 state=$3
  # Live GET omits provisioningState on passwordMethod; ARM deployment operations report its outcome.
  arm_check "$name" "$cluster_id/authentications/$method" "$horizon_api" "$state and Succeeded when reported" '
    select((.id | same_id($armPath)) and .properties.state == $state
        and (succeeded or ($method == "passwordMethod" and (.properties | has("provisioningState") | not))))
    | .properties.state' --arg state "$state" --arg method "$method"
}

password=$(check_auth 'password authentication' passwordMethod Disabled) || exit "$?"
entra=$(check_auth 'Microsoft Entra authentication' microsoftEntra Enabled) || exit "$?"
arm_check 'Microsoft Entra administrator' "$cluster_id/microsoftEntraAdministrators/$admin_object_id" "$horizon_api" \
  'the requested administrator in Succeeded state' '
    select((.id | same_id($armPath)) and succeeded and (.properties.objectId | same_id($admin)))
    | true' --arg admin "$admin_object_id" >/dev/null

# The HorizonDB group ID is the cluster name for its read-write endpoint, not the pool name.
subnet_id=$(arm_check 'private endpoint' "$endpoint_id" "$endpoint_api" \
  'Succeeded, on the lab VNet, with one approved connection to the exact cluster and its read-write group' '
    select((.id | same_id($armPath)) and succeeded) | .properties
    | ((.privateLinkServiceConnections | optional_array) +
       (.manualPrivateLinkServiceConnections | optional_array)) as $connections
    | select(($connections | length) == 1 and (.subnet.id | child_id($vnet; "subnets")))
    | $connections[0].properties as $connection
    | select(($connection.privateLinkServiceId | same_id($cluster)) and
        $connection.groupIds == [$groupId] and
        $connection.privateLinkServiceConnectionState.status == "Approved")
    | .subnet.id' --arg cluster "$cluster_id" --arg groupId "$cluster_name" --arg vnet "$vnet_id") || exit "$?"

# The dedicated lab's DNS zone and VNet are in the same RG; these lists must fit on one page.
zone_group_id=$(arm_check 'private DNS zone group' "$endpoint_id/privateDnsZoneGroups" "$endpoint_api" \
  'a single Succeeded zone group on the endpoint, configured for the exact lab private DNS zone' '
    select(complete_list and (.value | length) == 1) | .value[0]
    | select((.id | child_id($endpoint; "privateDnsZoneGroups")) and succeeded)
    | .properties.privateDnsZoneConfigs as $configs
    | select(($configs | type) == "array" and ($configs | length) == 1
        and ($configs[0].properties.privateDnsZoneId | same_id($zone)))
    | .id' --arg endpoint "$endpoint_id" --arg zone "$zone_id") || exit "$?"

arm_check 'private DNS zone' "$zone_id" "$dns_api" \
  'an existing Succeeded privatelink.horizondb.azure.com zone in the lab resource group' '
    select((.id | same_id($armPath)) and succeeded) | true' >/dev/null

link_id=$(arm_check 'private DNS virtual network link' "$zone_id/virtualNetworkLinks" "$dns_api" \
  'one Succeeded, Completed link in the zone to the exact VNet, with registration disabled' '
    select(complete_list)
    | [.value[] | select(.properties.virtualNetwork.id | same_id($vnet))]
    | select(length == 1) | .[0]
    | select((.id | child_id($zone; "virtualNetworkLinks")) and succeeded and
        .properties.virtualNetworkLinkState == "Completed" and .properties.registrationEnabled == false)
    | .id' --arg vnet "$vnet_id" --arg zone "$zone_id") || exit "$?"

# Hash case-normalized ARM IDs so snapshots can be compared without identifying the subscription.
hash_args=()
for entry in \
  "clusterId=$cluster_id" "poolId=$pool_id" "endpointId=$endpoint_id" "subnetId=$subnet_id" \
  "zoneGroupId=$zone_group_id" "zoneId=$zone_id" "vnetId=$vnet_id" "linkId=$link_id"; do
  hash=$(printf '%s' "${entry#*=}" | tr '[:upper:]' '[:lower:]' | shasum -a 256) ||
    fail 3 'Could not hash an ARM resource ID.'
  hash_args+=(--arg "${entry%%=*}" "${hash%% *}")
done

jq -cnS "${hash_args[@]}" --argjson cluster "$cluster" --argjson pool "$pool" \
  --arg password "$password" --arg entra "$entra" '
  {
    resourceIdsSha256: {
      cluster: $clusterId, pool: $poolId, privateEndpoint: $endpointId, subnet: $subnetId,
      privateDnsZoneGroup: $zoneGroupId, privateDnsZone: $zoneId,
      virtualNetwork: $vnetId, virtualNetworkLink: $linkId
    },
    cluster: $cluster,
    pool: $pool,
    authentication: {passwordMethod: $password, microsoftEntra: $entra, expectedAdministratorPresent: true},
    privateEndpoint: {connectionStatus: "Approved", targetsReadWriteGroup: true},
    privateDns: {virtualNetworkLinkState: "Completed", registrationEnabled: false}
  }' || fail 3 'Could not write the verification snapshot.'
