#!/usr/bin/env bash
# jq filter variables must not expand in Bash.
# shellcheck disable=SC2016
set +x +v
set -euo pipefail
umask 077
export LC_ALL=C AZURE_CORE_COLLECT_TELEMETRY=no AZURE_CORE_ENABLE_LOG_FILE=no AZURE_EXTENSION_USE_DYNAMIC_INSTALL=no

usage() {
    printf '%s\n' 'Usage: bash labs/p2-sql/scripts/snapshot-arm.sh SUBSCRIPTION_ID CLUSTER_NAME BOOTSTRAP_OBJECT_ID EXPIRES_AT'
}

fail() {
    printf 'P2-SQL ARM snapshot: %s\n' "$1" >&2
    exit 1
}

if [[ $# == 1 && $1 == --help ]]; then usage; exit 0; fi
guid='^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
utc='^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'
if [[ $# != 4 || ! $1 =~ $guid || ! $2 =~ ^azhdp2sql[a-z0-9]{13}$ || ! $3 =~ $guid ||
      $3 == 00000000-0000-0000-0000-000000000000 || ! $4 =~ $utc ]]; then
    usage >&2
    fail 'Expected lab subscription, cluster, bootstrap object ID and UTC expiry.'
fi
for tool in az jq shasum; do
    command -v "$tool" >/dev/null || fail "Required command not found: $tool."
done

subscription=$1 cluster=$2 bootstrap=$3 expires=$4
env_name=edi-horizondb-p2-sql
rg="rg-$env_name"
scope="/subscriptions/$subscription/resourceGroups/$rg"
network="$scope/providers/Microsoft.Network"
vnet="$network/virtualNetworks/vnet-$env_name"
ep="$network/privateEndpoints/pe-$env_name"
pe_nic="$network/networkInterfaces/nic-$env_name-pe"
runner_nic="$network/networkInterfaces/nic-$env_name-runner"
nsg="$network/networkSecurityGroups/nsg-$env_name-runner"
nat="$network/natGateways/nat-$env_name"
pip="$network/publicIPAddresses/pip-$env_name-egress"
zone="$network/privateDnsZones/privatelink.horizondb.azure.com"
vm="$scope/providers/Microsoft.Compute/virtualMachines/vm-$env_name"
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/p2-sql-arm.XXXXXXXX") || fail 'Could not create private scratch space.'
trap 'rm -f -- "$tmp/"{group,db,resources,identities,roles,vnet,runner,endpoint,pe,peNic,runnerNic,nsg,nat,pip,vm,disk,dns}.json; rmdir -- "$tmp"' EXIT

read_azure() {
    local label=$1
    shift
    az "$@" --subscription "$subscription" --only-show-errors --output json > "$tmp/$label.json" 2>/dev/null ||
        fail "Azure read failed for $label. Check scope, access and resource existence."
    jq -es 'length == 1 and (.[0] | type == "object" or type == "array")' "$tmp/$label.json" >/dev/null 2>&1 ||
        fail "Invalid Azure response for $label."
}

arm() {
    local label=$1 id=$2 api=$3
    read_azure "$label" rest --method get --url "https://management.azure.com$id?api-version=$api"
    jq -e --arg id "$id" '(.id|ascii_downcase) == ($id|ascii_downcase)' "$tmp/$label.json" >/dev/null 2>&1 ||
        fail "Wrong ARM resource ID for $label."
}

read_azure group group show --name "$rg"
jq -e --arg scope "$scope" --arg name "$env_name" --arg expires "$expires" '
    (.id|ascii_downcase) == ($scope|ascii_downcase) and .location == "japaneast"
    and .properties.provisioningState == "Succeeded"
    and .tags["azd-env-name"] == $name and .tags.purpose == "p2-sql-data-plane-lab"
    and .tags.workload == "edi-horizondb" and .tags.expiresAt == $expires
' "$tmp/group.json" >/dev/null 2>&1 || fail 'Lab resource group or approval expiry tag does not match.'

bash "$script_dir/../../../scripts/verify-horizondb-lab.sh" \
    "$subscription" "$rg" "$cluster" defaultpool "pe-$env_name" "vnet-$env_name" "$bootstrap" > "$tmp/db.json" ||
    fail 'HorizonDB/Private Link readback failed.'

read_azure resources resource list --resource-group "$rg"
read_azure identities identity list --resource-group "$rg"
read_azure roles role assignment list --scope "$scope" --include-inherited
arm vnet "$vnet" 2025-05-01
arm runner "$vnet/subnets/snet-runner" 2025-05-01
arm endpoint "$vnet/subnets/snet-private-endpoint" 2025-05-01
arm pe "$ep" 2025-05-01
arm peNic "$pe_nic" 2025-05-01
arm runnerNic "$runner_nic" 2024-05-01
arm nsg "$nsg" 2025-09-01
arm nat "$nat" 2025-05-01
arm pip "$pip" 2025-01-01
arm vm "$vm" 2025-11-01
read_azure dns network private-dns record-set a list --resource-group "$rg" --zone-name privatelink.horizondb.azure.com
disk=$(jq -er --arg prefix "$scope/providers/Microsoft.Compute/disks/" '
    .properties.storageProfile.osDisk.managedDisk.id |
    select((ascii_downcase|startswith($prefix|ascii_downcase)) and
      (.[($prefix|length):] | test("^[A-Za-z0-9._-]+$")))
' "$tmp/vm.json" 2>/dev/null) || fail 'VM OS disk ID is not in the exact lab scope.'
arm disk "$disk" 2025-01-02

canonical=$(jq -cenS --arg scope "$scope" --arg name "$env_name" --arg cluster "$cluster" --arg bootstrap "$bootstrap" \
    --arg vnetId "$vnet" --arg peId "$ep" --arg peNicId "$pe_nic" --arg nicId "$runner_nic" --arg nsgId "$nsg" \
    --arg natId "$nat" --arg pipId "$pip" --arg zoneId "$zone" --arg vmId "$vm" --arg diskId "$disk" \
    --slurpfile group "$tmp/group.json" --slurpfile db "$tmp/db.json" --slurpfile resources "$tmp/resources.json" \
    --slurpfile identities "$tmp/identities.json" --slurpfile roles "$tmp/roles.json" --slurpfile vnet "$tmp/vnet.json" \
    --slurpfile runner "$tmp/runner.json" --slurpfile endpoint "$tmp/endpoint.json" --slurpfile pe "$tmp/pe.json" \
    --slurpfile peNic "$tmp/peNic.json" --slurpfile nic "$tmp/runnerNic.json" --slurpfile nsg "$tmp/nsg.json" \
    --slurpfile nat "$tmp/nat.json" --slurpfile pip "$tmp/pip.json" --slurpfile vm "$tmp/vm.json" \
    --slurpfile disk "$tmp/disk.json" --slurpfile dns "$tmp/dns.json" '
    def id: if type == "string" then ascii_downcase else null end;
    def same($value): id == ($value|id);
    def require($ok; $reason): if $ok then . else ($reason + "\n") | halt_error(11) end;
    def ipv4: type == "string" and test("^[0-9]{1,3}(\\.[0-9]{1,3}){3}$")
      and (split(".") | all(.[]; tonumber <= 255));
    def uuid: type == "string" and test("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
      and . != "00000000-0000-0000-0000-000000000000";
    def subnet: .properties | {cidr:.addressPrefix, outbound:.defaultOutboundAccess,
      endpointPolicies:.privateEndpointNetworkPolicies, nat:(.natGateway.id|id)};
    def rule($name; $priority; $direction; $access; $protocol; $destination; $ports):
      {$name,$priority,$direction,$access,$protocol,$destination,$ports};
    # ARM uses an empty scalar when only destinationPortRanges is set.
    def ports($p): if . == null or . == "" then $p // [] else [.] + ($p // []) end;
    ($scope + "/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-" + $name + "-") as $identityPrefix
    | (["bootstrap","tenant-a","tenant-b"] | map(($identityPrefix + .)|id) | sort) as $identityIds
    | ($vnetId + "/subnets/snet-runner") as $runnerId
    | ($vnetId + "/subnets/snet-private-endpoint") as $endpointId
    | ($identities[0] | map({id:(.id|id), clientId:(.clientId|id), principalId:(.principalId|id), tenantId:(.tenantId|id)})
      | sort_by(.id)) as $ids
    | ($resources[0] | map(.id|id) | sort) as $inventory
    | ($vm[0].properties) as $vmProps
    | ($nic[0].properties.ipConfigurations[0].properties) as $nicIp
    | ($peNic[0].properties.ipConfigurations[0].properties) as $peIp
    | ($peIp.privateLinkConnectionProperties.fqdns[0]) as $target
    | ($peIp.privateIPAddress) as $ip
    | require(([$vnet[0],$runner[0],$endpoint[0],$pe[0],$peNic[0],$nic[0],$nsg[0],$nat[0],$pip[0],$vm[0],$disk[0]]
        | all(.[]; .properties.provisioningState=="Succeeded")); "Unready lab resource.")
    | require($inventory == ($identityIds + ([
          $scope+"/providers/Microsoft.HorizonDb/clusters/"+$cluster, $zoneId, $zoneId+"/virtualNetworkLinks/link-"+$name,
          $peId, $peNicId, $nicId, $nsgId, $natId, $pipId, $vnetId, $vmId, $diskId
        ] | map(id)) | sort); "Unapproved or missing resource in lab inventory.")
    | require(($ids|map(.id)) == $identityIds and ($ids|all(.[]; [.clientId,.principalId,.tenantId]|all(.[]; uuid)))
        and ([$ids[].tenantId]|unique|length)==1 and ([$ids[]|.clientId,.principalId]|unique|length)==6
        and ($ids|any(.[]; (.id|same($identityPrefix+"bootstrap")) and .principalId==$bootstrap))
        and ($vm[0].identity.type=="UserAssigned")
        and ($vm[0].identity.userAssignedIdentities | keys|map(id)|sort)==$identityIds; "Wrong managed identity set.")
    | require(($roles[0]|type=="array") and ($roles[0]|all(.[];
        (.scope|id) as $assignmentScope | (.principalId|id) as $principal
        | $assignmentScope != null and $principal != null and $assignmentScope != ($scope|id)
          and ($assignmentScope|startswith(($scope|id)+"/")|not) and ($ids | all(.[]; .principalId != $principal))));
        "Unexpected Azure RBAC assignment.")
    | {runner:($runner[0]|subnet), privateEndpoint:($endpoint[0]|subnet)} as $subnets
    | require($vnet[0].properties.addressSpace.addressPrefixes==["10.240.33.0/24"]
        and ($vnet[0].properties.subnets|map(.id|id)|sort)==([$runnerId,$endpointId]|map(id)|sort)
        and $subnets=={
          runner:{cidr:"10.240.33.0/28",outbound:false,endpointPolicies:"Disabled",nat:($natId|id)},
          privateEndpoint:{cidr:"10.240.33.16/28",outbound:false,endpointPolicies:"Disabled",nat:null}
        }; "Subnet policy, routing or outbound drift.")
    | require(($pe[0].properties.subnet.id|same($endpointId))
        and ($pe[0].properties.networkInterfaces|map(.id|id))==[($peNicId|id)]
        and ($peNic[0].properties.privateEndpoint.id|same($peId))
        and ($peNic[0].properties.ipConfigurations|length)==1
        and ($peIp.subnet.id|same($endpointId)) and $peIp.publicIPAddress==null
        and ($ip|ipv4 and test("^10\\.240\\.33\\.(2[0-9]|30)$"))
        and ($peIp.privateLinkConnectionProperties
          | .groupId==$cluster and .requiredMemberName==$cluster and (.fqdns|length)==1)
        and ($target|test("^rw\\.[a-z0-9][a-z0-9-]*\\.japaneast\\.horizondb\\.azure\\.com$"));
        "Private Endpoint NIC, group or writer address mismatch.")
    | ($dns[0] | map({name,ttl,addresses:[.aRecords[].ipv4Address]})) as $records
    | require(($records|length)==1 and $records[0].addresses==[$ip]
        and $records[0].name==($target|rtrimstr(".horizondb.azure.com"))
        and ($records[0].ttl|type=="number" and .>0); "Writer DNS record does not match the endpoint.")
    | require(($nic[0].properties.networkSecurityGroup.id|same($nsgId))
        and ($nic[0].properties.ipConfigurations|length)==1 and ($nicIp.subnet.id|same($runnerId))
        and $nicIp.publicIPAddress==null and ($nicIp.privateIPAddress|ipv4 and test("^10\\.240\\.33\\.([4-9]|1[0-4])$"))
        and $nat[0].sku.name=="Standard" and $pip[0].sku.name=="Standard"
        and ($nat[0].properties.publicIpAddresses|map(.id|id))==[($pipId|id)]
        and $pip[0].properties.ipConfiguration==null
        and ($pip[0].properties.natGateway.id|.==null or same($natId))
        and ($pip[0].properties.ipAddress|ipv4); "Runner NIC or NAT-only egress mismatch.")
    | ($nsg[0].properties.securityRules | sort_by(.properties.priority)) as $rules
    | require(($rules|all(.[]; .properties |
        .sourceAddressPrefix=="*" and .sourcePortRange=="*" and
        (([.sourceAddressPrefixes,.sourcePortRanges,.destinationAddressPrefixes,
           .sourceApplicationSecurityGroups,.destinationApplicationSecurityGroups]|map(.//[])|flatten)==[])));
        "Unapproved NSG source or destination.")
    | ($rules|map(.name as $name | .properties | .destinationPortRanges as $portList |
        rule($name; .priority; .direction; .access; .protocol; .destinationAddressPrefix;
             (.destinationPortRange|ports($portList))))) as $normalizedRules
    | require($normalizedRules==[
        rule("DenyAllInbound";100;"Inbound";"Deny";"*";"*";["*"]),
        rule("AllowHorizonDb";110;"Outbound";"Allow";"Tcp";$ip+"/32";["5432"]),
        rule("AllowAzureRunCommandHttps";120;"Outbound";"Allow";"Tcp";"AzureCloud";["443"]),
        rule("AllowUbuntuAndCaHttps";130;"Outbound";"Allow";"Tcp";"Internet";["443"]),
        rule("DenyOtherOutbound";4096;"Outbound";"Deny";"*";"*";["*"])
      ]; "Runner NSG rules are not the approved profile.")
    | require($vmProps.hardwareProfile.vmSize=="Standard_D2as_v5" and $vmProps.osProfile.adminUsername=="labrunner"
        and ($vmProps.securityProfile | .securityType=="TrustedLaunch"
          and .uefiSettings.secureBootEnabled==true and .uefiSettings.vTpmEnabled==true)
        and ($vmProps.osProfile.linuxConfiguration | .disablePasswordAuthentication==true and .provisionVMAgent==true)
        and ($vmProps.storageProfile.imageReference | .publisher=="Canonical" and .offer=="ubuntu-24_04-lts"
          and .sku=="server" and .version=="24.04.202611170" and (.exactVersion==null or .exactVersion==.version))
        and $vmProps.storageProfile.osDisk.deleteOption=="Delete" and ($vmProps.storageProfile.dataDisks|length)==0
        and ($vmProps.networkProfile.networkInterfaces|length==1 and (.[0].id|same($nicId))
          and .[0].properties.deleteOption=="Delete")
        and ($disk[0].managedBy|same($vmId)) and $disk[0].sku.name=="StandardSSD_LRS"
        and $disk[0].properties.diskSizeGB==32; "Runner VM or OS disk differs from the lab profile.")
    | {inventory:$inventory, tags:$group[0].tags, db:$db[0], identities:$ids, subnets:$subnets, rules:$normalizedRules,
       endpointIP:$ip, runnerIP:$nicIp.privateIPAddress, natIP:$pip[0].properties.ipAddress, dns:$records,
       vmImage:($vmProps.storageProfile.imageReference|{publisher,offer,sku,version}),
       sshKeys:$vmProps.osProfile.linuxConfiguration.ssh.publicKeys}
' 2>&1) || {
    if [[ $? == 11 ]]; then fail "$canonical"; fi
    fail 'Malformed ARM response or could not normalize lab configuration.'
}

digest=$(printf '%s\n' "$canonical" | shasum -a 256) || fail 'Could not hash the snapshot.'
jq -ceS --arg sha "${digest%% *}" '
    {schemaVersion:1, configurationSha256:$sha, resourceCount:(.inventory|length),
     subnetPolicies:(.subnets|map_values(.endpointPolicies))}
' <<< "$canonical" || fail 'Could not write the sanitized snapshot.'
