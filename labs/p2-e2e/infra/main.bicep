targetScope = 'subscription'

@allowed(['edi-horizondb-p2-e2e'])
param environmentName string

@allowed(['japaneast'])
param location string

@allowed(['foundation', 'full'])
param deploymentStage string

@minLength(1)
@maxLength(256)
param labOwner string

@description('UTC deadline for operator cleanup; this tag does not delete the lab.')
@minLength(20)
@maxLength(20)
param expiresAt string

@description('Ephemeral OpenSSH public key required by VM provisioning; inbound SSH is denied.')
param sshPublicKey string = ''

@description('Object ID of the foundation bootstrap UAMI, bound to ARM by the preprovision hook.')
param bootstrapPrincipalId string = ''

@description('The exact requiredZoneNames set returned by ARM for the foundation namespace.')
@maxLength(2)
param serviceBusPrivateDnsZones ('privatelink.servicebus.windows.net' | 'privatelink.servicebus.azure.net')[] = []

var suffix = uniqueString(subscription().id, location, environmentName)
var resourceGroupName = 'rg-${environmentName}'
// A deterministic name also lets the hook address the exact namespace without trusting azd outputs.
var namespaceName = 'sb-${environmentName}-${take(subscription().subscriptionId, 8)}'
var clusterName = 'azhdp2e2e${suffix}'
var storageAccountName = 'stp2e2e${suffix}'
var deployFull = deploymentStage == 'full'
var tags = {
  'azd-env-name': environmentName
  workload: 'edi-horizondb'
  purpose: 'p2-e2e-data-plane-lab'
  owner: labOwner
  expiresAt: expiresAt
}
var peNames = {
  db: 'pe-${environmentName}-db'
  blob: 'pe-${environmentName}-blob'
  bus: 'pe-${environmentName}-bus'
}
var vmNames = {
  bootstrap: 'vm-${environmentName}-bootstrap'
  a: 'vm-${environmentName}-a'
  b: 'vm-${environmentName}-b'
}
var vmProfiles = [
  {
    name: vmNames.bootstrap
    identityRoles: ['bootstrap']
  }
  {
    name: vmNames.a
    identityRoles: ['db-a', 'blob-writer-a', 'blob-reader-a', 'bus-sender-a', 'bus-receiver-a']
  }
  {
    name: vmNames.b
    identityRoles: ['db-b', 'blob-writer-b', 'blob-reader-b', 'bus-sender-b', 'bus-receiver-b']
  }
]
var identityRoles = flatten(map(vmProfiles, profile => profile.identityRoles))

resource labGroup 'Microsoft.Resources/resourceGroups@2025-04-01' = if (!deployFull) {
  name: resourceGroupName
  location: location
  tags: tags
}

module identities 'br/public:avm/res/managed-identity/user-assigned-identity:0.6.0' = [
  for role in identityRoles: if (!deployFull) {
    name: 'identity-${role}-${suffix}'
    scope: labGroup
    params: {
      name: 'id-${environmentName}-${role}'
      location: location
      tags: tags
      enableTelemetry: false
    }
  }
]

module serviceBus '../../p2-messaging/infra/modules/namespace.bicep' = if (!deployFull) {
  name: 'namespace-${suffix}'
  scope: labGroup
  params: {
    name: namespaceName
    location: location
    tags: tags
  }
}

module database '../../../infra/modules/horizondb.bicep' = if (deployFull) {
  name: 'database-${suffix}'
  scope: resourceGroup(resourceGroupName)
  params: {
    name: clusterName
    location: location
    tags: tags
    entraAdminObjectId: bootstrapPrincipalId
    entraAdminPrincipalName: 'id-${environmentName}-bootstrap'
    entraAdminPrincipalType: 'ServicePrincipal'
  }
}

module network './modules/network.bicep' = if (deployFull) {
  name: 'network-${suffix}'
  scope: resourceGroup(resourceGroupName)
  params: {
    name: environmentName
    location: location
    tags: tags
    serviceBusPrivateDnsZones: serviceBusPrivateDnsZones
  }
}

module dataServices './modules/data-services.bicep' = if (deployFull) {
  name: 'data-services-${suffix}'
  scope: resourceGroup(resourceGroupName)
  params: {
    name: environmentName
    location: location
    tags: tags
    namespaceName: namespaceName
    storageAccountName: storageAccountName
  }
}

module privateEndpoints './modules/private-endpoints.bicep' = if (deployFull) {
  name: 'private-endpoints-${suffix}'
  scope: resourceGroup(resourceGroupName)
  params: {
    location: location
    tags: tags
    names: peNames
    clusterName: clusterName
    clusterId: resourceId(subscription().subscriptionId, resourceGroupName, 'Microsoft.HorizonDb/clusters', clusterName)
    storageAccountId: resourceId(subscription().subscriptionId, resourceGroupName, 'Microsoft.Storage/storageAccounts', storageAccountName)
    namespaceId: resourceId(subscription().subscriptionId, resourceGroupName, 'Microsoft.ServiceBus/namespaces', namespaceName)
    subnetId: network!.outputs.privateEndpointSubnetId
    databasePrivateDnsZoneId: network!.outputs.databasePrivateDnsZoneId
    blobPrivateDnsZoneId: network!.outputs.blobPrivateDnsZoneId
    serviceBusPrivateDnsZoneIds: network!.outputs.serviceBusPrivateDnsZoneIds
  }
  dependsOn: [database, dataServices]
}

module runners './modules/runners.bicep' = if (deployFull) {
  name: 'runners-${suffix}'
  scope: resourceGroup(resourceGroupName)
  params: {
    name: environmentName
    location: location
    tags: tags
    vmProfiles: vmProfiles
    sshPublicKey: sshPublicKey
    runnerSubnetId: network!.outputs.runnerSubnetId
    privateEndpointSubnetPrefix: network!.outputs.privateEndpointSubnetPrefix
    databaseIpv4: privateEndpoints!.outputs.databaseIpv4
  }
}

output AZURE_RESOURCE_GROUP string = resourceGroupName
output AZURE_P2_E2E_BUS_NAMESPACE string = namespaceName
output AZURE_P2_E2E_CLUSTER string = deployFull ? clusterName : ''
output AZURE_P2_E2E_STORAGE string = deployFull ? storageAccountName : ''
output AZURE_P2_E2E_PE_NAMES object = deployFull ? peNames : {
  db: ''
  blob: ''
  bus: ''
}
output AZURE_P2_E2E_VM_NAMES object = deployFull ? vmNames : {
  bootstrap: ''
  a: ''
  b: ''
}
