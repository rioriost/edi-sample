targetScope = 'subscription'

@allowed(['edi-horizondb-p2-messaging'])
param environmentName string

@allowed(['japaneast'])
param location string

@allowed(['namespace', 'full'])
param deploymentStage string

@description('JSON array in azd: [] for namespace; for full, use the requiredZoneNames verified for this namespace. Do not change DNS features.')
@maxLength(2)
param serviceBusPrivateDnsZones ('privatelink.servicebus.windows.net' | 'privatelink.servicebus.azure.net')[] = []

@minLength(1)
@maxLength(256)
param labOwner string

@description('UTC expiry for operator cleanup; this tag does not delete the lab.')
@minLength(20)
@maxLength(256)
param expiresAt string

@description('Ephemeral OpenSSH public key for the full stage only. SSH is not reachable.')
param sshPublicKey string = ''

var suffix = uniqueString(subscription().id, location, environmentName)
var namespaceName = 'sb-${environmentName}-${suffix}'
var storageAccountName = 'stp2msg${suffix}'
var blobPrivateEndpointName = 'pe-${environmentName}-blob'
var serviceBusPrivateEndpointName = 'pe-${environmentName}-bus'
var deployFull = deploymentStage == 'full'
var tags = {
  'azd-env-name': environmentName
  workload: 'edi-horizondb'
  purpose: 'p2-messaging-data-plane-lab'
  owner: labOwner
  expiresAt: expiresAt
}

resource labGroup 'Microsoft.Resources/resourceGroups@2025-04-01' = {
  name: 'rg-${environmentName}'
  location: location
  tags: tags
}

module serviceBus './modules/namespace.bicep' = {
  name: 'namespace-${suffix}'
  scope: labGroup
  params: {
    name: namespaceName
    location: location
    tags: tags
  }
}

module network './modules/network.bicep' = if (deployFull) {
  name: 'network-${suffix}'
  scope: labGroup
  params: {
    name: environmentName
    location: location
    tags: tags
    serviceBusPrivateDnsZones: serviceBusPrivateDnsZones
  }
}

module dataServices './modules/data-services.bicep' = if (deployFull) {
  name: 'data-services-${suffix}'
  scope: labGroup
  params: {
    name: environmentName
    location: location
    tags: tags
    storageAccountName: storageAccountName
    serviceBusNamespaceName: namespaceName
    serviceBusNamespaceId: serviceBus.outputs.resourceId
    blobPrivateEndpointName: blobPrivateEndpointName
    serviceBusPrivateEndpointName: serviceBusPrivateEndpointName
    privateEndpointSubnetId: network!.outputs.privateEndpointSubnetId
    blobPrivateDnsZoneId: network!.outputs.blobPrivateDnsZoneId
    serviceBusPrivateDnsZoneIds: network!.outputs.serviceBusPrivateDnsZoneIds
  }
}

module runner './modules/runner.bicep' = if (deployFull) {
  name: 'runner-${suffix}'
  scope: labGroup
  params: {
    name: environmentName
    location: location
    tags: tags
    sshPublicKey: sshPublicKey
    runnerSubnetId: network!.outputs.runnerSubnetId
    identityResourceIds: map(dataServices!.outputs.identities, identity => identity.resourceId)
  }
}

output AZURE_RESOURCE_GROUP string = labGroup.name
output AZURE_P2_MSG_NAMESPACE_NAME string = namespaceName
output AZURE_P2_MSG_STORAGE_NAME string = deployFull ? dataServices!.outputs.storageAccountName : ''
output AZURE_P2_MSG_VM_NAME string = deployFull ? runner!.outputs.name : ''
output AZURE_P2_MSG_BLOB_PE_NAME string = deployFull ? blobPrivateEndpointName : ''
output AZURE_P2_MSG_BUS_PE_NAME string = deployFull ? serviceBusPrivateEndpointName : ''
output AZURE_P2_MSG_CLIENT_IDS object = deployFull
  ? toObject(
      dataServices!.outputs.identities,
      identity => identity.key,
      identity => identity.clientId
    )
  : {}
