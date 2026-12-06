targetScope = 'subscription'

@minLength(3)
@maxLength(30)
param environmentName string
param location string
@minLength(1)
param labOwner string
@minLength(20)
param expiresAt string
@minLength(36)
@maxLength(36)
param entraAdminObjectId string
@secure()
@minLength(1)
param entraAdminPrincipalName string
@allowed([
  'User'
  'Group'
  'ServicePrincipal'
])
param entraAdminPrincipalType string

var suffix = uniqueString(subscription().id, location, environmentName)
var clusterName = 'azhd${suffix}'
var tags = {
  'azd-env-name': environmentName
  workload: 'edi-horizondb'
  purpose: 'management-plane-lab'
  owner: labOwner
  expiresAt: expiresAt
}

resource labGroup 'Microsoft.Resources/resourceGroups@2025-04-01' = {
  name: 'rg-${environmentName}'
  location: location
  tags: tags
}

module database './modules/horizondb.bicep' = {
  name: 'horizondb-${suffix}'
  scope: labGroup
  params: {
    name: clusterName
    location: location
    tags: tags
    entraAdminObjectId: entraAdminObjectId
    entraAdminPrincipalName: entraAdminPrincipalName
    entraAdminPrincipalType: entraAdminPrincipalType
  }
}

module privateNetwork './modules/private-network.bicep' = {
  name: 'network-${suffix}'
  scope: labGroup
  params: {
    name: 'aznet${suffix}'
    location: location
    tags: tags
    clusterId: resourceId(subscription().subscriptionId, labGroup.name, 'Microsoft.HorizonDb/clusters', clusterName)
    clusterName: clusterName
  }
  dependsOn: [
    database
  ]
}

output AZURE_RESOURCE_GROUP string = labGroup.name
output AZURE_HORIZONDB_CLUSTER_NAME string = database.outputs.clusterName
output AZURE_HORIZONDB_POOL_NAME string = database.outputs.poolName
output AZURE_PRIVATE_ENDPOINT_NAME string = privateNetwork.outputs.privateEndpointName
output AZURE_VIRTUAL_NETWORK_NAME string = privateNetwork.outputs.virtualNetworkName
