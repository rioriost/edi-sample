targetScope = 'subscription'

@minLength(3)
@maxLength(30)
param environmentName string
param location string

@description('Allocate a unique slot from the deployment network plan. The isolated stamp uses 10.241.<slot>.0/24.')
@minValue(1)
@maxValue(255)
param stampSlot int

@allowed(['Standard_LRS', 'Standard_ZRS', 'Standard_GZRS', 'Standard_RAGZRS'])
param blobSku string

@minLength(36)
@maxLength(36)
param entraAdminObjectId string
@secure()
@minLength(1)
param entraAdminPrincipalName string
@allowed(['User', 'Group', 'ServicePrincipal'])
param entraAdminPrincipalType string

var suffix = uniqueString(subscription().id, environmentName)
var clusterName = 'azhddbt${suffix}'
var storageName = 'edidbt${suffix}'
var busName = 'edi-dbt-${suffix}'
var tenants = ['a', 'b']
var tags = {
  'azd-env-name': environmentName
  workload: 'edi-horizondb'
  tenancy: 'database_per_tenant'
  stamp: environmentName
}

// This prefix alone exceeds the maximum length of the existing RLS group name.
resource stamp 'Microsoft.Resources/resourceGroups@2025-04-01' = {
  name: 'rg-edi-horizondb-database-per-tenant-${environmentName}'
  location: location
  tags: tags
}

module database '../../../infra/modules/horizondb.bicep' = {
  name: 'database-${suffix}'
  scope: stamp
  params: {
    name: clusterName
    location: location
    tags: tags
    entraAdminObjectId: entraAdminObjectId
    entraAdminPrincipalName: entraAdminPrincipalName
    entraAdminPrincipalType: entraAdminPrincipalType
  }
}

module bus '../../../labs/p2-messaging/infra/modules/namespace.bicep' = {
  name: 'bus-${suffix}'
  scope: stamp
  params: {
    name: busName
    location: location
    tags: tags
  }
}

module data './data.bicep' = {
  name: 'data-${suffix}'
  scope: stamp
  params: {
    suffix: suffix
    location: location
    tags: tags
    storageName: storageName
    blobSku: blobSku
    busName: busName
    tenants: tenants
  }
  dependsOn: [bus]
}

module network './network.bicep' = {
  name: 'network-${suffix}'
  scope: stamp
  params: {
    suffix: suffix
    location: location
    tags: tags
    stampSlot: stampSlot
    clusterName: clusterName
    clusterId: resourceId(subscription().subscriptionId, stamp.name, 'Microsoft.HorizonDb/clusters', clusterName)
    storageId: resourceId(subscription().subscriptionId, stamp.name, 'Microsoft.Storage/storageAccounts', storageName)
    busId: resourceId(subscription().subscriptionId, stamp.name, 'Microsoft.ServiceBus/namespaces', busName)
  }
  dependsOn: [database, data]
}

output AZURE_RESOURCE_GROUP string = stamp.name
output AZURE_HORIZONDB_CLUSTER_NAME string = clusterName
output AZURE_EDI_TENANCY_MODE string = tags.tenancy
output AZURE_EDI_STAMP_RUNTIME_SUBNET_ID string = network.outputs.runtimeSubnetId
output AZURE_EDI_STAMP_STORAGE_ACCOUNT string = storageName
output AZURE_EDI_STAMP_BUS_NAMESPACE string = busName
output AZURE_EDI_STAMP_TENANT_IDENTITIES array = data.outputs.tenantIdentities
