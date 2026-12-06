targetScope = 'subscription'

@allowed(['edi-horizondb-p3-audit-worm-db'])
param environmentName string

@allowed(['japaneast'])
param location string

@allowed(['identities', 'full'])
param deploymentStage string

@description('Object ID read from the exact bootstrap UAMI after identities provisioning.')
param bootstrapPrincipalId string = ''

@description('Throwaway OpenSSH public key required by Azure; inbound SSH is denied.')
param sshPublicKey string = ''

@description('Temporarily allow Internet TCP/443 for package installation. Close and attest the lab before any fixture data.')
param allowInstallHttps bool = false

@minLength(1)
@maxLength(48)
param runId string

@minLength(20)
@maxLength(20)
param expiresAt string

var suffix = uniqueString(subscription().id, location, environmentName)
var clusterName = 'azhdp3wormdb${suffix}'
var storageName = 'stp3wormdb${suffix}'
var full = deploymentStage == 'full'
var roles = ['bootstrap', 'manager', 'installer', 'tenant-a', 'tenant-b', 'exporter', 'reconciler', 'checkpoint', 'blob-reader', 'blob-probe']
var tags = {
  'azd-env-name': environmentName
  workload: 'edi-horizondb'
  purpose: 'p3-audit-worm-db-lab'
  runId: runId
  expiresAt: expiresAt
}

resource labGroup 'Microsoft.Resources/resourceGroups@2025-04-01' = {
  name: 'rg-${environmentName}'
  location: location
  tags: tags
}

var identityIds = toObject(roles, role => role, role => resourceId(
  subscription().subscriptionId,
  labGroup.name,
  'Microsoft.ManagedIdentity/userAssignedIdentities',
  'id-${environmentName}-${role}'
))

module identities '../../audit-ddl/infra/identity.bicep' = [for role in roles: if (!full) {
  name: 'identity-${role}-${suffix}'
  scope: labGroup
  params: {
    name: 'id-${environmentName}-${role}'
    location: location
    tags: tags
  }
}]

module database '../../../../infra/modules/horizondb.bicep' = if (full) {
  name: 'database-${suffix}'
  scope: labGroup
  params: {
    name: clusterName
    location: location
    tags: tags
    entraAdminObjectId: bootstrapPrincipalId
    entraAdminPrincipalName: 'id-${environmentName}-bootstrap'
    entraAdminPrincipalType: 'ServicePrincipal'
  }
}

module storage './storage.bicep' = if (full) {
  name: 'storage-${suffix}'
  scope: labGroup
  params: {
    name: storageName
    location: location
    tags: tags
    environmentName: environmentName
  }
}

var clusterId = resourceId(subscription().subscriptionId, labGroup.name, 'Microsoft.HorizonDb/clusters', clusterName)
var storageId = resourceId(subscription().subscriptionId, labGroup.name, 'Microsoft.Storage/storageAccounts', storageName)

module network './network.bicep' = if (full) {
  name: 'network-${suffix}'
  scope: labGroup
  params: {
    name: environmentName
    location: location
    tags: tags
    clusterName: clusterName
    clusterId: clusterId
    storageId: storageId
    allowInstallHttps: allowInstallHttps
  }
  dependsOn: [database, storage]
}

module runner '../../../p2-messaging/infra/modules/runner.bicep' = if (full) {
  name: 'runner-${suffix}'
  scope: labGroup
  params: {
    name: environmentName
    location: location
    tags: tags
    sshPublicKey: sshPublicKey
    runnerSubnetId: network!.outputs.runnerSubnetId
    identityResourceIds: map(roles, role => identityIds[role])
  }
}

output AZURE_RESOURCE_GROUP string = labGroup.name
output AZURE_P3_AUDIT_WORM_DB_IDENTITY_IDS string = string(identityIds)
output AZURE_P3_AUDIT_WORM_DB_CLUSTER_NAME string = full ? clusterName : ''
output AZURE_P3_AUDIT_WORM_DB_CLUSTER_ID string = full ? clusterId : ''
output AZURE_P3_AUDIT_WORM_DB_WRITER_FQDN string = full ? network!.outputs.writerFqdn : ''
output AZURE_P3_AUDIT_WORM_DB_RUNNER_NAME string = full ? runner!.outputs.name : ''
output AZURE_P3_AUDIT_WORM_DB_RUNNER_ID string = full ? resourceId(
  subscription().subscriptionId,
  labGroup.name,
  'Microsoft.Compute/virtualMachines',
  'vm-${environmentName}'
) : ''
output AZURE_P3_AUDIT_WORM_DB_STORAGE_NAME string = full ? storageName : ''
output AZURE_P3_AUDIT_WORM_DB_STORAGE_ID string = full ? storageId : ''
output AZURE_P3_AUDIT_WORM_DB_BLOB_URL string = full ? storage!.outputs.blobUrl : ''
output AZURE_P3_AUDIT_WORM_DB_WORM_CONTAINER string = full ? storage!.outputs.wormContainer : ''
output AZURE_P3_AUDIT_WORM_DB_WORM_CONTAINER_ID string = full ? storage!.outputs.wormContainerId : ''
output AZURE_P3_AUDIT_WORM_DB_CONTROL_CONTAINER string = full ? storage!.outputs.controlContainer : ''
output AZURE_P3_AUDIT_WORM_DB_CONTROL_CONTAINER_ID string = full ? storage!.outputs.controlContainerId : ''
output AZURE_P3_AUDIT_WORM_DB_UNRELATED_CONTAINER string = full ? storage!.outputs.unrelatedContainer : ''
output AZURE_P3_AUDIT_WORM_DB_UNRELATED_CONTAINER_ID string = full ? storage!.outputs.unrelatedContainerId : ''
output AZURE_P3_AUDIT_WORM_DB_DB_PRIVATE_ENDPOINT_ID string = full ? network!.outputs.dbEndpointId : ''
output AZURE_P3_AUDIT_WORM_DB_BLOB_PRIVATE_ENDPOINT_ID string = full ? network!.outputs.blobEndpointId : ''
output AZURE_P3_AUDIT_WORM_DB_BLOB_PRIVATE_IP string = full ? network!.outputs.blobPrivateIp : ''
output AZURE_P3_AUDIT_WORM_DB_ROLE_DEFINITION_IDS string = full ? string(storage!.outputs.roleDefinitionIds) : ''
output AZURE_P3_AUDIT_WORM_DB_ROLE_ASSIGNMENT_IDS string = full ? string(storage!.outputs.roleAssignmentIds) : ''
