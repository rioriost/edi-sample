targetScope = 'subscription'

@allowed(['edi-horizondb-p3-audit-ddl', 'edi-horizondb-p3-notice-sql'])
param environmentName string

@allowed(['japaneast'])
param location string

@allowed(['identities', 'sql'])
param deploymentStage string

param bootstrapPrincipalId string

@minLength(1)
@maxLength(48)
param runId string

@minLength(20)
@maxLength(20)
param expiresAt string

param sshPublicKey string = ''
param allowInstallHttps bool = false

var suffix = uniqueString(subscription().id, location, environmentName)
var clusterName = 'azhdp3ddl${suffix}'
var deploySql = deploymentStage == 'sql'
var noticeTrial = environmentName == 'edi-horizondb-p3-notice-sql'
var auditRoles = ['bootstrap', 'manager', 'installer', 'tenant-a', 'tenant-b', 'exporter', 'reconciler']
var identityRoles = noticeTrial ? concat(auditRoles, ['publisher', 'receiver']) : auditRoles
var tags = {
  'azd-env-name': environmentName
  workload: 'edi-horizondb'
  purpose: noticeTrial ? 'p3-notice-sql-lab' : 'p3-audit-ddl-lab'
  expiresAt: expiresAt
  runId: runId
}

resource labGroup 'Microsoft.Resources/resourceGroups@2025-04-01' = {
  name: 'rg-${environmentName}'
  location: location
  tags: tags
}

module identities './identity.bicep' = [for role in identityRoles: if (!deploySql) {
  name: 'identity-${role}-${suffix}'
  scope: labGroup
  params: {
    name: 'id-${environmentName}-${role}'
    location: location
    tags: tags
  }
}]

module database '../../../../infra/modules/horizondb.bicep' = if (deploySql) {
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

module network './network.bicep' = if (deploySql) {
  name: 'network-${suffix}'
  scope: labGroup
  params: {
    name: environmentName
    location: location
    tags: tags
    clusterName: clusterName
    clusterId: resourceId(subscription().subscriptionId, labGroup.name, 'Microsoft.HorizonDb/clusters', clusterName)
    allowInstallHttps: allowInstallHttps
  }
  dependsOn: [database]
}

module runner '../../../p2-messaging/infra/modules/runner.bicep' = if (deploySql) {
  name: 'runner-${suffix}'
  scope: labGroup
  params: {
    name: environmentName
    location: location
    tags: tags
    sshPublicKey: sshPublicKey
    runnerSubnetId: network!.outputs.runnerSubnetId
    identityResourceIds: [for role in identityRoles: resourceId(
      subscription().subscriptionId,
      labGroup.name,
      'Microsoft.ManagedIdentity/userAssignedIdentities',
      'id-${environmentName}-${role}'
    )]
  }
}

output AZURE_RESOURCE_GROUP string = labGroup.name
output AZURE_P3_AUDIT_DDL_CLUSTER_NAME string = deploySql ? clusterName : ''
output AZURE_P3_AUDIT_DDL_RUNNER_NAME string = deploySql ? runner!.outputs.name : ''
