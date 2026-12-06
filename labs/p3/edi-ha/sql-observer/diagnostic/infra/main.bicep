targetScope = 'subscription'

@allowed(['edi-horizondb-p3-sql-diagnostic'])
param environmentName string

@allowed(['japaneast'])
param location string

@allowed(['identity', 'private', 'install', 'closed', 'ready'])
param deploymentStage string

@minLength(1)
@maxLength(48)
param runId string

@minLength(20)
@maxLength(20)
param expiresAt string

param bootstrapPrincipalId string = ''
param sshPublicKey string = ''
param endpointIpv4 string = ''

var suffix = uniqueString(subscription().id, location, environmentName)
var clusterName = 'azhdp3sqldiag${suffix}'
var bootstrapName = 'id-edi-horizondb-p3-edi-ha-bootstrap'
var bootstrapResourceId = resourceId(subscription().subscriptionId, labGroup.name, 'Microsoft.ManagedIdentity/userAssignedIdentities', bootstrapName)
var vmName = 'vm-${environmentName}'
var runnerIp = '10.65.0.4'
var runnerSubnetId = '${resourceId(subscription().subscriptionId, labGroup.name, 'Microsoft.Network/virtualNetworks', 'vnet-${environmentName}')}/subnets/snet-runner'
var tags = {
  'azd-env-name': environmentName
  workload: 'edi-horizondb'
  purpose: 'p3-sql-diagnostic'
  runId: runId
  expiresAt: expiresAt
}
var privateStage = deploymentStage == 'private'
var installStage = deploymentStage == 'install'
var closedStage = deploymentStage == 'closed'
var readyStage = deploymentStage == 'ready'

resource labGroup 'Microsoft.Resources/resourceGroups@2025-04-01' = {
  name: 'rg-${environmentName}'
  location: location
  tags: union(tags, { sqlDiagnosticStage: deploymentStage })
}

module bootstrap '../../../../audit-ddl/infra/identity.bicep' = if (deploymentStage == 'identity') {
  name: 'identity-${suffix}'
  scope: labGroup
  params: {
    name: bootstrapName
    location: location
    tags: tags
  }
}

module database '../../../../../../infra/modules/horizondb.bicep' = if (privateStage) {
  name: 'database-${suffix}'
  scope: labGroup
  params: {
    name: clusterName
    location: location
    tags: tags
    entraAdminObjectId: bootstrapPrincipalId
    entraAdminPrincipalName: bootstrapName
    entraAdminPrincipalType: 'ServicePrincipal'
  }
}

module rules './runner-rules.bicep' = if (privateStage || installStage || closedStage) {
  name: 'runner-rules-${suffix}'
  scope: labGroup
  params: {
    name: environmentName
    location: location
    tags: tags
    runnerIp: runnerIp
    endpointIpv4: privateStage ? '' : endpointIpv4
    allowTransfer: installStage
  }
}

module network './network.bicep' = if (privateStage) {
  name: 'network-${suffix}'
  scope: labGroup
  params: {
    name: environmentName
    location: location
    tags: tags
    clusterName: clusterName
    clusterId: resourceId(subscription().subscriptionId, labGroup.name, 'Microsoft.HorizonDb/clusters', clusterName)
  }
  dependsOn: [database, rules]
}

module runner './runner.bicep' = if (installStage || readyStage) {
  name: 'runner-${suffix}'
  scope: labGroup
  params: {
    name: vmName
    location: location
    tags: tags
    nicName: 'nic-${environmentName}-runner'
    subnetResourceId: runnerSubnetId
    privateIpv4: runnerIp
    sshPublicKey: sshPublicKey
    adminUsername: 'labrunner'
    bootstrapResourceId: readyStage ? bootstrapResourceId : ''
  }
  dependsOn: [rules]
}

output AZURE_RESOURCE_GROUP string = labGroup.name
output AZURE_P3_SQL_DIAGNOSTIC_CLUSTER_NAME string = clusterName
output AZURE_P3_SQL_DIAGNOSTIC_VM_NAME string = vmName
