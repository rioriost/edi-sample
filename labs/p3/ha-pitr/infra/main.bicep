targetScope = 'subscription'

@allowed(['edi-horizondb-p3-ha-pitr'])
param environmentName string

@allowed(['japaneast'])
param location string

@allowed(['identities', 'sql'])
param deploymentStage string

@description('Non-secret ARM object ID of the lab bootstrap identity, resolved in the identities stage.')
@minLength(36)
@maxLength(36)
param bootstrapPrincipalId string

@minLength(1)
@maxLength(256)
param labOwner string

@description('UTC deadline tag, not a deletion schedule.')
@minLength(20)
@maxLength(20)
param expiresAt string

@description('Throwaway OpenSSH public key; required only in the sql stage. SSH is not reachable.')
param sshPublicKey string = ''

@description('Temporary Internet TCP/443 for dependency installation only. Close before data tests.')
param allowInstallHttps bool = false

var suffix = uniqueString(subscription().id, location, environmentName)
var bootstrapName = 'id-${environmentName}-bootstrap'
var deploySql = deploymentStage == 'sql'
var tags = {
  'azd-env-name': environmentName
  workload: 'edi-horizondb'
  purpose: 'p3-ha-pitr-source-lab'
  owner: labOwner
  expiresAt: expiresAt
}

resource labGroup 'Microsoft.Resources/resourceGroups@2025-04-01' = {
  name: 'rg-${environmentName}'
  location: location
  tags: tags
}

module identities './identity.bicep' = if (!deploySql) {
  name: 'identity-${suffix}'
  scope: labGroup
  params: {
    name: bootstrapName
    location: location
    tags: tags
  }
}

module source './source.bicep' = if (deploySql) {
  name: 'ha-source-${suffix}'
  scope: labGroup
  params: {
    environmentName: environmentName
    clusterName: 'azhdp3ha${suffix}'
    location: location
    tags: tags
    bootstrapName: bootstrapName
    bootstrapPrincipalId: bootstrapPrincipalId
    sshPublicKey: sshPublicKey
    allowInstallHttps: allowInstallHttps
  }
}

output AZURE_RESOURCE_GROUP string = labGroup.name
output AZURE_P3_HA_PITR_BOOTSTRAP_NAME string = bootstrapName
output AZURE_P3_HA_PITR_BOOTSTRAP_ID string = resourceId(subscription().subscriptionId, labGroup.name, 'Microsoft.ManagedIdentity/userAssignedIdentities', bootstrapName)
output AZURE_P3_HA_PITR_BOOTSTRAP_PRINCIPAL_ID string = deploySql ? bootstrapPrincipalId : identities!.outputs.principalId
output AZURE_HORIZONDB_CLUSTER_NAME string = deploySql ? source!.outputs.clusterName : ''
output AZURE_P3_HA_PITR_CLUSTER_ID string = deploySql ? source!.outputs.clusterId : ''
output AZURE_P3_HA_PITR_POOL_ID string = deploySql ? source!.outputs.poolId : ''
output AZURE_P3_HA_PITR_VNET_ID string = deploySql ? source!.outputs.vnetId : ''
output AZURE_P3_HA_PITR_PRIVATE_ENDPOINT_ID string = deploySql ? source!.outputs.privateEndpointId : ''
output AZURE_P3_HA_PITR_PRIVATE_ENDPOINT_NIC_NAME string = deploySql ? source!.outputs.privateEndpointNicName : ''
output AZURE_P3_HA_PITR_PRIVATE_DNS_ZONE_ID string = deploySql ? source!.outputs.privateDnsZoneId : ''
output AZURE_P3_HA_PITR_RUNNER_NAME string = deploySql ? source!.outputs.runnerName : ''
