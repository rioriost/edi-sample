targetScope = 'subscription'

@allowed(['edi-horizondb-p3-audit-export'])
param environmentName string

@allowed(['japaneast'])
param location string

@description('Active test deadline in UTC (YYYY-MM-DDTHH:MM:SSZ); does not trigger deletion.')
@minLength(20)
@maxLength(20)
param expiresAt string

@description('Unique synthetic test run ID for tagging only; does not change resource names.')
@minLength(1)
@maxLength(256)
param runId string

@description('Throwaway OpenSSH public key required for provisioning; inbound SSH is denied.')
@minLength(32)
param sshPublicKey string

@description('Temporarily allow Internet TCP/443 for installations only. Reapply false and verify before supplying any fixture data.')
param allowInstallHttps bool = false

var suffix = uniqueString(subscription().id, location, environmentName)
var tags = {
  'azd-env-name': environmentName
  workload: 'edi-horizondb'
  purpose: 'p3-audit-export-lab'
  expiresAt: expiresAt
  runId: runId
}

resource labGroup 'Microsoft.Resources/resourceGroups@2025-04-01' = {
  name: 'rg-${environmentName}'
  location: location
  tags: tags
}

module lab '../../audit-worm/infra/lab.bicep' = {
  name: 'audit-export-${suffix}'
  scope: labGroup
  params: {
    name: environmentName
    location: location
    tags: tags
    storageAccountName: 'stp3exp${suffix}'
    sshPublicKey: sshPublicKey
    exporterIntegration: true
    allowInstallHttps: allowInstallHttps
  }
}

output AZURE_LAB_RESOURCE_GROUP_NAME string = labGroup.name
output AZURE_LAB_STORAGE_ACCOUNT_NAME string = lab.outputs.storageAccountName
output AZURE_LAB_RUNNER_NAME string = lab.outputs.runnerName
output AZURE_LAB_WRITER_CLIENT_ID string = lab.outputs.writerClientId
output AZURE_LAB_READER_CLIENT_ID string = lab.outputs.readerClientId
output AZURE_LAB_PRIVATE_ENDPOINT_NAME string = lab.outputs.privateEndpointName
output AZURE_LAB_BLOB_PRIVATE_IP string = lab.outputs.blobPrivateIp
@description('Retain this exact role ID; confirm its deletion separately from the resource group.')
output AZURE_LAB_WRITER_ROLE_DEFINITION_ID string = lab.outputs.writerRoleDefinitionId
