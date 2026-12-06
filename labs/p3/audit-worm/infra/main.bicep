targetScope = 'subscription'

@allowed(['edi-horizondb-p3-audit-worm'])
param environmentName string

@allowed(['japaneast'])
param location string

@description('Active test deadline in UTC (YYYY-MM-DDTHH:MM:SSZ); does not trigger deletion or change retention.')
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

var suffix = uniqueString(subscription().id, location, environmentName)
var tags = {
  'azd-env-name': environmentName
  workload: 'edi-horizondb'
  purpose: 'p3-audit-worm-lab'
  expiresAt: expiresAt
  runId: runId
}

resource labGroup 'Microsoft.Resources/resourceGroups@2025-04-01' = {
  name: 'rg-${environmentName}'
  location: location
  tags: tags
}

module lab './lab.bicep' = {
  name: 'audit-worm-${suffix}'
  scope: labGroup
  params: {
    name: environmentName
    location: location
    tags: tags
    storageAccountName: 'stp3worm${suffix}'
    sshPublicKey: sshPublicKey
  }
}

output AZURE_LAB_RESOURCE_GROUP_NAME string = labGroup.name
output AZURE_LAB_STORAGE_ACCOUNT_NAME string = lab.outputs.storageAccountName
output AZURE_LAB_RUNNER_NAME string = lab.outputs.runnerName
output AZURE_LAB_WRITER_CLIENT_ID string = lab.outputs.writerClientId
output AZURE_LAB_READER_CLIENT_ID string = lab.outputs.readerClientId
output AZURE_LAB_PRIVATE_ENDPOINT_NAME string = lab.outputs.privateEndpointName
