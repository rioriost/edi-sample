targetScope = 'subscription'

@allowed(['edi-horizondb-p3-secret-rotation', 'edi-horizondb-p3-cert-rotation'])
param environmentName string

@allowed(['japaneast'])
param location string

@description('UTC deadline tag, not a deletion schedule.')
@minLength(20)
@maxLength(20)
param expiresAt string

@minLength(1)
@maxLength(256)
param runId string

@description('Throwaway SSH public key required for the Linux image; the runner accepts no inbound traffic.')
@minLength(32)
param sshPublicKey string

var suffix = uniqueString(subscription().id, location, environmentName)
var certificateLab = environmentName == 'edi-horizondb-p3-cert-rotation'
var tags = {
  'azd-env-name': environmentName
  workload: 'edi-horizondb'
  purpose: certificateLab ? 'p3-cert-rotation-lab' : 'p3-secret-rotation-lab'
  expiresAt: expiresAt
  runId: runId
}

resource labGroup 'Microsoft.Resources/resourceGroups@2025-04-01' = {
  name: 'rg-${environmentName}'
  location: location
  tags: tags
}

module lab './lab.bicep' = {
  name: 'secret-rotation-${suffix}'
  scope: labGroup
  params: {
    name: environmentName
    location: location
    tags: tags
    vaultName: certificateLab ? 'kvp3crt${suffix}' : 'kvp3rot${suffix}'
    certificateLab: certificateLab
    sshPublicKey: sshPublicKey
  }
}

output AZURE_LAB_RESOURCE_GROUP_NAME string = labGroup.name
output AZURE_LAB_VAULT_NAME string = lab.outputs.vaultName
output AZURE_LAB_RUNNER_NAME string = lab.outputs.runnerName
output AZURE_LAB_WRITER_CLIENT_ID string = lab.outputs.writerClientId
output AZURE_LAB_READER_CLIENT_ID string = lab.outputs.readerClientId
output AZURE_LAB_PRIVATE_IP string = lab.outputs.privateIp
