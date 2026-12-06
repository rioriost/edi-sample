targetScope = 'subscription'

@allowed(['edi-horizondb-p3-edi-calibration'])
param environmentName string

@allowed(['japaneast'])
param location string

@minLength(24)
@maxLength(24)
param runId string

@minLength(20)
@maxLength(20)
param expiresAt string

@minLength(68)
param sshPublicKey string

var tags = {
  'azd-env-name': environmentName
  workload: 'edi-horizondb'
  purpose: 'p3-edi-calibration'
  runId: runId
  expiresAt: expiresAt
}

resource group 'Microsoft.Resources/resourceGroups@2025-04-01' = {
  name: 'rg-${environmentName}'
  location: location
  tags: tags
}

module pair 'pair.bicep' = {
  name: 'calibration-pair'
  scope: group
  params: {
    name: environmentName
    location: location
    tags: tags
    sshPublicKey: sshPublicKey
  }
}

output AZURE_RESOURCE_GROUP string = group.name
output AZURE_P3_CALIBRATION_EMITTER_ID string = pair.outputs.emitter
output AZURE_P3_CALIBRATION_OBSERVER_ID string = pair.outputs.observer
