targetScope = 'subscription'

@allowed(['edi-horizondb-p3-edi-runtime'])
param environmentName string

@allowed(['japaneast'])
param location string

@minLength(25)
@maxLength(25)
param runId string

@minLength(20)
@maxLength(20)
param expiresAt string

@minLength(68)
param sshPublicKey string

param adminUsername string

@allowed(['compatibility', 'trace-records'])
param probeMode string

var tags = {
  'azd-env-name': environmentName
  workload: 'edi-horizondb'
  purpose: 'p3-edi-runtime'
  runId: runId
  probeMode: probeMode
  expiresAt: expiresAt
}

resource group 'Microsoft.Resources/resourceGroups@2025-04-01' = {
  name: 'rg-${environmentName}'
  location: location
  tags: tags
}

module runtime 'vm.bicep' = {
  name: 'edi-image-runtime'
  scope: group
  params: {
    location: location
    tags: tags
    runId: runId
    probeMode: probeMode
    sshPublicKey: sshPublicKey
    adminUsername: adminUsername
  }
}

output AZURE_RESOURCE_GROUP string = group.name
output AZURE_P3_RUNTIME_VM_ID string = runtime.outputs.vmId
