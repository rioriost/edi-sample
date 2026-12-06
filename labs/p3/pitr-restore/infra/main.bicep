targetScope = 'subscription'

@allowed(['japaneast'])
param location string

@description('Verified existing HorizonDB source in the dedicated P3 HA/PITR resource group.')
@minLength(21)
@maxLength(21)
param sourceClusterName string

@description('UTC point between the two committed fixture markers, checked against the live backup window.')
@minLength(20)
@maxLength(20)
param pointInTimeUtc string

@description('Verified object ID of the lab-only bootstrap UAMI.')
@minLength(36)
@maxLength(36)
param bootstrapPrincipalId string

@minLength(20)
@maxLength(20)
param expiresAt string

var labName = 'edi-horizondb-p3-ha-pitr'
var suffix = substring(sourceClusterName, 8, 13)
resource group 'Microsoft.Resources/resourceGroups@2025-04-01' existing = {
  name: 'rg-${labName}'
}

module restored './target.bicep' = {
  name: 'pitr-restore-${suffix}'
  scope: group
  params: {
    labName: labName
    clusterName: 'azhdp3restore${suffix}'
    sourceClusterName: sourceClusterName
    location: location
    pointInTimeUtc: pointInTimeUtc
    bootstrapPrincipalId: bootstrapPrincipalId
    tags: {
      'azd-env-name': labName
      workload: 'edi-horizondb'
      purpose: 'p3-ha-pitr-restore-lab'
      expiresAt: expiresAt
    }
  }
}

output AZURE_RESOURCE_GROUP string = group.name
output AZURE_P3_PITR_CLUSTER_ID string = restored.outputs.clusterId
output AZURE_P3_PITR_PRIVATE_ENDPOINT_ID string = restored.outputs.privateEndpointId
