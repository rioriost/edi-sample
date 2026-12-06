targetScope = 'resourceGroup'

param name string
param location string
param tags object
param environmentName string

// Keep container-level WORM separate: this repeatable template never PUTs or locks a policy.
resource account 'Microsoft.Storage/storageAccounts@2025-01-01' = {
  name: name
  location: location
  tags: tags
  kind: 'StorageV2'
  sku: {
    name: 'Standard_LRS'
  }
  properties: {
    accessTier: 'Hot'
    publicNetworkAccess: 'Disabled'
    networkAcls: {
      bypass: 'None'
      defaultAction: 'Deny'
    }
    allowBlobPublicAccess: false
    allowSharedKeyAccess: false
    defaultToOAuthAuthentication: true
    supportsHttpsTrafficOnly: true
    minimumTlsVersion: 'TLS1_2'
    allowCrossTenantReplication: false
    encryption: {
      keySource: 'Microsoft.Storage'
      requireInfrastructureEncryption: true
    }
  }
}

resource blobService 'Microsoft.Storage/storageAccounts/blobServices@2025-01-01' = {
  parent: account
  name: 'default'
  properties: {
    isVersioningEnabled: false
    deleteRetentionPolicy: {
      enabled: false
    }
    containerDeleteRetentionPolicy: {
      enabled: false
    }
  }
}

var containerNames = ['audit-worm', 'audit-control', 'audit-unrelated']

resource containers 'Microsoft.Storage/storageAccounts/blobServices/containers@2025-01-01' = [for container in containerNames: {
  parent: blobService
  name: container
  properties: {
    publicAccess: 'None'
  }
}]

var blobAction = 'Microsoft.Storage/storageAccounts/blobServices/containers/blobs'
var profiles = [
  { role: 'exporter', label: 'blob-write-only', dataActions: ['${blobAction}/write'] }
  { role: 'blob-reader', label: 'blob-read-only', dataActions: ['${blobAction}/read'] }
  { role: 'blob-probe', label: 'blob-retention-probe', dataActions: ['${blobAction}/read', '${blobAction}/write', '${blobAction}/delete'] }
]

resource principals 'Microsoft.ManagedIdentity/userAssignedIdentities@2024-11-30' existing = [for profile in profiles: {
  name: 'id-${environmentName}-${profile.role}'
}]

resource definitions 'Microsoft.Authorization/roleDefinitions@2022-04-01' = [for profile in profiles: {
  name: guid(resourceGroup().id, '${environmentName}-${profile.label}')
  properties: {
    roleName: '${environmentName}-${profile.label}-${uniqueString(resourceGroup().id)}'
    description: 'Synthetic audit WORM joint lab: ${profile.label}.'
    type: 'CustomRole'
    assignableScopes: [resourceGroup().id]
    permissions: [
      {
        actions: []
        notActions: []
        dataActions: profile.dataActions
        notDataActions: []
      }
    ]
  }
}]

var grants = [
  { name: 'exporter-worm', container: 0, profile: 0 }
  { name: 'reader-worm', container: 0, profile: 1 }
  { name: 'probe-worm', container: 0, profile: 2 }
  { name: 'probe-control', container: 1, profile: 2 }
]

resource assignments 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for grant in grants: {
  scope: containers[grant.container]
  name: guid(containers[grant.container].id, principals[grant.profile].id, definitions[grant.profile].id)
  properties: {
    principalId: principals[grant.profile].properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: definitions[grant.profile].id
  }
}]

output blobUrl string = 'https://${name}.blob.${environment().suffixes.storage}'
output wormContainer string = containerNames[0]
output wormContainerId string = containers[0].id
output controlContainer string = containerNames[1]
output controlContainerId string = containers[1].id
output unrelatedContainer string = containerNames[2]
output unrelatedContainerId string = containers[2].id
output roleDefinitionIds object = {
  exporter: definitions[0].id
  'blob-reader': definitions[1].id
  'blob-probe': definitions[2].id
}
// Construct these IDs at the declared scopes; indexing .id on a loop over indexed scopes emits copyIndex outside its loop.
var assignmentType = 'Microsoft.Authorization/roleAssignments'
output roleAssignmentIds object = {
  'exporter-worm': extensionResourceId(containers[0].id, assignmentType, assignments[0].name)
  'reader-worm': extensionResourceId(containers[0].id, assignmentType, assignments[1].name)
  'probe-worm': extensionResourceId(containers[0].id, assignmentType, assignments[2].name)
  'probe-control': extensionResourceId(containers[1].id, assignmentType, assignments[3].name)
}
