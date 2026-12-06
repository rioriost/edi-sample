targetScope = 'resourceGroup'

param accountName string
param accessPins string

var pins = json(accessPins)
var blobRead = 'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read'
var noList = '!(ActionMatches{\'${blobRead}\'} AND SubOperationMatches{\'Blob.List\'})'
var readerIds = [pins.readback.principalId, pins.monitor.principalId]

resource account 'Microsoft.Storage/storageAccounts@2025-01-01' existing = {
  name: accountName
}

resource blob 'Microsoft.Storage/storageAccounts/blobServices@2025-01-01' existing = {
  parent: account
  name: 'default'
}

resource container 'Microsoft.Storage/storageAccounts/blobServices/containers@2025-01-01' existing = {
  parent: blob
  name: 'p3-audit-notices'
}

resource createRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: pins.createRoleId
  properties: {
    roleName: 'p3-audit-notices-create-${pins.createRoleId}'
    description: 'Create new objects in the P3 audit notice trial.'
    type: 'CustomRole'
    assignableScopes: [resourceGroup().id]
    permissions: [
      {
        actions: []
        notActions: []
        dataActions: ['Microsoft.Storage/storageAccounts/blobServices/containers/blobs/add/action']
        notDataActions: []
      }
    ]
  }
}

resource readRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: pins.readRoleId
  properties: {
    roleName: 'p3-audit-notices-read-${pins.readRoleId}'
    description: 'Read known objects in the P3 audit notice trial. Grants must exclude Blob.List.'
    type: 'CustomRole'
    assignableScopes: [resourceGroup().id]
    permissions: [
      {
        actions: []
        notActions: []
        dataActions: [blobRead]
        notDataActions: []
      }
    ]
  }
}

resource publisher 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(container.id, pins.publisher.principalId, createRole.id)
  scope: container
  properties: {
    principalId: pins.publisher.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: createRole.id
  }
}

resource readers 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for principalId in readerIds: {
  name: guid(container.id, principalId, readRole.id)
  scope: container
  properties: {
    principalId: principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: readRole.id
    condition: noList
    conditionVersion: '2.0'
  }
}]
