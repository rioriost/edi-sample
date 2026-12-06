targetScope = 'resourceGroup'

param name string
param location string
param tags object
param namespaceName string
param storageAccountName string
param principalIds object = {}

var tenants = ['a', 'b']
var roles = [
  { name: 'blob-writer', guid: 'ba92f5b4-2d11-453d-a403-e96b0029c9fe' }
  { name: 'blob-reader', guid: '2a2b9908-6ea1-4ae2-8e65-a410df84e7d1' }
  { name: 'bus-sender', guid: '69a216fc-b8fb-44d8-bc22-1f3c2cd27a39' }
  { name: 'bus-receiver', guid: '4f6d3b9b-027b-4f4c-9142-0e5a2a2247e0' }
]
var tenantGrants = [
  for (tenant, i) in tenants: map(roles, (role, j) => {
    identityName: 'id-${name}-${role.name}-${tenant}'
    roleName: role.name
    tenantIndex: i
    identityIndex: i * length(roles) + j
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', role.guid)
  })
]
var grants = flatten(tenantGrants)
var blobGrants = filter(grants, grant => startsWith(grant.roleName, 'blob-'))
var busGrants = filter(grants, grant => startsWith(grant.roleName, 'bus-'))

resource storageAccount 'Microsoft.Storage/storageAccounts@2025-01-01' = {
  name: storageAccountName
  location: location
  tags: tags
  kind: 'StorageV2'
  sku: {
    name: 'Standard_LRS'
  }
  properties: {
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

resource blobService 'Microsoft.Storage/storageAccounts/blobServices@2025-01-01' existing = {
  parent: storageAccount
  name: 'default'
}

resource rawContainers 'Microsoft.Storage/storageAccounts/blobServices/containers@2025-01-01' = [
  for tenant in tenants: {
    parent: blobService
    name: 'raw-${tenant}'
    properties: {
      publicAccess: 'None'
    }
  }
]

resource serviceBusNamespace 'Microsoft.ServiceBus/namespaces@2024-01-01' existing = {
  name: namespaceName
}

resource outboxQueues 'Microsoft.ServiceBus/namespaces/queues@2024-01-01' = [
  for tenant in tenants: {
    parent: serviceBusNamespace
    name: 'outbox-${tenant}'
    properties: {
      requiresDuplicateDetection: true
      duplicateDetectionHistoryTimeWindow: 'PT10M'
      requiresSession: false
      enablePartitioning: false
      lockDuration: 'PT1M'
      defaultMessageTimeToLive: 'PT1H'
      maxDeliveryCount: 5
      deadLetteringOnMessageExpiration: true
      autoDeleteOnIdle: 'P10675199DT2H48M5.4775807S'
    }
  }
]

resource identities 'Microsoft.ManagedIdentity/userAssignedIdentities@2024-11-30' existing = [
  for grant in grants: {
    name: grant.identityName
  }
]

resource blobAccess 'Microsoft.Authorization/roleAssignments@2022-04-01' = [
  for grant in blobGrants: {
    scope: rawContainers[grant.tenantIndex]
    name: guid(rawContainers[grant.tenantIndex].id, identities[grant.identityIndex].id, grant.roleDefinitionId)
    properties: {
      principalId: empty(principalIds) ? identities[grant.identityIndex].properties.principalId : principalIds[grant.identityName]
      roleDefinitionId: grant.roleDefinitionId
      principalType: 'ServicePrincipal'
    }
  }
]

resource busAccess 'Microsoft.Authorization/roleAssignments@2022-04-01' = [
  for grant in busGrants: {
    scope: outboxQueues[grant.tenantIndex]
    name: guid(outboxQueues[grant.tenantIndex].id, identities[grant.identityIndex].id, grant.roleDefinitionId)
    properties: {
      principalId: empty(principalIds) ? identities[grant.identityIndex].properties.principalId : principalIds[grant.identityName]
      roleDefinitionId: grant.roleDefinitionId
      principalType: 'ServicePrincipal'
    }
  }
]
