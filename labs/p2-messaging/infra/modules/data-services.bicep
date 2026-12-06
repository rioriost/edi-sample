targetScope = 'resourceGroup'

param name string

@description('Azure region of the disposable lab resources; must match the private endpoint subnet region.')
@minLength(1)
param location string

@description('Globally unique name of the new lab storage account (lowercase letters and digits).')
@minLength(3)
@maxLength(24)
param storageAccountName string

@description('Name of the lab Service Bus namespace from the namespace module.')
@minLength(6)
@maxLength(50)
param serviceBusNamespaceName string

@description('Full resource ID of that namespace, consumed from the namespace deployment output.')
param serviceBusNamespaceId string

@description('Name of the Blob private endpoint in the dedicated lab resource group.')
@minLength(2)
@maxLength(64)
param blobPrivateEndpointName string

@description('Distinct name of the Service Bus private endpoint in the dedicated lab resource group.')
@minLength(2)
@maxLength(64)
param serviceBusPrivateEndpointName string

@description('Full resource ID of the existing private endpoint subnet in this lab resource group.')
@minLength(1)
param privateEndpointSubnetId string

@description('Full ID of the existing privatelink.blob.core.windows.net zone in this lab resource group, linked to the lab VNet.')
@minLength(1)
param blobPrivateDnsZoneId string

@description('Full IDs of the one or two required Service Bus DNS zones, linked only to the lab VNet.')
@minLength(1)
@maxLength(2)
param serviceBusPrivateDnsZoneIds array

@description('Common tags for the storage account, identities and private endpoints.')
param tags object

var labTenants = ['a', 'b']

// Use native Storage resources to avoid evaluating key outputs.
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
  for tenant in labTenants: {
    parent: blobService
    name: 'raw-${tenant}'
    properties: {
      publicAccess: 'None'
    }
  }
]

resource serviceBusNamespace 'Microsoft.ServiceBus/namespaces@2024-01-01' existing = {
  name: serviceBusNamespaceName
}

resource outboxQueues 'Microsoft.ServiceBus/namespaces/queues@2024-01-01' = [
  for tenant in labTenants: {
    parent: serviceBusNamespace
    name: 'outbox-${tenant}'
    properties: {
      // The publisher must reuse the same MessageId on retry; this window is not a delivery guarantee.
      requiresDuplicateDetection: true
      duplicateDetectionHistoryTimeWindow: 'PT10M'
      requiresSession: false
      enablePartitioning: false
      lockDuration: 'PT1M'
      defaultMessageTimeToLive: 'PT1H'
      maxDeliveryCount: 5
      deadLetteringOnMessageExpiration: true
      autoDeleteOnIdle: 'P10675199DT2H48M5.4775807S' // TimeSpan.MaxValue disables idle deletion.
    }
  }
]

// Blob Data Contributor includes container/blob delete and overwrite. The lab writer
// uses conditional create and read only; the broader built-in role is scoped to one container.
var roles = [
  {
    name: 'blob-writer'
    guid: 'ba92f5b4-2d11-453d-a403-e96b0029c9fe'
  }
  {
    name: 'blob-reader'
    guid: '2a2b9908-6ea1-4ae2-8e65-a410df84e7d1'
  }
  {
    name: 'bus-sender'
    guid: '69a216fc-b8fb-44d8-bc22-1f3c2cd27a39'
  }
  {
    name: 'bus-receiver'
    guid: '4f6d3b9b-027b-4f4c-9142-0e5a2a2247e0'
  }
]

var tenantGrants = [
  for (tenant, i) in labTenants: map(roles, (role, j) => {
    key: '${role.name}-${tenant}'
    tenantIndex: i
    identityIndex: i * length(roles) + j
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', role.guid)
  })
]
var grants = flatten(tenantGrants)
var blobGrants = filter(grants, grant => startsWith(grant.key, 'blob-'))
var busGrants = filter(grants, grant => startsWith(grant.key, 'bus-'))

resource identities 'Microsoft.ManagedIdentity/userAssignedIdentities@2024-11-30' = [
  for grant in grants: {
    name: 'id-${name}-${grant.key}'
    location: location
    tags: tags
  }
]

// UAMI resource IDs keep assignment names predictable in what-if before principal IDs exist.
resource blobAccess 'Microsoft.Authorization/roleAssignments@2022-04-01' = [
  for grant in blobGrants: {
    scope: rawContainers[grant.tenantIndex]
    name: guid(rawContainers[grant.tenantIndex].id, identities[grant.identityIndex].id, grant.roleDefinitionId)
    properties: {
      principalId: identities[grant.identityIndex].properties.principalId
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
      principalId: identities[grant.identityIndex].properties.principalId
      roleDefinitionId: grant.roleDefinitionId
      principalType: 'ServicePrincipal'
    }
  }
]

// Zone groups manage A records in the supplied zones. Never pass shared or out-of-scope resources.
var privateLinkTargets = [
  {
    name: blobPrivateEndpointName
    resourceId: storageAccount.id
    groupId: 'blob'
    privateDnsZoneIds: [blobPrivateDnsZoneId]
  }
  {
    name: serviceBusPrivateEndpointName
    resourceId: serviceBusNamespaceId
    groupId: 'namespace'
    privateDnsZoneIds: serviceBusPrivateDnsZoneIds
  }
]

module privateEndpoints 'br/public:avm/res/network/private-endpoint:0.12.2' = [
  for target in privateLinkTargets: {
    name: 'pe-${uniqueString(deployment().name, target.name)}'
    params: {
      name: target.name
      location: location
      tags: tags
      enableTelemetry: false
      subnetResourceId: privateEndpointSubnetId
      privateLinkServiceConnections: [
        {
          name: target.name
          properties: {
            privateLinkServiceId: target.resourceId
            groupIds: [target.groupId]
          }
        }
      ]
      privateDnsZoneGroup: {
        name: 'default'
        privateDnsZoneGroupConfigs: map(target.privateDnsZoneIds, zoneId => {
          name: '${target.groupId}-${uniqueString(zoneId)}'
          privateDnsZoneResourceId: zoneId
        })
      }
    }
  }
]

output storageAccountName string = storageAccount.name
output storageAccountId string = storageAccount.id
output serviceBusNamespaceName string = serviceBusNamespace.name
output serviceBusNamespaceId string = serviceBusNamespaceId
output rawContainerIds object = {
  'raw-a': rawContainers[0].id
  'raw-b': rawContainers[1].id
}
output outboxQueueIds object = {
  'outbox-a': outboxQueues[0].id
  'outbox-b': outboxQueues[1].id
}
output blobPrivateEndpointId string = privateEndpoints[0].outputs.resourceId
output serviceBusPrivateEndpointId string = privateEndpoints[1].outputs.resourceId
output identities array = [
  for (grant, i) in grants: {
    key: grant.key
    clientId: identities[i].properties.clientId
    resourceId: identities[i].id
  }
]
