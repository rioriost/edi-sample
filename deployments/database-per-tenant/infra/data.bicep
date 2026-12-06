param suffix string
param location string
param tags object
param storageName string
param blobSku 'Standard_LRS' | 'Standard_ZRS' | 'Standard_GZRS' | 'Standard_RAGZRS'
param busName string
param tenants ('a' | 'b')[]

var blobWriter = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'ba92f5b4-2d11-453d-a403-e96b0029c9fe')
var blobReader = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '2a2b9908-6ea1-4ae2-8e65-a410df84e7d1')
var busSender = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '69a216fc-b8fb-44d8-bc22-1f3c2cd27a39')
var busReceiver = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4f6d3b9b-027b-4f4c-9142-0e5a2a2247e0')
var purposes = ['db', 'blob-writer', 'blob-reader', 'bus-sender', 'bus-receiver']
var identities = flatten(map(tenants, tenant => map(purposes, purpose => 'id-${suffix}-${tenant}-${purpose}')))
var tieredPrefixes = flatten(map(tenants, tenant => ['raw-${tenant}/', 'archive-${tenant}/verified/']))

resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2024-11-30' = [for name in identities: {
  name: name
  location: location
  tags: tags
}]

resource storage 'Microsoft.Storage/storageAccounts@2025-01-01' = {
  name: storageName
  location: location
  tags: tags
  kind: 'StorageV2'
  sku: {
    name: blobSku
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

resource blobService 'Microsoft.Storage/storageAccounts/blobServices@2025-01-01' existing = {
  parent: storage
  name: 'default'
}

resource raw 'Microsoft.Storage/storageAccounts/blobServices/containers@2025-01-01' = [for tenant in tenants: {
  parent: blobService
  name: 'raw-${tenant}'
  properties: {
    publicAccess: 'None'
  }
}]

resource archive 'Microsoft.Storage/storageAccounts/blobServices/containers@2025-01-01' = [for tenant in tenants: {
  parent: blobService
  name: 'archive-${tenant}'
  properties: {
    publicAccess: 'None'
  }
}]

resource lifecycle 'Microsoft.Storage/storageAccounts/managementPolicies@2025-01-01' = {
  parent: storage
  name: 'default'
  properties: {
    policy: {
      rules: [
        {
          name: 'TierOnlineArchive'
          enabled: true
          type: 'Lifecycle'
          definition: {
            filters: {
              blobTypes: ['blockBlob']
              prefixMatch: tieredPrefixes
            }
            actions: {
              baseBlob: {
                tierToCool: {
                  daysAfterModificationGreaterThan: 30
                }
                tierToCold: {
                  daysAfterModificationGreaterThan: 120
                }
              }
            }
          }
        }
      ]
    }
  }
}

resource bus 'Microsoft.ServiceBus/namespaces@2024-01-01' existing = {
  name: busName
}

resource queues 'Microsoft.ServiceBus/namespaces/queues@2024-01-01' = [for tenant in tenants: {
  parent: bus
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
}]

resource writeRaw 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for (_, i) in tenants: {
  name: guid(raw[i].id, identity[i * length(purposes) + 1].id, blobWriter)
  scope: raw[i]
  properties: {
    principalId: identity[i * length(purposes) + 1].properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: blobWriter
  }
}]

resource readRaw 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for (_, i) in tenants: {
  name: guid(raw[i].id, identity[i * length(purposes) + 2].id, blobReader)
  scope: raw[i]
  properties: {
    principalId: identity[i * length(purposes) + 2].properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: blobReader
  }
}]

resource send 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for (_, i) in tenants: {
  name: guid(queues[i].id, identity[i * length(purposes) + 3].id, busSender)
  scope: queues[i]
  properties: {
    principalId: identity[i * length(purposes) + 3].properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: busSender
  }
}]

resource receive 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for (_, i) in tenants: {
  name: guid(queues[i].id, identity[i * length(purposes) + 4].id, busReceiver)
  scope: queues[i]
  properties: {
    principalId: identity[i * length(purposes) + 4].properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: busReceiver
  }
}]

output tenantIdentities array = [for (name, i) in identities: {
  name: name
  tenant: tenants[i / length(purposes)]
  purpose: purposes[i % length(purposes)]
  resourceId: identity[i].id
  clientId: identity[i].properties.clientId
  principalId: identity[i].properties.principalId
}]
