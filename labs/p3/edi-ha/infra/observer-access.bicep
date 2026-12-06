targetScope = 'resourceGroup'

param name string
param storageAccountName string
param namespaceName string
param principalIds { *: string }

var blobReader = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '2a2b9908-6ea1-4ae2-8e65-a410df84e7d1')
var busReceiver = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4f6d3b9b-027b-4f4c-9142-0e5a2a2247e0')

resource rawContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2025-01-01' existing = {
  name: '${storageAccountName}/default/raw-a'
}

resource outboxQueue 'Microsoft.ServiceBus/namespaces/queues@2024-01-01' existing = {
  name: '${namespaceName}/outbox-a'
}

resource blobObserver 'Microsoft.ManagedIdentity/userAssignedIdentities@2024-11-30' existing = {
  name: 'id-${name}-blob-observer-a'
}

resource busObserver 'Microsoft.ManagedIdentity/userAssignedIdentities@2024-11-30' existing = {
  name: 'id-${name}-bus-observer-a'
}

resource observerBlobRead 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: rawContainer
  name: guid(rawContainer.id, blobObserver.id, blobReader)
  properties: {
    principalId: principalIds['id-${name}-blob-observer-a']
    principalType: 'ServicePrincipal'
    roleDefinitionId: blobReader
  }
}

resource observerBusRead 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: outboxQueue
  name: guid(outboxQueue.id, busObserver.id, busReceiver)
  properties: {
    principalId: principalIds['id-${name}-bus-observer-a']
    principalType: 'ServicePrincipal'
    roleDefinitionId: busReceiver
  }
}
