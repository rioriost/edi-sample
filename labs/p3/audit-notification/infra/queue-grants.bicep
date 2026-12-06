targetScope = 'resourceGroup'

param name string
@minLength(25)
@maxLength(25)
param namespaceName string
@minLength(36)
@maxLength(36)
param senderPrincipalId string
@minLength(36)
@maxLength(36)
param receiverPrincipalId string

resource broker 'Microsoft.ServiceBus/namespaces@2024-01-01' existing = {
  name: namespaceName
}

resource queue 'Microsoft.ServiceBus/namespaces/queues@2024-01-01' existing = {
  parent: broker
  name: 'p3-audit-notices'
}

resource sender 'Microsoft.ManagedIdentity/userAssignedIdentities@2024-11-30' existing = {
  name: 'id-${name}-sender'
}

resource receiver 'Microsoft.ManagedIdentity/userAssignedIdentities@2024-11-30' existing = {
  name: 'id-${name}-receiver'
}

var sendRole = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '69a216fc-b8fb-44d8-bc22-1f3c2cd27a39')
var receiveRole = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4f6d3b9b-027b-4f4c-9142-0e5a2a2247e0')

resource send 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: queue
  name: guid(queue.id, sender.id, sendRole)
  properties: {
    roleDefinitionId: sendRole
    principalId: senderPrincipalId
    principalType: 'ServicePrincipal'
  }
}

resource receive 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: queue
  name: guid(queue.id, receiver.id, receiveRole)
  properties: {
    roleDefinitionId: receiveRole
    principalId: receiverPrincipalId
    principalType: 'ServicePrincipal'
  }
}
