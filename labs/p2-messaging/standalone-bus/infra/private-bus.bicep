targetScope = 'resourceGroup'

param name string
param location string
param tags object
param namespaceName string
param deployRoute bool
param principalIds object

var tenants = ['a', 'b']
var roles = ['sender', 'receiver']
var roleGuids = {
  sender: '69a216fc-b8fb-44d8-bc22-1f3c2cd27a39'
  receiver: '4f6d3b9b-027b-4f4c-9142-0e5a2a2247e0'
}
var tenantWorkloads = [
  for (tenant, i) in tenants: map(roles, role => {
    suffix: '${role}-${tenant}'
    tenantIndex: i
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roleGuids[role])
  })
]
var workloads = flatten(tenantWorkloads)

resource broker 'Microsoft.ServiceBus/namespaces@2024-01-01' existing = {
  name: namespaceName
}

resource queues 'Microsoft.ServiceBus/namespaces/queues@2024-01-01' = [
  for tenant in tenants: if (deployRoute) {
    parent: broker
    name: 'outbox-${tenant}'
    properties: {
      requiresDuplicateDetection: true
      duplicateDetectionHistoryTimeWindow: 'PT10M'
      requiresSession: false
      enablePartitioning: false
      maxMessageSizeInKilobytes: 1024
      maxSizeInMegabytes: 1024
      lockDuration: 'PT1M'
      defaultMessageTimeToLive: 'PT1H'
      maxDeliveryCount: 5
      deadLetteringOnMessageExpiration: true
      autoDeleteOnIdle: 'P10675199DT2H48M5.4775807S'
    }
  }
]

resource identities 'Microsoft.ManagedIdentity/userAssignedIdentities@2024-11-30' = [
  for workload in workloads: if (deployRoute) {
    name: 'id-${name}-${workload.suffix}'
    location: location
    tags: tags
    properties: { isolationScope: 'None' }
  }
]

resource network 'Microsoft.Network/virtualNetworks@2024-05-01' = if (deployRoute) {
  name: 'vnet-${name}'
  location: location
  tags: tags
  properties: {
    addressSpace: { addressPrefixes: ['10.77.0.0/24'] }
    privateEndpointVNetPolicies: 'Disabled'
    subnets: [
      {
        name: 'snet-endpoints'
        properties: {
          addressPrefix: '10.77.0.0/27'
          defaultOutboundAccess: false
          privateEndpointNetworkPolicies: 'Disabled'
        }
      }
    ]
  }
}

resource zone 'Microsoft.Network/privateDnsZones@2024-06-01' = if (deployRoute) {
  name: 'privatelink.servicebus.windows.net'
  location: 'global'
  tags: tags
}

resource link 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = if (deployRoute) {
  parent: zone
  name: 'link-${name}'
  location: 'global'
  tags: tags
  properties: {
    virtualNetwork: { id: network.id }
    registrationEnabled: false
    resolutionPolicy: 'Default'
  }
}

resource endpoint 'Microsoft.Network/privateEndpoints@2025-05-01' = if (deployRoute) {
  name: 'pe-${name}'
  location: location
  tags: tags
  properties: {
    ipVersionType: 'IPv4'
    subnet: { id: '${network.id}/subnets/snet-endpoints' }
    privateLinkServiceConnections: [
      {
        name: 'servicebus'
        properties: {
          privateLinkServiceId: broker.id
          groupIds: ['namespace']
        }
      }
    ]
  }
}

resource zoneGroup 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2025-05-01' = if (deployRoute) {
  parent: endpoint
  name: 'default'
  properties: {
    privateDnsZoneConfigs: [
      { name: 'servicebus', properties: { privateDnsZoneId: zone.id } }
    ]
  }
  dependsOn: [link]
}

resource liveQueues 'Microsoft.ServiceBus/namespaces/queues@2024-01-01' existing = [
  for tenant in tenants: {
    parent: broker
    name: 'outbox-${tenant}'
  }
]

resource grants 'Microsoft.Authorization/roleAssignments@2022-04-01' = [
  for workload in workloads: if (!deployRoute) {
    scope: liveQueues[workload.tenantIndex]
    name: guid(liveQueues[workload.tenantIndex].id, workload.roleDefinitionId, principalIds[workload.suffix])
    properties: {
      roleDefinitionId: workload.roleDefinitionId
      principalType: 'ServicePrincipal'
      principalId: principalIds[workload.suffix]
    }
  }
]
