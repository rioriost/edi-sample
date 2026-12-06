targetScope = 'resourceGroup'

param name string
param location string
param tags object
@minLength(25)
@maxLength(25)
param namespaceName string

resource broker 'Microsoft.ServiceBus/namespaces@2024-01-01' existing = {
  name: namespaceName
}

resource queue 'Microsoft.ServiceBus/namespaces/queues@2024-01-01' = {
  parent: broker
  name: 'p3-audit-notices'
  properties: {
    requiresSession: false
    requiresDuplicateDetection: false
    duplicateDetectionHistoryTimeWindow: 'PT10M'
    enablePartitioning: false
    maxMessageSizeInKilobytes: 1024
    maxSizeInMegabytes: 1024
    lockDuration: 'PT1M'
    defaultMessageTimeToLive: 'P1D'
    maxDeliveryCount: 5
    deadLetteringOnMessageExpiration: true
    autoDeleteOnIdle: 'P10675199DT2H48M5.4775807S'
  }
}

resource sender 'Microsoft.ManagedIdentity/userAssignedIdentities@2024-11-30' = {
  name: 'id-${name}-sender'
  location: location
  tags: tags
  properties: {
    isolationScope: 'None'
  }
}

resource receiver 'Microsoft.ManagedIdentity/userAssignedIdentities@2024-11-30' = {
  name: 'id-${name}-receiver'
  location: location
  tags: tags
  properties: {
    isolationScope: 'None'
  }
}

resource network 'Microsoft.Network/virtualNetworks@2024-05-01' = {
  name: 'vnet-${name}'
  location: location
  tags: tags
  properties: {
    addressSpace: { addressPrefixes: ['10.76.0.0/24'] }
    privateEndpointVNetPolicies: 'Disabled'
    subnets: [
      {
        name: 'snet-endpoints'
        properties: {
          addressPrefix: '10.76.0.0/27'
          defaultOutboundAccess: false
          privateEndpointNetworkPolicies: 'Disabled'
        }
      }
    ]
  }
}

resource zone 'Microsoft.Network/privateDnsZones@2024-06-01' = {
  name: 'privatelink.servicebus.windows.net'
  location: 'global'
  tags: tags
}

resource link 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = {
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

resource endpoint 'Microsoft.Network/privateEndpoints@2025-05-01' = {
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

resource zoneGroup 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2025-05-01' = {
  parent: endpoint
  name: 'default'
  properties: {
    privateDnsZoneConfigs: [
      { name: 'servicebus', properties: { privateDnsZoneId: zone.id } }
    ]
  }
  dependsOn: [link]
}
