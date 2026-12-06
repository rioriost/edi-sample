param suffix string
param location string
param tags object
param stampSlot int
param clusterName string
param clusterId string
param storageId string
param busId string

var address = '10.241.${stampSlot}'
var zoneNames = [
  'privatelink.horizondb.azure.com'
  'privatelink.blob.${environment().suffixes.storage}'
  'privatelink.servicebus.windows.net'
  'privatelink.servicebus.azure.net'
]
var targets = [
  { name: 'sql', resourceId: clusterId, groupId: clusterName, zones: [0] }
  { name: 'blob', resourceId: storageId, groupId: 'blob', zones: [1] }
  { name: 'bus', resourceId: busId, groupId: 'namespace', zones: [2, 3] }
]

resource vnet 'Microsoft.Network/virtualNetworks@2025-05-01' = {
  name: 'vnet-${suffix}'
  location: location
  tags: tags
  properties: {
    addressSpace: {
      addressPrefixes: ['${address}.0/24']
    }
    subnets: [
      {
        name: 'snet-endpoints'
        properties: {
          addressPrefix: '${address}.0/28'
          defaultOutboundAccess: false
          privateEndpointNetworkPolicies: 'Disabled'
        }
      }
      {
        name: 'snet-runtime'
        properties: {
          addressPrefix: '${address}.64/26'
          defaultOutboundAccess: false
        }
      }
    ]
  }
}

resource zones 'Microsoft.Network/privateDnsZones@2024-06-01' = [for name in zoneNames: {
  name: name
  location: 'global'
  tags: tags
}]

resource links 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = [for (_, i) in zoneNames: {
  parent: zones[i]
  name: 'link-${suffix}'
  location: 'global'
  tags: tags
  properties: {
    registrationEnabled: false
    virtualNetwork: {
      id: vnet.id
    }
  }
}]

resource endpoints 'Microsoft.Network/privateEndpoints@2025-05-01' = [for target in targets: {
  name: 'pe-${suffix}-${target.name}'
  location: location
  tags: tags
  properties: {
    subnet: {
      id: resourceId('Microsoft.Network/virtualNetworks/subnets', vnet.name, 'snet-endpoints')
    }
    privateLinkServiceConnections: [
      {
        name: target.name
        properties: {
          privateLinkServiceId: target.resourceId
          groupIds: [target.groupId]
        }
      }
    ]
  }
}]

resource zoneGroups 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2025-05-01' = [for (target, i) in targets: {
  parent: endpoints[i]
  name: 'default'
  properties: {
    privateDnsZoneConfigs: map(target.zones, j => {
      name: 'zone-${j}'
      properties: {
        privateDnsZoneId: resourceId('Microsoft.Network/privateDnsZones', zoneNames[j])
      }
    })
  }
  dependsOn: [zones]
}]

output runtimeSubnetId string = resourceId('Microsoft.Network/virtualNetworks/subnets', vnet.name, 'snet-runtime')
