targetScope = 'resourceGroup'

param labName string
param clusterName string
param sourceClusterName string
param location string
param pointInTimeUtc string
param bootstrapPrincipalId string
param tags object

resource source 'Microsoft.HorizonDb/clusters@2026-10-01-preview' existing = {
  name: sourceClusterName
}

resource cluster 'Microsoft.HorizonDb/clusters@2026-10-01-preview' = {
  name: clusterName
  location: location
  tags: tags
  properties: {
    creationMode: 'PointInTimeRestore'
    creationSourceClusterResourceId: source.id
    pointInTimeUtc: pointInTimeUtc
    network: {
      publicAccess: 'Disabled'
    }
    aiModelManagement: 'Disabled'
    backup: {
      geoRedundancy: 'Disabled'
      retentionDays: 7
    }
  }
}

resource pool 'Microsoft.HorizonDb/clusters/pools@2026-10-01-preview' = {
  parent: cluster
  name: 'defaultpool'
  properties: {
    computeModel: {
      type: 'Provisioned'
      computeProcessor: 'Intel'
      computeGeneration: 1
      vCores: 2
    }
    nodeCount: 1
    highAvailability: {
      mode: 'Disabled'
    }
    parameterGroup: {
      parameterGroupResourceId: subscriptionResourceId('Microsoft.HorizonDb/locations/parameterGroups', location, 'default_pg17')
      applyMethod: 'Immediate'
    }
  }
}

resource entraAuthentication 'Microsoft.HorizonDb/clusters/authentications@2026-10-01-preview' = {
  parent: cluster
  name: 'microsoftEntra'
  properties: {
    state: 'Enabled'
  }
  dependsOn: [pool]
}

resource entraAdministrator 'Microsoft.HorizonDb/clusters/microsoftEntraAdministrators@2026-10-01-preview' = {
  parent: cluster
  name: bootstrapPrincipalId
  properties: {
    principalName: 'id-${labName}-bootstrap'
    principalType: 'ServicePrincipal'
  }
  dependsOn: [entraAuthentication]
}

resource passwordAuthentication 'Microsoft.HorizonDb/clusters/authentications@2026-10-01-preview' = {
  parent: cluster
  name: 'passwordMethod'
  properties: {
    state: 'Disabled'
  }
  dependsOn: [entraAdministrator]
}

resource vnet 'Microsoft.Network/virtualNetworks@2025-05-01' existing = {
  name: 'vnet-${labName}'
}

resource dns 'Microsoft.Network/privateDnsZones@2020-06-01' existing = {
  name: 'privatelink.horizondb.azure.com'
}

resource pe 'Microsoft.Network/privateEndpoints@2025-05-01' = {
  name: 'pe-${labName}-restore'
  location: location
  tags: tags
  properties: {
    customNetworkInterfaceName: 'nic-${labName}-restore-pe'
    subnet: {
      id: '${vnet.id}/subnets/snet-private-endpoint'
    }
    privateLinkServiceConnections: [
      {
        name: 'plsc-${labName}-restore'
        properties: {
          privateLinkServiceId: cluster.id
          groupIds: [clusterName]
        }
      }
    ]
  }
  dependsOn: [passwordAuthentication]
}

resource zoneGroup 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2025-05-01' = {
  parent: pe
  name: 'default'
  properties: {
    privateDnsZoneConfigs: [
      {
        name: 'horizondb'
        properties: {
          privateDnsZoneId: dns.id
        }
      }
    ]
  }
}

output clusterId string = cluster.id
output privateEndpointId string = pe.id
