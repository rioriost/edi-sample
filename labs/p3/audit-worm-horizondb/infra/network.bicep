targetScope = 'resourceGroup'

param name string
param location string
param tags object
param clusterName string
param clusterId string
param storageId string
param allowInstallHttps bool

var runnerSubnetName = 'snet-runner'
var endpointSubnetName = 'snet-private-endpoint'
var endpointPrefix = '10.67.0.64/26'
var blobIp = '10.67.0.68'
var dbNicName = 'nic-${name}-db-pe'

// AzureCloud HTTPS is needed for platform Run Command, even after package egress closes.
var rules = concat([
  { name: 'DenyAllInbound', direction: 'Inbound', priority: 100, protocol: '*', destination: '*', port: '*', access: 'Deny' }
  { name: 'AllowHorizonDbPrivateEndpoint', direction: 'Outbound', priority: 110, protocol: 'Tcp', destination: endpointPrefix, port: '5432', access: 'Allow' }
  { name: 'AllowBlobPrivateEndpoint', direction: 'Outbound', priority: 120, protocol: 'Tcp', destination: '${blobIp}/32', port: '443', access: 'Allow' }
  { name: 'AllowRunCommandAzureHttps', direction: 'Outbound', priority: 150, protocol: 'Tcp', destination: 'AzureCloud', port: '443', access: 'Allow' }
], allowInstallHttps ? [
  { name: 'AllowInstallInternetHttps', direction: 'Outbound', priority: 160, protocol: 'Tcp', destination: 'Internet', port: '443', access: 'Allow' }
] : [], [
  { name: 'DenyOtherOutbound', direction: 'Outbound', priority: 4096, protocol: '*', destination: '*', port: '*', access: 'Deny' }
])

resource nsg 'Microsoft.Network/networkSecurityGroups@2025-09-01' = {
  name: 'nsg-${name}-runner'
  location: location
  tags: tags
  properties: {
    securityRules: map(rules, rule => {
      name: rule.name
      properties: {
        direction: rule.direction
        priority: rule.priority
        protocol: rule.protocol
        sourceAddressPrefix: '*'
        sourcePortRange: '*'
        destinationAddressPrefix: rule.destination
        destinationPortRange: rule.port
        access: rule.access
      }
    })
  }
}

module nat 'br/public:avm/res/network/nat-gateway:2.1.1' = {
  name: 'nat-${name}'
  params: {
    name: 'nat-${name}'
    location: location
    tags: tags
    enableTelemetry: false
    availabilityZone: -1
    natGatewaySku: 'Standard'
    publicIPAddresses: [
      {
        name: 'pip-${name}-egress'
        publicIPAddressVersion: 'IPv4'
        skuName: 'Standard'
        skuTier: 'Regional'
      }
    ]
  }
}

resource vnet 'Microsoft.Network/virtualNetworks@2025-05-01' = {
  name: 'vnet-${name}'
  location: location
  tags: tags
  properties: {
    addressSpace: {
      addressPrefixes: ['10.67.0.0/24']
    }
    subnets: [
      {
        name: runnerSubnetName
        properties: {
          addressPrefix: '10.67.0.0/26'
          defaultOutboundAccess: false
          privateEndpointNetworkPolicies: 'Disabled'
          networkSecurityGroup: {
            id: nsg.id
          }
          natGateway: {
            id: nat.outputs.resourceId
          }
        }
      }
      {
        name: endpointSubnetName
        properties: {
          addressPrefix: endpointPrefix
          defaultOutboundAccess: false
          privateEndpointNetworkPolicies: 'Disabled'
        }
      }
    ]
  }
}

var endpointSubnetId = '${vnet.id}/subnets/${endpointSubnetName}'
// Pin the actual zone names for this Japan East Azure public-cloud lab.
#disable-next-line no-hardcoded-env-urls
var dnsNames = ['privatelink.horizondb.azure.com', 'privatelink.blob.core.windows.net']

module dns 'br/public:avm/res/network/private-dns-zone:0.8.1' = [for zone in dnsNames: {
  name: 'dns-${replace(zone, '.', '-')}'
  params: {
    name: zone
    tags: tags
    enableTelemetry: false
    virtualNetworkLinks: [
      {
        name: 'link-${name}'
        virtualNetworkResourceId: vnet.id
        registrationEnabled: false
        resolutionPolicy: 'Default'
        tags: tags
      }
    ]
  }
}]

resource blobEndpoint 'Microsoft.Network/privateEndpoints@2025-05-01' = {
  name: 'pe-${name}-blob'
  location: location
  tags: tags
  properties: {
    subnet: {
      id: endpointSubnetId
    }
    privateLinkServiceConnections: [
      {
        name: 'blob'
        properties: {
          privateLinkServiceId: storageId
          groupIds: ['blob']
        }
      }
    ]
    ipConfigurations: [
      {
        name: 'blob'
        properties: {
          groupId: 'blob'
          memberName: 'blob'
          privateIPAddress: blobIp
        }
      }
    ]
  }
}

resource dbEndpoint 'Microsoft.Network/privateEndpoints@2025-05-01' = {
  name: 'pe-${name}-db'
  location: location
  tags: tags
  properties: {
    customNetworkInterfaceName: dbNicName
    subnet: {
      id: endpointSubnetId
    }
    privateLinkServiceConnections: [
      {
        name: 'horizondb'
        properties: {
          privateLinkServiceId: clusterId
          groupIds: [clusterName]
        }
      }
    ]
  }
  // Reserve the fixed Blob IP before HorizonDB dynamically allocates its address.
  dependsOn: [blobEndpoint]
}

resource dbZoneGroup 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2025-05-01' = {
  parent: dbEndpoint
  name: 'default'
  properties: {
    privateDnsZoneConfigs: [
      {
        name: 'horizondb'
        properties: {
          privateDnsZoneId: dns[0].outputs.resourceId
        }
      }
    ]
  }
}

resource blobZoneGroup 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2025-05-01' = {
  parent: blobEndpoint
  name: 'default'
  properties: {
    privateDnsZoneConfigs: [
      {
        name: 'blob'
        properties: {
          privateDnsZoneId: dns[1].outputs.resourceId
        }
      }
    ]
  }
}

resource cluster 'Microsoft.HorizonDb/clusters@2026-10-01-preview' existing = {
  name: clusterName
}

resource writer 'Microsoft.HorizonDb/clusters/endpoints@2026-10-01-preview' existing = {
  parent: cluster
  name: clusterName
}

output runnerSubnetId string = '${vnet.id}/subnets/${runnerSubnetName}'
output dbEndpointId string = dbEndpoint.id
output writerFqdn string = writer.properties.fullyQualifiedDomainName
output blobEndpointId string = blobEndpoint.id
output blobPrivateIp string = blobIp
