param name string
param location string
param tags object
param clusterName string
param clusterId string
param allowInstallHttps bool

var runnerSubnetName = 'snet-runner'
var endpointSubnetName = 'snet-private-endpoint'
var endpointPrefix = '10.65.0.64/26'

var runnerRules = concat([
  { name: 'DenyAllInbound', direction: 'Inbound', priority: 100, protocol: '*', destination: '*', port: '*', access: 'Deny' }
  { name: 'AllowHorizonDbPrivateEndpoint', direction: 'Outbound', priority: 110, protocol: 'Tcp', destination: endpointPrefix, port: '5432', access: 'Allow' }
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
    securityRules: map(runnerRules, rule => {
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
      addressPrefixes: ['10.65.0.0/24']
    }
    subnets: [
      {
        name: runnerSubnetName
        properties: {
          addressPrefix: '10.65.0.0/26'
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

resource dns 'Microsoft.Network/privateDnsZones@2020-06-01' = {
  name: 'privatelink.horizondb.azure.com'
  location: 'global'
  tags: tags
}

resource dnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = {
  parent: dns
  name: 'link-${name}'
  location: 'global'
  tags: tags
  properties: {
    virtualNetwork: {
      id: vnet.id
    }
    registrationEnabled: false
    resolutionPolicy: 'Default'
  }
}

resource endpoint 'Microsoft.Network/privateEndpoints@2025-05-01' = {
  name: 'pe-${name}'
  location: location
  tags: tags
  properties: {
    customNetworkInterfaceName: 'nic-${name}-pe'
    subnet: {
      id: '${vnet.id}/subnets/${endpointSubnetName}'
    }
    privateLinkServiceConnections: [
      {
        name: 'plsc-${name}'
        properties: {
          privateLinkServiceId: clusterId
          groupIds: [clusterName]
        }
      }
    ]
  }
}

resource dnsGroup 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2025-05-01' = {
  parent: endpoint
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
  dependsOn: [dnsLink]
}

output runnerSubnetId string = '${vnet.id}/subnets/${runnerSubnetName}'
