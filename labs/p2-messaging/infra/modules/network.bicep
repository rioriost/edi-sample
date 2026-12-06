targetScope = 'resourceGroup'

param name string
param location string
param tags object

@minLength(1)
@maxLength(2)
param serviceBusPrivateDnsZones array

var runnerSubnetPrefix = '10.240.34.0/28'
var privateEndpointSubnetPrefix = '10.240.34.16/28'
var busZones = union(serviceBusPrivateDnsZones, serviceBusPrivateDnsZones)
var dnsZones = concat(['privatelink.blob.${environment().suffixes.storage}'], busZones)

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

// Azure-provided DNS, IMDS and WireServer use platform paths outside ordinary NSG filtering.
var allowedHttps = [
  { name: 'AllowPrivateEndpointsHttps', destination: privateEndpointSubnetPrefix }
  { name: 'AllowAzureRunCommandHttps', destination: 'AzureCloud' }
  { name: 'AllowPackageDependenciesHttps', destination: 'Internet' }
]

module runnerNsg 'br/public:avm/res/network/network-security-group:0.5.4' = {
  name: 'nsg-${name}-runner'
  params: {
    name: 'nsg-${name}-runner'
    location: location
    tags: tags
    enableTelemetry: false
    securityRules: concat(
      [
        {
          name: 'DenyAllInbound'
          properties: {
            access: 'Deny'
            direction: 'Inbound'
            priority: 100
            protocol: '*'
            sourceAddressPrefix: '*'
            sourcePortRange: '*'
            destinationAddressPrefix: '*'
            destinationPortRange: '*'
          }
        }
      ],
      map(allowedHttps, (rule, i) => {
        name: rule.name
        properties: {
          access: 'Allow'
          direction: 'Outbound'
          priority: 110 + 10 * i
          protocol: 'Tcp'
          sourceAddressPrefix: '*'
          sourcePortRange: '*'
          destinationAddressPrefix: rule.destination
          destinationPortRange: '443'
        }
      }),
      [
        {
          name: 'DenyOtherOutbound'
          properties: {
            access: 'Deny'
            direction: 'Outbound'
            priority: 4096
            protocol: '*'
            sourceAddressPrefix: '*'
            sourcePortRange: '*'
            destinationAddressPrefix: '*'
            destinationPortRange: '*'
          }
        }
      ]
    )
  }
}

module vnet 'br/public:avm/res/network/virtual-network:0.10.2' = {
  name: 'vnet-${name}'
  params: {
    name: 'vnet-${name}'
    location: location
    tags: tags
    enableTelemetry: false
    addressPrefixes: ['10.240.34.0/27']
    subnets: [
      {
        name: 'snet-runner'
        addressPrefix: runnerSubnetPrefix
        defaultOutboundAccess: false
        privateEndpointNetworkPolicies: 'Disabled'
        natGatewayResourceId: nat.outputs.resourceId
        networkSecurityGroupResourceId: runnerNsg.outputs.resourceId
      }
      {
        name: 'snet-private-endpoint'
        addressPrefix: privateEndpointSubnetPrefix
        defaultOutboundAccess: false
        privateEndpointNetworkPolicies: 'Disabled'
      }
    ]
  }
}

module dns 'br/public:avm/res/network/private-dns-zone:0.8.1' = [
  for zone in dnsZones: {
    name: 'dns-${replace(zone, '.', '-')}'
    params: {
      name: zone
      tags: tags
      enableTelemetry: false
      virtualNetworkLinks: [
        {
          name: 'link-${name}'
          virtualNetworkResourceId: vnet.outputs.resourceId
          registrationEnabled: false
          resolutionPolicy: 'Default'
          tags: tags
        }
      ]
    }
  }
]

output runnerSubnetId string = vnet.outputs.subnetResourceIds[0]
output privateEndpointSubnetId string = vnet.outputs.subnetResourceIds[1]
output blobPrivateDnsZoneId string = dns[0].outputs.resourceId
output serviceBusPrivateDnsZoneIds array = [for i in range(1, length(busZones)): dns[i].outputs.resourceId]
