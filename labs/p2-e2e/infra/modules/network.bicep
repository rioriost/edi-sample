targetScope = 'resourceGroup'

param name string
param location string
param tags object

@minLength(1)
@maxLength(2)
param serviceBusPrivateDnsZones ('privatelink.servicebus.windows.net' | 'privatelink.servicebus.azure.net')[]

var endpointPrefix = '10.240.35.16/28'
var busZones = sort(union(serviceBusPrivateDnsZones, serviceBusPrivateDnsZones), (a, b) => a < b)
var dnsZones = concat(['privatelink.horizondb.azure.com', 'privatelink.blob.${environment().suffixes.storage}'], busZones)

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

module vnet 'br/public:avm/res/network/virtual-network:0.10.2' = {
  name: 'vnet-${name}'
  params: {
    name: 'vnet-${name}'
    location: location
    tags: tags
    enableTelemetry: false
    addressPrefixes: ['10.240.35.0/27']
    subnets: [
      {
        name: 'snet-runner'
        addressPrefix: '10.240.35.0/28'
        defaultOutboundAccess: false
        privateEndpointNetworkPolicies: 'Disabled'
        natGatewayResourceId: nat.outputs.resourceId
      }
      {
        name: 'snet-private-endpoint'
        addressPrefix: endpointPrefix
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
output privateEndpointSubnetPrefix string = endpointPrefix
output databasePrivateDnsZoneId string = dns[0].outputs.resourceId
output blobPrivateDnsZoneId string = dns[1].outputs.resourceId
output serviceBusPrivateDnsZoneIds array = [for i in range(2, length(busZones)): dns[i].outputs.resourceId]
