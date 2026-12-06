targetScope = 'resourceGroup'

param name string
param location string
param tags object
param clusterId string
param clusterName string

var endpointNicName = 'nic-${name}-pe'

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
    addressPrefixes: ['10.240.33.0/24']
    subnets: [
      {
        name: 'snet-runner'
        addressPrefix: '10.240.33.0/28'
        defaultOutboundAccess: false
        // Keep the observed ARM value explicit; when omitted, what-if predicted Enabled.
        privateEndpointNetworkPolicies: 'Disabled'
        natGatewayResourceId: nat.outputs.resourceId
      }
      {
        name: 'snet-private-endpoint'
        addressPrefix: '10.240.33.16/28'
        defaultOutboundAccess: false
        privateEndpointNetworkPolicies: 'Disabled'
      }
    ]
  }
}

module dns 'br/public:avm/res/network/private-dns-zone:0.8.1' = {
  name: 'dns-${name}'
  params: {
    name: 'privatelink.horizondb.azure.com'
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

module endpoint 'br/public:avm/res/network/private-endpoint:0.12.2' = {
  name: 'endpoint-${name}'
  params: {
    name: 'pe-${name}'
    location: location
    tags: tags
    enableTelemetry: false
    customNetworkInterfaceName: endpointNicName
    subnetResourceId: vnet.outputs.subnetResourceIds[1]
    privateLinkServiceConnections: [
      {
        name: 'plsc-${name}'
        properties: {
          privateLinkServiceId: clusterId
          groupIds: [clusterName]
        }
      }
    ]
    privateDnsZoneGroup: {
      name: 'default'
      privateDnsZoneGroupConfigs: [
        {
          name: 'horizondb'
          privateDnsZoneResourceId: dns.outputs.resourceId
        }
      ]
    }
  }
}

// ARM can read existing resources in the parent before a dependent module starts.
module endpointIp './private-endpoint-ip.bicep' = {
  name: 'endpoint-ip-${name}'
  params: {
    name: endpointNicName
  }
  dependsOn: [endpoint]
}

// Azure-provided DNS, IMDS, and WireServer use platform paths outside ordinary NSG filtering.
var allowedEgress = [
  {
    name: 'AllowAzureRunCommandHttps'
    destination: 'AzureCloud'
    ports: ['443']
    protocol: 'Tcp'
  }
  // NSGs cannot filter the Ubuntu mirrors and CA endpoints by FQDN. Limit public egress to HTTPS.
  {
    name: 'AllowUbuntuAndCaHttps'
    destination: 'Internet'
    ports: ['443']
    protocol: 'Tcp'
  }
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
        {
          name: 'AllowHorizonDb'
          properties: {
            access: 'Allow'
            direction: 'Outbound'
            priority: 110
            protocol: 'Tcp'
            sourceAddressPrefix: '*'
            sourcePortRange: '*'
            destinationAddressPrefix: '${endpointIp.outputs.ipv4Address}/32'
            destinationPortRange: '5432'
          }
        }
      ],
      map(
        allowedEgress,
        (rule, i) => {
          name: rule.name
          properties: {
            access: 'Allow'
            direction: 'Outbound'
            priority: 120 + 10 * i
            protocol: rule.protocol
            sourceAddressPrefix: '*'
            sourcePortRange: '*'
            destinationAddressPrefix: rule.destination
            destinationPortRanges: rule.ports
          }
        }
      ),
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

output privateEndpointName string = endpoint.outputs.name
output runnerSubnetId string = vnet.outputs.subnetResourceIds[0]
output runnerNsgId string = runnerNsg.outputs.resourceId
