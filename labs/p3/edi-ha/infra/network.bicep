param name string
param location string
param tags object
param allowInstallHttps bool
param held bool
param runnerRulesOnly bool
param progressSenderIp string
param progressObserverIp string
param resultPeers { role: string, ip: string, port: string }[]

@minLength(1)
@maxLength(2)
param serviceBusPrivateDnsZones ('privatelink.servicebus.windows.net' | 'privatelink.servicebus.azure.net')[]

var runnerSubnetName = 'snet-runner'
var endpointSubnetName = 'snet-private-endpoint'
var endpointPrefix = '10.66.0.64/26'
var busZones = sort(union(serviceBusPrivateDnsZones, serviceBusPrivateDnsZones), (a, b) => a < b)
var dnsZones = concat(['privatelink.horizondb.azure.com', 'privatelink.blob.${environment().suffixes.storage}'], busZones)

var runnerRules = [
  { name: 'ReceiveProgress', direction: 'Inbound', priority: 100, protocol: 'Tcp', source: progressSenderIp, destination: progressObserverIp, port: '8443', access: 'Allow' }
  { name: 'SendProgress', direction: 'Outbound', priority: 100, protocol: 'Tcp', source: progressSenderIp, destination: progressObserverIp, port: '8443', access: 'Allow' }
  { name: 'DenyObserverDataPlane', direction: 'Outbound', priority: 105, protocol: '*', source: progressObserverIp, destination: endpointPrefix, port: '*', access: 'Deny' }
  { name: 'DenyObserverInstallHttps', direction: 'Outbound', priority: 155, protocol: 'Tcp', source: progressObserverIp, destination: 'Internet', port: '443', access: 'Deny' }
  { name: 'AllowHorizonDbPrivateEndpoint', direction: 'Outbound', priority: 110, protocol: 'Tcp', source: '*', destination: endpointPrefix, port: '5432', access: 'Allow' }
  { name: 'AllowPrivateEndpointsHttps', direction: 'Outbound', priority: 120, protocol: 'Tcp', source: '*', destination: endpointPrefix, port: '443', access: 'Allow' }
  { name: 'DenyOtherOutbound', direction: 'Outbound', priority: 4096, protocol: '*', source: '*', destination: '*', port: '*', access: 'Deny' }
]
var resultRules = flatten(map(resultPeers, (peer, i) => [
  { name: 'ReceiveResult-${peer.role}', direction: 'Inbound', priority: 102 + i, protocol: 'Tcp', source: progressSenderIp, destination: peer.ip, port: peer.port, access: 'Allow' }
  { name: 'SendResult-${peer.role}', direction: 'Outbound', priority: 102 + i, protocol: 'Tcp', source: progressSenderIp, destination: peer.ip, port: peer.port, access: 'Allow' }
]))
var inboundDeny = { name: 'DenyOtherInbound', direction: 'Inbound', priority: held ? 109 : 101, protocol: '*', source: '*', destination: '*', port: '*', access: 'Deny' }
var agentRule = { name: 'AllowRunCommandAzureHttps', direction: 'Outbound', priority: 150, protocol: 'Tcp', source: '*', destination: 'AzureCloud', port: '443', access: 'Allow' }
var installRule = { name: 'AllowInstallInternetHttps', direction: 'Outbound', priority: 160, protocol: 'Tcp', source: '*', destination: 'Internet', port: '443', access: 'Allow' }
var effectiveRules = concat(
  runnerRules,
  [inboundDeny],
  held ? resultRules : [],
  !held || allowInstallHttps ? [agentRule] : [],
  allowInstallHttps ? [installRule] : []
)

resource nsg 'Microsoft.Network/networkSecurityGroups@2025-09-01' = {
  name: 'nsg-${name}-runner'
  location: location
  tags: tags
  properties: {
    securityRules: map(effectiveRules, rule => {
      name: rule.name
      properties: {
        direction: rule.direction
        priority: rule.priority
        protocol: rule.protocol
        sourceAddressPrefix: rule.source
        sourcePortRange: '*'
        destinationAddressPrefix: rule.destination
        destinationPortRange: rule.port
        access: rule.access
      }
    })
  }
}

module nat 'br/public:avm/res/network/nat-gateway:2.1.1' = if (!held) {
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

// Keep held NAT inputs concrete so Azure can validate nested deployments before apply.
resource heldPublicIp 'Microsoft.Network/publicIPAddresses@2025-01-01' = if (held && !runnerRulesOnly) {
  name: 'pip-${name}-egress'
  location: location
  tags: tags
  sku: { name: 'Standard', tier: 'Regional' }
  zones: ['1', '2', '3']
  properties: {
    publicIPAddressVersion: 'IPv4'
    publicIPAllocationMethod: 'Static'
    idleTimeoutInMinutes: 4
  }
}

resource heldNat 'Microsoft.Network/natGateways@2025-05-01' = if (held && !runnerRulesOnly) {
  name: 'nat-${name}'
  location: location
  tags: tags
  sku: { name: 'Standard' }
  properties: {
    idleTimeoutInMinutes: 5
    publicIpAddresses: [{ id: heldPublicIp!.id }]
  }
}

resource vnet 'Microsoft.Network/virtualNetworks@2025-05-01' = if (!runnerRulesOnly) {
  name: 'vnet-${name}'
  location: location
  tags: tags
  properties: {
    addressSpace: {
      addressPrefixes: ['10.66.0.0/24']
    }
    subnets: [
      {
        name: runnerSubnetName
        properties: {
          addressPrefix: '10.66.0.0/26'
          defaultOutboundAccess: false
          privateEndpointNetworkPolicies: 'Disabled'
          networkSecurityGroup: {
            id: nsg.id
          }
                natGateway: {
            id: held ? heldNat!.id : nat!.outputs.resourceId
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

module dns 'br/public:avm/res/network/private-dns-zone:0.8.1' = [for zone in dnsZones: if (!runnerRulesOnly) {
  name: 'dns-${replace(zone, '.', '-')}'
  params: {
    name: zone
    tags: tags
    enableTelemetry: false
    virtualNetworkLinks: [
      {
        name: 'link-${name}'
        virtualNetworkResourceId: vnet!.id
        registrationEnabled: false
        resolutionPolicy: 'Default'
        tags: tags
      }
    ]
  }
}]
