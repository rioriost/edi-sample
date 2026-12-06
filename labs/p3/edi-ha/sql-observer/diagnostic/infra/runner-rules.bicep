param name string
param location string
param tags object
param runnerIp string
param endpointIpv4 string
param allowTransfer bool

var rules = concat([
  { name: 'DenyAllInbound', direction: 'Inbound', priority: 100, protocol: '*', source: '*', destination: '*', port: '*', access: 'Deny' }
], !empty(endpointIpv4) ? [
  { name: 'AllowExactHorizonDbEndpoint', direction: 'Outbound', priority: 110, protocol: 'Tcp', source: runnerIp, destination: endpointIpv4, port: '5432', access: 'Allow' }
] : [], allowTransfer ? [
  { name: 'AllowInstallAzureHttps', direction: 'Outbound', priority: 150, protocol: 'Tcp', source: runnerIp, destination: 'AzureCloud', port: '443', access: 'Allow' }
] : [
  { name: 'DenyPlatformDns', direction: 'Outbound', priority: 200, protocol: '*', source: '*', destination: 'AzurePlatformDNS', port: '*', access: 'Deny' }
], [
  { name: 'DenyOtherOutbound', direction: 'Outbound', priority: 4096, protocol: '*', source: '*', destination: '*', port: '*', access: 'Deny' }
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
        sourceAddressPrefix: rule.source
        sourcePortRange: '*'
        destinationAddressPrefix: rule.destination
        destinationPortRange: rule.port
        access: rule.access
      }
    })
  }
}
