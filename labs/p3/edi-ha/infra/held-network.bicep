targetScope = 'resourceGroup'

param name string
param location string
param tags object
param allowInstallHttps bool
param writer string
param marker string
param profiles { role: string, ip: string }[]
param resultPeers { role: string, ip: string, port: string }[]
param endpointIps { db: string, blob: string, bus: string }

var resultFlows = map(resultPeers, peer => { role: peer.role, destination: peer.ip, port: peer.port })
var dataFlows = [
  { role: 'db', destination: '${endpointIps.db}/32', port: '5432' }
  { role: 'blob', destination: '${endpointIps.blob}/32', port: '443' }
  { role: 'bus', destination: '${endpointIps.bus}/32', port: '443' }
]
var dataAccess = {
  a: ['db', 'blob', 'bus']
  b: []
  bootstrap: ['db']
  observer: []
  'sql-observer': ['db']
  'blob-observer': ['blob']
  'bus-observer': ['bus']
}

func rule(name string, direction string, priority int, source string, destination string, port string, allow bool) object => {
  name: name
  properties: {
    direction: direction
    priority: priority
    access: allow ? 'Allow' : 'Deny'
    protocol: allow ? 'Tcp' : '*'
    sourceAddressPrefix: source
    sourcePortRange: '*'
    destinationAddressPrefix: destination
    destinationPortRange: port
  }
}

// NIC rules further restrict the subnet rules, using NIC addresses read after PE creation.
module nsg 'br/public:avm/res/network/network-security-group:0.5.4' = [for profile in profiles: {
  name: 'held-nsg-${profile.role}'
  params: {
    name: 'nsg-${name}-held-${profile.role}'
    location: location
    tags: tags
    enableTelemetry: false
    securityRules: concat(
      map(filter(resultFlows, flow => flow.role == profile.role), flow => rule('ReceiveResult', 'Inbound', 102, writer, profile.ip, flow.port, true)),
      profile.role == 'observer' ? [rule('ReceiveProgress', 'Inbound', 100, writer, marker, '8443', true)] : [],
      [rule('DenyOtherInbound', 'Inbound', 109, '*', '*', '*', false)],
      profile.role == 'a' ? concat(
        [rule('SendProgress', 'Outbound', 100, writer, marker, '8443', true)],
        map(resultFlows, (flow, i) => rule('SendResult-${flow.role}', 'Outbound', 102 + i, writer, flow.destination, flow.port, true))
      ) : [],
      map(filter(dataFlows, flow => contains(dataAccess[profile.role], flow.role)),
        (flow, i) => rule('AllowPrivateEndpoint-${flow.role}', 'Outbound', 110 + i, profile.ip, flow.destination, flow.port, true)),
      allowInstallHttps ? [rule('AllowRunCommandAzureHttps', 'Outbound', 150, profile.ip, 'AzureCloud', '443', true)] : [],
      allowInstallHttps && profile.role != 'observer' ? [rule('AllowInstallInternetHttps', 'Outbound', 160, profile.ip, 'Internet', '443', true)] : [],
      [rule('DenyOtherOutbound', 'Outbound', 4096, '*', '*', '*', false)]
    )
  }
}]

