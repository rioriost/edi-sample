param name string
param location string
param tags object
param sshPublicKey string

var peers = [
  { role: 'emitter', ip: '10.66.0.4' }
  { role: 'observer', ip: '10.66.0.5' }
]
var subnetName = 'snet-calibration'
var admin = 'labrunner'

var rules = [
  { name: 'ReceiveCalibration', direction: 'Inbound', priority: 100, protocol: 'Tcp', source: peers[0].ip, destination: peers[1].ip, port: '8443', access: 'Allow' }
  { name: 'SendCalibration', direction: 'Outbound', priority: 100, protocol: 'Tcp', source: peers[0].ip, destination: peers[1].ip, port: '8443', access: 'Allow' }
  { name: 'RunCommandAzureHttps', direction: 'Outbound', priority: 110, protocol: 'Tcp', source: '*', destination: 'AzureCloud', port: '443', access: 'Allow' }
  { name: 'DenyOtherInbound', direction: 'Inbound', priority: 4096, protocol: '*', source: '*', destination: '*', port: '*', access: 'Deny' }
  { name: 'DenyOtherOutbound', direction: 'Outbound', priority: 4096, protocol: '*', source: '*', destination: '*', port: '*', access: 'Deny' }
]

resource nsg 'Microsoft.Network/networkSecurityGroups@2025-09-01' = {
  name: 'nsg-${name}'
  location: location
  tags: tags
  properties: {
    securityRules: map(rules, rule => {
      name: rule.name
      properties: {
        access: rule.access
        direction: rule.direction
        priority: rule.priority
        protocol: rule.protocol
        sourcePortRange: '*'
        destinationPortRange: rule.port
        sourceAddressPrefix: rule.source
        destinationAddressPrefix: rule.destination
      }
    })
  }
}

module nat 'br/public:avm/res/network/nat-gateway:2.1.1' = {
  name: 'calibration-nat'
  params: {
    name: 'nat-${name}'
    location: location
    tags: tags
    enableTelemetry: false
    availabilityZone: -1
    natGatewaySku: 'Standard'
    publicIPAddresses: [
      { name: 'pip-${name}-egress', publicIPAddressVersion: 'IPv4', skuName: 'Standard', skuTier: 'Regional' }
    ]
  }
}

resource vnet 'Microsoft.Network/virtualNetworks@2025-05-01' = {
  name: 'vnet-${name}'
  location: location
  tags: tags
  properties: {
    addressSpace: { addressPrefixes: ['10.66.0.0/24'] }
    subnets: [
      {
        name: subnetName
        properties: {
          addressPrefix: '10.66.0.0/26'
          defaultOutboundAccess: false
          networkSecurityGroup: { id: nsg.id }
          natGateway: { id: nat.outputs.resourceId }
        }
      }
    ]
  }
}

module vms 'br/public:avm/res/compute/virtual-machine:0.22.4' = [for peer in peers: {
  name: 'vm-${peer.role}'
  params: {
    name: 'vm-${name}-${peer.role}'
    location: location
    tags: tags
    enableTelemetry: false
    availabilityZone: -1
    osType: 'Linux'
    vmSize: 'Standard_D2as_v5'
    imageReference: {
      publisher: 'Canonical'
      offer: 'ubuntu-24_04-lts'
      sku: 'server'
      version: '24.04.202611170'
    }
    securityType: 'TrustedLaunch'
    secureBootEnabled: true
    vTpmEnabled: true
    osDisk: {
      createOption: 'FromImage'
      diskSizeGB: 32
      deleteOption: 'Delete'
      managedDisk: { storageAccountType: 'StandardSSD_LRS' }
    }
    adminUsername: admin
    disablePasswordAuthentication: true
    publicKeys: [
      { keyData: sshPublicKey, path: '/home/${admin}/.ssh/authorized_keys' }
    ]
    provisionVMAgent: true
    allowExtensionOperations: true
    bootDiagnostics: false
    nicConfigurations: [
      {
        name: 'nic-${name}-${peer.role}'
        deleteOption: 'Delete'
        ipConfigurations: [
          {
            name: 'primary'
            privateIPAllocationMethod: 'Static'
            privateIPAddressVersion: 'IPv4'
            privateIPAddress: peer.ip
            subnetResourceId: '${vnet.id}/subnets/${subnetName}'
          }
        ]
      }
    ]
  }
}]

output emitter string = vms[0].outputs.resourceId
output observer string = vms[1].outputs.resourceId
