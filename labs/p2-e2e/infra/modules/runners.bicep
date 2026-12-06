targetScope = 'resourceGroup'

param name string
param location string
param tags object
param vmProfiles { name: string, identityRoles: string[] }[]
param runnerSubnetId string
param privateEndpointSubnetPrefix string
param databaseIpv4 string

@minLength(32)
param sshPublicKey string

var vmAdmin = 'labrunner'
// Azure-provided DNS, IMDS, and WireServer use platform paths outside ordinary NSG filtering.
var allowedEgress = [
  { name: 'AllowHorizonDb', destination: '${databaseIpv4}/32', port: '5432' }
  { name: 'AllowPrivateEndpointsHttps', destination: privateEndpointSubnetPrefix, port: '443' }
  { name: 'AllowAzureAgentHttps', destination: 'AzureCloud', port: '443' }
  { name: 'AllowPackageDependenciesHttps', destination: 'Internet', port: '443' }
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
      map(allowedEgress, (rule, i) => {
        name: rule.name
        properties: {
          access: 'Allow'
          direction: 'Outbound'
          priority: 110 + 10 * i
          protocol: 'Tcp'
          sourceAddressPrefix: '*'
          sourcePortRange: '*'
          destinationAddressPrefix: rule.destination
          destinationPortRange: rule.port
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

module vms 'br/public:avm/res/compute/virtual-machine:0.22.4' = [
  for profile in vmProfiles: {
    name: profile.name
    params: {
      name: profile.name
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
        managedDisk: {
          storageAccountType: 'StandardSSD_LRS'
        }
      }
      adminUsername: vmAdmin
      disablePasswordAuthentication: true
      publicKeys: [
        {
          keyData: sshPublicKey
          path: '/home/${vmAdmin}/.ssh/authorized_keys'
        }
      ]
      provisionVMAgent: true
      allowExtensionOperations: true
      bootDiagnostics: false
      nicConfigurations: [
        {
          name: 'nic-${profile.name}'
          deleteOption: 'Delete'
          enableAcceleratedNetworking: false
          networkSecurityGroupResourceId: runnerNsg.outputs.resourceId
          ipConfigurations: [
            {
              name: 'primary'
              privateIPAllocationMethod: 'Dynamic'
              privateIPAddressVersion: 'IPv4'
              subnetResourceId: runnerSubnetId
            }
          ]
        }
      ]
      managedIdentities: {
        systemAssigned: false
        userAssignedResourceIds: map(profile.identityRoles, role => resourceId('Microsoft.ManagedIdentity/userAssignedIdentities', 'id-${name}-${role}'))
      }
    }
  }
]
