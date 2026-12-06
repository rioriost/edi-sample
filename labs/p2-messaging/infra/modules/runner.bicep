targetScope = 'resourceGroup'

param name string
param location string
param tags object

@minLength(32)
param sshPublicKey string

param runnerSubnetId string
param identityResourceIds array

var adminUsername = 'labrunner'

module vm 'br/public:avm/res/compute/virtual-machine:0.22.4' = {
  name: 'vm-${name}'
  params: {
    name: 'vm-${name}'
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
    adminUsername: adminUsername
    disablePasswordAuthentication: true
    publicKeys: [
      {
        keyData: sshPublicKey
        path: '/home/${adminUsername}/.ssh/authorized_keys'
      }
    ]
    // Keep platform Run Command available; do not deploy any extensions.
    provisionVMAgent: true
    allowExtensionOperations: true
    bootDiagnostics: false
    nicConfigurations: [
      {
        name: 'nic-${name}-runner'
        deleteOption: 'Delete'
        enableAcceleratedNetworking: false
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
      userAssignedResourceIds: identityResourceIds
    }
  }
}

output name string = vm.outputs.name
