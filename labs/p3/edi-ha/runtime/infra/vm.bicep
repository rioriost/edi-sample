param location string
param tags object
param runId string
param sshPublicKey string

param adminUsername string
param probeMode string

var hostName = 'p3-edi-runtime'
var rules = [
  { name: 'DenyPlatformDns', direction: 'Outbound', priority: 100, destination: 'AzurePlatformDNS' }
  { name: 'DenyOtherInbound', direction: 'Inbound', priority: 4096, destination: '*' }
  { name: 'DenyOtherOutbound', direction: 'Outbound', priority: 4096, destination: '*' }
]

resource nsg 'Microsoft.Network/networkSecurityGroups@2025-09-01' = {
  name: 'nsg-${hostName}'
  location: location
  tags: tags
  properties: {
    securityRules: [for rule in rules: {
      name: rule.name
      properties: {
        access: 'Deny'
        direction: rule.direction
        priority: rule.priority
        protocol: '*'
        sourcePortRange: '*'
        destinationPortRange: '*'
        sourceAddressPrefix: '*'
        destinationAddressPrefix: rule.destination
      }
    }]
  }
}

resource vnet 'Microsoft.Network/virtualNetworks@2025-05-01' = {
  name: 'vnet-${hostName}'
  location: location
  tags: tags
  properties: {
    addressSpace: { addressPrefixes: ['10.76.14.0/29'] }
    subnets: [
      {
        name: 'snet-runtime'
        properties: {
          addressPrefix: '10.76.14.0/29'
          defaultOutboundAccess: false
          networkSecurityGroup: { id: nsg.id }
        }
      }
    ]
  }
}

resource nic 'Microsoft.Network/networkInterfaces@2025-05-01' = {
  name: 'nic-${hostName}'
  location: location
  tags: tags
  properties: {
    enableIPForwarding: false
    ipConfigurations: [
      {
        name: 'primary'
        properties: {
          privateIPAllocationMethod: 'Static'
          privateIPAddressVersion: 'IPv4'
          privateIPAddress: '10.76.14.4'
          subnet: { id: '${vnet.id}/subnets/snet-runtime' }
        }
      }
    ]
  }
}

resource vm 'Microsoft.Compute/virtualMachines@2024-11-01' = {
  name: 'vm-${hostName}'
  location: location
  tags: tags
  properties: {
    hardwareProfile: { vmSize: 'Standard_D2as_v5' }
    securityProfile: {
      securityType: 'TrustedLaunch'
      uefiSettings: {
        secureBootEnabled: true
        vTpmEnabled: true
      }
    }
    storageProfile: {
      imageReference: {
        publisher: 'Canonical'
        offer: 'ubuntu-24_04-lts'
        sku: 'server'
        version: '24.04.202611170'
      }
      osDisk: {
        name: 'osdisk-${hostName}'
        createOption: 'FromImage'
        diskSizeGB: 32
        deleteOption: 'Delete'
        managedDisk: { storageAccountType: 'StandardSSD_LRS' }
      }
    }
    osProfile: {
      computerName: hostName
      adminUsername: adminUsername
      allowExtensionOperations: false
      customData: base64(replace(probeMode == 'trace-records' ? loadTextContent('boot-trace-records.py') : loadTextContent('boot-probe.sh'), '__P3_RUNTIME_RUN_ID_B64__', base64(runId)))
      linuxConfiguration: {
        disablePasswordAuthentication: true
        provisionVMAgent: false
        ssh: {
          publicKeys: [
            { path: '/home/${adminUsername}/.ssh/authorized_keys', keyData: sshPublicKey }
          ]
        }
      }
    }
    networkProfile: {
      networkInterfaces: [
        { id: nic.id, properties: { primary: true, deleteOption: 'Delete' } }
      ]
    }
    diagnosticsProfile: { bootDiagnostics: { enabled: true } }
  }
}

output vmId string = vm.id
