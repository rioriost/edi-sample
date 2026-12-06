targetScope = 'resourceGroup'

param name string
param location string
param tags object
param storageAccountName string
param sshPublicKey string
param vmAdmin string = 'labrunner'
param exporterIntegration bool = false
param allowInstallHttps bool = false

var addressBase = exporterIntegration ? '10.63.0' : '10.62.0'
var blobPrivateIp = '${addressBase}.68'
var blobGroup = 'blob'
var runnerSubnetName = 'snet-runner'
var endpointSubnetName = 'snet-private-endpoint'
var blobContributorRoleId = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'ba92f5b4-2d11-453d-a403-e96b0029c9fe')
var blobReaderRoleId = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '2a2b9908-6ea1-4ae2-8e65-a410df84e7d1')
var writerRoleId = exporterIntegration ? exporterWriterRole!.id : blobContributorRoleId

// Keep the P2/AVM GA API pins, but use native resources for an exact, offline-auditable resource set.
resource storageAccount 'Microsoft.Storage/storageAccounts@2025-01-01' = {
  name: storageAccountName
  location: location
  tags: tags
  kind: 'StorageV2'
  sku: {
    name: 'Standard_LRS'
  }
  properties: {
    accessTier: 'Hot'
    publicNetworkAccess: 'Disabled'
    networkAcls: {
      bypass: 'None'
      defaultAction: 'Deny'
    }
    allowBlobPublicAccess: false
    allowSharedKeyAccess: false
    defaultToOAuthAuthentication: true
    supportsHttpsTrafficOnly: true
    minimumTlsVersion: 'TLS1_2'
    allowCrossTenantReplication: false
    encryption: {
      keySource: 'Microsoft.Storage'
      requireInfrastructureEncryption: true
    }
  }
}

resource blobService 'Microsoft.Storage/storageAccounts/blobServices@2025-01-01' = {
  parent: storageAccount
  name: 'default'
  properties: {
    isVersioningEnabled: false
    deleteRetentionPolicy: {
      enabled: false
    }
    containerDeleteRetentionPolicy: {
      enabled: false
    }
  }
}

resource wormContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2025-01-01' = {
  parent: blobService
  name: 'audit-worm'
  properties: {
    publicAccess: 'None'
  }
}

resource controlContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2025-01-01' = {
  parent: blobService
  name: 'audit-control'
  properties: {
    publicAccess: 'None'
  }
}

// PUT creates the unlocked container-level policy. Locking is a separate operator action.
resource retention 'Microsoft.Storage/storageAccounts/blobServices/containers/immutabilityPolicies@2025-01-01' = if (!exporterIntegration) {
  parent: wormContainer
  name: 'default'
  properties: {
    immutabilityPeriodSinceCreationInDays: 1
    allowProtectedAppendWrites: false
    allowProtectedAppendWritesAll: false
  }
}

resource writer 'Microsoft.ManagedIdentity/userAssignedIdentities@2024-11-30' = {
  name: 'id-${name}-writer'
  location: location
  tags: tags
}

resource reader 'Microsoft.ManagedIdentity/userAssignedIdentities@2024-11-30' = {
  name: 'id-${name}-reader'
  location: location
  tags: tags
}

resource exporterWriterRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = if (exporterIntegration) {
  name: guid(resourceGroup().id, 'p3-audit-export-blob-add')
  properties: {
    roleName: '${name}-blob-add-only'
    description: 'Create new blobs for the P3 audit exporter integration lab.'
    type: 'CustomRole'
    assignableScopes: [resourceGroup().id]
    permissions: [
      {
        actions: []
        notActions: []
        dataActions: ['Microsoft.Storage/storageAccounts/blobServices/containers/blobs/add/action']
        notDataActions: []
      }
    ]
  }
}

resource wormWriter 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: wormContainer
  name: guid(wormContainer.id, writer.id, writerRoleId)
  properties: {
    principalId: writer.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: writerRoleId
  }
}

resource controlWriter 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (!exporterIntegration) {
  scope: controlContainer
  name: guid(controlContainer.id, writer.id, blobContributorRoleId)
  properties: {
    principalId: writer.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: blobContributorRoleId
  }
}

resource wormReader 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: wormContainer
  name: guid(wormContainer.id, reader.id, blobReaderRoleId)
  properties: {
    principalId: reader.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: blobReaderRoleId
  }
}

// Run Command needs AzureCloud HTTPS. DNS, IMDS and WireServer use Azure's platform routes.
var outboundRules = concat([
  { name: 'AllowBlobPrivateEndpoint', priority: 110, protocol: 'Tcp', destination: '${blobPrivateIp}/32', port: '443', access: 'Allow' }
  { name: 'AllowRunCommandAzureHttps', priority: 150, protocol: 'Tcp', destination: 'AzureCloud', port: '443', access: 'Allow' }
], exporterIntegration && allowInstallHttps ? [
  { name: 'AllowInstallInternetHttps', priority: 160, protocol: 'Tcp', destination: 'Internet', port: '443', access: 'Allow' }
] : [], [
  { name: 'DenyOtherOutbound', priority: 4096, protocol: '*', destination: '*', port: '*', access: 'Deny' }
])

resource runnerNsg 'Microsoft.Network/networkSecurityGroups@2025-09-01' = {
  name: 'nsg-${name}-runner'
  location: location
  tags: tags
  properties: {
    securityRules: concat([
      {
        name: 'DenyAllInbound'
        properties: {
          direction: 'Inbound'
          priority: 100
          access: 'Deny'
          protocol: '*'
          sourceAddressPrefix: '*'
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '*'
        }
      }
    ], map(outboundRules, rule => {
      name: rule.name
      properties: {
        direction: 'Outbound'
        priority: rule.priority
        access: rule.access
        protocol: rule.protocol
        sourceAddressPrefix: '*'
        sourcePortRange: '*'
        destinationAddressPrefix: rule.destination
        destinationPortRange: rule.port
      }
    }))
  }
}

resource natIp 'Microsoft.Network/publicIPAddresses@2025-01-01' = {
  name: 'pip-${name}-egress'
  location: location
  tags: tags
  sku: {
    name: 'Standard'
    tier: 'Regional'
  }
  properties: {
    publicIPAllocationMethod: 'Static'
    publicIPAddressVersion: 'IPv4'
  }
}

resource runnerNat 'Microsoft.Network/natGateways@2025-05-01' = {
  name: 'nat-${name}'
  location: location
  tags: tags
  sku: {
    name: 'Standard'
  }
  properties: {
    publicIpAddresses: [
      {
        id: natIp.id
      }
    ]
  }
}

resource vnet 'Microsoft.Network/virtualNetworks@2025-05-01' = {
  name: 'vnet-${name}'
  location: location
  tags: tags
  properties: {
    addressSpace: {
      addressPrefixes: ['${addressBase}.0/24']
    }
    // Keep both subnets in the VNet PUT so an incremental reapply preserves them.
    subnets: [
      {
        name: runnerSubnetName
        properties: {
          addressPrefix: '${addressBase}.0/26'
          defaultOutboundAccess: false
          networkSecurityGroup: {
            id: runnerNsg.id
          }
          natGateway: {
            id: runnerNat.id
          }
        }
      }
      {
        name: endpointSubnetName
        properties: {
          addressPrefix: '${addressBase}.64/26'
          defaultOutboundAccess: false
          privateEndpointNetworkPolicies: 'Disabled'
        }
      }
    ]
  }
}

resource blobDns 'Microsoft.Network/privateDnsZones@2020-06-01' = {
  name: 'privatelink.blob.${environment().suffixes.storage}'
  location: 'global'
  tags: tags
}

resource blobDnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = {
  parent: blobDns
  name: 'link-${name}'
  location: 'global'
  tags: tags
  properties: {
    registrationEnabled: false
    resolutionPolicy: 'Default'
    virtualNetwork: {
      id: vnet.id
    }
  }
}

resource blobEndpoint 'Microsoft.Network/privateEndpoints@2025-05-01' = {
  name: 'pe-${name}-blob'
  location: location
  tags: tags
  properties: {
    subnet: {
      id: '${vnet.id}/subnets/${endpointSubnetName}'
    }
    privateLinkServiceConnections: [
      {
        name: 'blob'
        properties: {
          privateLinkServiceId: storageAccount.id
          groupIds: [blobGroup]
        }
      }
    ]
    ipConfigurations: [
      {
        name: 'blob'
        properties: {
          groupId: blobGroup
          memberName: blobGroup
          privateIPAddress: blobPrivateIp
        }
      }
    ]
  }
}

resource blobDnsGroup 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2025-05-01' = {
  parent: blobEndpoint
  name: 'default'
  properties: {
    privateDnsZoneConfigs: [
      {
        name: 'blob'
        properties: {
          privateDnsZoneId: blobDns.id
        }
      }
    ]
  }
}

resource runnerNic 'Microsoft.Network/networkInterfaces@2024-05-01' = {
  name: 'nic-${name}-runner'
  location: location
  tags: tags
  properties: {
    ipConfigurations: [
      {
        name: 'primary'
        properties: {
          primary: true
          privateIPAllocationMethod: 'Dynamic'
          privateIPAddressVersion: 'IPv4'
          subnet: {
            id: '${vnet.id}/subnets/${runnerSubnetName}'
          }
        }
      }
    ]
  }
}

resource runner 'Microsoft.Compute/virtualMachines@2025-11-01' = {
  name: 'vm-${name}-runner'
  location: location
  tags: tags
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${writer.id}': {}
      '${reader.id}': {}
    }
  }
  properties: {
    hardwareProfile: {
      vmSize: 'Standard_D2as_v5'
    }
    securityProfile: {
      securityType: 'TrustedLaunch'
      uefiSettings: {
        secureBootEnabled: true
        vTpmEnabled: true
      }
    }
    osProfile: {
      computerName: exporterIntegration ? 'audit-export-runner' : 'audit-worm-runner'
      adminUsername: vmAdmin
      allowExtensionOperations: true
      linuxConfiguration: {
        disablePasswordAuthentication: true
        provisionVMAgent: true
        ssh: {
          publicKeys: [
            {
              keyData: sshPublicKey
              path: '/home/${vmAdmin}/.ssh/authorized_keys'
            }
          ]
        }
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
        createOption: 'FromImage'
        diskSizeGB: 32
        deleteOption: 'Delete'
        managedDisk: {
          storageAccountType: 'StandardSSD_LRS'
        }
      }
    }
    networkProfile: {
      networkInterfaces: [
        {
          id: runnerNic.id
          properties: {
            primary: true
            deleteOption: 'Delete'
          }
        }
      ]
    }
    diagnosticsProfile: {
      bootDiagnostics: {
        enabled: false
      }
    }
  }
}

output storageAccountName string = storageAccount.name
output runnerName string = runner.name
output writerClientId string = writer.properties.clientId
output readerClientId string = reader.properties.clientId
output privateEndpointName string = blobEndpoint.name
output blobPrivateIp string = blobPrivateIp
output writerRoleDefinitionId string = writerRoleId
