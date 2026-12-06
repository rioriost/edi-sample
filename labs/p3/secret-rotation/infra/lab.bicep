targetScope = 'resourceGroup'

param name string
param location string
param tags object
param vaultName string
param sshPublicKey string
param certificateLab bool

var privateIp = '10.64.0.68'
var vaultGroup = 'vault'
var roles = {
  // Key Vault Certificates Officer or Key Vault Secrets Officer, never both.
  writer: certificateLab ? 'a4417e6f-fecd-4de8-b567-7b0420556985' : 'b86a8fe4-44ce-4948-aee5-eccb2c155cd7'
  reader: '4633458b-17de-408a-b874-0445c86b69e6' // Key Vault Secrets User
}

resource vault 'Microsoft.KeyVault/vaults@2026-05-15' = {
  name: vaultName
  location: location
  tags: tags
  properties: {
    tenantId: tenant().tenantId
    sku: {
      family: 'A'
      name: 'standard'
    }
    accessPolicies: []
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 7
    enablePurgeProtection: true
    publicNetworkAccess: 'Disabled'
    networkAcls: {
      defaultAction: 'Deny'
      bypass: 'None'
      ipRules: []
      virtualNetworkRules: []
    }
  }
}

var identityRoles = ['writer', 'reader']
resource identities 'Microsoft.ManagedIdentity/userAssignedIdentities@2024-11-30' = [
  for role in identityRoles: {
    name: 'id-${name}-${role}'
    location: location
    tags: tags
  }
]

resource grants 'Microsoft.Authorization/roleAssignments@2022-04-01' = [
  for (role, i) in identityRoles: {
    name: guid(vault.id, identities[i].id, roles[role])
    scope: vault
    properties: {
      principalId: identities[i].properties.principalId
      principalType: 'ServicePrincipal'
      roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles[role])
    }
  }
]

// DNS, IMDS and WireServer use Azure's platform paths outside ordinary NSG filtering.
var rules = [
  { name: 'DenyAllInbound', direction: 'Inbound', priority: 100, protocol: '*', destination: '*', port: '*', access: 'Deny' }
  { name: 'AllowVaultPrivateEndpoint', direction: 'Outbound', priority: 110, protocol: 'Tcp', destination: '${privateIp}/32', port: '443', access: 'Allow' }
  { name: 'AllowRunCommandAzureHttps', direction: 'Outbound', priority: 150, protocol: 'Tcp', destination: 'AzureCloud', port: '443', access: 'Allow' }
  { name: 'DenyOtherOutbound', direction: 'Outbound', priority: 4096, protocol: '*', destination: '*', port: '*', access: 'Deny' }
]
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
        sourceAddressPrefix: '*'
        sourcePortRange: '*'
        destinationAddressPrefix: rule.destination
        destinationPortRange: rule.port
        access: rule.access
      }
    })
  }
}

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

resource vnet 'Microsoft.Network/virtualNetworks@2025-05-01' = {
  name: 'vnet-${name}'
  location: location
  tags: tags
  properties: {
    addressSpace: {
      addressPrefixes: ['10.64.0.0/24']
    }
    subnets: [
      {
        name: 'snet-runner'
        properties: {
          addressPrefix: '10.64.0.0/26'
          defaultOutboundAccess: false
          networkSecurityGroup: {
            id: nsg.id
          }
          natGateway: {
            id: nat.outputs.resourceId
          }
        }
      }
      {
        name: 'snet-private-endpoint'
        properties: {
          addressPrefix: '10.64.0.64/26'
          defaultOutboundAccess: false
          privateEndpointNetworkPolicies: 'Disabled'
        }
      }
    ]
  }
}

resource dns 'Microsoft.Network/privateDnsZones@2020-06-01' = {
  name: 'privatelink.vaultcore.azure.net'
  location: 'global'
  tags: tags
}

resource dnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = {
  name: 'link-${name}'
  parent: dns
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

resource endpoint 'Microsoft.Network/privateEndpoints@2025-05-01' = {
  name: 'pe-${name}-vault'
  location: location
  tags: tags
  properties: {
    subnet: {
      id: '${vnet.id}/subnets/snet-private-endpoint'
    }
    privateLinkServiceConnections: [
      {
        name: vaultGroup
        properties: {
          privateLinkServiceId: vault.id
          groupIds: [vaultGroup]
        }
      }
    ]
    ipConfigurations: [
      {
        name: vaultGroup
        properties: {
          privateIPAddress: privateIp
          groupId: vaultGroup
          memberName: 'default'
        }
      }
    ]
  }
}

resource zoneGroup 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2025-05-01' = {
  name: 'default'
  parent: endpoint
  properties: {
    privateDnsZoneConfigs: [
      {
        name: vaultGroup
        properties: {
          privateDnsZoneId: dns.id
        }
      }
    ]
  }
}

module runner '../../../p2-messaging/infra/modules/runner.bicep' = {
  name: 'runner-${name}'
  params: {
    name: name
    location: location
    tags: tags
    sshPublicKey: sshPublicKey
    runnerSubnetId: '${vnet.id}/subnets/snet-runner'
    identityResourceIds: [for (role, i) in identityRoles: identities[i].id]
  }
}

output vaultName string = vault.name
output privateIp string = privateIp
output runnerName string = runner.outputs.name
output writerClientId string = identities[0].properties.clientId
output readerClientId string = identities[1].properties.clientId
