param environmentName string
param clusterName string
param location string
param tags object
param bootstrapName string
param bootstrapPrincipalId string
@minLength(32)
param sshPublicKey string
param allowInstallHttps bool

var runnerSubnetName = 'snet-runner'
var endpointSubnetName = 'snet-private-endpoint'
var endpointSubnetPrefix = '10.65.0.64/26'
var endpointNicName = 'nic-${environmentName}-pe'

resource bootstrap 'Microsoft.ManagedIdentity/userAssignedIdentities@2024-11-30' existing = {
  name: bootstrapName
}

resource cluster 'Microsoft.HorizonDb/clusters@2026-10-01-preview' = {
  name: clusterName
  location: location
  tags: tags
  properties: {
    creationMode: 'Create'
    postgreSqlVersion: '17'
    aiModelManagement: 'Disabled'
    network: {
      publicAccess: 'Disabled'
    }
    backup: {
      geoRedundancy: 'Disabled'
      retentionDays: 7
    }
  }
}

resource pool 'Microsoft.HorizonDb/clusters/pools@2026-10-01-preview' = {
  parent: cluster
  name: 'defaultpool'
  properties: {
    computeModel: {
      type: 'Provisioned'
      computeProcessor: 'Intel'
      computeGeneration: 1
      vCores: 2
    }
    nodeCount: 2
    highAvailability: {
      mode: 'ZoneRedundant'
    }
    parameterGroup: {
      parameterGroupResourceId: subscriptionResourceId('Microsoft.HorizonDb/locations/parameterGroups', location, 'default_pg17')
      applyMethod: 'Immediate'
    }
  }
}

// Keep the P2-SQL order; do not make SQL reachable until password auth is disabled.
resource entraAuthentication 'Microsoft.HorizonDb/clusters/authentications@2026-10-01-preview' = {
  parent: cluster
  name: 'microsoftEntra'
  properties: {
    state: 'Enabled'
  }
  dependsOn: [pool]
}

resource entraAdministrator 'Microsoft.HorizonDb/clusters/microsoftEntraAdministrators@2026-10-01-preview' = {
  parent: cluster
  name: bootstrapPrincipalId
  properties: {
    principalName: bootstrapName
    principalType: 'ServicePrincipal'
  }
  dependsOn: [entraAuthentication]
}

resource passwordAuthentication 'Microsoft.HorizonDb/clusters/authentications@2026-10-01-preview' = {
  parent: cluster
  name: 'passwordMethod'
  properties: {
    state: 'Disabled'
  }
  dependsOn: [entraAdministrator]
}

// DNS, IMDS and WireServer use Azure platform paths outside ordinary NSG filtering.
var runnerRules = concat([
  { name: 'DenyAllInbound', direction: 'Inbound', priority: 100, protocol: '*', destination: '*', port: '*', access: 'Deny' }
  { name: 'AllowHorizonDbPrivateEndpoint', direction: 'Outbound', priority: 110, protocol: 'Tcp', destination: endpointSubnetPrefix, port: '5432', access: 'Allow' }
  { name: 'AllowRunCommandAzureHttps', direction: 'Outbound', priority: 150, protocol: 'Tcp', destination: 'AzureCloud', port: '443', access: 'Allow' }
], allowInstallHttps ? [
  { name: 'AllowInstallInternetHttps', direction: 'Outbound', priority: 160, protocol: 'Tcp', destination: 'Internet', port: '443', access: 'Allow' }
] : [], [
  { name: 'DenyOtherOutbound', direction: 'Outbound', priority: 4096, protocol: '*', destination: '*', port: '*', access: 'Deny' }
])

resource runnerNsg 'Microsoft.Network/networkSecurityGroups@2025-09-01' = {
  name: 'nsg-${environmentName}-runner'
  location: location
  tags: tags
  properties: {
    securityRules: map(runnerRules, rule => {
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
  name: 'nat-${environmentName}'
  params: {
    name: 'nat-${environmentName}'
    location: location
    tags: tags
    enableTelemetry: false
    availabilityZone: -1
    natGatewaySku: 'Standard'
    publicIPAddresses: [
      {
        name: 'pip-${environmentName}-egress'
        publicIPAddressVersion: 'IPv4'
        skuName: 'Standard'
        skuTier: 'Regional'
      }
    ]
  }
}

resource vnet 'Microsoft.Network/virtualNetworks@2025-05-01' = {
  name: 'vnet-${environmentName}'
  location: location
  tags: tags
  properties: {
    addressSpace: {
      addressPrefixes: ['10.65.0.0/24']
    }
    subnets: [
      {
        name: runnerSubnetName
        properties: {
          addressPrefix: '10.65.0.0/26'
          defaultOutboundAccess: false
          privateEndpointNetworkPolicies: 'Disabled'
          networkSecurityGroup: {
            id: runnerNsg.id
          }
          natGateway: {
            id: nat.outputs.resourceId
          }
        }
      }
      {
        name: endpointSubnetName
        properties: {
          addressPrefix: endpointSubnetPrefix
          defaultOutboundAccess: false
          privateEndpointNetworkPolicies: 'Disabled'
        }
      }
    ]
  }
}

resource dns 'Microsoft.Network/privateDnsZones@2020-06-01' = {
  name: 'privatelink.horizondb.azure.com'
  location: 'global'
  tags: tags
}

resource dnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = {
  parent: dns
  name: 'link-${environmentName}'
  location: 'global'
  tags: tags
  properties: {
    virtualNetwork: {
      id: vnet.id
    }
    registrationEnabled: false
    resolutionPolicy: 'Default'
  }
}

resource endpoint 'Microsoft.Network/privateEndpoints@2025-05-01' = {
  name: 'pe-${environmentName}'
  location: location
  tags: tags
  properties: {
    customNetworkInterfaceName: endpointNicName
    subnet: {
      id: '${vnet.id}/subnets/${endpointSubnetName}'
    }
    privateLinkServiceConnections: [
      {
        name: 'plsc-${environmentName}'
        properties: {
          privateLinkServiceId: cluster.id
          groupIds: [clusterName]
        }
      }
    ]
  }
  dependsOn: [passwordAuthentication]
}

resource dnsGroup 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2025-05-01' = {
  parent: endpoint
  name: 'default'
  properties: {
    privateDnsZoneConfigs: [
      {
        name: 'horizondb'
        properties: {
          privateDnsZoneId: dns.id
        }
      }
    ]
  }
  dependsOn: [dnsLink]
}

module runner '../../../p2-messaging/infra/modules/runner.bicep' = {
  name: 'runner-${environmentName}'
  params: {
    name: environmentName
    location: location
    tags: tags
    sshPublicKey: sshPublicKey
    runnerSubnetId: '${vnet.id}/subnets/${runnerSubnetName}'
    identityResourceIds: [bootstrap.id]
  }
  dependsOn: [dnsGroup]
}

output clusterName string = cluster.name
output clusterId string = cluster.id
output poolId string = pool.id
output vnetId string = vnet.id
output privateEndpointId string = endpoint.id
output privateEndpointNicName string = endpointNicName
output privateDnsZoneId string = dns.id
output runnerName string = runner.outputs.name
