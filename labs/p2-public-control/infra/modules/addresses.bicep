targetScope = 'resourceGroup'

param location string
param environmentName string
param tags object

resource publicIps 'Microsoft.Network/publicIPAddresses@2025-05-01' = [for role in ['source', 'target']: {
  name: 'pip-${environmentName}-${role}'
  location: location
  tags: tags
  sku: {
    name: 'Standard'
    tier: 'Regional'
  }
  properties: {
    publicIPAllocationMethod: 'Static'
    publicIPAddressVersion: 'IPv4'
    idleTimeoutInMinutes: 4
  }
}]
