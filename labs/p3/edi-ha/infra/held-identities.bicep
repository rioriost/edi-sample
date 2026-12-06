targetScope = 'resourceGroup'

param environmentName string
param location string
param tags object
param roles string[]

resource identities 'Microsoft.ManagedIdentity/userAssignedIdentities@2024-11-30' = [for role in roles: {
  name: 'id-${environmentName}-${role}'
  location: location
  tags: tags
}]
