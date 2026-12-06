targetScope = 'resourceGroup'

param name string
param location string
param tags object

var purposes = ['publisher', 'readback', 'monitor']

resource identities 'Microsoft.ManagedIdentity/userAssignedIdentities@2024-11-30' = [for purpose in purposes: {
  name: 'id-${name}-${purpose}'
  location: location
  tags: tags
}]
