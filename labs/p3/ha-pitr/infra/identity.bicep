param name string
param location string
param tags object

resource bootstrap 'Microsoft.ManagedIdentity/userAssignedIdentities@2024-11-30' = {
  name: name
  location: location
  tags: tags
}

output principalId string = bootstrap.properties.principalId
