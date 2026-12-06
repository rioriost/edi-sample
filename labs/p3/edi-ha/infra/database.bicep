param name string
param location string
param tags object
param bootstrapPrincipalId string
param bootstrapPrincipalName string

resource cluster 'Microsoft.HorizonDb/clusters@2026-10-01-preview' = {
  name: name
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
    principalName: bootstrapPrincipalName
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
