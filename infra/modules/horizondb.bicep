targetScope = 'resourceGroup'

@description('Deterministic Azure HorizonDB cluster name.')
param name string

@description('Azure region supporting the HorizonDB lab compute configuration.')
param location string

param tags object

@description('Microsoft Entra administrator object ID. ARM what-if needs this non-secret ID to resolve the child resource name.')
param entraAdminObjectId string

@secure()
@description('User principal name or display name of the Microsoft Entra administrator.')
param entraAdminPrincipalName string

@allowed([
  'User'
  'Group'
  'ServicePrincipal'
])
param entraAdminPrincipalType string

resource cluster 'Microsoft.HorizonDb/clusters@2026-10-01-preview' = {
  name: name
  location: location
  tags: tags
  properties: {
    postgreSqlVersion: '17'
    aiModelManagement: 'Disabled'
    network: {
      publicAccess: 'Disabled'
    }
    backup: {
      geoRedundancy: 'Disabled'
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
    nodeCount: 1
    highAvailability: {
      mode: 'Disabled'
    }
    parameterGroup: {
      parameterGroupResourceId: subscriptionResourceId('Microsoft.HorizonDb/locations/parameterGroups', location, 'default_pg17')
      applyMethod: 'Immediate'
    }
  }
}

// Wait for each operation before configuring the next cluster authentication child.
resource entraAuthentication 'Microsoft.HorizonDb/clusters/authentications@2026-10-01-preview' = {
  parent: cluster
  name: 'microsoftEntra'
  properties: {
    state: 'Enabled'
  }
  dependsOn: [
    pool
  ]
}

resource entraAdministrator 'Microsoft.HorizonDb/clusters/microsoftEntraAdministrators@2026-10-01-preview' = {
  parent: cluster
  name: entraAdminObjectId
  properties: {
    principalName: entraAdminPrincipalName
    principalType: entraAdminPrincipalType
  }
  dependsOn: [
    entraAuthentication
  ]
}

resource passwordAuthentication 'Microsoft.HorizonDb/clusters/authentications@2026-10-01-preview' = {
  parent: cluster
  name: 'passwordMethod'
  properties: {
    state: 'Disabled'
  }
  dependsOn: [
    entraAdministrator
  ]
}

output clusterId string = cluster.id
output clusterName string = cluster.name
output poolName string = pool.name
