targetScope = 'subscription'

@allowed(['edi-horizondb-p3-notice-feed'])
param environmentName string

@allowed(['japaneast'])
param location string

@allowed(['identities', 'grants'])
param deploymentStage string

@minLength(1)
@maxLength(64)
param labOwner string

@minLength(20)
@maxLength(20)
param expiresAt string

@minLength(23)
@maxLength(23)
param accountName string

@description('Exact, independently approved access pins. Required in the grants stage.')
param accessPins string = ''

resource labGroup 'Microsoft.Resources/resourceGroups@2024-03-01' existing = {
  name: 'rg-${environmentName}'
}

module identities 'identities.bicep' = if (deploymentStage == 'identities') {
  name: 'identities-${environmentName}'
  scope: labGroup
  params: {
    name: environmentName
    location: location
    tags: {
      'azd-env-name': environmentName
      purpose: 'p3-audit-notices'
      owner: labOwner
      expiresAt: expiresAt
    }
  }
}

module grants 'grants.bicep' = if (deploymentStage == 'grants') {
  name: 'grants-${environmentName}'
  scope: labGroup
  params: {
    accountName: accountName
    accessPins: accessPins
  }
}
