targetScope = 'subscription'

@allowed(['edi-horizondb-p3-notice-feed'])
param environmentName string

@allowed(['japaneast'])
param location string

@minLength(1)
@maxLength(64)
param labOwner string

@minLength(20)
@maxLength(20)
@description('Approved UTC expiry for inventory and teardown. A tag does not enforce expiry.')
param expiresAt string

var accountName = 'stp3notice${uniqueString(subscription().id, environmentName, location)}'
var accountId = resourceId(subscription().subscriptionId, labGroup.name, 'Microsoft.Storage/storageAccounts', accountName)
var tags = {
  'azd-env-name': environmentName
  purpose: 'p3-audit-notices'
  owner: labOwner
  expiresAt: expiresAt
}

resource labGroup 'Microsoft.Resources/resourceGroups@2024-03-01' = {
  name: 'rg-${environmentName}'
  location: location
  tags: tags
}

module foundation 'foundation.bicep' = {
  name: 'foundation-${environmentName}'
  scope: labGroup
  params: {
    name: environmentName
    accountName: accountName
    location: location
    tags: tags
  }
}

output AZURE_RESOURCE_GROUP string = labGroup.name
output AUDIT_NOTICE_FEED_ACCOUNT_ID string = accountId
output AUDIT_NOTICE_FEED_CONTAINER_ID string = '${accountId}/blobServices/default/containers/p3-audit-notices'
