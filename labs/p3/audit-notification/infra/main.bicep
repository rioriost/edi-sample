targetScope = 'subscription'

@allowed(['edi-horizondb-p3-audit-notices'])
param environmentName string

@allowed(['japaneast'])
param location string

@allowed(['namespace', 'private-route', 'private-rbac'])
param deploymentStage string

@minLength(1)
@maxLength(64)
param labOwner string

@minLength(20)
@maxLength(20)
@description('Approved lab expiry in UTC seconds. This tag does not enforce teardown.')
param expiresAt string

@allowed(['Deny', 'Allow'])
@description('Use Allow only for a separately approved Private Link-only trial.')
param networkDefaultAction string = 'Deny'

@description('Exact namespace ARM ID from the approved prerequisite. Required after the namespace stage.')
param pinnedNamespaceId string = ''

@description('ARM-verified sender principal ID. Required only in the private-rbac stage.')
param senderPrincipalId string = ''

@description('ARM-verified receiver principal ID. Required only in the private-rbac stage.')
param receiverPrincipalId string = ''

var groupName = 'rg-${environmentName}'
var namespaceName = 'sb-p3notice-${uniqueString(subscription().id, environmentName, location)}'
var namespaceId = resourceId(subscription().subscriptionId, groupName, 'Microsoft.ServiceBus/namespaces', namespaceName)
var pinnedNamespaceName = toLower(pinnedNamespaceId) == toLower(namespaceId) ? namespaceName : ''
var distinctReceiverPrincipalId = toLower(receiverPrincipalId) == toLower(senderPrincipalId) ? '' : receiverPrincipalId
var tags = union({
  'azd-env-name': environmentName
  purpose: 'p3-audit-notices'
  owner: labOwner
  expiresAt: expiresAt
}, networkDefaultAction == 'Allow' ? { noticeNetworkMode: 'PrivateLinkOnly' } : {})

resource labGroup 'Microsoft.Resources/resourceGroups@2024-03-01' = if (deploymentStage == 'namespace') {
  name: groupName
  location: location
  tags: tags
}

module broker 'broker.bicep' = if (deploymentStage == 'namespace') {
  name: 'namespace-${environmentName}'
  scope: resourceGroup(groupName)
  params: {
    name: namespaceName
    location: location
    tags: tags
    networkDefaultAction: networkDefaultAction
  }
  dependsOn: [labGroup]
}

module privateNoticeRoute 'private.bicep' = if (deploymentStage == 'private-route') {
  name: 'private-route-${environmentName}'
  scope: resourceGroup(groupName)
  params: {
    name: environmentName
    location: location
    tags: tags
    namespaceName: pinnedNamespaceName
  }
}

module privateNoticeGrants 'queue-grants.bicep' = if (deploymentStage == 'private-rbac') {
  name: 'private-rbac-${environmentName}'
  scope: resourceGroup(groupName)
  params: {
    name: environmentName
    namespaceName: pinnedNamespaceName
    senderPrincipalId: senderPrincipalId
    receiverPrincipalId: distinctReceiverPrincipalId
  }
}

output AZURE_RESOURCE_GROUP string = groupName
output AUDIT_NOTICE_NAMESPACE_ID string = namespaceId
