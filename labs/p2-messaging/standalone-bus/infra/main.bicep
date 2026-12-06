targetScope = 'subscription'

@allowed(['edi-horizondb-devtest-bus'])
param environmentName string

@allowed(['japaneast'])
param location string

@allowed(['namespace', 'private-route', 'queue-rbac'])
param stage string

@description('Four ARM-readback principal IDs, supplied only for queue-rbac.')
param principalIds object = {}

var groupName = 'rg-${environmentName}'
var namespaceName = 'sb-edidev-${uniqueString(subscription().id, environmentName, location)}'
var tags = {
  'azd-env-name': environmentName
  purpose: 'edi-synthetic-messaging'
  ediDeploymentProfile: 'development-test'
}

resource labGroup 'Microsoft.Resources/resourceGroups@2024-03-01' = if (stage == 'namespace') {
  name: groupName
  location: location
  tags: tags
}

module broker '../../../p3/audit-notification/infra/broker.bicep' = if (stage == 'namespace') {
  name: 'namespace-${environmentName}'
  scope: resourceGroup(groupName)
  params: {
    name: namespaceName
    location: location
    tags: tags
    networkDefaultAction: 'Allow'
  }
  dependsOn: [labGroup]
}

module privateBus 'private-bus.bicep' = if (stage != 'namespace') {
  name: '${stage}-${environmentName}'
  scope: resourceGroup(groupName)
  params: {
    name: environmentName
    location: location
    tags: tags
    namespaceName: namespaceName
    deployRoute: stage == 'private-route'
    principalIds: principalIds
  }
}

output AZURE_RESOURCE_GROUP string = groupName
output EDI_DEVTEST_BUS_NAMESPACE_ID string = resourceId(subscription().subscriptionId, groupName, 'Microsoft.ServiceBus/namespaces', namespaceName)
