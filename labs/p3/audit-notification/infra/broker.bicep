targetScope = 'resourceGroup'

param name string
param location string
param tags object

@allowed(['Deny', 'Allow'])
param networkDefaultAction string

resource serviceBusNamespace 'Microsoft.ServiceBus/namespaces@2024-01-01' = {
  name: name
  location: location
  tags: tags
  sku: {
    name: 'Premium'
    tier: 'Premium'
    capacity: 1
  }
  properties: {
    premiumMessagingPartitions: 1
    publicNetworkAccess: 'Disabled'
    disableLocalAuth: true
    minimumTlsVersion: '1.2'
  }
}

resource serviceBusNetworkRules 'Microsoft.ServiceBus/namespaces/networkRuleSets@2024-01-01' = {
  parent: serviceBusNamespace
  name: 'default'
  properties: {
    // Azure can normalize Deny to Allow for empty filters; public access stays disabled.
    publicNetworkAccess: 'Disabled'
    defaultAction: networkDefaultAction
    trustedServiceAccessEnabled: false
    ipRules: []
    virtualNetworkRules: []
  }
}

output resourceId string = serviceBusNamespace.id
