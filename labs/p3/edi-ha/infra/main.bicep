targetScope = 'subscription'

@allowed(['edi-horizondb-p3-edi-ha'])
param environmentName string

@allowed(['japaneast'])
param location string

@allowed(['foundation', 'dependencies', 'full', 'closed'])
param deploymentStage string

@allowed(['legacy', 'held'])
param topology string = 'legacy'

param bootstrapPrincipalId string = ''
param sshPublicKey string = ''
param allowInstallHttps bool = false
param heldEndpointIps { db: string, blob: string, bus: string } = { db: '', blob: '', bus: '' }
param heldPrincipalIds { *: string } = {}

@maxLength(2)
param serviceBusPrivateDnsZones ('privatelink.servicebus.windows.net' | 'privatelink.servicebus.azure.net')[] = []

@minLength(1)
@maxLength(48)
param runId string

@minLength(20)
@maxLength(20)
param expiresAt string

var suffix = uniqueString(subscription().id, location, environmentName)
var clusterName = 'azhdp3ediha${suffix}'
var storageAccountName = 'stp3ediha${suffix}'
var namespaceName = 'sb-${environmentName}-${take(subscription().subscriptionId, 8)}'
var deployFull = deploymentStage == 'full'
var held = topology == 'held'
var deployClosed = held && deploymentStage == 'closed'
var deployRunners = deployFull || deployClosed
var installEgress = deployFull && allowInstallHttps
var deployDependencies = held ? deploymentStage == 'dependencies' : deployFull
var deployNetwork = deployDependencies || deployRunners
var tags = union({
  'azd-env-name': environmentName
  workload: 'edi-horizondb'
  purpose: 'p3-edi-ha-lab'
  expiresAt: expiresAt
  runId: runId
}, held ? { topology: 'held' } : {})
var runnerIps = {
  a: '10.66.0.4'
  observer: '10.66.0.5'
  b: '10.66.0.6'
  bootstrap: '10.66.0.7'
}
var profiles = [
  { role: 'bootstrap', ip: runnerIps.bootstrap, roles: ['bootstrap'] }
  { role: 'a', ip: runnerIps.a, roles: ['db-a', 'blob-writer-a', 'blob-reader-a', 'bus-sender-a', 'bus-receiver-a'] }
  { role: 'b', ip: runnerIps.b, roles: ['db-b', 'blob-writer-b', 'blob-reader-b', 'bus-sender-b', 'bus-receiver-b'] }
  { role: 'observer', ip: runnerIps.observer, roles: [] }
]
var dataObservers = [
  { role: 'sql-observer', ip: '10.66.0.8', port: '8444', roles: ['sql-observer-a'] }
  { role: 'blob-observer', ip: '10.66.0.9', port: '8445', roles: ['blob-observer-a'] }
  { role: 'bus-observer', ip: '10.66.0.10', port: '8446', roles: ['bus-observer-a'] }
]
var activeProfiles = held ? concat(profiles, dataObservers) : profiles
var identityRoles = flatten(map(activeProfiles, profile => profile.roles))
var endpointNames = {
  db: 'pe-${environmentName}-db'
  blob: 'pe-${environmentName}-blob'
  bus: 'pe-${environmentName}-bus'
}
var heldStage = deployDependencies ? 'dependencies' : deployClosed ? 'closed' : 'install'
var vnetId = resourceId(subscription().subscriptionId, labGroup.name, 'Microsoft.Network/virtualNetworks', 'vnet-${environmentName}')
var busDnsZoneIds = map(sort(serviceBusPrivateDnsZones, (a, b) => a < b), zone => resourceId(subscription().subscriptionId, labGroup.name, 'Microsoft.Network/privateDnsZones', zone))
var adminUsername = 'labrunner'

resource labGroup 'Microsoft.Resources/resourceGroups@2025-04-01' = {
  name: 'rg-${environmentName}'
  location: location
  tags: held && deployNetwork ? union(tags, { ediHaStage: heldStage }) : tags
}

module identities '../../audit-ddl/infra/identity.bicep' = [for role in identityRoles: if (!held && deploymentStage == 'foundation') {
  name: 'identity-${role}-${suffix}'
  scope: labGroup
  params: {
    name: 'id-${environmentName}-${role}'
    location: location
    tags: tags
  }
}]

module heldIdentities './held-identities.bicep' = if (held && deploymentStage == 'foundation') {
  name: 'held-foundation-identities'
  scope: labGroup
  params: {
    environmentName: environmentName
    location: location
    tags: tags
    roles: identityRoles
  }
}

module serviceBus '../../../p2-messaging/infra/modules/namespace.bicep' = if (deploymentStage == 'foundation') {
  name: 'namespace-${suffix}'
  scope: labGroup
  params: {
    name: namespaceName
    location: location
    tags: tags
  }
}

module database './database.bicep' = if (deployDependencies) {
  name: 'database-${suffix}'
  scope: labGroup
  params: {
    name: clusterName
    location: location
    tags: tags
    bootstrapPrincipalId: bootstrapPrincipalId
    bootstrapPrincipalName: 'id-${environmentName}-bootstrap'
  }
}

module network './network.bicep' = if (deployNetwork) {
  name: 'network-${suffix}'
  scope: labGroup
  params: {
    name: environmentName
    location: location
    tags: tags
    allowInstallHttps: installEgress
    held: held
    runnerRulesOnly: held && deployRunners
    serviceBusPrivateDnsZones: serviceBusPrivateDnsZones
    progressSenderIp: runnerIps.a
    progressObserverIp: runnerIps.observer
    resultPeers: map(dataObservers, observer => { role: observer.role, ip: observer.ip, port: observer.port })
  }
}

module dataServices '../../../p2-e2e/infra/modules/data-services.bicep' = if (deployDependencies) {
  name: 'data-services-${suffix}'
  scope: labGroup
  params: {
    name: environmentName
    location: location
    tags: tags
    storageAccountName: storageAccountName
    namespaceName: namespaceName
    principalIds: held ? heldPrincipalIds : {}
  }
}

module endpoints '../../../p2-e2e/infra/modules/private-endpoints.bicep' = if (deployDependencies) {
  name: 'private-endpoints-${suffix}'
  scope: labGroup
  params: {
    location: location
    tags: tags
    names: endpointNames
    clusterName: clusterName
    clusterId: resourceId(subscription().subscriptionId, labGroup.name, 'Microsoft.HorizonDb/clusters', clusterName)
    storageAccountId: resourceId(subscription().subscriptionId, labGroup.name, 'Microsoft.Storage/storageAccounts', storageAccountName)
    namespaceId: resourceId(subscription().subscriptionId, labGroup.name, 'Microsoft.ServiceBus/namespaces', namespaceName)
    subnetId: '${vnetId}/subnets/snet-private-endpoint'
    databasePrivateDnsZoneId: resourceId(subscription().subscriptionId, labGroup.name, 'Microsoft.Network/privateDnsZones', 'privatelink.horizondb.azure.com')
    blobPrivateDnsZoneId: resourceId(subscription().subscriptionId, labGroup.name, 'Microsoft.Network/privateDnsZones', 'privatelink.blob.${environment().suffixes.storage}')
    serviceBusPrivateDnsZoneIds: busDnsZoneIds
    readDatabaseIp: !held
  }
  dependsOn: [database, dataServices, network]
}

module heldNetwork './held-network.bicep' = if (deployRunners && held) {
  name: 'held-network-${suffix}'
  scope: labGroup
  params: {
    name: environmentName
    location: location
    tags: tags
    allowInstallHttps: installEgress
    writer: runnerIps.a
    marker: runnerIps.observer
    profiles: map(activeProfiles, profile => { role: profile.role, ip: profile.ip })
    resultPeers: map(dataObservers, observer => { role: observer.role, ip: observer.ip, port: observer.port })
    endpointIps: heldEndpointIps
  }
}

module observerAccess './observer-access.bicep' = if (deployClosed) {
  name: 'observer-access-${suffix}'
  scope: labGroup
  params: {
    name: environmentName
    storageAccountName: storageAccountName
    namespaceName: namespaceName
    principalIds: heldPrincipalIds
  }
}

module runners 'br/public:avm/res/compute/virtual-machine:0.22.4' = [for profile in activeProfiles: if (deployRunners) {
  name: 'runner-${environmentName}-${profile.role}'
  scope: labGroup
  params: {
    name: 'vm-${environmentName}-${profile.role}'
    location: location
    tags: tags
    enableTelemetry: false
    availabilityZone: -1
    osType: 'Linux'
    vmSize: 'Standard_D2as_v5'
    imageReference: {
      publisher: 'Canonical'
      offer: 'ubuntu-24_04-lts'
      sku: 'server'
      version: '24.04.202611170'
    }
    securityType: 'TrustedLaunch'
    secureBootEnabled: true
    vTpmEnabled: true
    osDisk: {
      createOption: 'FromImage'
      diskSizeGB: 32
      deleteOption: 'Delete'
      managedDisk: { storageAccountType: 'StandardSSD_LRS' }
    }
    adminUsername: adminUsername
    disablePasswordAuthentication: true
    publicKeys: [
      { keyData: sshPublicKey, path: '/home/${adminUsername}/.ssh/authorized_keys' }
    ]
    provisionVMAgent: true
    allowExtensionOperations: true
    bootDiagnostics: held
    nicConfigurations: [
      {
        name: 'nic-${environmentName}-${profile.role}-runner'
        deleteOption: 'Delete'
        enableAcceleratedNetworking: false
        ...(held ? {
          networkSecurityGroupResourceId: resourceId(subscription().subscriptionId, labGroup.name, 'Microsoft.Network/networkSecurityGroups', 'nsg-${environmentName}-held-${profile.role}')
        } : {})
        ipConfigurations: [
          {
            name: 'primary'
            privateIPAllocationMethod: 'Static'
            privateIPAddressVersion: 'IPv4'
            privateIPAddress: profile.ip
            subnetResourceId: '${vnetId}/subnets/snet-runner'
          }
        ]
      }
    ]
    managedIdentities: held || empty(profile.roles) ? null : {
      systemAssigned: false
      userAssignedResourceIds: map(profile.roles, role => resourceId(
        subscription().subscriptionId,
        labGroup.name,
        'Microsoft.ManagedIdentity/userAssignedIdentities',
        'id-${environmentName}-${role}'
      ))
    }
  }
  dependsOn: [network, heldNetwork]
}]

output AZURE_RESOURCE_GROUP string = labGroup.name
output AZURE_P3_EDI_HA_CLUSTER_NAME string = deployNetwork ? clusterName : ''
output AZURE_P3_EDI_HA_STORAGE_NAME string = deployNetwork ? storageAccountName : ''
output AZURE_P3_EDI_HA_BUS_NAMESPACE string = namespaceName
