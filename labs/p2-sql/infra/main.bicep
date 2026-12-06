targetScope = 'subscription'

@allowed(['edi-horizondb-p2-sql'])
param environmentName string

@allowed(['japaneast'])
param location string

@allowed(['identities', 'sql'])
param deploymentStage string

@description('ARM principalId of the existing lab bootstrap identity, required for the sql stage.')
@minLength(36)
@maxLength(36)
param bootstrapPrincipalId string

@minLength(1)
@maxLength(256)
param labOwner string

@description('UTC expiry for operator cleanup; this tag does not delete the lab.')
@minLength(20)
@maxLength(256)
param expiresAt string

@description('Trusted ephemeral OpenSSH public key only. SSH is not reachable.')
@minLength(32)
param sshPublicKey string

var suffix = uniqueString(subscription().id, location, environmentName)
var clusterName = 'azhdp2sql${suffix}'
var vmName = 'vm-${environmentName}'
var vmAdmin = 'labrunner'
var tags = {
  'azd-env-name': environmentName
  workload: 'edi-horizondb'
  purpose: 'p2-sql-data-plane-lab'
  owner: labOwner
  expiresAt: expiresAt
}

resource labGroup 'Microsoft.Resources/resourceGroups@2025-04-01' = {
  name: 'rg-${environmentName}'
  location: location
  tags: tags
}

var deploySql = deploymentStage == 'sql'
var identityRoles = ['bootstrap', 'tenant-a', 'tenant-b']
var identityNames = [for role in identityRoles: 'id-${environmentName}-${role}']

module identities 'br/public:avm/res/managed-identity/user-assigned-identity:0.6.0' = [
  for (identityName, index) in identityNames: if (!deploySql) {
    name: 'identity-${identityRoles[index]}-${suffix}'
    scope: labGroup
    params: {
      name: identityName
      location: location
      tags: tags
      enableTelemetry: false
    }
  }
]

resource existingIdentities 'Microsoft.ManagedIdentity/userAssignedIdentities@2024-11-30' existing = [
  for identityName in identityNames: {
    name: identityName
    scope: labGroup
  }
]

module database '../../../infra/modules/horizondb.bicep' = if (deploySql) {
  name: 'database-${suffix}'
  scope: labGroup
  params: {
    name: clusterName
    location: location
    tags: tags
    entraAdminObjectId: bootstrapPrincipalId
    entraAdminPrincipalName: identityNames[0]
    entraAdminPrincipalType: 'ServicePrincipal'
  }
}

module network './modules/network.bicep' = if (deploySql) {
  name: 'network-${suffix}'
  scope: labGroup
  params: {
    name: environmentName
    location: location
    tags: tags
    clusterId: resourceId(subscription().subscriptionId, labGroup.name, 'Microsoft.HorizonDb/clusters', clusterName)
    clusterName: clusterName
  }
  dependsOn: [database]
}

module runner 'br/public:avm/res/compute/virtual-machine:0.22.4' = if (deploySql) {
  name: 'runner-${suffix}'
  scope: labGroup
  params: {
    name: vmName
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
      managedDisk: {
        storageAccountType: 'StandardSSD_LRS'
      }
    }
    adminUsername: vmAdmin
    disablePasswordAuthentication: true
    publicKeys: [
      {
        keyData: sshPublicKey
        path: '/home/${vmAdmin}/.ssh/authorized_keys'
      }
    ]
    // Keep the agent available for a separately approved action Run Command; deploy no extensions.
    provisionVMAgent: true
    allowExtensionOperations: true
    bootDiagnostics: false
    nicConfigurations: [
      {
        name: 'nic-${environmentName}-runner'
        deleteOption: 'Delete'
        enableAcceleratedNetworking: false
        networkSecurityGroupResourceId: network!.outputs.runnerNsgId
        ipConfigurations: [
          {
            name: 'primary'
            privateIPAllocationMethod: 'Dynamic'
            privateIPAddressVersion: 'IPv4'
            subnetResourceId: network!.outputs.runnerSubnetId
          }
        ]
      }
    ]
    managedIdentities: {
      systemAssigned: false
      userAssignedResourceIds: [
        existingIdentities[0].id
        existingIdentities[1].id
        existingIdentities[2].id
      ]
    }
  }
}

output AZURE_RESOURCE_GROUP string = labGroup.name
output AZURE_HORIZONDB_CLUSTER_NAME string = deploySql ? clusterName : ''
output AZURE_PRIVATE_ENDPOINT_NAME string = deploySql ? network!.outputs.privateEndpointName : ''
output AZURE_P2_SQL_VM_NAME string = deploySql ? vmName : ''
output AZURE_P2_SQL_BOOTSTRAP_NAME string = identityNames[0]
output AZURE_P2_SQL_BOOTSTRAP_CLIENT_ID string = deploySql ? existingIdentities[0].properties.clientId : identities[0]!.outputs.clientId
output AZURE_P2_SQL_BOOTSTRAP_PRINCIPAL_ID string = deploySql ? bootstrapPrincipalId : identities[0]!.outputs.principalId
output AZURE_P2_SQL_TENANT_A_NAME string = identityNames[1]
output AZURE_P2_SQL_TENANT_A_CLIENT_ID string = deploySql ? existingIdentities[1].properties.clientId : identities[1]!.outputs.clientId
output AZURE_P2_SQL_TENANT_A_PRINCIPAL_ID string = deploySql ? existingIdentities[1].properties.principalId : identities[1]!.outputs.principalId
output AZURE_P2_SQL_TENANT_B_NAME string = identityNames[2]
output AZURE_P2_SQL_TENANT_B_CLIENT_ID string = deploySql ? existingIdentities[2].properties.clientId : identities[2]!.outputs.clientId
output AZURE_P2_SQL_TENANT_B_PRINCIPAL_ID string = deploySql ? existingIdentities[2].properties.principalId : identities[2]!.outputs.principalId
