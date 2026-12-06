targetScope = 'resourceGroup'

param location string
param tags object
param names { db: string, blob: string, bus: string }
param clusterName string
param clusterId string
param storageAccountId string
param namespaceId string
param subnetId string
param databasePrivateDnsZoneId string
param blobPrivateDnsZoneId string
param readDatabaseIp bool = true

@minLength(1)
@maxLength(2)
param serviceBusPrivateDnsZoneIds string[]

var databaseNicName = 'nic-${names.db}'
var privateLinkTargets = [
  {
    key: 'db'
    name: names.db
    nicName: databaseNicName
    resourceId: clusterId
    groupId: clusterName
    privateDnsZoneIds: [databasePrivateDnsZoneId]
  }
  {
    key: 'blob'
    name: names.blob
    nicName: 'nic-${names.blob}'
    resourceId: storageAccountId
    groupId: 'blob'
    privateDnsZoneIds: [blobPrivateDnsZoneId]
  }
  {
    key: 'bus'
    name: names.bus
    nicName: 'nic-${names.bus}'
    resourceId: namespaceId
    groupId: 'namespace'
    privateDnsZoneIds: serviceBusPrivateDnsZoneIds
  }
]

module privateEndpoints 'br/public:avm/res/network/private-endpoint:0.12.2' = [
  for target in privateLinkTargets: {
    name: 'endpoint-${target.name}'
    params: {
      name: target.name
      location: location
      tags: tags
      enableTelemetry: false
      customNetworkInterfaceName: target.nicName
      subnetResourceId: subnetId
      privateLinkServiceConnections: [
        {
          name: target.name
          properties: {
            privateLinkServiceId: target.resourceId
            groupIds: [target.groupId]
          }
        }
      ]
      privateDnsZoneGroup: {
        name: 'default'
        privateDnsZoneGroupConfigs: map(target.privateDnsZoneIds, zoneId => {
          name: '${target.key}-${uniqueString(zoneId)}'
          privateDnsZoneResourceId: zoneId
        })
      }
    }
  }
]

// The separate deployment defers the existing NIC read until its endpoint exists.
module endpointIp '../../../p2-sql/infra/modules/private-endpoint-ip.bicep' = if (readDatabaseIp) {
  name: 'endpoint-ip-${names.db}'
  params: {
    name: databaseNicName
  }
  dependsOn: [privateEndpoints]
}

output databaseIpv4 string = readDatabaseIp ? endpointIp!.outputs.ipv4Address : ''
