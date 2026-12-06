targetScope = 'subscription'

@allowed(['edi-horizondb-p2-public-control'])
param environmentName string
@allowed(['japaneast'])
param location string
@allowed(['addresses', 'full'])
param stage string
@minLength(1)
@maxLength(128)
param owner string
@minLength(20)
@maxLength(20)
param expiresAt string
param sourceIpv4 string = ''
param targetIpv4 string = ''
param writer string = ''
param writerIpv4 string = ''
param authorityZone string = ''
param authorityName string = ''
param authorityIpv4 string = ''

var group = 'rg-${environmentName}'
var tags = {
  'azd-env-name': environmentName
  workload: 'edi-horizondb'
  purpose: 'p2-public-path-control'
  owner: owner
  expiresAt: expiresAt
}

resource lab 'Microsoft.Resources/resourceGroups@2025-04-01' = if (stage == 'addresses') {
  name: group
  location: location
  tags: tags
}

module addresses './modules/addresses.bicep' = if (stage == 'addresses') {
  name: 'public-control-addresses'
  scope: lab
  params: {
    location: location
    environmentName: environmentName
    tags: tags
  }
}

module full './modules/control.bicep' = if (stage == 'full') {
  name: 'public-control-full'
  scope: resourceGroup(group)
  params: {
    location: location
    environmentName: environmentName
    tags: tags
    config: {
      expires: expiresAt
      source: sourceIpv4
      target: targetIpv4
      writer: writer
      writer_ip: writerIpv4
      authority_zone: authorityZone
      authority_name: authorityName
      authority_ip: authorityIpv4
    }
  }
}

output AZURE_RESOURCE_GROUP string = group
