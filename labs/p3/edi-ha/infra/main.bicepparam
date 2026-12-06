using './main.bicep'

param environmentName = readEnvironmentVariable('AZURE_ENV_NAME')
param location = readEnvironmentVariable('AZURE_LOCATION')
param deploymentStage = readEnvironmentVariable('AZURE_P3_EDI_HA_STAGE')
param topology = readEnvironmentVariable('AZURE_P3_EDI_HA_TOPOLOGY', 'legacy')
param runId = readEnvironmentVariable('AZURE_P3_EDI_HA_RUN_ID')
param expiresAt = readEnvironmentVariable('AZURE_P3_EDI_HA_EXPIRES_AT')
param bootstrapPrincipalId = deploymentStage != 'foundation' ? readEnvironmentVariable('AZURE_P3_EDI_HA_BOOTSTRAP_OBJECT_ID', '') : ''
var deployRunners = deploymentStage == 'full' || (topology == 'held' && deploymentStage == 'closed')
param sshPublicKey = deployRunners ? readEnvironmentVariable('AZURE_P3_EDI_HA_SSH_PUBLIC_KEY', '') : ''
param serviceBusPrivateDnsZones = deploymentStage != 'foundation' ? json(readEnvironmentVariable('AZURE_P3_EDI_HA_BUS_DNS_ZONES', '[]')) : []
param allowInstallHttps = deploymentStage == 'full' && bool(readEnvironmentVariable('AZURE_P3_EDI_HA_ALLOW_INSTALL_HTTPS', 'false'))
param heldEndpointIps = topology == 'held' && deployRunners
  ? json(readEnvironmentVariable('AZURE_P3_EDI_HA_PE_IPS', '{"db":"","blob":"","bus":""}'))
  : { db: '', blob: '', bus: '' }
param heldPrincipalIds = topology == 'held' && deploymentStage != 'foundation'
  ? json(readEnvironmentVariable('AZURE_P3_EDI_HA_PRINCIPAL_IDS', '{}'))
  : {}
