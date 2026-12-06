using './main.bicep'

param environmentName = readEnvironmentVariable('AZURE_ENV_NAME')
param location = readEnvironmentVariable('AZURE_LOCATION')
param deploymentStage = readEnvironmentVariable('AZURE_P3_HA_PITR_STAGE')
param bootstrapPrincipalId = readEnvironmentVariable('AZURE_P3_HA_PITR_BOOTSTRAP_PRINCIPAL_ID')
param labOwner = readEnvironmentVariable('AZURE_LAB_OWNER')
param expiresAt = readEnvironmentVariable('AZURE_LAB_EXPIRES_AT')
param sshPublicKey = deploymentStage == 'sql' ? readEnvironmentVariable('AZURE_P3_HA_PITR_SSH_PUBLIC_KEY', '') : ''
param allowInstallHttps = deploymentStage == 'sql'
  ? bool(readEnvironmentVariable('AZURE_P3_HA_PITR_ALLOW_INSTALL_HTTPS', 'false'))
  : false
