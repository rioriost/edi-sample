using './main.bicep'

param environmentName = readEnvironmentVariable('AZURE_ENV_NAME')
param location = readEnvironmentVariable('AZURE_LOCATION')
param deploymentStage = readEnvironmentVariable('AZURE_P3_AUDIT_WORM_DB_STAGE')
param bootstrapPrincipalId = deploymentStage == 'full' ? readEnvironmentVariable('AZURE_P3_AUDIT_WORM_DB_BOOTSTRAP_OBJECT_ID', '') : ''
param sshPublicKey = deploymentStage == 'full' ? readEnvironmentVariable('AZURE_P3_AUDIT_WORM_DB_SSH_PUBLIC_KEY', '') : ''
param allowInstallHttps = deploymentStage == 'full'
  ? bool(readEnvironmentVariable('AZURE_P3_AUDIT_WORM_DB_ALLOW_INSTALL_HTTPS', 'false'))
  : false
param runId = readEnvironmentVariable('AZURE_LAB_RUN_ID')
param expiresAt = readEnvironmentVariable('AZURE_LAB_EXPIRES_AT')
