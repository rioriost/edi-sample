using './main.bicep'

param environmentName = readEnvironmentVariable('AZURE_ENV_NAME')
param location = readEnvironmentVariable('AZURE_LOCATION')
param deploymentStage = readEnvironmentVariable('AZURE_P3_AUDIT_DDL_STAGE')
param bootstrapPrincipalId = deploymentStage == 'sql' ? readEnvironmentVariable('AZURE_P3_AUDIT_DDL_BOOTSTRAP_OBJECT_ID', '') : ''
param runId = readEnvironmentVariable('AZURE_LAB_RUN_ID')
param expiresAt = readEnvironmentVariable('AZURE_LAB_EXPIRES_AT')
param sshPublicKey = deploymentStage == 'sql' ? readEnvironmentVariable('AZURE_P3_AUDIT_DDL_SSH_PUBLIC_KEY', '') : ''
param allowInstallHttps = deploymentStage == 'sql'
  ? bool(readEnvironmentVariable('AZURE_P3_AUDIT_DDL_ALLOW_INSTALL_HTTPS', 'false'))
  : false
