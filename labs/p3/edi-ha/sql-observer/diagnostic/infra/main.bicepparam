using './main.bicep'

param environmentName = readEnvironmentVariable('AZURE_ENV_NAME')
param location = readEnvironmentVariable('AZURE_LOCATION')
param deploymentStage = readEnvironmentVariable('AZURE_P3_SQL_DIAGNOSTIC_STAGE')
param runId = readEnvironmentVariable('AZURE_P3_SQL_DIAGNOSTIC_RUN_ID')
param expiresAt = readEnvironmentVariable('AZURE_P3_SQL_DIAGNOSTIC_EXPIRES_AT')
param bootstrapPrincipalId = deploymentStage == 'private' ? readEnvironmentVariable('AZURE_P3_SQL_DIAGNOSTIC_BOOTSTRAP_OBJECT_ID', '') : ''
param endpointIpv4 = deploymentStage == 'install' || deploymentStage == 'closed' ? readEnvironmentVariable('AZURE_P3_SQL_DIAGNOSTIC_PE_IPV4', '') : ''
param sshPublicKey = deploymentStage == 'install' || deploymentStage == 'ready' ? readEnvironmentVariable('AZURE_P3_SQL_DIAGNOSTIC_SSH_PUBLIC_KEY', '') : ''
