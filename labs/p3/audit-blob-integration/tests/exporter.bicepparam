using '../infra/main.bicep'

param environmentName = 'edi-horizondb-p3-audit-export'
param location = 'japaneast'
param expiresAt = '2099-01-01T00:00:00Z'
param runId = 'offline-template-test'
param sshPublicKey = 'ssh-ed25519 offline-template-test-not-a-deployment-key'
param allowInstallHttps = bool(readEnvironmentVariable('P3_OFFLINE_TEST_ALLOW_INSTALL_HTTPS', 'false'))
