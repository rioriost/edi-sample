using '../../audit-worm/infra/main.bicep'

param environmentName = 'edi-horizondb-p3-audit-worm'
param location = 'japaneast'
param expiresAt = '2099-01-01T00:00:00Z'
param runId = 'offline-template-test'
param sshPublicKey = 'ssh-ed25519 offline-template-test-not-a-deployment-key'
