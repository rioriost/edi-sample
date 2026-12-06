# P3 HorizonDB HA source

This infrastructure-only azd project targets the approved nonproduction subscription in Japan East and only `rg-edi-horizondb-p3-ha-pitr`. It follows the verified P2 SQL sequence: create the bootstrap managed identity, then create the database and attach Private Link after configuring Entra-only authentication. The [HorizonDB reliability guidance](https://learn.microsoft.com/azure/reliability/reliability-horizondb) and [pinned pool schema](https://learn.microsoft.com/azure/templates/microsoft.horizondb/2026-10-01-preview/clusters/pools) define `ZoneRedundant` with two nodes as one writer and one reader across two zones, placed by Azure. The pool uses the P2-verified Intel Generation 1 / 2 vCores per node and Japan East `default_pg17` parameter group. The source retains seven days of ordinary backups; geo backup is off.

## Inputs and stages

Common azd inputs: `AZURE_ENV_NAME=edi-horizondb-p3-ha-pitr`, `AZURE_LOCATION=japaneast`, `AZURE_LAB_OWNER`, and `AZURE_LAB_EXPIRES_AT` (UTC, `YYYY-MM-DDTHH:MM:SSZ`; a tag, not automated cleanup). The POSIX azd hook checks the approved `AZURE_SUBSCRIPTION_ID` for both stages. Do not bypass the hook for deployment.

| `AZURE_P3_HA_PITR_STAGE` | `AZURE_P3_HA_PITR_BOOTSTRAP_PRINCIPAL_ID` | Resources |
|---|---|---|
| `identities` | Initialize to `00000000-0000-0000-0000-000000000000` for the first stage only | Dedicated RG and `id-edi-horizondb-p3-ha-pitr-bootstrap`; no Azure RBAC grants |
| `sql` | Use the previous stage’s output, the ARM **object ID** (not client ID). The hook reads the named identity in the exact lab RG and rejects a mismatch. | Same RG, one cluster and `defaultpool`, Entra-only auth, isolated VNet and endpoint, and the private runner |

In `sql`, set `AZURE_P3_HA_PITR_SSH_PUBLIC_KEY` to a throwaway OpenSSH public key only. The runner has no public NIC or password, denies all ingress, and accepts operations through Azure Run Command. The private key is not used. Only the existing bootstrap UAMI is attached; using a bootstrap principal in the guest is a simulation limitation, not a production permission model. The lab adds no Azure role assignments.

The unpeered `10.65.0.0/24` VNet has a runner subnet (`10.65.0.0/26`) and an endpoint subnet (`10.65.0.64/26`), both with default outbound access off. A Standard NAT Gateway with an egress-only IPv4 serves only the runner subnet. The runner allows TCP/5432 only to the endpoint subnet and TCP/443 to `AzureCloud` for Run Command. Other ordinary outbound traffic is denied. Set `AZURE_P3_HA_PITR_ALLOW_INSTALL_HTTPS=true` only while preparing dependencies; it adds one outbound `Internet` TCP/443 rule. The flag defaults to `false`. Finish installation and end its connections, reapply with `false`, and verify the rule is gone before running SQL, failover, or recovery tests. No data operations, failover execution, or PITR target are provisioned.

`AZURE_RESOURCE_GROUP` and `AZURE_P3_HA_PITR_BOOTSTRAP_{NAME,ID,PRINCIPAL_ID}` are available after either stage. The `sql` stage adds `AZURE_HORIZONDB_CLUSTER_NAME` and `AZURE_P3_HA_PITR_{CLUSTER_ID,POOL_ID,VNET_ID,PRIVATE_ENDPOINT_ID,PRIVATE_ENDPOINT_NIC_NAME,PRIVATE_DNS_ZONE_ID,RUNNER_NAME}`. Use the provider-reported read-write FQDN. In the Japan East lab the endpoint NIC reports the alias without the leading cluster label; bind it using the exact cluster group/member and matching A record in `privatelink.horizondb.azure.com`. Verify the guest resolves the canonical name to that IP. Use the canonical name, not the alias or IP, for TLS hostname validation.

## Offline gate

From the workspace root, run `python3 labs/p3/ha-pitr/tests/check-template-shape.py` with local Bicep 0.49.2 (set `BICEP` if not at `~/.azure/bin/bicep`) and the cached P2/P3 AVM modules. The gate compiles the typed `main.bicepparam` and verifies that the install flag changes only the single NSG rule. It does not prove live SKU capacity, policy, zone placement, endpoint/DNS convergence, guest TLS/Entra login, failover, or PITR. Verify those separately after approval.
