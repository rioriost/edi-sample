# 2. Azure Infrastructure, Private Network & Identity Guide

**English** | [日本語](../02-deployment-and-network.md)

This guide walks administrators through provisioning the Azure infrastructure for the HorizonDB EDI framework—including private VNets, Azure HorizonDB (PostgreSQL 17), Azure Blob Storage, Azure Service Bus Premium, Private Key Vault, and User-Assigned Managed Identities (UAMIs).

---

## 2.1 Prerequisites & Azure Subscription Requirements

### Administrator Workstation Tooling
- **Rust Toolchain**: Rust 1.85+ (Rust 2024 Edition)
- **PostgreSQL Client Tools**: PostgreSQL 17 `psql`, `pg_ctl`, `initdb`, `pg_basebackup`
- **Azure CLI Tooling**: Azure CLI (`az`), Azure Developer CLI (`azd` 1.40+), Bicep CLI (`bicep` 0.49+)
- **Python**: Python 3.11+ (for control-plane readback and verification scripts)

### Required Azure Resource Providers & Regions
Verify that the following resource providers are `Registered` in your target subscription (supported in any region where Azure HorizonDB is available, such as `eastus2`, `westus2`, `westeurope`, `uksouth`, or `japaneast`):
- `Microsoft.HorizonDb` (PostgreSQL 17, 2+ vCores, 2-node `ZoneRedundant` for production HA)
- `Microsoft.Storage` (`Standard_ZRS` recommended)
- `Microsoft.ServiceBus` (`Premium` SKU required for Private Link)
- `Microsoft.Network` (VNet, Private Endpoints, Private DNS Zones, NSGs)
- `Microsoft.ManagedIdentity` (User-Assigned Managed Identities)
- `Microsoft.KeyVault` (Private Endpoint enabled, RBAC authorization model)

---

## 2.2 Pattern A: Deploying the Standard (`shared_rls`) Topology

### Step 1: Static Bicep Compilation & What-If Preview
Always target a dedicated resource group to prevent collisions with existing shared networks.

```bash
az bicep build --file infra/main.bicep
azd provision --preview
```

### Step 2: Provision Infrastructure & Verify Idempotence
```bash
azd provision
# Re-apply with identical inputs to confirm 0 unexpected create/modify/delete changes
azd provision --no-state
```

### Step 3: Initialize Database Roles & RLS Schema
From an authorized management host inside the private VNet, connect to the HorizonDB Writer endpoint over TLS 1.3 (`sslmode=verify-full`) and apply `0001_p2_edi.sql`:

```bash
psql "host=<cluster>.rw.<guid>.<region>.horizondb.azure.com port=5432 dbname=edi_p2 user=<entra-admin> sslmode=verify-full sslrootcert=/etc/ssl/certs/ca-certificates.crt" \
  -v ON_ERROR_STOP=1 \
  -f db/migrations/0001_p2_edi.sql
```

---

## 2.3 Pattern B: Deploying the Database-per-Tenant Stamp (`database_per_tenant`)

For environments requiring physical catalog and container separation per tenant, use the templates and verification scripts under `deployments/database-per-tenant/`.

### Step 1: Provision Stamp Infrastructure
`deployments/database-per-tenant/infra/main.bicep` provisions a complete, self-contained stamp:
- Dedicated VNet (`/24`, deterministic address space `10.241.<slot>.0/24` parameterized by stamp slot `0..255`)
- HorizonDB cluster, Storage Account (`Standard_ZRS`), and Service Bus (`Premium`)
- 3 Private Endpoints (SQL `.4`, Blob `.5`, Service Bus `.6`)
- **4 Private DNS Zones** (`privatelink.horizondb.azure.com`, `privatelink.blob.core.windows.net`, `privatelink.servicebus.windows.net`, `privatelink.servicebus.azure.net`)
- **10 Least-Privilege User-Assigned Managed Identities (UAMIs)** (admin, runtime, plus per-tenant DB, Blob, Queue Send, and Queue Listen identities for tenants `a` and `b`)

```bash
cd deployments/database-per-tenant
az bicep build --file infra/main.bicep
```

### Step 2: Verify Control-Plane Security & 4 Private DNS Zones Readback
Before attaching data-plane workers, run `scripts/snapshot-storage-controls.py` to verify that public network access is disabled, all 4 Private DNS zones and Service Bus `requiredZoneNames` match the private endpoint IPs, diagnostic settings are active, and Defender for Storage is configured:

```bash
python3 deployments/database-per-tenant/scripts/snapshot-storage-controls.py \
  --subscription <SUBSCRIPTION_ID> \
  --tenant-id <TENANT_ID> \
  --stamp <STAMP_NAME> \
  --suffix <13_CHAR_SUFFIX> \
  --stamp-slot <SLOT_INT> \
  --output initial-controls.json
```
- Re-running with `--final` after 24 hours captures asynchronous organization-policy reconciliations such as Microsoft Defender for Storage (`datascanners/storageDataScanner`).

### Step 3: Bind Entra Principals & Provision Dedicated Tenant Databases
From a management host inside the private VNet, run `scripts/register-principals.py`. The script reads back the cluster Writer FQDN and each UAMI's `principalId` (Object ID) from ARM before invoking `psql` with `sslmode=verify-full`:

```bash
# 1. Register Entra tenant UAMIs (edi_tenant_a / edi_tenant_b) in the PostgreSQL catalog
python3 deployments/database-per-tenant/scripts/register-principals.py \
  --stamp <STAMP_NAME> \
  --cluster <CLUSTER_NAME> \
  --subscription <SUBSCRIPTION_ID> \
  --tenant-id <TENANT_ID> \
  --admin-role <ADMIN_PRINCIPAL_NAME> \
  --admin-object-id <ADMIN_OBJECT_ID> \
  --sslrootcert /etc/ssl/certs/ca-certificates.crt

# 2. Create dedicated tenant databases (edi_dbt_a / edi_dbt_b)
python3 deployments/database-per-tenant/scripts/register-principals.py \
  ... (same arguments) ... \
  --create-databases

# 3. Install the EDI schema into each dedicated tenant database
python3 deployments/database-per-tenant/scripts/register-principals.py \
  ... (same arguments) ... \
  --install-schema a

python3 deployments/database-per-tenant/scripts/register-principals.py \
  ... (same arguments) ... \
  --install-schema b
```

---

## 2.4 Closed-Network Execution Hosts (`held` 4-Stage Boot Guard) & Organization Policy Alignment

### 4-Stage Closed-Network VM Provisioning (`labs/p3/edi-ha/`)
When operating worker VMs with zero outbound internet access, provision the environment in four verifiable stages:
1. **`foundation`**: Provision the VNet, 14 UAMIs, Service Bus Premium, and Private DNS Zones; validate with `verify_held_foundation_readback.py`.
2. **`dependencies`**: Provision the 2-node HA HorizonDB cluster, Blob Storage, Service Bus queues/RBAC, and 3 static-IPv4 Private Endpoints.
3. **`full` (Boot Guard Installation)**: Boot VMs *without* attached Managed Identities, install the `nftables` boot guard generated by `prepare_held_boot.py` (blocking non-root access to IMDS `169.254.169.254` and enforcing strict boot ordering), verify via `verify_held_install.py`, and deallocate the VMs.
4. **`closed` (Air-Gapped Lockdown)**: Detach the NAT Gateway, enforce deny-all internet egress on both NIC and subnet NSGs, attach UAMIs, and verify cryptographic serial-console boot receipts (`0 < guard_active_us < networkd_start_us < imds_probe_completed_us`) using `held_closed_collect.py` and `held_closed_readback.py`.

> **Operational Notes on Closed-Network VMs & Azure Policy**:
> - Once closed-network NSG rules block outbound traffic to Azure WireServer / `AzureCloud:443`, a running VM (`PowerState/running`) may report an ARM `provisioningState` of `Updating` (returning to `Succeeded` when deallocated). The framework's verification scripts explicitly recognize and validate this state.
> - In subscriptions governed by enterprise Azure Policies (such as automatic Service Bus diagnostic settings, automatic NSG attachment on Private Endpoint subnets, or Defender for Storage `resourceAccessRules`), the framework's scope and readback verifiers automatically accommodate policy-managed child resources.
