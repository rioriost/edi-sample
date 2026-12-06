# P2 public-path control

This disposable lab implements the external-path control in
[deployment plan §9](../../.azure/deployment-plan.md). The only approved scope is
subscription `67c417f3-5a13-446c-afb9-40cd87f2fdb7`, Japan East, azd environment
`edi-horizondb-p2-public-control`, and RG `rg-edi-horizondb-p2-public-control`.
The integration RG is **read-only** here. Do not run these operational steps
outside the approval window or against any other database or network.

## What this proves

Two independent, unpeered IPv4 VNets have no custom routes, NAT, Private DNS
links, or private access to HorizonDB or each other. Each VM owns a regional
Standard static IPv4. The source subnet denies all inbound connections. The
target subnet allows exactly the source PIP `/32` to the target NIC's private
`/32` on TCP 5432, then denies all other inbound. Azure applies this inbound NSG
rule after translating the target PIP. The target checks the **actual public
peer** as well as the synthetic request; the client checks the response and
fresh nonce. Both positives must succeed from the same source process and NIC,
with the exact writer trial in between. This proves use of Azure's public-IP
path, not that packets transit a non-Microsoft network.

Source egress TCP 5432 permits only the control PIP and, if attested, **one**
IPv4 for the exact canonical integration writer. No TCP probe is sent to
private, changed, or ambiguous DNS answers, or to an alternate IP. Outbound
TCP 443 to `AzureCloud` is for the Azure VM Agent/Run Command, not a test.
Azure-provided DNS uses the platform path; optional DNS proof adds only UDP 53
to one pinned public nameserver. Both NSGs deny all other outbound flows.

There is no SQL service, DB traffic beyond a TCP handshake attempt, DB
credential, managed identity, password, or SSH access. The Azure Linux
provisioning API requires a syntactically valid public key, so the template
uses an RSA public key whose private half was discarded without writing it.
Cloud-init masks SSH and removes the public key from `authorized_keys`, but
the image can leave an empty file. Both command wrappers require SSH to be
masked and inactive and `authorized_keys` to be absent or a regular empty file.
Run Command is the only guest operator channel. No package installation is
needed. The listener exits after two valid responses, at the guest cutoff,
or after at most 180 seconds (including a systemd hard limit).

## Offline validation

From `labs/p2-public-control`, using Python 3 and Bicep **0.49.2**:

```bash
set -e
umask 077
mkdir -p .evidence
"$HOME/.azure/bin/bicep" lint infra/main.bicep
"$HOME/.azure/bin/bicep" build infra/main.bicep --stdout > .evidence/template.json
python3 -I -B scripts/gate.py template --template .evidence/template.json
python3 -B -m unittest discover -s scripts
sh -n scripts/start-target.sh
sh -n scripts/trial-source.sh
```

The canonical ARM JSON SHA-256 pins the complete staged graph, rules, and inline
guest. Do not re-pin just to bypass a mismatch. Review the compiled changes first.
Infrastructure CI runs these offline checks. The tests use simulated sockets
and DNS; the CI job does not deploy or make any Azure or TCP probes.

## Operator workflow

Before provisioning, use an isolated `AZD_CONFIG_DIR` and an azd environment
with Azure CLI authentication. Confirm the current Azure CLI subscription
matches the approved one; pin it on every command. Check current provider
registration, policy/deny assignments (Standard PIPs and VMs), regional and
`Standard DASv5` quota (4 more vCPUs), 2 Standard public IPv4 allocations,
image/SKU availability, and authorization for Run Command. Read-only examples:

```bash
export AZURE_SUBSCRIPTION_ID=67c417f3-5a13-446c-afb9-40cd87f2fdb7
export AZURE_ENV_NAME=edi-horizondb-p2-public-control
export AZURE_LOCATION=japaneast
group=rg-edi-horizondb-p2-public-control
az vm list-usage --subscription "$AZURE_SUBSCRIPTION_ID" -l "$AZURE_LOCATION"
az network list-usages --subscription "$AZURE_SUBSCRIPTION_ID" -l "$AZURE_LOCATION"
az vm list-skus --subscription "$AZURE_SUBSCRIPTION_ID" -l "$AZURE_LOCATION" \
  --size Standard_D2as_v5 --resource-type virtualMachines
az vm image show --subscription "$AZURE_SUBSCRIPTION_ID" -l "$AZURE_LOCATION" \
  --urn Canonical:ubuntu-24_04-lts:server:24.04.202611170
```

Use the **same exported values and azd environment values** for all validation
and deployment. Set `AZURE_P2_PUBLIC_OWNER` to the attested owner tag and
`AZURE_P2_PUBLIC_EXPIRES_AT` to the UTC `YYYY-MM-DDTHH:MM:SSZ` deletion deadline.
Keep both fixed across stages. Set the deadline no later than four hours
after first creation and stop testing at least one hour before it; the guest
enforces expiry minus one hour. Tags do not schedule deletion.

1. **`addresses`**: Set `AZURE_P2_PUBLIC_STAGE=addresses`. All seven trial
   inputs in `infra/main.parameters.json` must be empty or absent. Expect
   exactly three creates: the RG and two unattached Standard PIPs. No
   exposure or VMs. The input gate requires the RG not to exist.
2. **`full`**: Read the two actual PIPs by exact name and supply them as
   `AZURE_P2_PUBLIC_SOURCE_IP` and `AZURE_P2_PUBLIC_TARGET_IP`.
   `python3 -I -B scripts/gate.py writer` discovers the sole cluster in
   `rg-edi-horizondb-p2-e2e`, reads `network.publicAccess=Disabled`, and
   binds the documented canonical writer to the approved PE and private A
   record. Cross-check it with the writer shown on the cluster Overview.
   Supply it as `AZURE_P2_PUBLIC_WRITER`. The same read obtains the current
   local recursive public IPv4 set for that exact writer:
   - If exactly one public IPv4, set `AZURE_P2_PUBLIC_WRITER_IP` to it and
     leave the authority inputs empty. Never pin a guessed IP. If the
     observation changes, or more than one public IPv4 appears, stop.
   - If there is no public IPv4, leave `AZURE_P2_PUBLIC_WRITER_IP` empty. To
     test authoritative IPv4 absence, use the public recursive SOA covering
     the CNAME terminal under `horizondb.azure.com`, current NS delegation,
     and one current delegated nameserver IPv4. Set
     `AZURE_P2_PUBLIC_DNS_ZONE`, `AZURE_P2_PUBLIC_DNS_SERVER`,
     `AZURE_P2_PUBLIC_DNS_IP` with those exact values (no trailing dots).
     For discovery use `dig +ignore` (no TCP fallback); do not use arbitrary
     resolvers or try other service addresses. If these facts cannot be
     verified, leave all three authority inputs empty; recursive absence
     alone cannot pass.

   Read the two PIPs and writer without changing any state:

   ```bash
   for role in source target; do
     az network public-ip show --subscription "$AZURE_SUBSCRIPTION_ID" \
       -g "$group" -n "pip-$AZURE_ENV_NAME-$role" --query ipAddress -o tsv
   done
   python3 -I -B scripts/gate.py writer
   ```

   Set `AZURE_P2_PUBLIC_STAGE=full`. Expect eight creates: 2 VNets (one inline
   subnet each), 2 subnet NSGs, 2 NICs, 2 `Standard_D2as_v5` Trusted Launch
   VMs. Compute also creates exactly 2 named 32 GiB Standard SSD LRS disks
   (`disk-edi-horizondb-p2-public-control-{source,target}`). No database,
   gateway, load balancer, credentials, DNS zone/links, or identity.
   Fixed allocated PIP strings are passed to NSG rules rather than resolving
   ARM `reference()` during what-if. The input guard binds both strings to the
   exact still-unattached allocations and rechecks the writer.

### Mandatory preview before each stage

Export the stage's exact input values above, mirror them using `azd env set`,
and run from the lab root using the compiled template from offline validation.
Use nonempty, safe owner/expiry strings; do not `source` ARM/DNS output.

```bash
set -e
stage="$AZURE_P2_PUBLIC_STAGE"
python3 -I -B scripts/gate.py params > ".evidence/$stage.parameters.json"
python3 -I -B scripts/gate.py inputs --parameters ".evidence/$stage.parameters.json"
azd provision --preview --no-state --no-prompt -e "$AZURE_ENV_NAME"
az deployment sub validate --subscription "$AZURE_SUBSCRIPTION_ID" --location japaneast \
  --validation-level Provider --template-file .evidence/template.json \
  --parameters "@.evidence/$stage.parameters.json" -o none
az deployment sub what-if --subscription "$AZURE_SUBSCRIPTION_ID" --location japaneast \
  --validation-level Provider --result-format FullResourcePayloads --no-pretty-print \
  --template-file .evidence/template.json --parameters "@.evidence/$stage.parameters.json" \
  -o json > ".evidence/$stage.preview.json"
python3 -I -B scripts/gate.py preview --template .evidence/template.json \
  --parameters ".evidence/$stage.parameters.json" --report ".evidence/$stage.preview.json"
```

Review complete preview and Policy results, including the resource IDs, all
explicit inbound and outbound NSG entries, tags and literal IP values.
No unexpected `Create`/`Modify`/`Delete`, unresolved configuration, or
unsupported preview is permitted. Preserve the reviewed template/parameter/
preview hashes. Right before an approved `azd provision --no-prompt --no-state
-e "$AZURE_ENV_NAME"`, recheck those hashes, input guard, identical azd environment
values and unchanged live scope; the preprovision hook rechecks live inputs.
No retry, reapply, shared-resource change, or Policy bypass to pass a gate.

### Run the controls only after full readback

1. Require `python3 -I -B scripts/gate.py ready --parameters
   .evidence/full.parameters.json`; repeat after platform updates settle.
   Check power/agent status, effective NSGs and routes (`az network nic
   list-effective-nsg`, `az network nic show-effective-route-table`) for
   both NICs. The route to the positive PIP and any pinned writer PIP must
   select `Internet`; no effective rules may supersede intended filtering.
   Check there are no Private DNS VNet links targeting either new VNet
   (subscription-wide link inventory, not just this RG), or peerings/routes
   toward the integration lab. Stop if evidence is missing or Policy adds
   unexpected behavior. Do not test a private address.
2. Use Action Run Command on the **target** to start the bounded listener.
   Only proceed on the exact `READY: ephemeral TCP 5432 listener` guest
   marker, not on VM/Run Command API success alone.
   Do not retry an ambiguous listener start; confirm no listener or source
   trial ran before correcting a known preparation error.
3. Immediately run the **source** command once. It takes no destination
   arguments, uses the provisioned configuration, and emits one compact
   JSON record. Do not retry with another source or destination. Save both
   command results in the protected evidence directory.

   ```bash
   az vm run-command invoke --subscription "$AZURE_SUBSCRIPTION_ID" -g "$group" \
     -n "vm-$AZURE_ENV_NAME-target" --command-id RunShellScript \
     --scripts @scripts/start-target.sh -o json > .evidence/target-run.json
   # Inspect the READY marker before running the next command.
   az vm run-command invoke --subscription "$AZURE_SUBSCRIPTION_ID" -g "$group" \
     -n "vm-$AZURE_ENV_NAME-source" --command-id RunShellScript \
     --scripts @scripts/trial-source.sh -o json > .evidence/source-run.json
   ```

| Guest status | Interpretation |
|---|---|
| `observed-tcp-refusal` | Both controls passed, and the pinned address from the exact canonical DNS answer returned a TCP refusal. This is path evidence, not proof the database process itself emitted a reset. |
| `authoritative-ipv4-absence` | Both controls passed. Recursive NXDOMAIN or NODATA for `A` had a covering SOA, and a current delegated authority directly returned the same negative status with `AA` and an exact zone SOA. No TCP probe to HorizonDB was possible. This is only IPv4 DNS evidence. |
| `inconclusive` | Either control failed, DNS evidence was missing/ambiguous/inconsistent, no scoped IP could be used, a TCP timeout/error occurred, or the guest timed out. A timeout does not establish DB rejection, even if both controls ran. |
| `unexpected-tcp-connect` | A TCP handshake to the approved writer succeeded. Stop and investigate; do not send SQL, TLS startup, credentials, or any other payload. |

Status from the guest must be paired with contemporaneous ARM confirmation
that `network.publicAccess` stayed `Disabled`. Missing results are
inconclusive, not acceptance. An `Allow` at the positive PIP does not establish
reachability to unrelated destinations or IPv6.

### Cleanup

On success, failure, timeout, or test cutoff, verify the exact subscription,
group location, owner/expiry/purpose tags, child resource IDs, and terminal
deployment and Run Command status. The listener has an independent limit; if
interrupted, stop that exact transient unit or wait for timeout. Delete only
the authorized public-control group (`az group delete --subscription
"$AZURE_SUBSCRIPTION_ID" -n "$group" --yes`), then check `az group exists`
is `false` and Resource Graph returns zero group and child resources.
Do not delete or change the integration group, shared resource providers,
policy, diagnostics, VNet/DNS, or resources with unknown ownership. Confirm
cleanup by the approved deadline and report any residuals.

Provider references: [public IPs], [NSG processing], [VM Agent Run Command],
[HorizonDB canonical writer/public access], [HorizonDB Private Link DNS],
[ARM what-if].

[public IPs]: https://learn.microsoft.com/azure/virtual-network/ip-services/public-ip-addresses
[NSG processing]: https://learn.microsoft.com/azure/virtual-network/network-security-groups-overview
[VM Agent Run Command]: https://learn.microsoft.com/azure/virtual-machines/linux/run-command
[HorizonDB canonical writer/public access]: https://learn.microsoft.com/azure/horizondb/network/concepts-network-public
[HorizonDB Private Link DNS]: https://learn.microsoft.com/azure/horizondb/network/concepts-network-private-link
[ARM what-if]: https://learn.microsoft.com/azure/azure-resource-manager/templates/deploy-what-if
