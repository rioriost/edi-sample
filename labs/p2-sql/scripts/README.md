# P2-SQL verification

## ARM readback before and after a reapply

On the Mac, use Azure CLI with read access scoped to the approved lab. Pass the approved subscription, cluster name, bootstrap **object ID** and exact UTC expiry tag; get the name and ID from the current `azd` environment and confirm them against ARM. `snapshot-arm.sh` only reads `rg-edi-horizondb-p2-sql` in that subscription. It fails on an unexpected inventory or configuration, including a subnet policy other than `Disabled`, an unexpected role assignment, or a mismatch among the Private Endpoint NIC, private DNS A record and SQL egress rule.

```bash
bash labs/p2-sql/scripts/snapshot-arm.sh \
  "$subscription" "$cluster" "$bootstrap_object_id" "$approved_expiry" > before.json
```

After the approved what-if review and same-input reapply:

```bash
test -s before.json &&
  bash labs/p2-sql/scripts/snapshot-arm.sh \
    "$subscription" "$cluster" "$bootstrap_object_id" "$approved_expiry" > after.json &&
  cmp before.json after.json
```

The JSON includes a schema version, resource count, subnet policies and a digest over the resource IDs and the verified HorizonDB, identity, network and runner settings. It omits raw IDs, IPs, SSH keys and ARM payloads. Compare snapshots generated with the same script version. Matching snapshots do not replace the required pre-apply what-if review, guest SQL verification or public-path test.

## In-VM SQL verifier

Run `run-in-vm.sh` only in the separately authorized disposable Ubuntu 24.04 P2-SQL VM. In this order, pass the canonical writer FQDN (`<cluster>.rw.<cluster-id>.japaneast.horizondb.azure.com`), expected Private Endpoint IPv4, bootstrap identity name and client ID, tenant A identity name/client ID/object ID, tenant B identity name/client ID/object ID, and the Entra resource URI. Use the HorizonDB Overview and IaC/ARM outputs, not an inferred DNS name or any access token. The VM needs guest-agent, IMDS, private DNS and PostgreSQL connectivity, and HTTPS access to the official Ubuntu archive/security mirrors and Microsoft/DigiCert root CA endpoints. Missing clients are installed from signed HTTPS Ubuntu sources without changing the configured repositories.

Azure-provided DNS, IMDS, and the VM agent's WireServer connection use [Azure platform paths](https://learn.microsoft.com/azure/virtual-network/network-security-groups-overview#azure-platform-considerations) exempt from ordinary NSG filtering. The runner NSG does not use explicit `Allow` rules for platform-only service tags. It denies inbound traffic and restricts regular outbound traffic to the Private Endpoint `/32` on TCP 5432 and the required HTTPS paths.

The verifier pins the expected Private Endpoint address and verifies the canonical hostname against the two pinned [HorizonDB root CAs](https://learn.microsoft.com/azure/horizondb/security/security-tls-how-to-connect). It checks negotiated TLS 1.2/1.3 from `psql`'s client connection info, not the backend's `pg_stat_ssl` view. It rejects certificate/hostname mismatches and both tenant logins without tokens, and tests both tenants using only the two synthetic rows in `edi_p2_sql_fixture.synthetic_row`. Entra tokens are obtained separately using IMDS client IDs and passed to libpq only in its live process environment; privileged processes on the VM are outside this isolation boundary. Output is bounded to fixed statuses, the TLS protocol, the SQLSTATE on a fixture initialization error when available, and a UTC timestamp. Raw database diagnostics are not emitted.

**Observed HorizonDB lab contract (2026-11-27):** PostgreSQL 17 in Japan East accepted `https://ossrdbms-aad.database.windows.net` for the bootstrap and both non-admin identities. The [HorizonDB identity docs](https://learn.microsoft.com/azure/horizondb/security/security-user-assigned-managed-identities) confirm non-admin managed identity support. The five-argument object-ID registration call is [documented for Flexible Server](https://learn.microsoft.com/azure/postgresql/security/security-manage-entra-users); HorizonDB exposed it through two trailing defaults, `tenantid = NULL` and `skipvalidation = false`. The verifier checks the signatures, defaults, catalog ownership, `pgaadauth` extension membership, absence of overloads, and bootstrap mapping before writing. It registers only the two approved service object IDs, with no admin privileges and no override of either default. Absent or incompatible APIs, differing mappings or grants, or ambiguous negative-control errors stop the verifier. There is no name lookup, password, broader token audience, or alternate registration fallback. This is a lab observation, not a public compatibility guarantee across HorizonDB versions.

## P2 application runtime (local preparation)

The application targets an **independently approved** private lab, not the previous SQL component lab. Use a fresh `edi_p2` database and verify the Entra service object IDs for the fixed, non-admin `edi_tenant_a` / `edi_tenant_b` login roles before applying `db/migrations/0001_p2_edi.sql` once with `psql -X --set ON_ERROR_STOP=1` over the approved private, verified-TLS connection. Only the bootstrap path needs DDL permission; never run it from an application process. Do not copy the disposable socket/trust bootstrap to Azure. `bash scripts/test-edi-local.sh --p2-schema` tests the SQL wrapper on a disposable PostgreSQL 17 cluster without Azure credentials.

Build from the workspace root:

```bash
cargo build --locked --features horizondb,azure-blob,service-bus,partner-https --bins
```

In the approved lab, take `writer` from the HorizonDB writer output (not the Private Endpoint IP or alias). Its DNS answers must be private IPv4 addresses. Set `db_ca` to the [HorizonDB root CA bundle](https://learn.microsoft.com/azure/horizondb/security/security-tls-how-to-connect#install-trusted-root-certificate-authorities-cas), `tenant` to `a` or `b`, and use only that tenant's UAMI client IDs on a VM with IMDS. The DB login role is derived from `tenant`. The gateway needs Blob create/read for conditional write and replay verification; the apply command needs Blob read. Use the same `message_key` as the synthetic HTTPS receipt. The gateway still listens only on loopback; generate lab-only TLS material and intake/partner credentials in place, not from local or production credentials.

```bash
export EDI_DEPLOYMENT_PROFILE=production-like
target/debug/edi-local-gateway --azure-p2 "$tenant" "$writer" "$db_ca" \
  "$db_client_id" "$storage_account" "$raw_writer_id" "$https_cert" "$https_key" "$lab_credentials"
target/debug/edi-p2-apply "$tenant" "$writer" "$db_ca" \
  "$db_client_id" "$storage_account" "$raw_reader_id" "$message_key"
target/debug/edi-p2-broker publish --horizondb "$tenant" "$writer" "$db_ca" \
  "$db_client_id" "$bus_host" "$sender_client_id" "$python" "$bridge"
target/debug/edi-p2-broker consume --horizondb "$tenant" "$writer" "$db_ca" \
  "$db_client_id" "$bus_host" "$receiver_client_id" "$python" "$bridge"
```

`apply=not-claimed` means no claim was acquired; `apply=rejected` means a conflicting order was rejected, not applied. The broker commands are single bounded invocations. Run each tenant on a runner that can access only its identities: process-local argument checks are not isolation between identities attached to the same VM.

### Synthetic HTTPS delivery

On that tenant's runner, start the [synthetic partner](../../p2-delivery/partner.py) separately with a lab CA-signed certificate for `127.0.0.1`, its private key, and a **new** journal path in a private directory. Use `confirm` for the successful path or `drop` to close the connection after recording the accepted bytes. The partner accepts no remote connections and records only the attempt UUID and payload SHA-256; it intentionally does not deduplicate requests.

```bash
python3 -I -B labs/p2-delivery/partner.py "$partner_cert" "$partner_key" "$journal" confirm
```

Set `partner_url` to the URL printed by the fixture. The dispatcher sends one authorized attempt to that exact IPv4 loopback HTTPS route and trusts only the supplied CA. It requires `204` with a single matching `X-EDI-Delivery-ID` to record transport confirmation. The test driver uses the journal UUID and that tenant's separate partner credential to submit functional or business ACKs to the gateway.

```bash
target/debug/edi-p2-dispatch --horizondb "$tenant" "$writer" "$db_ca" \
  "$db_client_id" "$message_key" --send "$partner_url" "$partner_ca"
```

`dispatch=unknown` with a nonzero exit means no transport confirmation; do not retry the delivery. If a sender exits before recording an outcome, first verify it has stopped and then use `--mark-interrupted-after-stop` in place of `--send "$partner_url" "$partner_ca"`. This records `UNKNOWN` without sending or requeuing anything. A later functional ACK does not turn `UNKNOWN` into a transport confirmation. For the disposable local PostgreSQL path, run `bash scripts/test-edi-local.sh --p2-delivery`; the broker boundary is simulated and no Azure credentials are used.

The authorized Azure run verified TLS 1.3, both Entra logins, and denial of cross-tenant access on the synthetic fixture before and after a same-input `azd` reapply. Both ARM snapshots matched. This does not prove isolation between hosts sharing a managed identity or a public-path rejection from outside the VNet. See [the deployment plan](../../../.azure/deployment-plan.md#96-azure-実行証跡2026-11-27-jst) for the corresponding records and cleanup evidence.
