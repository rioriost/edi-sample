# 3. Operations, Audit WORM, Certificate Rotation & HA/PITR Recovery Guide

**English** | [日本語](../03-operations-ha-and-recovery.md)

This guide covers day-2 operations and incident recovery for the EDI framework: (1) tamper-evident WORM audit export and signed on-call acknowledgments, (2) zero-downtime partner certificate rotation, (3) Zone HA writer failover, and (4) same-region Point-in-Time Restore (PITR) with 4-system reconciliation.

---

## 3.1 Tamper-Evident WORM Audit Retention & On-Call Notification Queue

### 1. In-Transaction Audit Capture & WORM Export
- **In-Database Audit Capture (`labs/p3/audit/capture/`, `labs/p3/audit-ddl/`)**:
  - Every order application and delivery ACK commits an audit event and payload SHA-256 inside the same PostgreSQL transaction (rolled-back transactions leave no phantom audit rows, and replays are idempotent).
- **Immutable Blob (WORM) Export & Scheduled Readback (`labs/p3/audit/export/`, `labs/p3/audit-worm/`)**:
  - Committed audit windows are exported via conditional PUT into Azure Blob Storage containers protected by a `Locked` time-based retention policy.
  - A separate monitoring host running under a read-only identity executes scheduled readback (`labs/p3/audit/export/README.md#opt-in-scheduled-readback`) to verify checkpoint SHA-256 digests, retention lock state, and collection freshness.

### 2. Audit Alert Queue & Cryptographically Signed On-Call ACKs (`labs/p3/audit/sql-queue/`)
When audit backlog thresholds or export collection lags are breached, alerts are published without duplication through the SQL notification queue (`labs/p3/audit/sql-queue/`):
- **Publisher Liveness**: Monitor publisher health without database load using the `publisher-health` command.
- **Signed On-Call Receipts**: When an on-call engineer acknowledges an alert, `read-receipt --output` records an Ed25519/RSA-signed acknowledgment binding the operator identity, timestamp, and alert ID for offline compliance verification.

---

## 3.2 Partner mTLS Certificate & Secret Rotation (`labs/p3/secret-rotation/`)

Mutual TLS (mTLS) client certificates and AS2 signing keys are versioned in Azure Private Key Vault and rotated without service interruption:

1. **Stage & Rehearse New Version**:
   - Upload the new certificate/secret version to Private Key Vault and run the loopback rehearsal (`labs/p3/secret-rotation/`) to verify expiration thresholds and certificate chain trust.
2. **Staged Roll-Forward**:
   - Roll out the new Key Vault version reference to dispatch/ingress workers and confirm partner acceptance.
3. **Instant Rollback & Old-Version Revocation**:
   - If a trading partner experiences cutover delays, immediately revert workers to the prior approved version digest.
   - Once cutover is confirmed, mark the old version `Disabled` in Key Vault and verify that connections presenting the retired certificate are actively rejected.

---

## 3.3 Zone HA (Writer Failover) & SQL Observer

Production HorizonDB clusters run in a 2-node `ZoneRedundant` configuration (Primary Writer + zone-redundant standby within the primary region).

- **Continuous Least-Privilege Monitoring (`edi-p3-sql-observer`)**:
  - Built via `cargo build --locked --bin edi-p3-sql-observer --features p3-sql-observer`, the observer connects using a non-superuser monitoring role (`owner-bootstrap=0`) to continuously validate catalog privilege invariants and writer availability.
- **Behavior During Planned & Unplanned Zone Failover**:
  - When a writer failover interrupts in-flight SQL connections, Rust workers safely abort uncommitted transactions, reconnect to the promoted writer, and resume processing using `edi.inbox` / `edi.outbox` CAS leases.
  - Live Azure verification confirmed **0 lost messages and 0 duplicate business effects** across active zone failovers.

---

## 3.4 Same-Region PITR (Point-in-Time Restore) & 4-System Reconciliation (`labs/p3/recovery/`)

When restoring HorizonDB to an earlier timestamp (`restore_point_utc`) after logical corruption or operator error, **messages dispatched to external trading partners *after* the restore timestamp may be missing from the restored database** (a "Late Confirmation" divergence). Resuming workers without reconciling external reality would violate `INV-03` and `INV-04`.

The framework enforces a **7-step recovery protocol** (target RPO ≤ 300s, target RTO ≤ 3,600s; verified live on Azure at **RPO = `0.0s`, RTO = `3,079.33s`**):

```mermaid
sequenceDiagram
  autonumber
  participant Admin as Administrator / Runbook
  participant Old as Source Cell (Old)
  participant New as Restored Cell (Target)
  participant Stores as 4 Systems (DB / Blob / Audit / Partner)

  Admin->>Old: 1. Triple-fence source cell (stop Ingress, DB NOLOGIN+terminate, block Egress)
  Admin->>New: 2. Provision PITR HorizonDB cluster (keep target Egress fenced)
  Admin->>Stores: 3. Capture independent 4-system readback snapshots
  Admin->>New: 4. Reconcile post-restore-point deliveries (suppress duplicate resend)
  Admin->>Admin: 5. Run verify_recovery.py --pre-resume to validate RPO & parity
  Admin->>New: 6. Verify approval (--check-approval) & CAS-increment Routing Epoch (1 -> 2)
  Admin->>New: 7. Resume traffic on target cell & run final verify_recovery.py check
```

### Step-by-Step Recovery Procedure

1. **Establish Triple Fence on Source Cell (`fence-source`)**:
   - Stop HTTPS/AS2 ingress on the source gateway.
   - Revoke login on the source HorizonDB (`ALTER ROLE ... NOLOGIN` / `REVOKE CONNECT`) and terminate active backends (`pg_terminate_backend`).
   - Block outbound partner egress from source workers and seal `source.json` (v2 evidence).
2. **Provision PITR Target Cluster (`restore`)**:
   - Use `labs/p3/pitr-restore/` Bicep templates to restore the HorizonDB cluster to `restore_point_utc` with a dedicated Private Endpoint. **Keep outbound partner egress on the restored cell strictly fenced.**
3. **Capture Independent 4-System Readback**:
   - Collect readback snapshots from (1) Restored SQL Ledger (`db-readback.json`), (2) Immutable Raw Blob Store (`blob-readback.json`), (3) WORM Audit Store (`audit-readback.json`), and (4) Partner Receipt/ACK Log (`partner-readback.json`), then compute the common checkpoint prefix via `labs/p3/recovery/derive_checkpoints.py`.
4. **Reconcile Late Confirmations (`reconcile-target`)**:
   - Identify messages that were already dispatched or acknowledged after `restore_point_utc` on the source cell and advance their ledger state in the restored database *without* re-transmitting them to partners.
5. **Pre-Resume Verification (`--pre-resume`)**:
   ```bash
   python3 labs/p3/recovery/verify_recovery.py \
     --source source.json \
     --recovery recovery-pre.json \
     --db-readback db-readback.json \
     --blob-readback blob-readback.json \
     --audit-readback audit-readback.json \
     --partner-readback partner-readback.json \
     --objectives objectives.json \
     --pre-resume
   ```
6. **Verify Cutover Approval & CAS-Increment Routing Epoch (`resume-target`)**:
   - Validate the signed operator approval (`approval.json`) and atomically increment the durable routing epoch (`1 → 2`):
   ```bash
   python3 labs/p3/recovery/verify_recovery.py \
     ... (same arguments) ... \
     --check-approval approval.json \
     --current-routing-epoch 1
   ```
7. **Resume Traffic & Final Verification**:
   - Unfence target cell ingress/egress, process post-recovery orders, and run `verify_recovery.py` in final mode to certify RPO/RTO compliance and source-cell quiescence.
   - Rehearse the full physical WAL + `pg_basebackup` PITR workflow locally at any time with `bash scripts/test-edi-local.sh --p3-recovery`.
