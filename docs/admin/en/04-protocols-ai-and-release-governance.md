# 4. Protocols, Supply Chain Graph / AI Governance & Release Readiness Guide

**English** | [日本語](../04-protocols-ai-and-release-governance.md)

This guide explains the management and operation of P4 (AS2 / UN/EDIFACT / ANSI X12 protocols, multi-axis ACK tracking, multi-cell migration, and capacity/SLO evaluation), P5 (Supply Chain Graph projections and the HorizonDB AI governance boundary), and P6 (`R01`–`R18` release readiness gates, tripartite stakeholder sign-off, and staged single-cell canary rollouts), concluding with the final production go-live checklist.

---

## 4.1 International Protocols (AS2 / UN/EDIFACT / ANSI X12), 4-Axis ACKs & Multi-Cell Operations (P4: `src/p4_protocol.rs`)

### 1. AS2 1.1, UN/EDIFACT D.96A `ORDERS` & ANSI ASC X12 `850` Adapters
- **Exact Wire-Bytes MIC Verification**:
  - `verify_as2_and_parse_edifact`, `verify_as2_and_parse_x12_850`, and the auto-detecting `verify_as2_and_parse_order` compute the SHA-256 Message Integrity Check (MIC) over the **unmodified wire bytes** using constant-time comparison before parsing, emitting a signed AS2 MDN (`MdnDisposition::Processed` or negative disposition with `durable_receipt_committed = false`).
  - Unauthenticated tenant hints in HTTP/AS2 headers (`unauthenticated_tenant_hint`) are ignored; the tenant is resolved exclusively from the authenticated `PartnerAgreement`.
- **Dual International EDI Standard Support (EDIFACT & ANSI X12)**:
  - **UN/EDIFACT D.96A `ORDERS`** (`parse_edifact_orders` / `format_edifact_orders`): Validates `UNB`, `UNH`, `BGM`, `CUX`, `QTY`, `PRI`, `UNT`, and `UNZ` segments and trailer counts.
  - **ANSI ASC X12 `850` Purchase Order (004010/005010)** (`parse_x12_850` / `format_x12_850`): Validates `ISA`, `GS*PO`, `ST*850`, `BEG`, `CUR`, `PO1`, `CTT`, `SE`, `GE`, and `IEA` segments and control numbers.
  - Both standards normalize into the identical canonical `domain::Order` structure using exact integer minor units across international currencies (`USD`, `EUR`, `GBP`, `JPY`, etc.).

### 2. Orthogonal 4-Axis ACK State Machine (`MultiAxisDeliveryTracker`)
To prevent conflating transport receipt (HTTP 202 / AS2 MDN) with syntax validation or ERP business acceptance, the framework tracks four independent state axes:
1. **Delivery State** (`Queued`, `Sending`, `TransportConfirmed`, `Unknown`, `Retryable`, `DeadLetter`)
2. **Transport Receipt ACK** (`AckAxis::TransportMdn`)
3. **Syntax / Functional ACK** (`AckAxis::FunctionalContrl` for EDIFACT `CONTRL`, or `AckAxis::FunctionalX12_997` for ANSI X12 `997`/`999`)
4. **Business Application ACK** (`AckAxis::BusinessOrdrsp` for EDIFACT `ORDRSP`, or `AckAxis::BusinessX12_855` for ANSI X12 `855` Purchase Order Acknowledgment)

- Out-of-order arrival (e.g., receiving a `CONTRL` or `997` before the AS2 MDN) automatically confirms transport delivery, while negative functional/business ACKs never trigger transport re-transmission (`UnsafeAutoResend`).

### 3. Multi-Cell Migration Dual Fence (`CellControlPlane`) & Fair Tenant Scheduling
Live tenant migration between cells follows a strict state machine in `CellControlPlane`:
1. `Active` (normal routing)
2. `Draining` (`begin_migration` & `drain_in_flight_to_unknown`: blocks new writes on the source cell and parks in-flight uncertain deliveries as `Unknown`)
3. `SourceFenced` (`confirm_source_fences`: requires *both* source database write fence and source outbound egress fence before delta verification)
4. `DeltaVerified` → `Cutover` (`verify_delta_copy` & `cutover_epoch`: verifies SHA-256 ledger digest parity and increments the routing epoch, rejecting any stale-epoch worker operations via `StaleRoutingEpoch`).

Within each cell, `FairTenantScheduler` enforces per-window tenant rate quotas and 20 KiB AS2/EDI envelope bounds to prevent noisy-neighbor starvation.

### 4. Capacity & Latency SLO Evaluator (`evaluate_capacity_and_slo`)
- Evaluates cell sizing (`effective_cell_capacity = floor(validated_cell_capacity_mps * headroom_pct / 100)`), inter-cell skew (`max_cell_share_bps`), and p99 latency gates (`ingress p99 <= 500 ms` for 20 KiB envelopes, `internal processing p99 <= 5,000 ms`).

---

## 4.2 Supply Chain Graph & AI Governance Boundary (P5: `src/p5_graph_ai.rs`)

### 1. Contiguous-Watermark Graph Projection & Cross-Company Grants (`INV-06`)
- **Contiguous Watermark & Atomic Staging Rebuild (`SupplyChainGraphEngine`)**:
  - Out-of-order ledger events are buffered without advancing the partition watermark until missing sequence numbers arrive.
  - Operators can rebuild the graph from committed ledger events into an isolated staging projection and atomically swap it into production (`rebuild_from_staging`).
- **Cross-Company Grants & Instant Revocation (`CrossCompanyGrant`)**:
  - Multi-tier lot/order recall traversal (`recall_lot_impact`) crosses tenant boundaries only when an active `CrossCompanyGrant` explicitly authorizes the canonical vertex IDs. Calling `revoke_cross_company_grant` immediately terminates cross-tenant visibility on subsequent queries.

### 2. Fail-Open HorizonDB AI & Read-Only Copilot Boundary (`INV-07`)
- **Fail-Open Core EDI Isolation**:
  - `AiGovernanceBoundary::try_advisory_enrichment` is strictly non-blocking: if preview AI features are disabled, model drift is detected, or a tenant's token budget is exhausted, enrichment returns `SkippedFailOpen` and core EDI processing continues unaffected.
- **Human Reviewer CAS Approval**:
  - AI-generated `CandidateClaim` proposals remain quarantined from approved configuration until a human reviewer validates schema/golden checks and approves via CAS version increment (`approve_candidate_claim`).
- **Strict Copilot Tool Authorization**:
  - `authorize_copilot_tool` permits read-only inspection (`ReadOrderStatus`, `ReadDeliveryTimeline`, `SearchApprovedGraph`, `DraftRemediationPlan`) and rejects any mutating or egress-triggering action (`MutateCanonicalLedger`, `TriggerPartnerEgressSend`, `ModifyPartnerAgreement`, `ApproveCandidateClaim`) with `ForbiddenCopilotToolAction`.

---

## 4.3 Release Readiness Gates, Tripartite Sign-Off & Staged Canary Rollout (P6: `src/p6_readiness.rs`)

### 1. `R01`–`R18` Traceability Matrix & Topology Scope Gate
- `TraceabilityMatrix::evaluate_release_readiness` audits cryptographic evidence across all 18 architectural review requirements (`R01` through `R18`).
- Any unverified `P0` or `P1` requirement blocks release readiness.
- **Deployment Topology Scopes (`DeploymentTopologyScope`)**:
  - `SingleRegionPrimary` (region-agnostic single-region deployment for US, Europe, UK, or APAC primary regions—and its `SingleRegionJapanEast` alias) allows release when all `P0`/`P1` core and P5 requirements are verified while `R10` (multi-region DR) is tracked as pending external secondary-region target.
  - `RegionalDrRequired` strictly blocks release (`RegionalDrUnverified`) until multi-region DR evidence (`RPO <= 900s`, `RTO <= 14,400s`, 4-system reconciliation, and source egress fencing across distinct primary and recovery regions) is verified.

### 2. Tripartite Stakeholder Approval (`StakeholderApproval`)
Starting a production rollout requires signed approvals from three distinct principals:
- **Business**, **Security**, and **Sre** roles must each sign with a unique `approver_principal_id`.
- Every signature must bind to the exact `manifest_sha256` of the `TraceabilityMatrix` and carry an approval timestamp newer than the latest evidence artifact.

### 3. Single-Cell Canary Promotion & Automatic Rollback (`StagedRolloutController`)
Rollouts progress through verifiable stages with automatic rollback guardrails:
1. **`CanarySingleCell`**: Deploys the signed artifact bundle (pinned container `sha256` digest, SPDX SBOM digest, and SLSA provenance digest) to a single canary cell for at least the minimum observation window (default 60 minutes).
2. **`ExpandedMultiCell` / `FullProduction`**: Expands to additional cells only after the canary window completes with zero guardrail breaches.
3. **`HaltedAndRolledBack` (Automatic Fence & Rollback)**:
   - Immediately fences active cells and rolls back to the known-good `rollback_bundle` digest if telemetry reports any breach across: (1) ingress p99 > 500 ms, (2) processing p99 > 5,000 ms, (3) error-budget burn rate > threshold, (4) duplicate business effects (`> 0`), (5) automatic resends of `UNKNOWN` deliveries (`> 0`), (6) audit gaps or secret leaks (`> 0`), or (7) cross-tenant/fence violations (`> 0`).

---

## 4.4 Production Go-Live Checklist for Administrators

All framework code, IaC templates, formal specifications, and verification suites (P0–P6) are complete. When transitioning your organization's deployment into live production, complete the following environment-specific integrations:

- [ ] **Bind Production GitHub Repository & Entra OIDC Federation** ([`labs/p3/release/README.md`](../../../labs/p3/release/README.md))
  - Configure your organization's protected GitHub environment approvers and bind the production deployment UAMI federated credential (`issuer`/`subject`/`audience`) to promote signed images into your production ACR.
- [ ] **Register Live Trading Partner Endpoints & Commercial mTLS / AS2 Certificates** ([`labs/p3/secret-rotation/README.md`](../../../labs/p3/secret-rotation/README.md))
  - Populate partner URLs/IPs, AS2 identifiers, and CA-issued certificates in your production Private Key Vault and rehearse cutover using the rotation harness.
- [ ] **Lock Production WORM Retention Policy & Attach External Readback Monitor** ([`labs/p3/audit-worm/README.md`](../../../labs/p3/audit-worm/README.md))
  - Lock the WORM Blob container retention period per regulatory/contractual requirements and enable scheduled readback timers from an independent monitoring host.
- [ ] **Connect Live On-Call Paging / Incident Channels** ([`labs/p3/audit/sql-queue/README.md`](../../../labs/p3/audit/sql-queue/README.md))
  - Wire the SQL audit alert queue into your operations team's paging/incident platform and enforce signed `read-receipt` acknowledgments.
- [ ] **(When Multi-Region DR Is Required) Execute Cross-Region DR Validation**
  - When deploying across paired regions, execute a cross-region restore and 4-system reconciliation (`RPO <= 900s`, `RTO <= 14,400s`) and switch the release gate to `DeploymentTopologyScope::RegionalDrRequired`.
