# 1. Architecture & Tenancy Selection Guide

**English** | [日本語](../01-architecture-and-tenancy.md)

This guide explains the Cell (Deployment Stamp) architecture, system invariants (`INV-01` through `INV-08`), and how to select and configure the tenant isolation model (`shared_rls` vs. `database_per_tenant`) when building a multi-tenant B2B EDI system on Azure HorizonDB (PostgreSQL 17).

---

## 1.1 Cell (Deployment Stamp) Architecture Overview

To eliminate single points of failure (SPOF) and noisy-neighbor blast radius inherent in monolithic database clusters, this framework uses the **Cell (or Deployment Stamp)** as the fundamental unit of deployment, fault isolation, and operations.

```mermaid
flowchart LR
  P[Trading Partner / ERP] <--> G[Gateway: HTTPS / AS2]
  C[Control Plane: Entra ID / Routing Epoch] --> G
  G --> I[Ingress / Broker Worker]
  subgraph Cell[Data Plane Cell / Stamp]
    B[(Azure Blob: Immutable Raw Store)]
    I --> D[(HorizonDB PG17 Writer: Inbox / Business / Outbox)]
    W[Rust EDI Workers] <--> D
    D --> O[Outbox Relay]
    O --> S[Azure Service Bus Premium]
    S --> E[Delivery Workers]
    S --> J[Graph / AI Projection Workers]
    J --> H[(Supply Chain Graph / AI Governance Boundary)]
  end
  G --> B
  E --> P
  V[Private Key Vault / Monitor / Private Link + DNS] -.-> Cell
```

### Component Responsibilities

| Layer | Component | Implementation Path | Responsibility |
|---|---|---|---|
| **Domain Core** | Rust Core Library | `src/domain.rs`, `src/pipeline.rs` | Pure-function envelope validation (1 MiB max / AS2 20 KiB), exact decimal minor-unit integer arithmetic, state transitions, and duplicate/tamper detection |
| **Immutable Raw Store** | Azure Blob Storage (WORM / Versioning) | `src/raw.rs`, `src/azure_blob.rs` | Persists exact wire bytes required for cryptographic verification (e.g., AS2 MIC) *before* returning any receipt ACK, cross-checked against ledger SHA-256 digests |
| **System of Record** | Azure HorizonDB (PostgreSQL 17) | `db/migrations/`, `src/horizondb.rs` | Manages `edi.inbox` (dedup ledger), `edi.orders` (business effect), `edi.outbox` (dispatch intent), and `edi.deliveries` (delivery state & ACK correlation) within a single ACID transaction |
| **Async Broker** | Azure Service Bus Premium | `src/broker.rs`, `src/bin/edi-p2-broker.rs` | Relays dispatch requests from the Transactional Outbox; never treated as the source of truth—idempotence is enforced via SQL CAS (Compare-And-Set) leases |
| **Partner Egress** | HTTPS / AS2 Dispatch Workers | `src/bin/edi-p2-dispatch.rs`, `src/p4_protocol.rs` | Dispatches envelopes to partner endpoints and tracks orthogonal 4-axis ACKs (Transport, Functional `CONTRL`/`997`, Business `ORDRSP`/`855`, Delivery state) |
| **Audit & Recovery** | SQL Observer / WORM Exporter | `src/bin/edi-p3-sql-observer.rs`, `labs/p3/` | Audits database catalog privileges inside private networks, exports tamper-evident audit trails to locked WORM Blob storage, and orchestrates Zone HA / PITR reconciliation |

---

## 1.2 Eight Enforced System Invariants (`INV-01`–`INV-08`)

Every cell deployment, tenant migration, and recovery operation is governed by eight non-negotiable invariants enforced across SQL constraints, the Rust type system, and formal specifications (`spec/lean/`, `spec/tla/`):

| ID | Invariant | Operational Meaning |
|---|---|---|
| **INV-01** | **Raw-Before-ACK Persistence** | No receipt ACK (HTTPS `202` or AS2 MDN) is ever emitted until the exact wire bytes are durably committed to both the Raw Store (Blob) and the database receipt ledger. |
| **INV-02** | **Idempotent Receipt & Tamper Quarantine** | Re-sending the same `(tenant_id, agreement_id, message_key)` with an identical SHA-256 returns the original receipt idempotently; a differing SHA-256 is isolated as `Quarantined` and blocked from business execution. |
| **INV-03** | **Exactly-Once Business Effect** | Even under concurrent workers, broker redelivery, or abrupt process termination (`SIGKILL`), a message commits its business order state at most once. |
| **INV-04** | **No Automatic Resend on `UNKNOWN` Egress** | If a network drop or worker crash leaves an outbound partner delivery in an uncertain (`InFlight` / `Unknown`) state, automatic retry is strictly forbidden for non-idempotent partners until 4-system reconciliation or explicit operator authorization completes. |
| **INV-05** | **Strict Multi-Tenant Isolation** | In addition to authenticated server-side tenant resolution (ignoring unauthenticated client hints), database boundaries (`FORCE ROW LEVEL SECURITY` or dedicated per-tenant database ACLs) block cross-tenant access. |
| **INV-06** | **Ledger-Subordinate Supply Chain Graph & Instant Grant Revocation** | Graph projections are built strictly in-order (contiguous watermark) from committed ledger events, and revoking a cross-company data-sharing grant immediately blocks traversal across company boundaries (`src/p5_graph_ai.rs`). |
| **INV-07** | **Advisory, Fail-Open AI Governance Boundary** | AI enrichment is decoupled from core EDI transactions (AI outages or timeouts fail open without delaying orders). Candidate AI claims require human reviewer CAS sign-off, and Copilot tools are strictly read-only (`src/p5_graph_ai.rs`). |
| **INV-08** | **Zero Audit Gaps & Zero Secret Leakage** | All receipt, apply, dispatch, and quarantine events are exported to immutable WORM storage with cryptographic checkpoints and never expose raw credentials, tokens, or unapproved payloads. |

---

## 1.3 Selecting a Tenant Isolation Model (`shared_rls` vs. `database_per_tenant`)

The framework supports two tenant isolation topologies selectable per deployment stamp. **The default mode is `shared_rls`.**

| Dimension | `shared_rls` (Default: Shared DB + RLS) | `database_per_tenant` (Dedicated DB Stamp) |
|---|---|---|
| **Recommended Use Case** | Standard multi-tenant SaaS operations consolidating small-to-medium tenants with high resource efficiency | Regulated financial, public-sector, or enterprise supply chains requiring physical catalog and storage container separation by contract |
| **Database Topology** | Single database (`edi_p2`) enforcing `ENABLE` and `FORCE ROW LEVEL SECURITY` across all tables | Dedicated database per tenant (`edi_dbt_a`, `edi_dbt_b`, ...) granting `CONNECT` solely to that tenant's role (with RLS also enforced inside each DB as defense-in-depth) |
| **Entra Managed Identity** | Per-tenant UAMIs connect to the shared DB and execute `SET LOCAL edi.tenant_id = session_user` inside each transaction | Fully segregated UAMIs per tenant for DB, Blob, Service Bus Send, and Service Bus Receive (10 least-privilege UAMIs in a 2-tenant stamp) |
| **Blob Storage Isolation** | Tenant prefix / scoped access | Dedicated Blob container per tenant + dedicated Storage UAMI |
| **IaC Templates** | `infra/` (and `labs/p2-e2e/`) | `deployments/database-per-tenant/infra/` |
| **DB Migrations** | `db/migrations/0001_p2_edi.sql` | `db/migrations/0001_stamp_databases.sql` + `db/migrations/0001_stamp_edi.sql` |

### Runtime Configuration (Rust Workers / CLI)

The Rust runtime selects the isolation contract via `TenancyMode` in `src/tenancy.rs`:

1. **Running in Default (`shared_rls`) Mode**:
   - Leave `EDI_TENANCY_MODE` unset or set `EDI_TENANCY_MODE=shared_rls`.
   - All tenants connect to the shared database (`edi_p2` in Azure, or `edi_local` in local test harnesses).
2. **Running in Dedicated Stamp (`database_per_tenant`) Mode**:
   - Explicitly set `EDI_TENANCY_MODE=database_per_tenant`.
   - `TenancyMode::DatabasePerTenant` resolves each authenticated tenant role (`edi_tenant_a` / `edi_tenant_b`) to its dedicated database (`edi_dbt_a` / `edi_dbt_b`).

> **Administrator Note**:  
> Implicitly mixing `shared_rls` and `database_per_tenant` within the same cell deployment is intentionally disallowed. Choose the tenancy mode when provisioning the cell/stamp. For full architectural details, see [`docs/edi-horizondb-database-per-tenant.md`](../../edi-horizondb-database-per-tenant.md).
