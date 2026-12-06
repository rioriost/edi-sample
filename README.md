# Azure HorizonDB Multi-Tenant B2B EDI Framework

**English** | **[日本語](README.ja.md)**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Release: v1.0.0](https://img.shields.io/badge/Release-v1.0.0-green.svg)](Cargo.toml)

An enterprise-grade, formally specified reference framework (v1.0.0) for building and operating high-assurance, zero-trust, multi-tenant B2B Electronic Data Interchange (EDI) systems backed by **Azure HorizonDB (PostgreSQL 17-compatible managed database)** as the transactional System of Record.

> **Official Release Status (v1.0.0)**  
> All P0–P6 architectural phases—core ACID ledger & outbox, selectable multi-tenant isolation (`shared_rls` and `database_per_tenant` Deployment Stamps), formal specifications (Lean 4 & TLA+), closed-network Private Link & 4-stage VM boot guards, immutable WORM audit pipelines, zero-downtime certificate rotation, Zone HA, same-region PITR 4-system reconciliation, **AS2 1.1 + UN/EDIFACT (`ORDERS`/`CONTRL`/`ORDRSP`) + North American ANSI ASC X12 (`850`/`997`/`855`)**, live multi-cell migration, Supply Chain Graph projections, fail-open AI governance, and staged canary rollout controls—are fully implemented and verified.  
> System administrators can adopt this framework immediately to deploy production EDI stamps across North America, Europe, UK, and APAC regions.

---

## Key Capabilities for System Administrators

1. **Strict Transactional EDI Invariants (`INV-01`–`INV-08`)**
   - **Raw-Before-ACK Persistence**: Exact wire bytes are persisted to immutable Azure Blob Storage and the PostgreSQL receipt ledger *before* any HTTPS `202` or signed AS2 MDN is returned.
   - **Zero Duplicate Effects & Zero Unsafe Auto-Resends**: Enforces exactly-once business order application across worker crashes (`SIGKILL`) and broker redeliveries, and strictly blocks automatic resends when partner egress outcomes are `UNKNOWN`.
   - **Formally Verified Core**: Machine-checked **Lean 4** proofs (`spec/lean/`) and **TLA+/TLC** state-space models (`spec/tla/`) are verified against live PostgreSQL 17 execution traces.
2. **Two Selectable Multi-Tenant Isolation Models**
   - **`shared_rls` (Default)**: Consolidates tenants within a shared database protected by `ENABLE` / `FORCE ROW LEVEL SECURITY` and least-privilege non-admin roles.
   - **`database_per_tenant` (Deployment Stamp)**: Dedicated database catalog (`edi_dbt_a`, `edi_dbt_b`), dedicated Entra User-Assigned Managed Identities (UAMIs), and dedicated Blob containers per tenant (`deployments/database-per-tenant/`).
3. **Zero-Trust Private Networking & Passwordless Managed Identity**
   - Public network access is disabled across HorizonDB, Blob Storage, Service Bus Premium, and Key Vault; all traffic traverses Private Endpoints and verified Private DNS Zones.
   - Includes a 4-stage air-gapped VM boot guard (`labs/p3/edi-ha/`) that cryptographically proves `nftables` IMDS lockdown before network activation.
4. **Proven Zone HA & 4-System PITR Reconciliation**
   - Supports zero-duplicate recovery across Zone HA writer failovers and provides a 7-step Point-in-Time Restore (PITR) runbook and verifier (`labs/p3/recovery/`) that reconciles **four independent systems (SQL Ledger, Raw Blob Store, WORM Audit Store, and Partner Receipt Logs)** before CAS-incrementing the routing epoch (`RPO = 0.0s`, `RTO = 3,079.33s` measured on live Azure).
5. **Global EDI Protocols (AS2 / UN/EDIFACT / ANSI X12), Supply Chain Graph, AI Governance & Canary Rollouts**
   - **Dual International EDI Standards (`src/p4_protocol.rs`)**: Constant-time SHA-256 AS2 MIC verification over raw wire bytes, supporting both **UN/EDIFACT D.96A `ORDERS` (`CONTRL` / `ORDRSP`)** and **ANSI ASC X12 `850` Purchase Orders (`997` / `855`)** normalized into a single canonical integer minor-unit domain model (`USD`, `EUR`, `GBP`, `JPY`, etc.), paired with a 4-axis ACK state machine and dual-fenced live cell migration.
   - **Ledger-Subordinate Graph & Fail-Open AI (`src/p5_graph_ai.rs`)**: Contiguous-watermark supply chain graph projections with instant cross-company grant revocation (`INV-06`), plus a non-blocking fail-open AI boundary requiring human CAS approval and enforcing read-only Copilot tool access (`INV-07`).
   - **Release Governance (`src/p6_readiness.rs`)**: `R01`–`R18` cryptographic traceability gate (supporting region-agnostic `SingleRegionPrimary`, `SingleRegionJapanEast`, and `RegionalDrRequired` topologies), Business/Security/SRE tripartite approval verification, and single-cell canary promotion with automatic rollback on guardrail breach.

---

## Administrator Documentation Index

Administrators building and operating an EDI system with this framework should consult the following guides (available in both **English** and **Japanese**):

### Administrator Guides (`docs/admin/en/` & `docs/admin/`)
1. **[1. Architecture & Tenancy Selection Guide](docs/admin/en/01-architecture-and-tenancy.md)** ([日本語](docs/admin/01-architecture-and-tenancy.md))
   - Cell/Stamp architecture, component boundaries, invariants `INV-01`–`INV-08`, and choosing/configuring `shared_rls` vs. `database_per_tenant`.
2. **[2. Azure Infrastructure, Private Network & Identity Guide](docs/admin/en/02-deployment-and-network.md)** ([日本語](docs/admin/02-deployment-and-network.md))
   - Provisioning `infra/` (standard) and `deployments/database-per-tenant/` (Stamp), 4-zone Private DNS readback verification, Entra UAMI binding, and 4-stage closed-network VM boot guards.
3. **[3. Operations, Audit WORM, Certificate Rotation & HA/PITR Recovery Guide](docs/admin/en/03-operations-ha-and-recovery.md)** ([日本語](docs/admin/03-operations-ha-and-recovery.md))
   - Locked WORM audit export & signed on-call ACKs, zero-downtime mTLS/AS2 certificate rotation in Private Key Vault, Zone HA monitoring, and 7-step PITR 4-system reconciliation.
4. **[4. Protocols, Supply Chain Graph / AI Governance & Release Readiness Guide](docs/admin/en/04-protocols-ai-and-release-governance.md)** ([日本語](docs/admin/04-protocols-ai-and-release-governance.md))
   - AS2 / UN/EDIFACT / ANSI X12 adapters, 4-axis ACK tracking, multi-cell migration fences, Supply Chain Graph & AI governance boundaries, `R01`–`R18` release gates, and the **Production Go-Live Checklist**.

### Design Specifications, ADRs & Verification Records
- **[Core Architecture Specification v0.4](docs/horizondb-edi-design.md)** / **[Architecture Deck (PPTX)](docs/horizondb-edi-architecture.pptx)**
- **[Database-per-Tenant Stamp Architecture ADR](docs/edi-horizondb-database-per-tenant.md)**
- **[Azure Deployment & Live Verification Evidence Plan](.azure/deployment-plan.md)** / **[Engineering Handoff Log](HANDOFF.md)**

---

## Repository Structure

```text
.
├── Cargo.toml                         # Rust package manifest (v1.0.0, MIT License)
├── LICENSE                            # Full MIT License text
├── README.md                          # Administrator README (English)
├── README.ja.md                       # Administrator README (Japanese)
├── azure.yaml                         # Azure Developer CLI (azd) configuration
├── src/                               # Rust Core Framework Implementation
│   ├── domain.rs                      # Canonical Order domain, constant-time validation & minor-unit math
│   ├── pipeline.rs                    # Ingest, dedup, quarantine, business apply & delivery state machine
│   ├── raw.rs / azure_blob.rs         # Immutable Raw Store trait & Azure Blob adapter
│   ├── broker.rs                      # Transactional Outbox / Service Bus boundary
│   ├── tenancy.rs                     # Tenancy isolation contract (shared_rls / database_per_tenant)
│   ├── horizondb.rs                   # HorizonDB (PostgreSQL 17 / Entra TLS 1.3) adapter
│   ├── p4_protocol.rs                 # AS2 1.1, EDIFACT ORDERS, ANSI X12 850, 4-axis ACKs, cell migration & SLOs
│   ├── p5_graph_ai.rs                 # Supply Chain Graph (INV-06) & fail-open AI governance boundary (INV-07)
│   ├── p6_readiness.rs                # R01-R18 readiness gate, 3-party sign-off & canary auto-rollback
│   └── bin/                           # Worker & observer binaries (broker, apply, dispatch, sql-observer)
├── docs/admin/                        # Split Administrator Guides (en/ English & Japanese)
├── db/migrations/                     # PostgreSQL 17 RLS & dedicated Stamp database migrations
├── infra/                             # Bicep modules for standard (shared_rls) topology
├── deployments/database-per-tenant/   # Bicep, Entra registration & control-plane verifiers for Stamp topology
├── spec/                              # Formal specifications (spec/lean/: Lean 4, spec/tla/: TLA+/TLC)
├── labs/                              # Closed-network HA, PITR recovery, WORM audit & cert rotation toolkits
├── scripts/test-edi-local.sh          # Disposable PostgreSQL 17 local end-to-end verification harness
└── tests/                             # Rust integration & P3/P4/P5/P6 end-to-end acceptance tests
```

---

## Quickstart: Full Local Verification Suite

Before provisioning Azure resources, administrators can verify all framework capabilities and invariants (`INV-01`–`INV-08`) offline using a disposable local PostgreSQL 17 instance:

### 1. Run Core Unit Tests & P4/P5/P6 End-to-End Acceptance Suite
```bash
cargo test --locked --lib --test p4_p5_acceptance
```

### 2. Run PostgreSQL 17 Tenancy, Fault-Injection & Physical PITR Recovery Exercises
Ensure PostgreSQL 17 binaries (`initdb`, `pg_ctl`, `postgres`, `pg_basebackup`) are on `PATH` (or passed via `PG_BIN`):

```bash
# 1) Verify DB ACL, RLS & Entra registration contracts for both shared_rls and database_per_tenant
bash scripts/test-edi-local.sh --tenancy-contract

# 2) Run 14 multi-tenant fault-injection scenarios (SIGKILL, network drop, payload tamper quarantine)
bash scripts/test-edi-local.sh

# 3) Verify Service Bus broker boundary & HTTPS delivery ACK-loss retry suppression
bash scripts/test-edi-local.sh --service-bus
bash scripts/test-edi-local.sh --p2-delivery

# 4) Execute physical WAL archive + pg_basebackup PITR restore, 4-system reconciliation & epoch cutover
bash scripts/test-edi-local.sh --p3-recovery
```

### 3. Run Database-per-Tenant Stamp Control-Plane Unit Tests
```bash
python3 -EsB -m unittest discover -s deployments/database-per-tenant/tests -v
```

---

## License

This project is licensed under the **[MIT License](LICENSE)**.

