# Azure HorizonDB EDI SaaS — 基本設計 v0.4（本番運用設計案）

2026-11-26 | 状態: 設計レビュー・実機検証待ち | 対応レビュー: R01–R18 (`02-horizondb-edi-review.md`) | [実装・検証計画](../.azure/deployment-plan.md)

## 1. Architecture decision record

**HorizonDB を transaction system of record、Supply Chain Graph と AI のデータ基盤として採用する。ビジネスロジックはアプリケーションが所有し、DB の宣言的制約と ACID で不変条件を守る。AI は確定取引から分離し、形式検証はリリース工程に組み込む。**

対象は大規模マルチテナント EDI SaaS。AS2、SFTP、HTTPS、JX、EDIFACT、X12、流通BMS、CSV/JSON に段階対応。外部 ERP はその業務の正本になり得るため EDI の受領・適用と ERP の確定を区別する。特定業界への規格適合、ライセンス、処理量、SLA、保存期間は未合意。以下の数量・SLO は検証用仮定。

| ADR | 決定 | 代替と理由 |
|---|---|---|
| A01 | HorizonDB cell architecture | 単一巨大 cluster は単一 Writer と障害範囲に制約 |
| A02 | Rust app core + parameterized SQL | PL/pgSQL 中心は業務ロジックの検証・配布を複雑化 |
| A03 | Transactional inbox/outbox + Service Bus | broker と DB の dual write や broker のみの状態管理を避ける |
| A04 | Blob 原文 + relational/JSONB canonical | DB への大容量原文集中を避ける |
| A05 | AGE projection + pgvector/FTS | graph を正本にせず再構築可能にする |
| A06 | Lean + TLA+/TLC +実装試験 | 定理証明だけでは分散・実行時挙動を網羅しない |
| A07 | AI asynchronous, advisory, fail-open for EDI | AI の停止・誤答による取引障害を回避 |
| A08 | azd/Bicep + GitHub Actions の環境別 OIDC | 手作業の構成差異と恒久的な CI 資格情報を避ける |
| A09 | Entra / Managed Identity を既定、取引先の秘密だけを Key Vault で管理 | アプリ・DB・ストレージに共通パスワードを持たせない |
| A10 | ゾーン HA + 単一書込の復旧方式 | リージョン障害時も二重適用・二重送信を避ける。バックアップのみで短い RPO を保証しない |

## 2. システム全体とセル

```mermaid
flowchart LR
  P[取引先 / ERP] <--> G[Gateway: AS2 / SFTP / HTTPS / JX]
  C[Control plane: Entra / tenant registry / routing epoch] --> G
  G --> I[Ingress API]
  subgraph Cell[Data plane cell: tenant group]
    B[(Blob: immutable raw)]
    I --> D[(HorizonDB writer: Inbox / Business / Outbox)]
    W[Rust EDI workers] <--> D
    D --> R[Read pool: portal / history]
    D --> O[Outbox relay]
    O --> S[Service Bus]
    S --> E[Delivery workers]
    S --> J[Projection workers]
    J --> H[(HorizonDB intelligence: AGE / vector / FTS)]
    H --> A[Policy-enforced search / Graph RAG]
    J <--> F[Foundry / azure_ai adapter]
  end
  G --> B
  E --> G
  A --> U[Portal / Copilot]
  C --> W
  V[Key Vault / Monitor / Private Link] -.-> Cell
```

- Cell は HorizonDB cluster、worker、broker namespace/queue、storage と運用上の責任境界。複数 cell を地域・顧客規模に応じ追加。Control plane は tenant→cell と routing epoch を管理し、認証済み tenant を partner agreement から解決する（入力 tenant_id を信用しない）。Control plane 障害時は検証済み cache を限定利用し、新規割当や移動を停止。
- Data plane は Private Link/VNet、Managed Identity/Entra、Key Vault、Azure Monitor/OpenTelemetry。公開面は Gateway のみ。HTTPS/AS2 は Azure Front Door Premium + WAF から Private Link 経由で Container Apps の origin に接続する候補。AS2 の署名対象バイト列を変更せず、mTLS、固定 IP、サイズ・応答時間、MDN の契約を満たすかを確認する。適合しない取引先は専用エッジを設計・承認してから接続する。SFTP は公開範囲の異なる専用 Gateway/Blob SFTP の隔離 landing zone、JX は仕様適合 adapter、Logic Apps B2B は既存接続向け選択肢。セル内部に公開アクセスの例外を広げない。
- 一つの cluster に書込 primary は一つ。Reader は照会用で、dedup/claim/直後の確定判定は Writer。AI/graph の負荷が高ければ専用 HorizonDB intelligence cluster に分離し、イベントから復元する（同一 DB に配置しても別の pool/予算が必要）。
- テナント隔離レベル: standard は pooled relational + RLS、graph は tenant 別 graph/role または専用 DB（検証に通った場合のみ）。regulated は専用 DB/cluster、厳格なネットワークと鍵。複数テナントにまたがる注文は各テナントの独立文書・配送とし、DB 分散 transaction は行わない。
- サンプルのテナント分離方式はデプロイメント単位で選ぶ。既存の `shared_rls` を既定とし、新規環境では [Database-per-Tenant Stamp](edi-horizondb-database-per-tenant.md#54-サンプルでの方式選択) を選べる。既存環境の移行や方式混在は行わない。
- 移動は受付停止→drain（未確定送信を UNKNOWN として記録）→旧 cell の write/egress fence を確立・確認→最終差分 copy/verify→route epoch 切替→新 cell の受付・送信許可。旧セルは deny を維持する。制御面の epoch 更新だけで外部送信を止められるとは仮定せず、資格情報や送信経路の遮断を確認する。既に飛行中の外部リクエストは別途照合する。安全なフェンスが確立できなければ切替・送信を停止。

## 3. データ設計・認可（R02/R05/R15）

```mermaid
erDiagram
  TENANT ||--o{ AGREEMENT : owns
  AGREEMENT ||--o{ INTERCHANGE : exchanges
  INTERCHANGE ||--o{ MESSAGE : contains
  MESSAGE ||--o{ DEDUP_LEDGER : identifies
  MESSAGE ||--o{ EFFECT_LEDGER : applies
  MESSAGE ||--o{ BUSINESS_DOCUMENT : maps
  BUSINESS_DOCUMENT ||--o{ DOCUMENT_LINE : contains
  MESSAGE ||--o{ DELIVERY : schedules
  DELIVERY ||--o{ DELIVERY_ATTEMPT : records
  DELIVERY ||--o{ ACK : correlates
  MESSAGE ||--o{ AUDIT_EVENT : traces
```

| Schema | 主なテーブル / 特性 |
|---|---|
| control | tenant, partner, agreement_version, schema_version, mapping_version, routing_epoch; append/versioned |
| edi | interchange, message, dedup_ledger, acknowledgment, document_link; raw_uri/hash + parsed/canonical JSONB |
| business | document, order, shipment, invoice, document_line, effect_ledger; NUMERIC, currency, UOM, entity_version |
| queue | inbox, outbox, delivery, delivery_attempt, consumer_ledger; lease/fence, next_attempt_at |
| audit | event, security_event, reconciliation; append-only と外部 WORM export |
| intelligence | entity_candidate, document_chunk, embedding, graph_checkpoint, ai_run, approved_claim; 再構築可能 |

### 不変条件と DB の責務

- pooled table の PK/UK/FK は tenant_id を含む。RLS を ENABLE/FORCE、実行 role は owner/superuser/BYPASSRLS ではない。認証済み context を transaction 内で設定する。任意 SQL 実行を許さず、接続 pool の tenant context reset を試験。RLS は誤った tenant context を自動で修正しないため app identity boundary も必須。
- dedup ledger: UNIQUE(tenant_id, agreement_id, direction, control_scope, protocol_key)。scope は protocol 版・送受信者・交換番号の再利用周期を契約で定義。payload hash が一致→既存結果返却、不一致→quarantine。message-level と envelope-level のキーは別管理。台帳保持は再送可能期間以上。日付 partition を一意キーに混入させて重複を許さない（台帳は非 partition またはキーで hash partition）。
- effect ledger: UNIQUE(tenant_id, message_id, effect_type, business_key)。同じ効果は一回だけ適用。業務状態の競合は aggregate version CAS と行 lock、必要な場合 SERIALIZABLE + bounded retry。outbox UNIQUE(tenant_id,event_id)、consumer ledger UNIQUE(tenant_id,consumer,event_id)。
- Raw は署名検証に必要なバイト列を immutable/versioned blob に保存。hash とサイズ、content encoding、key/cert version、mapping/schema/rule version を記録。正規化 JSONB と関係テーブルを使い分け、原文の失われる情報を参照可能にする。入力のサイズ、XML depth/XXE、文字コード、展開率、DSL 命令数を制限。
- Retention は契約・法規・再送期間で設定。受信用 storage と監査 WORM を分離し、WORM/削除要求/法的保全の矛盾を事前解決。AI 出力と embedding も削除対象に含める。

### SQL とアプリの責任分界

Rust domain core は pure function（parse、normalize、validate、transition、map、serialize）。I/O shell が認証、transaction、retry、外部通信。SQL は DDL/制約、join、索引、集合演算、atomic compare-and-set、batch insert を担当。業務ルールの trigger/stored procedure 化は禁止。PL/pgSQL 例外は p95/p99・CPU・round trip・lock の計測で効果を確認し、ADR と Lean oracle 同等性試験、バージョン移行、rollback を必須とする。AI の SQL 関数利用は enrichment のためであり、業務ロジックの移植ではない。

## 4. 取引プロトコル・状態機械（R01–R04/R08/R09）

```mermaid
sequenceDiagram
  participant P as Partner
  participant G as Gateway
  participant B as Raw Blob
  participant D as HorizonDB Writer
  participant W as Rust worker
  participant R as Outbox relay
  participant S as Service Bus
  participant X as Delivery worker
  P->>G: Signed EDI envelope
  G->>B: Conditional create / hash
  B-->>G: Durable object reference
  G->>D: Insert dedup + inbox + receipt
  D-->>G: COMMIT
  G-->>P: Protocol-appropriate receipt
  W->>D: Claim with fencing token
  W->>W: Parse / validate / plan effects
  W->>D: CAS fence + ledger + business + outbox + audit
  D-->>W: COMMIT
  R->>D: Claim committed outbox
  R->>S: Publish stable event_id
  S-->>R: Broker acceptance
  R->>D: Mark published (CAS)
  S->>X: At-least-once event
  X->>D: Claim stable delivery_id / attempt
  X->>P: Send immutable payload
  alt Confirmed response
    P-->>X: Transport / functional ACK
    X->>D: Record evidence
  else Ambiguous failure
    X->>D: UNKNOWN / reconciliation
  end
```

1. Gateway authenticates, checks signature/MIC and limits, writes content-addressed or deterministic scoped immutable raw object (tenant namespace); on duplicate verify hash. DB commit must refer to existing object. ACK whose semantics are durable receipt only after commit; invalid signature gets protocol-defined negative response, not positive ACK. Synchronous AS2 timeouts and asynchronous MDN follow agreement. Lost commit response → re-read dedup ledger. Blob orphan sweeper の既定動作は候補の検出・隔離のみ。参照確認と削除の間に ingress が同じ object を参照する競合があるため、単なる grace period を削除の根拠にしない。自動削除を有効にする場合は、DB の raw object registry に tenant/object key・generation・state（reserved/ready/retired）・lease/fence を設け、受付と retire を同一キー上で排他制御する。retired generation への新規参照を禁止し、Blob の version/ETag 条件付き削除を行う。WORM/保全対象と結果不明の object は削除しない。
2. App worker claims batch on Writer (short tx), increments fence, stores lease and attempt. Process outside transaction. Final transaction locks inbox row, checks fence/state/lease and routing epoch, checks effect ledger and entity version; persists business state + outbox + audit + inbox status atomically. A stale worker cannot commit. Lease renewal is CAS; expired items reclaimed; retries jittered and bounded.
3. Relay scans committed outbox, claims short lease, publishes stable event_id, marks published only after broker acceptance; duplicate publish possible, consumer ledger required. Broker session key=(tenant, aggregate) if ordered messaging required; DB aggregate sequence still checked and missing versions parked. Reconciliation scanner finds missing deliveries; Service Bus DLQ is not the only ledger. Consumer は consumer ledger と局所効果（delivery 作成等）を同一 DB transaction に記録してから broker message を complete する。外部送信を直接 consumer の DB transaction に含めない。
4. Sender saves immutable delivery_id, payload hash/bytes, destination and protocol control number before sending. Network send cannot be made atomic with DB commit. An uncertain outcome enters UNKNOWN. Auto-resend same delivery_id only when partner contract makes it safe; otherwise reconcile or obtain authorized human decision. Database fencing alone cannot cancel an already-sent network request; egress gate and partner idempotency are necessary.
5. ACK is correlated by agreement, protocol scope, message/control ID and direction; duplicate or out-of-order ACK is persisted, then legally applied. MDN ≠ X12 997/999 or EDIFACT CONTRL ≠ business acceptance. Negative functional/business ACK is an explicit result, not transport failure.

```mermaid
stateDiagram-v2
  state Receipt {
    [*] --> Stored
    Stored --> ReceiptAcknowledged
  }
  state Processing {
    [*] --> Pending
    Pending --> Leased
    Leased --> Applied
    Leased --> Rejected
    Leased --> Pending: lease expired
  }
  state Delivery {
    [*] --> Queued
    Queued --> Sending
    Sending --> TransportConfirmed
    Sending --> Unknown
    Sending --> Retryable
    Retryable --> Queued
    Retryable --> DeadLetter
    Unknown --> TransportConfirmed: evidence
    Unknown --> Queued: authorized safe retry
  }
  state FunctionalACK {
    [*] --> Awaiting
    Awaiting --> Accepted
    Awaiting --> RejectedACK
  }
  state BusinessACK {
    [*] --> BusinessPending
    BusinessPending --> BusinessAccepted
    BusinessPending --> BusinessRejected
  }
```

State diagram describes separate dimensions, not one linear state; business acceptance is an independent dimension with explicit issuer; not every protocol requires every ACK dimension. Replay: default dry run using historical mapping/rule/model versions, new correction uses explicit authorized revision with new effect identity, no silent resubmission. Store causal IDs for reconciliation.

### Worker claim SQL（概念例、業務ルールを含まない）

```sql
WITH picked AS (
  SELECT tenant_id, id FROM queue.inbox
  WHERE (state = 'pending' AND available_at <= clock_timestamp())
     OR (state = 'leased' AND lease_until <= clock_timestamp())
  ORDER BY available_at, id
  FOR UPDATE SKIP LOCKED LIMIT $1
)
UPDATE queue.inbox i SET state='leased', fence=i.fence+1,
  worker_id=$2, lease_until=clock_timestamp()+interval '60 seconds'
FROM picked p WHERE i.tenant_id=p.tenant_id AND i.id=p.id
RETURNING i.tenant_id,i.id,i.fence,i.lease_until;
```

Worker role は担当テナントに限定し、claim query はその security context で実行。実装では pending/leased の partial index、lease 更新、rate limit、epoch、結果確定 CAS を追加。上記は未実行の設計例。

## 5. Supply Chain Graph（R05/R11/R18）

```mermaid
flowchart LR
  O[Organization] -->|ISSUED| PO[Order]
  PO -->|HAS_LINE| L[OrderLine]
  L -->|REFERS_TO| P[Product]
  S[Shipment] -->|FULFILLS| L
  S -->|CONTAINS| LOT[Lot]
  LOT -->|DERIVED_FROM| CL[ComponentLot]
  I[Invoice] -->|BILLS| L
  M[EDI message] -->|EVIDENCE_FOR| S
  C[AI extracted claim] -.->|PROPOSES| LOT
```

- Apache AGE (Cypher) is baseline, not ISO GQL; pggql is an optional future adapter only when HorizonDB officially supports it. Graph is a derived projection of committed business facts, not a replacement for relational integrity. IDs are tenant-scoped canonical IDs; edge provenance includes source event/document, version, observed_at, valid_from/to, confidence and assertion status. AI candidate claims remain separate until approved; approval alone is not proof of supplier factual accuracy.
- Consumer deduplicates event_id and rejects stale entity_version; apply tombstone/deletes and correction events. Checkpoint committed with graph changes where same DB transaction possible, otherwise idempotent apply + reconcile. Checkpoint は source partition ごとの連続した適用済み位置を記録し、欠落を越えて進めない。entity_version に gap がある差分イベントは保留し、欠落イベントまたは Writer からの完全 snapshot で修復。最大 event_id/受信時刻を全件処理済みの証拠にしない。 Rebuild into staging graph, validate counts/hash and watermark, atomically switch application pointer. Search UI includes as-of/watermark; safety-critical recall confirms authoritative facts on Writer.
- Never rely on tenant_id property filters after traversal. Tenant-specific graph/DB and restricted graph query role; approved templates with bounds (depth, paths, timeout), not arbitrary generated Cypher. Verify permission behavior of AGE catalog and backing tables. If pooled separation cannot be demonstrated, use dedicated database/cluster or SQL recursive CTE over RLS tables. Cross-company network: grant-scoped sanitized projection, relationship consent and revocation; every traversal vertex/edge must be authorized before expansion. 失効時は grant version を更新して旧 projection / cache への query を即時 deny し、削除・再構築の完了まで該当範囲の検索を停止する。結果・引用・件数・エラー・ログにも同じ分離を適用する。 No global implicit join across tenants.
- Example: recall lot → derivative lots → shipments → affected order lines → authorized buyers. Show document IDs, source timestamp, path, quantity and uncertain/missing links. Scenario simulations are hypotheses, not observed facts.

## 6. HorizonDB AI architecture（R06/R13）

```mermaid
flowchart LR
  E[Committed events] --> Q[AI eligibility and policy]
  Q --> T[Chunk / mask / metadata]
  T --> P[AI pipeline or async worker]
  P <--> F[Foundry models]
  P --> V[(pgvector + FTS)]
  P --> C[(Candidate claims / mapping)]
  V --> H[Hybrid retrieval + rerank]
  G[(AGE authorized graph)] --> H
  H --> R[Grounded Copilot / Graph RAG]
  C --> A[Human review + deterministic validation]
  A --> S[Versioned approved configuration]
  S --> W[Rust core]
```

| Use case | Technology / design | Acceptance criterion (PoC target) |
|---|---|---|
| Master data matching | exact GTIN/GLN first, vector+FTS top-k, rerank | precision@1 >= 98% on labeled data; human approves non-exact |
| Partner onboarding | extract guide / example pairs, generate mapping DSL, diff | schema-valid, golden vectors and approval before activation |
| Mapping exception | classify/error clusters, similar resolved cases, summarize | labeled macro-F1 >= 0.85; never auto-accept invalid document |
| Supply chain Copilot | authorized graph paths + hybrid retrieval + citations | evidence coverage >= 95%; no unauthorized results in test suite |
| Anomaly detection | SQL features (duplicate, amount, timing) + model ranking | precision/recall by cost; investigation only |
| Knowledge graph | AI pipelines extraction/graph sink, candidate graph | provenance for each claim, reviewer approval, no direct fact writes |
| Operations | RAG on runbooks, error code/trace lookup, agent tools | read-only scope, prompt injection and data leakage tests |

Embedding model/version/dimension stored with content hash and tenant namespace. Re-embed into shadow index before cutover. pgvector HNSW or exact search baseline; benchmark DiskANN with filtered recall, latency, ingestion, memory and supported version. No global top-k followed by tenant postfilter; authorization/prefilter and isolated indexes verified. Retrieval only authorized text and graph facts, citation checked against evidence IDs, output may abstain. Model calls use explicit allowlist/endpoint, tenant opt-in, residency/DPA review, PII masking, budget, concurrency, retry/circuit breaker and cache partitioned by tenant+model+input hash. Logs contain redacted data; no secrets in prompts. Prompt injection content is untrusted. Copilot has read-only query tools, cannot change routes, issue purchase orders or send EDI; change proposal goes through separate approved app workflow with version CAS.

### Feature readiness register（2026-11-26）

| Capability | Evidence / status | Adoption gate / fallback |
|---|---|---|
| HorizonDB | GA announced Nov 2026; ARM provider currently advertises preview API versions | Pin `Microsoft.HorizonDb` API version; gate API use, SKU/quota, private DNS/Entra, upgrades and failover in each target region. Service GA does not imply stable management API. |
| Apache AGE | improved query/ingest GA announcement; older docs Preview | allowlist/version and isolation/performance PoC; relational recursive CTE |
| pgvector / FTS | documented; some docs still Preview | verify extension and permissions; exact SQL/FTS fallback |
| DiskANN | documented, some documentation inconsistent | verify pg_diskann availability; use HNSW/exact if unavailable |
| azure_ai functions | Preview documentation | opt-in, model registry/API verification; application Foundry adapter |
| Durable AI pipelines | Preview documentation | default off for production (explicit approval required); durable app worker + outbox |
| Knowledge graph AI pipeline | Public Preview announcement | candidate sandbox, approved projection; external extractor |
| Managed AI models | Limited Preview announcement | do not depend on enrollment; provision approved Foundry endpoints |

Use each HorizonDB feature as far as permitted without assuming GA of all extensions. Database AI calls run only from dedicated enrichment identity; application workers are baseline fallback. No inference within transaction holding business locks. AI 用の ID/role は business table の更新権限を持たず、承認済み設定を反映する別の app identity と分離する。DB 内 AI 関数のネットワーク到達性・認証・テナント別モデル制約が実環境で確認できない場合は、外部 adapter に切り替える。 Production preview adoption requires explicit customer and security/operational sign-off.

## 7. Formal assurance and quality gates（R07/R17）

```mermaid
flowchart LR
  R[Requirements + EDI agreement] --> L[Lean: pure domain specification]
  R --> T[TLA+ / TLC: distributed protocol]
  L --> O[Executable oracle + golden vectors]
  O --> A[Rust domain / parser / SQL adapter]
  T --> F[Crash / concurrency test harness]
  A --> C[CI: evidence bundle]
  F --> C
  C --> P[Staged deployment + canary]
```

| ID | Property | Evidence |
|---|---|---|
| INV-01 | tenant authorization: no effect/read on ungranted tenant | Lean auth policy theorem; DB/AGE/API/AI cross-tenant tests |
| INV-02 | effect uniqueness per logical message and business key | Lean transition invariant; unique ledger; concurrent replay |
| INV-03 | committed effect implies committed outbox+audit | Lean abstract transaction; actual SQL rollback fault tests |
| INV-04 | stale fence cannot apply; legal state transitions only | Lean induction, TLC interleaving, DB CAS tests |
| INV-05 | quantities/amounts preserved under defined mapping; exact currency rounding | Lean rational/decimal semantics, executable oracle, property tests |
| INV-06 | graph assertions have authorized provenance and current version | Lean projection specification, rebuild/delete/ACL tests |
| INV-07 | AI cannot commit business effects or bypass approval | Lean policy theorem, actual role/tool/egress security tests |
| INV-08 | eventual progress or explicit terminal/manual state | TLC liveness under bounded faults, fairness and partner assumptions; timeout tests |

Lean spec shape (illustrative pseudocode; not checked):

```lean
-- Model only; EffectKey, State, Event, step and Inv to be defined.
theorem step_preserves_invariant (s : State) (e : Event)
    (h : Inv s) : Inv (step s e) := by
  -- prove by cases on the event and admissibility conditions
  -- no placeholder permitted in release source
```

Define `step : State → Event → State` as executable deterministic reference, state includes tenant, dedup/effect set, fences, legal transitions and outbox. Use exact scaled integers or rational with explicit rounding, not floating point for money. Define abstraction function from SQL transaction trace to model events; compare Rust outputs to oracle on golden and generated vectors. Aeneas candidate for supported subset of Rust pure core (not I/O/SQL/unsafe); assess translator coverage and proof cost before committing. TLA+ model includes DB commit/abort, send uncertain, duplicate/reordered broker messages, stale lease, ACK and failover epoch; model check safety and fairness-qualified liveness in bounded configurations. Neither proof automatically establishes correctness of DB engine, cloud, external partner, compiler or AI. Trust boundary documented; real PostgreSQL/HorizonDB integration and fault injection bridge gap.

Repository layout: `spec/lean/`, `spec/tla/`, `core/`, `adapters/`, `db/migrations/`, `tests/golden/`, `tests/faults/`, `tests/security/`, `eval/ai/`, `infra/`. CI: schema and spec diff review → Lean build (no sorry/unapproved axioms, dependency pin) → TLC (config/bounds, no counterexample) → Rust unit/property/fuzz/differential → real DB tests (RLS, constraints, replay, failover) → security/AI evaluation → release sign-off. Proof and test results trace to invariant ID. PR changes to mapping/version/state require oracle/fixture update and review.

The P2 lab uses `LocalOrder.lean` for the exact amount contract and `LocalLedger.lean` for two tenants with two message keys and one business key per tenant. The ledger harness compares operation results and all four tenant/message projections after every selected transition, from expiry, rollback and competing messages through outbox publication, broker replay, delivery and the three ACK axes. Broker and partner actions in these traces are simulated; actual loopback fault tests run separately. See [P2 local evidence](../.azure/deployment-plan.md#8-p2-ローカル実装と検証). These checks do not prove Rust/SQL equivalence, arbitrary concurrent histories, or liveness.

The bounded `LocalEdiProgress.tla` model checks INV-08 separately from safety. Once a valid order is durably accepted, continuously enabled claim/reclaim, commit, relay, broker delivery, send and settlement work must eventually execute for that tenant (weak fairness). Settlement must use observed transport evidence or fall back to `UNKNOWN` for manual reconciliation; no partner response, receipt ACK, or eventual success of manual reconciliation is assumed. The model does not bound elapsed time or establish availability of the production recovery path.

## 8. Capacity, performance and SLO（R10/R12/R14）

| Design load assumption | Estimate |
|---|---:|
| tenants / partner connections | 1,000 / 10,000 |
| messages / day | 10,000,000 (~116/s average) |
| peak | 2,000/s (~17x average) |
| raw average | 20 KiB |
| raw / day | 204.8 GB (decimal, before compression/replicas) |
| raw / 30 days | 6.144 TB |
| peak raw throughput | 40.96 MB/s |
| DB metadata assumption | 4 KiB/message → 40.96 GB/day, excluding indexes/WAL/derived data |
| hot DB / 30 days | 1.229 TB before overhead |

Do not equate message count with transactions; benchmark actual batch, line count, index/WAL amplification, retention, checkpoint and query distribution. Example sizing: if validated capacity of a cell is 400 msg/s at target p99 and headroom policy uses 60%, effective 240/s; ceil(2000/240)=9 cells before skew/HA. This is an arithmetic scenario, not measured HorizonDB throughput. Scale by queue age, writer CPU/WAL, lock wait, tenant skew; reserve quotas, per-tenant fair scheduling and rate limits. Partition audit/history by time; dedup ledger independent. Short tx, COPY/batch when useful, partial indexes on queue states, autovacuum tuned; archive cold data; use connection pool and bounded concurrency.

| SLO candidate | Definition / target |
|---|---|
| ingress | p99 <=500 ms for 20 KiB from gateway acceptance to durable receipt under load; exclude partner network, include Blob + DB |
| internal processing | p99 <=5 s from durable receipt to internal commit, eligible valid messages |
| availability | 99.95% monthly candidate for durable ingest API; separate delivery and partner-dependent SLO |
| graph freshness | p99 <=60 s committed event to projection; label stale results |
| AI | separate p95 and budget per use case; degradation not EDI outage |
| regional DR | provisional RPO <=15 min / RTO <=4 h, not service guarantees; must validate or revise |

AI budget scenario: 1% of messages enriched → 100,000/day. At average 500 input + 100 output tokens = 50M input + 10M output tokens/day (embedding and retrieval costs separate). Cost = metered model pricing + token volumes + DB/worker resources; no price assumption. Reuse cached content embeddings, select priority cases, batch/limit. Monitor cost per tenant/document and model quota.

HA は最低 1 writer + 1 reader の `ZoneRedundant` pool とし、接続断、再接続、結果不明の commit を検証する。HorizonDB のストレージは compute 構成と独立してゾーン冗長だが、writer だけでは昇格先がない。リージョン間の reader やマルチライターを前提にしない。地域障害の復旧方法と本番ゲートは §9.5 に定める。

## 9. 本番プラットフォームと運用

### 9.1 環境、ネットワーク、権限の境界

- 本番と非本番はサブスクリプションを分離し、セルと地域ごとにリソースグループ・障害境界・所有者を定める。Control plane、セル、監査保管、CI 基盤の権限を分ける。非本番は合成データのみ。本番データ、監査データ、バックアップ、復旧先とモデル処理の所在を台帳に記録し、許可地域外には送らない。
- HorizonDB、Blob、Service Bus、Key Vault、ACR の本番データ経路は Private Endpoint/Private DNS を既定とし、対応 SKU を選ぶ。公開アクセス・匿名アクセス・共有鍵/SAS/local auth はサービスで無効化できる限り無効。Private Link と公開オフの両方を検査する。VNet・DNS・ルーティングをリージョン別に再現し、実行元から名前解決、TLS ホスト名検証、公開経路からの拒否を確認する。送信は許可済み相手先と制御された egress のみ。鍵、送信経路と routing epoch を組み合わせて §2 のフェンスを実施する。
- Azure マネージドサービスの公開 PKI は、サービス固有の要件を満たす更新可能なプラットフォーム信頼ストアで検証し、公開証明書や公開 CA をアプリに静的にピン留めしない。信頼ストアの更新は版管理し、Private Endpoint 経由で名前・チェーンの検証と再接続を確認してから展開する。閉域ラボで信頼ストア配布物のハッシュを照合することは、公開 PKI の特定チェーンを本番で固定することとは別である。[Azure の証明書ピン留め指針](https://learn.microsoft.com/azure/security/fundamentals/certificate-pinning)
- `publicNetworkAccess=Disabled` だけでは Azure サービス例外の不存在を示さない。[Defender for Storage](https://learn.microsoft.com/azure/defender-for-cloud/introduction-malware-scanning#resources-deployed-by-malware-scanning) などが作成する resource-instance ACL、RBAC、イベント購読を配備後とデータ投入後に再照合する。例外は送信元リソース・用途・データ範囲を明示して承認し、未承認の追加を検知したら新規投入を止める。
- 人は Entra グループ、MFA/Conditional Access、PIM で時限アクセスを使用する。DB Entra 管理者、DDL migration、runtime、監査閲覧、復旧、CI を別 ID/role とする。実行 ID は用途・環境・セル単位で分離し、必要なリソースと操作だけを許可する。DB は Entra-only と `verify-full` 相当の TLS を既定とし、トークン取得・更新後の pool 再接続を試験する。例外の静的資格情報はセキュリティ責任者の期限付き承認なしに導入しない。
- Azure Policy で許可地域、タグ、公開面、暗号化・診断設定を管理する。既存環境に Audit で適用して影響を評価し、守るべき設定は Deny に移行。例外は対象・担当者・期限・代替統制を記録する。Microsoft Defender for Cloud の所見と Azure Policy の非準拠をトリアージし、重大な未対応事項は本番リリースを止める。

**サンプルの構成選択**: 全体の起動設定は `EDI_DEPLOYMENT_PROFILE` の一つとし、各プロセスには同じ値を渡す。未設定時は Rust の `DEFAULT_DEPLOYMENT_PROFILE` が示す `development-test`（開発・テスト）で、隔離 PostgreSQL 17、ローカル原文ストア、模擬ブローカー、ループバック HTTPS と合成データで動かす。統合 EDI の Azure 実行・配備と実 Service Bus アダプターには `production-like`（本番相当）を明示する。値は完全一致のみとし、空文字や未知値を既定値に読み替えない。構成変更には再起動が必要で、リクエスト単位で変更しない。

`production-like` は本番認定や配備承認ではない。HorizonDB の業務 outbox → Service Bus → worker、原文・監査証跡の Blob、監査通知の HorizonDB キューは本番設計のまま維持する。切替で Azure Policy、公開アクセス、タグ、権限は変更しない。クラウド個別ラボは別途承認し、その合格を統合 EDI の実機受入に代用しない。既存の遮断・停止・撤去を構成選択エラーで妨げない。

**将来の Web UI の要件**: バックエンドが起動時に確定した構成 ID を、秘密値を含まない読み取り専用の情報として UI に渡す。`development-test` のときは、各画面の共通ヘッダーに **「開発・テスト」** と常時テキスト表示し、色だけで区別しない。ホスト名やブラウザー設定から推測せず、UI に切替操作を設けない。構成情報を取得できない場合も本番相当とは表示しない。

### 9.2 Secret・証明書・鍵の管理

| 対象 | 保存・利用方法 | 更新・失効 |
|---|---|---|
| Azure サービス間と CI | Azure 実行環境は Managed Identity、GitHub は環境ごとの OIDC federation。短寿命トークンはメモリのみ。DB ユーザー、Azure リソース名、URI は秘密値と分離する | ID の無効化、DB role revoke、federation/RBAC の削除を独立して行えることを検証 |
| 取引先の AS2/SFTP 資格情報、例外的な ERP secret | 環境・セル別の Key Vault を使う。秘密値は Git、azd env、Bicep/outputs、状態記録、ログ、CI 変数に置かない。取引先設定には参照 URI とバージョン、公開証明書 fingerprint のみ | 新旧証明書を重ねて配布し、合成取引で双方向確認→有効バージョン切替→契約・復号/再送期間に従い旧版を失効。漏えい時は egress 停止、即時失効、対象取引照合 |
| 署名・復号鍵、CMK | Azure Key Vault のキー操作を優先。非エクスポート鍵で AS2/CMS と実装の相互運用が成立するかを検証。秘密鍵取得が不可避なら用途を隔離し、例外審査する | rotation policy と版ごとの利用記録。旧取引の復号とバックアップ復旧に必要な旧版を保全し、新版/復旧リージョンでの疎通を確認してから失効 |

Vault は Azure RBAC、Private Endpoint、soft delete・purge protection、診断ログを必須とする。デプロイ ID は secret 読取権限を持たない。取引先秘密値は承認済み管理経路から投入し、実行 ID には対象の read/use、ローテーション ID にだけ write を付与する。期限の 30/14/7 日前に通知し、未設定・失効時は該当取引先だけを停止する。Key Vault 障害時も認証を省略せず、既に取得済みの資格情報の利用は明示した有効期限・失効ルール内に限定する。

エクスポート可能な証明書では、Key Vault の旧版無効化と、相手方による旧証明書の拒否を別々に確認する。旧版の読み取りを止めても、取得済みの鍵や確立済みのセッションは失効しない。切替完了時は、新版で疎通し、旧版の再取得と相手方での新規認証が拒否されることを確認し、旧版を保持する実行プロセスや接続を終了する。

### 9.3 監査、監視、インシデント対応

| 証跡 | 対象と保全 |
|---|---|
| 管理プレーン | Azure Activity Log、Entra のサインイン/監査、RBAC/PIM、Policy、GitHub の承認・実行記録。変更者、対象、commit、deployment/correlation ID を照合する |
| データプレーン | HorizonDB のサポート対象の監査設定、Vault アクセス、Blob、Service Bus、Gateway/WAF 診断。カテゴリを対象 API/SKU で確認し、接続・認可・特権変更を記録。文書や SQL の機微な引数は収集しない |
| EDI 業務監査 | actor、認証済み tenant、trace、メッセージ識別子・hash、旧/新状態、mapping/証明書の版、ACK と手動承認への参照。業務コミットと同一 transaction に書き、隔離された監査保管へ転送する |

Azure Monitor/Log Analytics は検知・調査用、長期証跡は別権限の immutable Blob/WORM に保存する。サービス別に診断転送と WORM の組合せを検証し、直接出力できないものは保護された中継で転送する。監査の欠番・転送遅延・取り込み停止を検知し、監査者は read-only。EDI 原文、秘密値、トークン、センシティブな SQL/AI 入力は運用ログに入れない。監査保存期間・法的保全は契約と適用規制で決め、WORM をロックする前に削除要件との整合を承認する。

サブスクリプション単位の Azure Activity Log 転送は、リソース診断や Defender の転送から独立して審査する。データ操作のない基盤試験でも管理イベントは発生するため、配備前に有効カテゴリ、宛先の実リージョン、保持期間、二次転送を確認する。Log Analytics 宛は `AzureActivity` の分析・総保持期間を記録し、組み込み Activity Log やワークスペースの既定値で代用しない。

継承する組織ポリシー・必須診断・Defender は変更せず、除外タグを前提にしない。管理メタデータと EDI 業務監査の処理先を分け、試験でもリソース名・タグ・デプロイ名に取引先情報、テナント情報、秘密値を入れない。許容された処理先・保持・自動付与権限を確認できない場合は、その環境に配備しない。試験の撤去は承認済みの専用 RG に限定し、共有の診断資産や保持記録は消去しない。

業務監査の転送は、採番やイベント時刻を commit 順の代用にせず、確定済みの未転送イベントを耐久台帳から再列挙する。台帳の存続期間にわたって保管先とバッチキーを固定し、writer のマネージド ID に対象コンテナーでの `blobs/add/action` だけを付与する。新規 Block Blob には `If-None-Match: *` を使い、別権限の reader が同じキーの内容を照合してから確定する。応答が不明な場合は既存キーを読み戻し、不一致なら確定せず通報する。

本番の独立照合は転送用の readback と分ける。対象範囲の追加書込終了を確認し、転送プロセスと Blob 一覧から独立した照合元が認証済みチェックポイントを発行する。別の read-only ID で件数だけでなくバッチ集合と内容のハッシュを照合し、欠落・余分・改変を検知する。未照合の滞留は処理中にも監視する。不一致、認証／観測不能、定期照合の無報告を別の障害として扱い、いずれも正常とは判定しない。

[定期照合の任意ユニット](../labs/p3/audit/export/README.md#opt-in-scheduled-readback) は、独立して承認した閉鎖済みチェックポイントと読取 ID だけで動作する。期限切れや観測失敗を正常と判定せず、書込・修復は行わない。[独立した収集先の判定器](../labs/p3/audit/export/README.md#opt-in-journal-result-evaluation)は、現在の承認・チェックポイントに紐付く結果を元の journal 時刻で評価し、無報告・期限超過を検知する。収集先は送信元を認証し、新しい異常を含む完全な対象時間枠を渡す。判定器自体は結果の転送や警報の通知を行わない。

[別の相互 TLS 演習](../labs/p3/audit/export/README.md#opt-in-authenticated-local-result-pull)では、ループバックで双方の試験証明書と承認を固定し、元の実行 ID・時刻を保ったまま判定だけを渡す。認証後に固定ユニットの journal を直接採取でき、取得失敗時に保存済み結果へ戻さない。新しい異常を受領済みなら古い判定への巻き戻しを拒否し、再送で結果の有効期限を延長しない。相手の鍵の確認は journal の来歴や欠落のなさを保証しない。実環境では別ホストの認証、完全な結果収集と独立した欠落警報を実証する。

現行サブスクリプションで動かすサンプルでは、アプリケーションの監査通知に [HorizonDB キュー](../labs/p3/audit/sql-queue/README.md)を使用する。収集ワーカーが障害ごとの通知 ID と固定理由をローカルに保存し、発行プロセスが同じ ID でキューへ再送する。別の受信プロセスが未受領行をロックし、受領時刻を DB に確定する。DB 停止中の通知は復旧後に配送する。組織共通の Activity Log は従来どおり専用監査テナントへ転送される。EDI の業務 outbox、監査原本の WORM 保管、本番当番への配送はそれぞれ独立の経路として扱う。

本番環境で通知を DB の障害から独立させる場合は、以下の Service Bus／Private Blob の候補を利用先のガバナンスに合わせて選ぶ。別案の Cosmos DB と Azure Functions は変更フィードで通知を起動できる。HorizonDB 側の記録との二重書込みを避けるため再送可能な発行処理を置き、通知単位の固定 ID と受領側の重複排除を維持する。追加のアカウント、リースコンテナー、Functions ホストのストレージとそれぞれの診断経路も設計対象となる。[Cosmos DB トリガー](https://learn.microsoft.com/azure/azure-functions/functions-bindings-cosmosdb-v2-trigger)

組織ポリシーによるサービス診断と、EDI が作る監査通知は別経路として審査する。診断の収集先は追加設定で置き換えない。専用 Service Bus の組織指定診断先が国内保存要件を満たすと確認できない場合、監査通知には Service Bus を使わず、承認済みの国内隔離ストレージに通知 ID と固定理由だけを追記して、別 ID の監視基盤が読み取る構成を候補とする。再試行は同じキーと内容を照合する。収集・発行・受信の死活は別々に監視し、取得 0 件や死活の正常を滞留解消の証拠にしない。監視基盤の確定受信時刻と、認証した当番本人の同一 ID への ACK を別に保全する。この候補は EDI 本処理の Service Bus を変更せず、ストレージ自身の診断送信先・保持・アクセスも利用前に審査する。

Japan East の専用 Service Bus 試験で組織ポリシーが指定した参照先は [West US 2 のワークスペース](../.azure/deployment-plan.md#7-validation-proof) だった。同じ診断経路を継承する構成は国内限定の通知に使わない。この確認はログ本文の流入を示すものではない。

候補の[試験用 IaC](../labs/p3/audit-notice-feed/)は、Japan East の専用 ZRS アカウントに非公開コンテナーを置き、Blob Private Link を業務環境から分離する。基盤配備、未接続のマネージド ID 作成、専用コンテナーへの権限付与は別工程とする。発行 ID は新規作成のみ、検証・監視 ID は既知キーの読取のみとし、一覧を許可しない。ポリシー評価後の診断設定、Defender for Storage のスキャン・結果の転送先・自動応答、各 ID の実効権限を確認するまで通知を送らない。追記専用経路で通知を自動除去する設定は許可しない。Private Link と ZRS だけでスキャン結果や警報の処理場所を保証しない。

Defender の[スキャン結果](https://learn.microsoft.com/azure/defender-for-cloud/advanced-configurations-for-malware-scanning)は、Storage アカウント／Blob サービスの診断とは別に Defender 設定配下から Log Analytics へ転送できる。これを独立に照合し、公開アクセスが必要なスキャン結果用 Event Grid カスタムトピックは採用しない。スキャン起動用のサービス管理システムトピックとは区別し、削除や変更は行わない。

試験時の[署名付き ACK 照合](../labs/p3/audit/README.md#separate-operator-ack-evidence)は、独立して承認した署名者を固定し、監視側の確定済み受信時刻・通知 ID と照合する。監視プロセスに当番の署名鍵を渡さない。署名の検証を、本人確認や実配信の証拠の代用にしない。

[Azure Well-Architected RE:10](https://learn.microsoft.com/azure/well-architected/reliability/monitoring) に沿い、収集・発行・受信の各確定時刻と、実配信・当番 ACK の成否を別の指標とする。発行・受信は別ホストで実行し、それぞれ処理に依存しないタイマーで死活を判定する。ホスト停止や死活判定自体の停止は、承認済みの別障害ドメインに置いた監視から、期待する結果の欠落として検知する。[試験用の外部監視](../labs/p3/audit/README.md#off-host-check-for-missing-health-results)は承認済みの閉域管理経路と固定ホスト鍵を使い、死活判定の結果コードだけを取得する。応答欠落は異常とし、原因をホスト停止と断定しない。死活判定・外部監視に通知本文や Blob の資格情報を渡さない。

OpenTelemetry で受付→DB commit→配送→ACK を関連付け、取り込みと処理の p99、queue age、dedup conflict、UNKNOWN、DLQ、fence reject、認可拒否、WAL/CPU/IO/locks、バックアップ・復旧訓練の鮮度を監視する。テナント別分析は権限制御されたビューに限り、集計の高カーディナリティと他テナントの件数露出を避ける。SLO burn、監査欠落、認証急増、証明書期限で当番へページを送り、担当・一次対応・エスカレーション先を runbook に定義する。重大インシデントは当番が対象セル/取引先を封じ込め、証拠保全と通知を開始し、責任者が復旧可否を承認する。アクセスは四半期、Policy/Defender 所見と脅威モデルはリリース前および重大変更時にレビューする。

### 9.4 CI/CD と IaC のべき等性

| 工程 | 統制 |
|---|---|
| PR CI（クラウドへの書込なし） | Bicep lint/build、ARM テンプレートの Policy テスト、Rust/Lean/TLC、合成 fixture、依存・secret・コンテナ検査。Actions は commit SHA 固定、最小 permissions。未信頼 PR に OIDC、環境 secret、VNet 接続 runner を渡さない |
| IaC CD | 信頼済み commit を `azd provision --preview` / ARM what-if で対象環境に照合。妥当性確認に Azure 書込権限が必要なら昇格経路のみに付与する。削除、置換、公開化、権限拡大、判定不能は自動適用しない。承認した commit/環境・差分を同一の `azd provision` に渡し、環境単位で直列化 |
| App CD | 一度ビルドした image の digest、署名、provenance、SBOM を検証し、同じ digest を dev→staging→production に昇格。Container Apps の revision ベースの azd デプロイと Bicep で段階配信。入口の traffic split だけで配送 worker を二重稼働させず、テストテナントや対象セルで切り替える |
| 運用 | 定期 ARM what-if と Azure Policy でドリフトを検知。差分を自動修復せず、原因・影響を調べ Bicep を更新または承認済み構成へ戻す。緊急手動操作は記録し、同日中に IaC と照合する |

`azure.yaml` と `infra/` を構成の正本とし、基盤・セル・監視・アプリ revision の所有者を分ける。同じプロパティを IaC CD と App CD の両方で書き換えない。リソース名と RBAC assignment GUID は環境/地域/セル/スコープ・principal・role から決定し、ランダム値や実行日時をリソース識別子に使わない。AVM/API/CLI のバージョンを固定し、HorizonDB の preview 管理 API は変更を実機で検証してから更新する。ARM incremental を使い、構成からの削除をリソース削除とみなさない。本番データは削除ロックを適用し、デコミッションは別の承認手順で行う。

OIDC は環境と手順（IaC/app）ごとに異なる GitHub environment とデプロイ ID を使い、リポジトリ・environment に固定した subject を信頼する。例: `production-infra` と `production-app`。どちらも保護ブランチと必須レビューを適用し、運用対象の環境単位では変更を直列化する。権限設定は通常 CD から分離し、bootstrap でのみ時限昇格して管理する。DB migration はワークロードと同じネットワーク内の専用 ID/Job で、排他ロック・チェックサム付きの適用台帳により二重実行を防ぐ。expand→互換アプリ→backfill/照合→別リリースで contract とし、異常時は既知 digest/revision へ戻す。非互換 DDL を自動で逆実行せず、修正の前進適用か、承認済みリストアを選ぶ。

### 9.5 復旧と切戻し

[P3 の完了条件](../.azure/deployment-plan.md#2-フェーズと完了-criteria)にはゾーン HA と同一リージョン PITR を含む。Japan West の HorizonDB は未 GA のため、Azure 上の地域 DR は未実施。P6 完了後かつ Japan West の GA 後に検討する任意項目とし、P3 から P6 までの共通の完了条件には含めない。地域 DR に依存する本番構成には、別途の設計判断・実機検証・承認が必要。[ローカル復元演習](../labs/p3/recovery/README.md#local-rust-restore-test)の証跡は保持するが、Azure 地域 DR の実証とはしない。

| 障害 | 既定の復旧 |
|---|---|
| アプリ更新失敗 / 単一ゾーン障害 | 配信を停止して既知 revision へ戻す。HorizonDB writer failover 後は同じ read-write endpoint に再接続し、DB 応答不明の操作は台帳で判定する |
| 誤更新・破損 | HorizonDB PITR を別クラスタに実行。必要なデータだけを検証して救出するか、全系切替手順を選ぶ。バックアップ保持は 35 日を初期候補とし、必要期間と費用を確定する |
| リージョン喪失（地域 DR 採用時） | 許可されたペア地域のバックアップ/データ保管と、復旧先の容量・ネットワーク・ID を事前に用意する。HorizonDB の geo-restore は最新の複製バックアップから**新しい**クラスタに復元し、pool・認証・Private Endpoint 等は IaC で再作成。Blob のリージョン複製は非同期として原文ハッシュと version を照合。Service Bus のキューは再構築し、保持した outbox/delivery 台帳から必要なイベントだけを再発行する |

復旧責任者は障害宣言→旧セルの受付・DB 書込・egress を停止してフェンス確認→新セルを送信停止状態で復元→DB・Blob・監査・取引先受領証跡・UNKNOWN を照合→復旧承認→routing epoch を更新→合成取引と限定テナントから受付/送信再開、の順で進める。外部で確定した送信は復元時点より後の分も新系の永続的な再送抑止台帳に引き継ぎ、旧系・取引先の証跡と新系台帳を独立に照合してから送信を再開する。未確定の配送を確定扱いせず、`UNKNOWN` は保留を維持する。旧系を遮断できない場合、新系の外部送信は許可しない。フェイルバックもデータ差分の確認と同じフェンスを要し、二系統の独立書込をマージしない。

バックアップより後の確定配送を補完する場合は、テナント・契約・メッセージキーと配送ペイロードのハッシュを照合し、元の試行 ID と transport ACK を紐付けたまま復元する。試行 ID は後着の機能・業務 ACK にも使うため新規発番しない。配送状態・試行・ACK は一体として反映し、既存記録と衝突すれば書き換えず送信停止を維持する。補完を目的とした再送は行わない。

再開前の照合では、新系の送信を閉じたまま、確定済み・`UNKNOWN` の各配送集合が旧系の証跡と完全一致すること、および連続した復元位置が RPO 目標を満たすことを確認する。未一致なら復旧承認・経路切替を行わない。この照合を再開後のプローブ ACK で代用しない。合成訓練の[事前判定](../labs/p3/recovery/README.md#check-while-egress-is-fenced)は証跡の整合を検証するもので、フェンスの実効性や復旧承認を証明しない。

RPO 判定の復元位置は、DB・Blob・監査・取引先の[独立した読戻しを突き合わせ](../labs/p3/recovery/README.md#derive-checkpoints-from-independent-readbacks)、4 系統すべてで一致する最後の連続番号から求める。いずれかの途中欠落や内容不一致は判定を止める。先行した系統の後続記録は復元位置に含めず、実際に発生した効果は再送抑止・取引先照合で別途扱う。同一リージョン訓練では、合成の事故時刻をコミット時刻にせず、最後に一致した元コミットから事故までを測る。旧系フェンス後の証跡閉鎖時刻と全チェックポイント件数を元証跡に記録し、[承認済みの目標](../labs/p3/recovery/README.md#pin-same-region-objectives)をその証跡と新 epoch に紐付ける。事前・最終判定で同じ RPO/RTO 上限を用い、地域 DR の候補値は流用しない。

独立した承認者は、旧系の証跡、4 系統の読戻しを束ねた入力承認、再開前の照合結果の SHA-256、および実際の承認時刻を保全する。[切替直前](../labs/p3/recovery/README.md#check-cutover-approval-before-changing-routes)に承認と照合結果を再検証し、照合後に行われた承認であることと、経路管理側から独立に取得した現在の epoch が承認時の旧 epoch と一致することを確認する。オフライン判定自体は経路を変更しない。経路管理側は復元対象 DB とは別に epoch を永続化し、旧 epoch の比較と新受付経路の公開を不可分に行う。重複した切替に送信の開放権を与えない。[ローカル演習](../labs/p3/recovery/README.md#local-rust-restore-test)は DB と別のファイル権威をプロセス間で読み戻し、旧 epoch の拒否と状態喪失時の遮断を確認した。古い永続データへの巻き戻しや Azure の分散経路は別途実証する。再開後の最終判定では同じ読戻しから復元位置を再計算し、承認済みの照合内容を差し替えずに、実際の送信時刻とプローブ ACK を別に検証する。経路 epoch・フェンス・復元位置・再送抑止集合に変更があれば、送信を遮断した状態で再照合し、改めて承認を得る。

HorizonDB の **geo-redundant backup と CMK は同一クラスタで併用不可**で、作成後に切り替えられない。標準セルはデータ所在が許す場合にサービス管理鍵と geo backup を選ぶ。CMK 必須セルは別の復旧方式を設計・実証し、許容された復旧水準を満たさない限り提供しない。[HorizonDB の geo backup](https://learn.microsoft.com/azure/horizondb/backup-restore/concepts-backup-restore#geo-redundant-backup-and-restore) は非同期で最大 1 時間遅れ得る。候補の **地域 RPO 15 分**は geo-restore 単独では保証できず、RTO 4 時間も実測が必要。RPO は障害時点と DB・Blob・監査・取引先の証跡が連続して一致する最終位置の差、RTO は停止時点から照合を終え安全に受付・配送を再開するまでを測る。地域間ジャーナルで受付・確定効果・配送証跡を補完できることを検証するか、別の RPO を承認するまで本番の地域 DR を合格としない。PITR は本番前、四半期ごと、および構成の重大変更後に訓練する。地域 DR に依存する本番構成では地域復旧も同じ時期・頻度で訓練する。

国内データ所在が必須のセルは、**対応する国内の第 2 リージョン**と **RPO/RTO の実測**を別々に判定する。Azure のリージョンペアだけでは HorizonDB の復旧先として扱わない。[HorizonDB の公開リージョン一覧](https://learn.microsoft.com/azure/horizondb/overview/overview#azure-regions)で Japan East 以外の国内対応を確認できない間は、東京の同一リージョン HA や PITR に合格しても、国内の地域 DR を満たす本番構成とはしない。

Azure の一般的なリージョンペアは、HorizonDB の復旧先を保証しない。採用前にソースと復旧先のリージョン・SKU を対象 subscription の [Capabilities](https://learn.microsoft.com/rest/api/horizondb/capabilities?view=rest-horizondb-2026-10-01-preview) と実配備で確認する。許可された地域で復旧先を確保できない場合は、地域 DR 付きの本番セルを承認しない。

[Azure Well-Architected Framework RE:09](https://learn.microsoft.com/azure/well-architected/reliability/disaster-recovery) に沿い、個々のサービスの復元を先に確認し、次に EDI 全体の整合性と復旧時間を訓練で測る。DB 単体や合成証跡の合格は、リージョン障害後の EDI 再開を実証したものとみなさない。

### 9.6 実装と承認

フェーズ、並列担当、完了条件、試験の実績は[実装・検証計画](../.azure/deployment-plan.md)に集約する。規格/ライセンス、所在、SLO、保存期間、CMK と復旧方式、取引先の再送契約、Graph ACL、モデル利用を判断する。R01–R18 は設計レベルの対応であり、本番承認には対象環境で取得した証跡が必要。

## 10. レビュー指摘と受入条件のトレーサビリティ

全 R01–R18 を設計へ反映済み。下表は実装時の検証契約であり、現時点のテスト結果ではない。重大度 P0/P1 の証跡を本番承認条件とする（地域 DR の実機試験は地域 DR に依存する本番構成に適用）。重大度 P2 も対応を実装バックログに残す。

| ID | 反映箇所 | 受入試験（未実施） |
|---|---|---|
| R01 | §3–4 原文・receipt・retire fence | Blob 成功直後の kill、参照登録と削除の競合で原文喪失なし |
| R02 | §3 dedup ledger | 同一キー同一 hash は既存結果、異 hash は隔離、partition 境界でも一意 |
| R03 | §4 delivery / UNKNOWN | send 後 kill、非冪等相手への無条件再送なし |
| R04 | §4 fencing / CAS | lease 切れ旧 Worker の確定が rollback |
| R05 | §2–3・5–6 分離/認可 | 越境 traversal / ANN / revoke / cache による情報漏洩なし |
| R06 | §6 AI policy | prompt injection・egress・role の否定試験で確定業務を変更不能 |
| R07 | §7 形式仕様と実装 | Lean proof / TLC / oracle 差分 / SQL trace の証跡 |
| R08 | §4 独立した状態軸 | MDN 成功・業務拒否・順不同 ACK を独立記録 |
| R09 | §4 relay / consumer | broker publish / complete 前後 kill で局所効果は重複しない |
| R10 | §8・§9.5 地域 DR（P6 完了後の任意項目） | 地域 DR に依存する本番構成に適用。geo restore で旧経路停止、RPO/RTO 計測と相手照合 |
| R11 | §5 graph projection | event gap / 逆順 / tombstone / rebuild で watermark の過大表示なし |
| R12 | §8 容量と AI quota | p99・WAL・queue age・費用・偏りを実測し cell sizing 更新 |
| R13 | §6 feature register | 対象リージョンで機能確認、preview 無効時も EDI 継続 |
| R14 | §2 cell migration | 旧 cell write/egress fence 確認前は新 cell 送信禁止 |
| R15 | §3 retention | WORM/保全対象を削除せず、期限と削除要求を契約で調整 |
| R16 | §3 入力制限 | fuzz、XXE、巨大入力、DSL 制限で資源枯渇なし |
| R17 | §3・7 SQL 責任分界 | PL/pgSQL 例外に計測 ADR と oracle 同等性試験 |
| R18 | §2・5 graph tenancy | テナント増加時の graph/DB 数・運用負荷・隔離を測定 |

## 11. Sources / status verification

- [HorizonDB GA](https://azure.microsoft.com/en-us/updates?id=579388), [Overview and limitations](https://learn.microsoft.com/en-us/azure/horizondb/overview/overview), [Reliability](https://learn.microsoft.com/en-us/azure/reliability/reliability-horizondb), [Business continuity](https://learn.microsoft.com/en-us/azure/horizondb/backup-restore/concepts-business-continuity)
- [Apache AGE improvement GA](https://azure.microsoft.com/en-us/updates?id=579660), [AGE overview](https://learn.microsoft.com/en-us/azure/horizondb/graph/age-overview), [Knowledge graph pipeline](https://learn.microsoft.com/en-us/azure/horizondb/graph/knowledge-graph-ai-pipelines), [Public Preview](https://azure.microsoft.com/en-us/updates?id=579602)
- [AI capabilities](https://learn.microsoft.com/en-us/azure/horizondb/ai/ai-overview), [AI functions](https://learn.microsoft.com/en-us/azure/horizondb/ai/ai-functions), [AI pipelines](https://learn.microsoft.com/en-us/azure/horizondb/ai/ai-pipelines), [Managed models limited preview](https://azure.microsoft.com/en-us/updates?id=563097), [DiskANN](https://learn.microsoft.com/en-us/azure/horizondb/ai/vector-index-diskann), [pgvector optimization (check inconsistencies)](https://learn.microsoft.com/en-us/azure/horizondb/ai/optimize-pgvector-performance)
- [Logic Apps B2B](https://learn.microsoft.com/en-us/azure/logic-apps/logic-apps-enterprise-integration-overview), [Lean reference](https://lean-lang.org/doc/reference/latest/), [TLA+](https://lamport.azurewebsites.net/tla/tla.html), [Aeneas](https://github.com/AeneasVerif/aeneas)
- [HorizonDB 作成順序と構成](https://learn.microsoft.com/azure/horizondb/configure-maintain/quickstart-create-cluster), [HorizonDB ARM/Bicep schema](https://learn.microsoft.com/azure/templates/microsoft.horizondb/2026-10-01-preview/clusters), [Entra 認証](https://learn.microsoft.com/azure/horizondb/security/security-microsoft-entra-how-to-configure), [Private Link](https://learn.microsoft.com/azure/horizondb/network/concepts-network-private-link)
- [IaC DevSecOps](https://learn.microsoft.com/azure/architecture/solution-ideas/articles/devsecops-infrastructure-as-code), [安全なデプロイ](https://learn.microsoft.com/azure/well-architected/operational-excellence/safe-deployments), [azd / Container Apps](https://learn.microsoft.com/azure/developer/azure-developer-cli/container-apps-workflows), [Key Vault セキュリティ](https://learn.microsoft.com/azure/key-vault/general/secure-key-vault)

文書内の数値、プロトコル選択、分離階層、Rust 選択、SLO は設計者が仮置きしたもので、Microsoft の製品性能保証ではない。
