# Azure HorizonDB EDI SaaS: Database-per-Tenant アーキテクチャオプション

- 文書種別: Architecture Decision Record (ADR) / 実装設計ドラフト
- ステータス: Proposed（PoC・セキュリティレビュー前）
- 作成日: 2026-12-01
- 対象: 既存の RLS ベースの EDI SaaS テンプレートプロジェクト
- 選択肢名（仮）: `database_per_tenant`

## 1. 目的と設計判断

既存の Row Level Security (RLS) を用いる共有データベース方式を維持し、より強いテナント分離を要求する導入環境向けに、Database-per-Tenant (DB-per-Tenant) を選択可能な構成として追加する。

Azure HorizonDB をトランザクション処理、検索、データ整合性の中核とし、Deployment Stamps により障害範囲と負荷を分散する。長期保存は Azure Blob Storage の低コスト階層を利用し、10年間のデータ保持を実現する。

**採用する構成:** Database-per-Tenant + Deployment Stamps + Time-based Partitioning + Tenant-isolated Blob Archive。

**既存 RLS 方式は既定値のままとし、既存環境のデータ配置・API・認可動作を変更しない。** 初期実装はデプロイメント単位で方式を選択する。テナント単位での混在運用は拡張オプションとし、配置移行の安全性を検証した後に有効化する。

本書の設定名、インターフェース、ファイル配置は提案であり、既存リポジトリの実装を確認した結果ではない。既存の命名・実装言語・IaC に合わせて調整すること。

## 2. 要件と非機能要件

| 項目 | 要件・設計上の初期値 |
|---|---|
| テナント数 | 約1,000 |
| データ保持期間 | 原則10年（起算日、法的保留、契約上の例外は別途定義） |
| オンライン詳細データ | 初期値12か月。アクセス頻度と処理量で調整 |
| 過去データ検索 | 10年間の検索用メタデータをオンライン保持。原文・詳細は階層別に取得 |
| テナント分離 | 専用DB、専用DB認証主体、専用Blobコンテナを標準とする |
| 高保証テナント | 専用HorizonDBクラスター、専用Storage Account、専用実行主体などを選択可能 |
| セキュリティ | 最小権限、Private Endpoint、Entra ID、監査、暗号化、改変防止 |
| EDI整合性 | 受領ACK前の永続化、重複受信排除、履歴の完全性、再処理可能性 |
| 既存互換性 | RLS方式の後方互換性、API/業務ロジック/EDIフォーマットの共通化 |
| 可用性・復旧 | テナント別RPO/RTOとアーカイブ取得SLAを別途決定 |

10年は本シナリオの要件であり、全地域・全取引に適用される法定期間を意味しない。確定していない処理量、検索SLA、冗長化要件、利用リージョンはPoCで決定する。

## 3. テナント分離モデル

| 項目 | `shared_rls`（既存） | `database_per_tenant`（追加） | `dedicated_cluster`（拡張） |
|---|---|---|---|
| DB | 共有 | テナント専用 | クラスターごと専用 |
| 行レベル分離 | RLS必須 | DB境界が主。必要ならRLSを補助利用 | 必要に応じRLS |
| 接続 | 共有可能 | DB・ユーザーごと | 専用 |
| コンピュート | 共有 | Stamp内共有 | 専用 |
| DB管理者の分離 | なし | 同一クラスター内ではなし | クラスター単位で分離可能 |
| Blob | 既存方式を維持 | テナント専用コンテナ | 専用Storage Account推奨 |
| 論理バックアップ | 抽出処理が必要 | DB単位 | DB単位 |
| コスト | 低 | 中 | 高 |

DB-per-Tenant は通常のSQL接続による別DBへのアクセスを防ぐが、クラスター管理者、実行基盤、ネットワーク、計算資源の共有は残る。侵害されたアプリケーションが全テナントの認証情報を取得できる場合にはDB分割の効果が低下する。厳格な要件が管理者・暗号鍵・実行基盤までの分離を求める場合、専用Stampを採用する。

## 4. 論理アーキテクチャ

```mermaid
flowchart TB
    Client[EDI trading partners / UI] --> Gateway[EDI Gateway / API]
    Gateway --> Auth[Authentication and authorization]
    Auth --> Router[Tenant Router]
    Router --> Catalog[(Tenant Catalog)]
    Router --> Queue[Stamp-scoped message routing]
    subgraph S1[Stamp 01: shared infrastructure]
        W1[EDI workers] --> P1[External connection pooler]
        P1 --> D1[(HorizonDB: tenant A DB)]
        P1 --> D2[(HorizonDB: tenant B DB)]
        W1 --> B1[Blob: tenant A container]
        W1 --> B2[Blob: tenant B container]
        L1[Lifecycle worker] --> D1
        L1 --> D2
        L1 --> B1
        L1 --> B2
    end
    subgraph S2[Stamp 02 to N]
        W2[EDI workers and pooler] --> D3[(HorizonDB: tenant databases)]
        W2 --> B3[Blob: isolated containers]
        L2[Lifecycle worker] --> D3
        L2 --> B3
    end
    Queue --> W1
    Queue --> W2
    ID[Entra ID / Key Vault] -.-> W1
    ID -.-> W2
    Audit[Azure Monitor / security audit] -.-> W1
    Audit -.-> W2
```

初期サイジング案は10 Stamps × 100テナント。固定値ではなく、各テナントのデータ量、TPS、接続数、IOPS、復旧時間に応じて配置する。大規模テナントは専用Stampへ移行できるようにする。StampはDBだけでなく、Worker、Queue、認証主体、Storage Account、監視、障害対応を含む独立した運用単位とする。

### 4.1 コントロールプレーン

Tenant Catalog には配置・状態・ポリシーのメタデータのみを保持する。取引データや秘密情報は格納しない。

- `tenant_id`: 不変の内部識別子
- `isolation_mode`, `stamp_id`, `database_name`, `db_identity_ref`
- `storage_account_ref`, `container_ref`, `storage_identity_ref`
- `placement_generation`: 配置変更時のフェンシングトークン
- `schema_version`, `retention_policy_id`, `status`

通常のデータプレーンにはCatalogの読み取りのみを許可し、配置変更は専用管理主体に限定する。`tenant_id` は認証済みIdentity・取引先証明書・所属関係から導出し、外部から渡された値だけを信用しない。

## 5. テンプレートプロジェクトへの組み込み

### 5.1 デプロイメント設定（提案）

```yaml
tenancy:
  mode: shared_rls # default: shared_rls | database_per_tenant
```

DB-per-Tenant を選択する場合の設定例:

```yaml
tenancy:
  mode: database_per_tenant
  allow_mixed_placement: false
  stamps:
    target_tenants_per_stamp: 100
    initial_count: 10
  database:
    isolation: per_tenant
    pool_mode: transaction
    min_pool_size: 0
    max_connections_per_tenant: 5
    server_idle_timeout_seconds: 60
  archive:
    enabled: true
    isolation: container_per_tenant
    original_storage: blob
    detail_format: parquet
    partition_interval: month
    online_months: 12
    retention_years: 10
    online_archive_tier: cold
    offline_archive_enabled: false
    offline_archive_after_years: 7
    immutable_originals: true
    verified_export_required: true
    delete_approval_required: true
```

数値は初期設定例。既存RLS環境には暗黙に新しいアーカイブや削除ポリシーを適用しない。`offline_archive_enabled` は即時取得要件、暗号化、冗長化との互換性を確認した後に有効化する。設定値に認証情報を直接記録しない。

### 5.2 共通インターフェース（言語非依存の擬似コード）

```text
TenantContext = { tenantId, principalId, permissions, correlationId }
Placement = { mode, stampId, databaseRef, storageRef, generation }

TenantResolver.resolve(authenticatedPrincipal, authorizedTenant): TenantContext
PlacementResolver.resolve(context): Placement
TenantUnitOfWork.run(context, operation): Result
TenantBlobStore.putImmutable(context, key, bytes, checksum): ObjectRef
TenantBlobStore.get(context, objectRef): Bytes | RestorePending
ArchiveRepository.find(context, filters): Page<DocumentMetadata>
LifecycleManager.run(tenantId, partitionId, generation): TransitionResult
```

`TenantUnitOfWork` はトランザクション境界とテナント境界を一括管理する。共有のRepository/業務サービスから任意DB名、任意接続文字列、任意Blob URIを指定できるAPIは公開しない。

```mermaid
flowchart TD
    B[Shared EDI business services] --> U[Tenant Unit of Work]
    U --> R{Placement mode}
    R -->|shared_rls| A[RLS adapter]
    R -->|database_per_tenant| D[Dedicated database adapter]
    A --> A1[BEGIN + existing RLS context + COMMIT]
    D --> D1[Resolve scoped credential + tenant DB transaction]
    A1 --> S[Common repository contract]
    D1 --> S
```

- RLS adapter: 既存の認証・RLSポリシーを保持する。トランザクションプーリング時はテナントコンテキストを同一トランザクション内で設定する。任意SQLを実行可能な主体に、任意変更できるGUCだけを認証境界として使わせない。
- DB adapter: Catalogから認可済み配置を取得し、テナント限定のロールで接続する。失敗時に他テナントDBや共有管理ロールへフォールバックしない。
- 既存の `tenant_id` 列、複合キー、業務上の識別子は初期実装で維持することを推奨する。DB-per-Tenantに不要な列でも、共通マイグレーション・移行・監査の互換性を優先する。DBごとに固定の `tenant_id` を検証する制約を追加する選択肢もある。
- スキーママイグレーションは共通DDLと方式別の権限設定に分ける。RLSを補助として残す場合も、既存ポリシーが動作するように設定する。
- ビジネスロジックは原則アプリケーション側に置き、DB側には制約、索引、整合性、必要な性能最適化のみを実装する。

### 5.3 推奨モジュール構成（例）

```text
architecture/
  adr-database-per-tenant.md
application/
  tenancy/               # context, resolver, placement, unit of work
  edi/                   # common business logic
infrastructure/
  database/rls/
  database/per-tenant/
  storage/tenant-archive/
  provisioning/
  lifecycle/
migrations/
  common/
  rls/
  database-per-tenant/
tests/
  tenancy-contract/
  isolation/
  archive-recovery/
  migration/
```

### 5.4 サンプルでの方式選択

| 方式 | Azure 基盤の azd プロジェクト | EDI プロセスの起動設定 |
|---|---|---|
| `shared_rls`（既定） | 従来どおりリポジトリルートの `azure.yaml` / `infra/` | `EDI_TENANCY_MODE` を設定しない、または `shared_rls`。従来の `edi_p2` を使用 |
| `database_per_tenant`（新規環境のみ） | [`deployments/database-per-tenant/azure.yaml`](../deployments/database-per-tenant/azure.yaml)。1 環境が 1 Stamp | `EDI_TENANCY_MODE=database_per_tenant`。A は `edi_dbt_a`、B は `edi_dbt_b` を使用 |

`EDI_TENANCY_MODE` は管理者が起動時に設定する。空値や未対応の値は拒否し、専用 DB への接続が失敗しても共有 DB へ再接続しない。HTTP リクエストや Queue メッセージで DB 名・資格情報を指定する方法はない。ゲートウェイは従来どおり認証でテナントを解決し、そのプロセスに割り当てたテナントだけを許可する。両方式とも Azure 用の CLI では別途 `EDI_DEPLOYMENT_PROFILE=production-like` が必要。ローカルソケットや P3 の専用診断では `database_per_tenant` を選べない。

**新規 Stamp の準備手順（合成データ用）**

1. 新しい azd 環境を `azd -C deployments/database-per-tenant env new "$STAMP_NAME"` で選ぶ。`AZURE_LOCATION`、`AZURE_EDI_STAMP_SLOT`（1–255）、`AZURE_EDI_BLOB_SKU`、`AZURE_HORIZONDB_ADMIN_OBJECT_ID`、`AZURE_HORIZONDB_ADMIN_PRINCIPAL_NAME`、`AZURE_HORIZONDB_ADMIN_PRINCIPAL_TYPE` を設定する。Slot はネットワーク台帳で重複なく予約し、`10.241.<slot>.0/24` を使う。同じ環境の Slot・方式を変更して移行しない。冗長性 SKU は明示し、利用できない場合も自動で下げない。承認済みの対象と診断先が確定した後にのみ、同じ `-C` を指定して `azd provision --preview` で照合する。ルートの配備ワークフローでは Stamp を扱わない。
   例外として、[最初の空 Stamp の管理プレーン試験](../.azure/deployment-plan.md#112-実機試験の合格条件別承認)では台帳を使わない。試験用 VNet はピアリングせず、配備直前に同じサブスクリプションで閲覧できる VNet との CIDR 重複を確認する。組織ポリシーは変更せず、この例外を他の配備やデータ面試験には流用しない。
2. 承認・配備後、ARM を読み取れ、Stamp の writer に閉域接続できる管理ホストで、次のコマンドを実行する。登録手順は、[HorizonDB の Entra 管理者](https://learn.microsoft.com/azure/horizondb/security/security-microsoft-entra-how-to-configure)として配備時に指定した既存の `User` または `ServicePrincipal` の直接ログインに対応する。既存の Azure CLI ユーザーを使う場合は、承認済みテナントで `az ad signed-in-user show` が返す `userPrincipalName` を `ADMIN_ROLE`、`id` を `ADMIN_OBJECT_ID` とし、配備の `AZURE_HORIZONDB_ADMIN_PRINCIPAL_TYPE` は `User` とする。管理者はアプリの実行に使わず、MFA や条件付きアクセスも変更しない。

   `STAMP_NAME`、`SUBSCRIPTION_ID`、`TENANT_ID`、`ADMIN_ROLE`、`ADMIN_OBJECT_ID` は承認済みの値、`AZURE_HORIZONDB_CLUSTER_NAME` は同じ Stamp の azd 出力を使う。`CA_FILE` は事前に信頼を確認した CA ファイル。`ADMIN_TOKEN` にはその管理 ID の短命な PostgreSQL 用 Entra トークンを安全に設定し、引数・ログ・履歴に残さない。シェルのトレースは無効にする。

   ```bash
   PGPASSWORD="$ADMIN_TOKEN" python3 deployments/database-per-tenant/scripts/register-principals.py \
     --stamp "$STAMP_NAME" --subscription "$SUBSCRIPTION_ID" --tenant-id "$TENANT_ID" \
     --cluster "$AZURE_HORIZONDB_CLUSTER_NAME" --admin-role "$ADMIN_ROLE" \
     --admin-object-id "$ADMIN_OBJECT_ID" --sslrootcert "$CA_FILE"
   ```

   スクリプトは対象 RG の writer と、`purpose=db` に対応する A/B の UAMI を ARM からリソース ID で照合する。登録に使う `principalId`（object ID）は手入力せず、起動用の `clientId` と区別する。`sslmode=verify-full` でその writer の `postgres` に接続し、[P2 ラボで確認した API](../labs/p2-e2e/scripts/bootstrap-register.sql)を使って 2 ロールを単一トランザクションで登録する。ロール名・object ID・Entra テナント・属性を双方向に照合してからコミットし、DB は作成しない。二者とも未登録か、双方が完全一致する場合だけ受け付ける。DB 作成前の完全一致の再実行は無変更。失敗や通信断の後は DB 作成に進まず、同じ対象で再確認する。片側だけの登録、別名、属性違いは拒否し、自動修復・削除はしない。
3. 登録が成功した場合のみ、手順 2 と同じ引数に **`--create-databases`** を加えて一度だけ実行する。ARM から writer と A/B の DB 用 ID を再取得し、[`0001_stamp_databases.sql`](../db/migrations/0001_stamp_databases.sql) は同じ `postgres` 接続で既存の登録を再照合する。両方が一致する場合だけ、照合から DB 作成まで排他ロックを維持して `edi_dbt_a` / `edi_dbt_b` を作成する。この操作はロールを新規登録・修復しない。`CREATE DATABASE` はトランザクション外で動くため、途中失敗や通信断後は作成状況と接続制限を確認し、自動再実行・削除は行わない。

   DB 作成後、手順 2 と同じ引数で **`--install-schema a`** と **`--install-schema b`** を直列で一度ずつ実行する。`--create-databases` は同時に指定しない。各実行は同じ writer の `postgres` で既存の Entra 登録を照合し、接続設定を維持したまま指定の専用 DB に切り替える。[`0001_stamp_edi.sql`](../db/migrations/0001_stamp_edi.sql) は対象 DB と SQL ロールの OID を再確認し、EDI スキーマ、固定テナントの RLS、対応ログインへの `CONNECT` を同じトランザクションで反映する。コミット前は対象テナントも接続できない。他方の DB には接続権限を付与しない。失敗や通信断の後は、対象 DB のスキーマと接続制限を確認する。これらの作業中は他の管理セッションからロールや DB を手動変更しない。
4. 承認した Stamp 内の実行ホストに、そのテナントと役割に必要な ID だけを付ける。同一ホストに A/B の ID や管理 ID を集約しない。既存の `edi-local-gateway --azure-p2`、`edi-p2-apply`、`edi-p2-broker --horizondb`（`publish` / `consume` の後に指定）、`edi-p2-dispatch --horizondb` を使用し、Stamp の writer FQDN、Blob アカウント、Service Bus FQDN と該当する `clientId` を引数に設定する。ゲートウェイは Blob writer、apply は Blob reader、broker は操作に応じて Bus sender または receiver を使用する。引数の書式は従来と同じ。両テナントで DB・Blob・Queue の相互拒否と EDI の受領から ACK までを確認する。

**実装範囲**: Stamp ごとに独立した RG、閉域ネットワーク、HorizonDB、Storage Account、Premium Service Bus を用意する。A/B はサンプル用の固定スロットで、複数 Stamp は別個の環境として繰り返せる。本番の配置 Catalog・世代フェンス・自動ルーティング、実行ホストや監視先の自動配備は未実装。

Blob は `raw-a` / `raw-b` と予約領域 `archive-a` / `archive-b` を分離する。既存 EDI が保存する原本と将来の `archive-*/verified/` 内のブロック Blob のみを対象に、最終変更から 30 日超で Cool、120 日超で Cold へ移すサンプル設定である。実行は Azure 側の評価周期に依存する。削除、オフライン Archive、SQL のエクスポート、WORM は設定しない。原本 writer の Data Contributor は自身のコンテナで削除も可能であるため、WORM・Legal Hold・復元を検証するまでは実データを投入しない。予約領域にはアプリの RBAC を付与しない。

`bash scripts/test-edi-local.sh --tenancy-contract` は、方式ごとに使い捨ての PostgreSQL 17 を起動し、実際の SQL マイグレーションを別々に適用する。同じ Rust データアクセス経路で、受領・重複排除・業務適用・Outbox 再配信・ACK・越境拒否を確認する。接続先だけをローカル Unix ソケットに差し替え、原本はローカルファイル、ブローカーは模擬境界を使う。Azure の Entra、Private Link、Blob、Service Bus の実機試験ではない。

専用 DB 側の `--stamp-schema` では、模擬 `pgaadauth` と非スーパーユーザーの `CREATEDB` / `CREATEROLE` ロールで登録からスキーマ適用までを試験する。PostgreSQL 17 が作成者に付ける `ADMIN OPTION` のみのメンバーシップは許可し、`SET ROLE` や権限継承が可能なテナントロールの付与は拒否する。照合不一致での停止、DB 作成前のロック継続、スキーマのコミット直前に中断しても DB 接続権限が残らないことはローカルの結果であり、実機の振る舞いは未確認。

## 6. データモデルと保存先

| データ | オンライン | 長期保存・注意点 |
|---|---|---|
| 取引先・商品・契約マスター | HorizonDB | 履歴・有効期間を保持し過去取引の再現に使用 |
| EDI検索Catalog | HorizonDB（10年） | 機密検索項目は最小化、必要な索引のみ |
| 注文・請求・出荷などの詳細 | HorizonDB（初期12か月） | Parquetへ移行。未完了・訂正対象は保持 |
| 受信・送信EDI原文 | Blob（初回から） | 原本バイト列、エンベロープ、署名・検証証跡を10年保持 |
| 添付・PDF | Blob | 原本と同様に保持 |
| 重複受信キー・ACK | HorizonDB | 再送・重複排除の業務要件に従い保持 |
| 監査ログ | HorizonDB / 監査基盤 | テナント別の改変防止アーカイブ |
| Supply Chain Graph（存在する場合） | HorizonDB | テナント内に閉じる。共有する関係は別途認可された投影を作成 |

取引先間のEDI連携は、送信側と受信側に認可されたイベント・ドキュメントをそれぞれ記録する。相手の専用DBへの直接JOINや、共通管理ロールによるクロステナント検索を通常の業務APIには許可しない。必要な集計・グラフは同意、目的、属性単位の公開範囲を定めた独立したデータモデルに投影する。

### 6.1 パーティショニング

受信日時など変更しないUTC時刻をキーとする月次 `RANGE` パーティションを初期案とする。更新期間が長い取引はアーカイブ対象から除外し、必要なら未完了データ用の別テーブルや訂正イベントを設ける。小規模テナントでは四半期・年次、巨大テナントでは週次・日次を選択できるようにする。

以下はDB-per-Tenant内のDDL例。既存RLSスキーマからの変換仕様そのものではない。

```sql
CREATE TABLE edi_document_catalog (
    document_id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    received_at timestamptz NOT NULL,
    partner_id uuid NOT NULL,
    document_type text NOT NULL,
    document_number text,
    original_object_key text NOT NULL,
    original_sha256 bytea NOT NULL CHECK (octet_length(original_sha256) = 32),
    schema_version integer NOT NULL,
    retention_until timestamptz NOT NULL,
    archive_state text NOT NULL DEFAULT 'ONLINE'
        CHECK (archive_state IN ('ONLINE', 'ARCHIVED', 'EXPIRED')),
    archive_manifest_key text,
    archive_generation bigint,
    legal_hold boolean NOT NULL DEFAULT false,
    UNIQUE (tenant_id, document_id)
);
CREATE INDEX ON edi_document_catalog (tenant_id, received_at);
CREATE INDEX ON edi_document_catalog (tenant_id, partner_id, document_number);

CREATE TABLE edi_transaction (
    tenant_id uuid NOT NULL,
    received_at timestamptz NOT NULL,
    transaction_id uuid NOT NULL,
    document_id uuid NOT NULL,
    status text NOT NULL,
    payload jsonb,
    PRIMARY KEY (tenant_id, received_at, transaction_id),
    FOREIGN KEY (tenant_id, document_id)
        REFERENCES edi_document_catalog (tenant_id, document_id)
) PARTITION BY RANGE (received_at);

CREATE TABLE edi_transaction_2026_12
    PARTITION OF edi_transaction
    FOR VALUES FROM ('2026-12-01 00:00:00+00')
                 TO ('2027-01-01 00:00:00+00');

CREATE TABLE edi_deduplication (
    tenant_id uuid NOT NULL,
    partner_id uuid NOT NULL,
    direction text NOT NULL,
    message_key text NOT NULL,
    document_id uuid NOT NULL,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, partner_id, direction, message_key),
    FOREIGN KEY (tenant_id, document_id)
        REFERENCES edi_document_catalog (tenant_id, document_id)
);
```

PostgreSQLのパーティション親テーブルにおけるPRIMARY KEY/UNIQUE制約には全パーティションキーを含める必要がある。期間をまたぐ一意性は非パーティションのCatalogまたはDeduplicationテーブルで保証する。EDIの重複判定キーはX12/EDIFACT等の番号再利用ルールや送受信方向を踏まえて決定する。

パーティション間の依存関係、外部キー、親テーブルを参照する他テーブルはDETACH/DROP前に検証する。アーカイブ済みデータへの参照をオンライン詳細テーブルへのFKだけに依存させない。

## 7. 受信と永続化

```mermaid
sequenceDiagram
    participant P as Trading Partner
    participant W as EDI Worker
    participant B as Tenant Blob Container
    participant D as Tenant HorizonDB
    P->>W: Receive EDI document
    W->>W: Authenticate, authorize, validate, hash
    W->>B: Conditional create original bytes
    B-->>W: Durable object reference
    W->>D: BEGIN: catalog + dedup + details + ACK outbox
    D-->>W: COMMIT
    W-->>P: Durable receipt ACK
    Note over W,D: Business acceptance ACK may be asynchronous
```

Blob書き込みとDBコミットは分散ACIDトランザクションにならない。原本は決定的なキーと条件付き作成を利用し、既存キーの内容が異なる場合は競合として隔離する。DBコミット失敗時は再試行と孤立Blobの照合を行う。WORM対象の孤立Blobを無理に削除しない。

- 受領ACKは原本と必要なDBレコードが永続化された後に返す。プロトコルACKと業務承認ACKを区別する。
- DB側のTransactional Outboxを利用してACK・通知・業務処理を再送可能にする。外部送信の重複を許容する冪等設計とする。
- 同一メッセージの並行受信はDeduplication制約とトランザクションにより解決する。
- 原本URIとハッシュはテナントの認証・配置情報から検証し、クライアント指定の外部URIを信頼しない。

## 8. 10年保持とアーカイブ

### 8.1 階層構成

```mermaid
flowchart LR
    H[HorizonDB HOT: 0-3 months] --> W[HorizonDB WARM: 3-12 months]
    W -->|Seal, export, verify| C[Blob Cool: years 1-3]
    C --> K[Blob Cold: years 3-10]
    K -. Optional after year 7 .-> A[Blob Archive: offline]
    K --> E[Expiry workflow]
    A --> E
    O[Original EDI: Blob from ingestion] --> C
    M[(Search Catalog: 10 years)] -. references .-> W
    M -. references .-> C
    M -. references .-> K
    M -. references .-> A
```

| 年齢 | 取引詳細 | EDI原本 | 取得方法 |
|---|---|---|---|
| 0〜3か月 | HorizonDB | Blob Hot | 通常SQL・Blob取得 |
| 3〜12か月 | HorizonDB | Blob Hot/Cool | 通常SQL・Blob取得 |
| 1〜3年 | Parquet / Blob Cool | Blob Cool | Catalog検索＋オンライン取得 |
| 3〜10年 | Parquet / Blob Cold | Blob Cold | Catalog検索＋オンライン取得 |
| 7〜10年（任意） | Blob Archive | Blob Archive | 非同期Rehydration後に取得 |
| 10年経過 | 保存義務・Legal Hold確認後に削除 | 同左 | 削除監査 |

**標準構成はCold Tierまでとし、Archive Tierは明示的に選択する。** Coldはオンラインアクセス可能だが、Archiveはオフラインで復元に最大15時間程度かかる場合がある [4]。オンライン検索が必要な監査・EDI照会ではColdを優先する。

HorizonDB内部の多層ストレージとユーザーが管理するBlobのアクセス階層は異なる。HorizonDBのパーティション単位で任意の課金階層を指定する機能は確認できていないため、ストレージ階層化は明示的な外部アーカイブとして実装する。

### 8.2 オブジェクト配置

```text
stamp-01-storage / tenant-0001 /
    original/2026/12/<document-id>/<sha256>.edi
    attachments/2026/12/<document-id>/<attachment-id>
    archive/edi_transaction/2026/12/<generation>/part-000.parquet
    archive/edi_transaction/2026/12/<generation>/manifest.json
    audit/2026/12/<generation>/part-000.parquet
```

原本と詳細データのWORMポリシーが異なる場合はテナントごとに用途別コンテナを分ける。Blobキーに取引先名や請求番号等の機密情報を含めない。Parquetはテナント・期間・スキーマバージョンごとに分離し、他テナントのデータを同一ファイルに混在させない。ファイルサイズはPoCで決定し、小ファイル問題、読み出しコスト、監査時のアクセス粒度を考慮する。

Manifestに `tenant_id`, `partition_id`, `generation`, 範囲、スキーマバージョン、各ファイルのSHA-256、件数、サイズ、金額等の検証値、保持期限を記録する。正規化したデータの論理ハッシュも別途定義し、Parquetのエンコーディング差異と内容差異を区別する。Manifestの真正性を署名または保護されたDB内のダイジェストで検証する。

### 8.3 ライフサイクルの状態遷移

```mermaid
stateDiagram-v2
    [*] --> PRECREATED
    PRECREATED --> ONLINE
    ONLINE --> SEALED: All records eligible
    SEALED --> EXPORTING
    EXPORTING --> VERIFIED: Read-back validation
    EXPORTING --> RETRY: Export failed
    RETRY --> EXPORTING
    VERIFIED --> ARCHIVED: Atomic catalog cutover
    ARCHIVED --> DETACHED: Remove from online parent
    DETACHED --> SOURCE_DROPPED: Grace period and validation
    SOURCE_DROPPED --> EXPIRED: Retention satisfied and no hold
    EXPIRED --> [*]
```

Legal Holdは独立したフラグとして管理し、状態遷移と併用する。Legal Hold対象の原本・詳細・証跡は削除しない。法的保留中の階層移行や元DBコピーの削除が許されるかはポリシーで定義し、不明な場合は停止する。

| 状態/処理 | 必須条件 |
|---|---|
| PRECREATE | 将来のパーティションを事前作成。pg_partmanまたは外部ジョブ |
| SEAL | 未完了取引・遅延到着・訂正・参照依存関係を確認。対象への更新をDBとアプリで確実に停止し、既存書き込みの終了を待つ |
| EXPORT | 同一スナップショットまたは封印済みデータから対象テナント専用Blobへ出力 |
| VERIFY | 読み戻し、件数、範囲、ハッシュ、金額集計、参照整合性、スキーマ、復元可能性を検証 |
| ARCHIVED | 検証済みManifestを登録し、同一DBトランザクションでCatalogの参照先を変更 |
| DETACH | アプリが新しい参照先を使用していることを確認。旧テーブルは削除せず保持 |
| SOURCE_DROPPED | 猶予期間、読取中の要求、保留、バックアップ、復元試験を確認し承認後に削除 |
| EXPIRED | 業務上の保持期限、WORM、Legal Hold、バックアップ・バージョン・一時コピーを確認して削除 |

ジョブはテナント・パーティション・世代を冪等キーとし、リースとフェンシングにより二重実行・古いWorkerのコミットを防止する。DBの状態変更はcompare-and-swapで実施する。中断時に実物とCatalogを照合して再開できるようにする。古い参照先を使用中の読取りは猶予期間内に完了させるか、世代不一致時に再解決する。

```sql
CREATE TABLE partition_lifecycle (
    partition_id uuid PRIMARY KEY,
    parent_table text NOT NULL,
    partition_name text NOT NULL,
    range_start timestamptz NOT NULL,
    range_end timestamptz NOT NULL,
    state text NOT NULL CHECK (state IN (
        'PRECREATED','ONLINE','SEALED','EXPORTING','RETRY',
        'VERIFIED','ARCHIVED','DETACHED','SOURCE_DROPPED','EXPIRED')),
    generation bigint NOT NULL DEFAULT 0,
    manifest_key text,
    manifest_sha256 bytea,
    verified_at timestamptz,
    retention_until timestamptz NOT NULL,
    legal_hold boolean NOT NULL DEFAULT false,
    lease_until timestamptz,
    last_error_code text,
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (parent_table, range_start, range_end),
    CHECK (range_start < range_end)
);
```

DDLは例示。状態遷移自体はこのCHECK制約だけでは保証されない。専用権限を持つ状態遷移処理、監査履歴、世代条件、検証証跡の存在確認を実装する。

### 8.4 パーティション保守

- pg_partmanは将来分の事前作成に利用する。自動RetentionによるDETACH/DROPは有効化しない。削除判断はLifecycle Managerに一本化する [2]。
- HorizonDBの拡張機能を利用するには対応バージョンと許可リストを確認する [3]。1,000 DBへ一斉に拡張やスケジュールを展開するのではなく、Stamp単位でジョブを分散する。
- `VACUUM (FREEZE, ANALYZE)` は封印後に必要性を評価する。Autovacuumを無効化しない。
- GIN等の選択的な索引はリーフ単位で設計する。親のパーティションインデックスに所属する子索引を単独削除できない点に注意する。
- `DETACH PARTITION ... CONCURRENTLY` はDEFAULTパーティションがある場合やトランザクションブロック内では利用できない。中断時のFINALIZE、FK、ロックを検証する [9]。
- DEFAULTパーティションは遅延データ用の安全網として採用するか、CONCURRENTLY利用を優先して不採用とするかを選ぶ。どちらの場合も範囲外データを無言で破棄しない。
- `DROP TABLE` 後のHorizonDB課金対象容量の変化・時間差、バックアップ保持中の容量への影響は実測する。

### 8.5 アーカイブ検索

Search APIはCatalogを先に検索し、オンライン詳細、Parquet、原本、復元要求のいずれかにルーティングする。アーカイブとオンラインを横断する一覧では、Catalogを一意な索引として使い、二重取得を避ける。Parquetを直接集計する場合は、テナント専用の読み取り主体で対象オブジェクトを限定し、計算量・スキャン量を制限する。

Archive Tierからは非同期復元ジョブを作成し、`restore_pending` を返す。復元コピーは専用の保護された一時領域に作成し、期限後に削除する。復元時もテナント認可、ハッシュ、マニフェストを確認する。

PostgreSQLに外部データを透過的に接続するFDW方式は任意拡張とする。親にUNIQUE/PKを持つテーブルへForeign Tableをパーティションとして接続する制約や、アクセス権限、型、Pushdown、スキーマ進化を考慮し、標準構成ではアプリケーションのArchive Repositoryを採用する。

## 9. セキュリティ設計

### 9.1 データベース境界

DBごとにOwner、Runtime、Migration、Archive Read、Lifecycle DDLの権限を分離する。OwnerはNOLOGIN、通常アプリはDMLのみ。ライフサイクルDDLは専用管理ジョブから実行し、通常WorkerにDROP権限を付与しない。

以下は標準PostgreSQLの概念例。Azure HorizonDB管理ロールの実際の権限、Entra主体の登録方法を確認してプロビジョナーに実装する。

```sql
CREATE ROLE tenant_0001_owner NOLOGIN;
CREATE ROLE tenant_0001_app LOGIN NOSUPERUSER NOCREATEDB
    NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE DATABASE tenant_0001 OWNER tenant_0001_owner;
REVOKE ALL ON DATABASE tenant_0001 FROM PUBLIC;
GRANT CONNECT ON DATABASE tenant_0001 TO tenant_0001_app;
```

対象DBに接続した管理セッションで、`public`スキーマとアプリ用スキーマのCREATE/USAGE、テーブル権限、デフォルト権限、関数のEXECUTEを明示的に設定する。全テナントDBでPUBLICのCONNECTを剥奪する。共通DB・管理DBへのアクセス権限も検査する。

作成直後のPUBLIC CONNECTが一時的な抜け道にならないように、公開前に権限設定を完了し、ネットワーク・認証主体も含めてプロビジョニング状態を隔離する。テナントには他のOwner、Runtimeへのロールメンバーシップを付与しない。`dblink`、`postgres_fdw`、危険なSECURITY DEFINER等の設定もレビューする。

DB認証はHorizonDBのEntra認証と利用可能なクライアント・プーラーの組合せを確認する。Managed Identityを利用できない接続経路では、Key Vaultで管理されたテナント限定認証情報を利用し、ローテーションする。静的パスワードのコードへの埋め込みは禁止する。

### 9.2 Workerと認証主体

専用DB・コンテナに対してテナント単位のアクセス権限を設定し、Workerは認可済みジョブに必要な主体のみを使用する。全テナントのManaged Identityを自由に選択できる共通Workerは強い侵害境界にはならない。

標準はStamp単位の実行基盤、限定的な資格情報発行・取得経路、個別データプレーン主体の組合せとする。必要に応じてテナント単位のWorker/Job実行環境を作成し、異なるテナントのトークンや秘密情報へのアクセスを技術的に禁止する。Identity割当数・RBAC割当数・トークン更新・実行基盤の制限をPoCで検証する。実現できない場合はセキュリティ境界の低下を明示し、専用Stampを選択する。

### 9.3 Blob境界・暗号化・改変防止

- Private Endpoint、Public Network Access無効化、匿名アクセス無効化、Entra ID/RBACを原則とする。Shared Keyの利用は原則禁止し、互換性を検証する。
- テナント専用コンテナのスコープでアクセス権限を付与する。通常Workerは他コンテナの列挙・読み書き・削除ができないことを確認する。Storage Account管理者や鍵を持つ主体は別の信頼境界である。
- 原本・監査証跡にはImmutable Blob Storage (WORM) を適用する。保持期限と法的保留は業務上の起算日、Blob作成日、アーカイブ生成日が異なることを考慮して設定する [6]。
- テナント別CMKが必要ならEncryption Scopeを検討する。ただしEncryption Scopeを使うBlobは通常の階層変更でArchiveへ移せない [4][5]。Coldを標準とし、Archiveが必須なら専用Storage Account＋アカウント単位CMK等を検証する。
- Archive TierはLRS/GRS/RA-GRSで利用可能であり、ZRS/GZRS/RA-GZRSとの互換性はない [4]。冗長化・復旧要件を優先する。
- 署名鍵・CMKの失効、削除、ローテーションが10年間の読み取り可能性を損なわないようにする。
- Blob Lifecycleポリシーは原則として階層移行の補助に利用する。法的保留の評価なしに自動Deleteを設定しない。ImmutableコンテナのLifecycle Deleteの制約を確認し、専用の削除手続きで期限後に処理する。

### 9.4 AI・分析機能を利用する場合

HorizonDBのAI機能、ベクトル検索、全文検索はテナント内に限定する。埋め込み、キャッシュ、検索結果、プロンプト、ログも元データと同じ分離・保持・削除ポリシーの対象とする。外部AIへの送信はテナントポリシーで明示的に許可し、外部モデル・共有分析基盤に原文を無条件で送らない。利用可能な拡張と認証方式は環境ごとに確認する。

## 10. コネクション・容量・コスト

HorizonDBでは公開仕様上、外部コネクションプーラーを利用できる [1]。PgBouncerのTransaction Poolingを候補とする。DBとユーザーが異なる接続は基本的に別プールであり、全テナント共通のバックエンド接続にはできない。

- `min_pool_size=0`、短めの `server_idle_timeout`、DBごとの `max_db_connections` を初期設定の候補とする [10]。
- Stampごとの全バックエンド接続数はプーラー、Worker並列度、HorizonDB側の上限を合わせて制御する。複数プーラーの上限は合算する。
- Prepared Statement、セッション状態、Entraトークン期限、再接続を検証する。Session Poolingが必要な処理は別経路で制限する。
- Queueによるバックプレッシャー、公平なスケジューリング、テナント別Rate LimitでNoisy Neighborを抑制する。

### 10.1 概算モデル

1,000テナント、10 Stamps、稼働テナント30%、同時バックエンド3接続/稼働テナントの場合、全体900接続、Stampあたり平均90接続。1接続4MiBという仮定ではStampあたり約360MiBの基本接続メモリとなる。これはクエリメモリ、共有キャッシュ、管理接続、アイドル接続の残留を含まないため上限値ではない。

パーティション対象テーブルを各DB10個、月次とした場合:

| オンライン詳細保持 | 全Stampのリーフパーティション総数 | 1 DBあたり |
|---|---:|---:|
| 10年 | 1,200,000 | 1,200 |
| 1年 | 120,000 | 120 |

インデックス、親テーブル、事前作成分は含まない。DB単位でカタログは分離されるが、総DDL処理数、バックアップ対象、運用負荷は残る。

詳細データのみについて、年間増加量を全体で `D` TB、オンライン年数を `Y`、Parquet圧縮比を `R` とすると、定常状態の概算は次の通り。

```text
HorizonDB detail = D * Y
Blob detail      = D * (10 - Y) / R
Total detail     = D * Y + D * (10 - Y) / R
```

例: D=10 TB/年、Y=1、R=3 ならHorizonDB 10 TB + Blob 30 TB = 詳細40 TB（全量DBなら100 TB）。これは原本、Catalog、索引、WAL、バックアップ、冗長化、一時コピーを除いた例である。HorizonDBの詳細データは90%削減するが、実課金が90%削減されることを意味しない。

コスト評価にはクラスター固定費、HorizonDB課金対象容量、各Blob Tierの容量単価、取引・読出し・Rehydration・転送、WORM保持、Key Vault、Private Endpoint、監視、Workerの費用を含める。Cool/Cold/Archiveの最低課金保持期間も考慮する [4]。実単価と容量回収特性は未検証。

## 11. プロビジョニング・移行・復旧

### 11.1 新規テナント

配置予約 → DB/Owner/Runtime作成 → 権限・スキーマ適用 → Blob作成 → RBAC/暗号化/保持設定 → 正常系・クロステナント否定テスト → CatalogをACTIVEに変更。

ジョブは冪等化し、途中失敗時の再開や孤立リソースの照合を実装する。WORMやデータ保持義務が設定済みの場合は、自動ロールバックでデータを削除しない。

### 11.2 既存RLSテナントの移行（任意機能）

```mermaid
flowchart TD
    A[Reserve target placement] --> B[Create DB and storage boundary]
    B --> C[Backfill tenant-filtered data]
    C --> D[Catch up changes / outbox]
    D --> E[Quiesce writes and fence old workers]
    E --> F[Validate counts, checksums, FKs, dedup and ACK state]
    F --> G{Validation successful?}
    G -->|No| H[Abort or resume source]
    G -->|Yes| I[CAS placement generation cutover]
    I --> J[Enable target traffic]
    J --> K[Verify and retain source for rollback window]
    K --> L[Remove source data when authorized]
```

切替時に書き込みを一時停止するか、CDCなどで変更を捕捉し、最終同期後に世代を更新する。複数の配置への同時書き込みを許可しない。古いWorker・メッセージは世代不一致を検出して再ルーティングする。切替後に新DBへ書き込みが発生した後は、単純なルーティング巻き戻しでは整合性を保証できない。逆同期または計画的な復旧が必要となる。

RLS環境のアーカイブも移す場合は、既存WORMポリシー、Legal Hold、ハッシュ、Manifestと参照先を維持する。元コピーの削除は保持義務を確認する。

### 11.3 復旧

HorizonDBのPITRはクラスター単位の復元機能を基礎とする。公開仕様のバックアップ保持期間は1〜35日であり [1]、10年間のEDI保存の代替にはならない。

テナント単位の復旧は、一時隔離クラスターへのPITRと対象DBの論理抽出・再配置、またはテナント別論理バックアップからの復旧を設計する。アーカイブCatalogとBlob Manifestを照合し、過去のDB復元で既にアーカイブされたデータや削除済みデータが不正に再公開されないようにする。復旧後の重複受信、ACK再送、Outbox、配置世代を検証する。

RPO/RTOは未定。1,000テナント全体の災害復旧と1テナントの誤操作復旧をそれぞれ演習する。

## 12. 検証・受け入れ基準

| ID | 検証 | 合格基準 |
|---|---|---|
| ISO-01 | Aの認証でBのDBに接続 | 拒否される |
| ISO-02 | Aの認証でBのBlob列挙/取得/書込み | 拒否される |
| ISO-03 | リクエスト/Queueのtenant_id改ざん | 拒否、監査、他テナントへの副作用なし |
| ISO-04 | プール再利用、同時実行、失効トークン | テナント混同なし。失敗時はfail closed |
| ISO-05 | Worker侵害の想定 | 到達可能なDB、Blob、資格情報が設計上の信頼境界内に限定される |
| EDI-01 | 原本保存成功・DB失敗・再送 | ACK前の永続化、重複レコードなし |
| EDI-02 | ACK送信失敗・並行再送 | 重複処理なし、再送可能 |
| ARC-01 | Export中断・検証不一致 | Catalog切替と元データ削除を実行しない |
| ARC-02 | 並行更新・遅延到着・訂正 | 封印条件を破らず、消失なし |
| ARC-03 | Catalog切替中の停止・再実行 | 世代整合性、欠落・二重取得なし |
| ARC-04 | Parquet復元・スキーマ進化 | 原本ハッシュ、件数、型、金額、参照整合性が一致 |
| ARC-05 | 期限満了・Legal Hold・WORM | 保留・保持期間中の削除が拒否される |
| ARC-06 | Archive Rehydration・鍵ローテーション | SLA内で復元でき、テナント境界が維持される |
| OPS-01 | 100〜250 DB/Stampの混合負荷 | 接続・CPU・メモリ・I/O・遅延が定義したSLO内 |
| OPS-02 | 同時DDL、VACUUM、アーカイブ | 通常EDI処理のSLOを維持 |
| OPS-03 | テナント別PITR/論理復旧 | 定義したRPO/RTOと完全性を満たす |
| OPS-04 | 全テナントのスキーマ更新 | カナリア展開、再試行、バージョン追跡が機能 |
| OPS-05 | DETACH/DROP後の容量・課金 | 実測しコストモデルと比較できる |
| COMP-01 | 既存RLS構成 | API、認可、設定、既存データ動作の回帰なし |
| COMP-02 | 共通Repository contract | 両方式で同じ業務契約・エラー契約を満たす |
| MIG-01 | RLS→専用DBの配置移行 | 件数・整合性一致、世代フェンス、許可外アクセスなし |

### 12.1 形式的に検証すべき不変条件

既存プロジェクトがLean等の定理証明支援系を利用する場合、Tenant RouterとLifecycle Managerを優先的なモデル化対象とする。以下は仕様であり、証明済みという意味ではない。

```text
TenantIsolation:
  authorized(principal, tenant) AND resource.tenant = tenant
  is required for every data-plane operation.

SingleWritablePlacement:
  For each tenant and generation, at most one placement accepts writes.

DurableAcknowledgement:
  receiptAck(doc) => originalDurable(doc) AND databaseCommitted(doc)

SafeSourceDeletion:
  sourceDropped(partition) => sealed(partition)
      AND archiveVerified(partition, generation)
      AND archiveCatalogCommitted(partition, generation)
      AND deletionPolicyAllows(partition)

SafeExpiry:
  expire(doc) => retentionSatisfied(doc) AND NOT legalHold(doc)
      AND storagePolicyAllowsDeletion(doc)
```

これらを状態遷移の安全性として形式化し、プロパティベーステストと障害注入テストに対応付ける。証明と実際のAzure/PostgreSQLの実行権限・ネットワーク設定の検証は別途必要。

## 13. 実装フェーズ

1. **共通化**: TenantContext、Placement、Unit of Workの境界を導入。既存RLSの回帰テストを確立する。
2. **DB-per-Tenant**: Stamp/IaC、DB/Roleのプロビジョニング、専用接続、スキーマ配布、否定テストを実装する。
3. **原本永続化**: Blobコンテナ、認証・暗号化・WORM、ACK/Outbox、障害回復を実装する。
4. **ライフサイクル**: パーティション事前作成、封印、Parquet出力、検証、Catalog切替、削除を実装する。
5. **検索・復旧**: 過去データ照会、任意のRehydration、テナント単位の復旧、10年保持の検証を実装する。
6. **規模検証**: 1,000テナントの配置、負荷、コスト、Identity/RBAC割当数、クォータ、セキュリティレビューを実施する。
7. **任意拡張**: 混在配置、専用Stamp、RLSからの移行、外部分析、形式検証を追加する。

## 14. 未決事項と制約

- HorizonDBのリージョン、対応エンジンバージョン、DB数・接続数・ストレージ・クラスター等の上限、利用可能な拡張機能を確定する。
- HorizonDBのEntra認証と外部PgBouncerの組合せ、Managed Identityの割当・RBACクォータを検証する。
- 10 Stamp、100 DB/Stamp、12か月オンライン、月次パーティションは設計初期値。EDIの実TPS・サイズ・テナント偏りに基づいて調整する。
- 10年保持の起算日、訂正・法的保留、消去義務、複数年のデータスキーマ互換性を定義する。
- アーカイブ復元SLA、RPO/RTO、データ所在地、冗長化、テナント別CMKの要求レベルを決定する。
- 既存のテンプレートプロジェクトは本書作成時に未確認。RLSスキーマ、現在の原本保存方式、モジュール名、マイグレーション、IaCとの整合性レビューが必要。
- [§5.4](#54-サンプルでの方式選択) のサンプルを除き、本番向けの実装、Azure 配備・PoC、形式証明、実測コスト評価は未実施。

## 15. 参考資料

2026-12-01時点で参照した公開ドキュメント。実装開始時には対象リージョンとエンジンの現行仕様を再確認する。

1. Microsoft Learn: [What is Azure HorizonDB?](https://learn.microsoft.com/en-us/azure/horizondb/overview/overview)
2. Microsoft Learn: [Enable and use pg_partman in Azure HorizonDB](https://learn.microsoft.com/en-us/azure/horizondb/configure-maintain/how-to-use-pg-partman)
3. Microsoft Learn: [HorizonDB extensions](https://learn.microsoft.com/en-us/azure/horizondb/extensions/concepts-extensions-versions) / [Allow extensions](https://learn.microsoft.com/en-us/azure/horizondb/extensions/how-to-allow-extensions)
4. Microsoft Learn: [Access tiers for blob data](https://learn.microsoft.com/en-us/azure/storage/blobs/access-tiers-overview)
5. Microsoft Learn: [Encryption scopes for Blob Storage](https://learn.microsoft.com/en-us/azure/storage/blobs/encryption-scope-overview)
6. Microsoft Learn: [Immutable storage overview](https://learn.microsoft.com/en-us/azure/storage/blobs/immutable-storage-overview) / [Lifecycle policy structure](https://learn.microsoft.com/en-us/azure/storage/blobs/lifecycle-management-policy-structure)
7. Azure Architecture Center: [Deployment Stamps pattern](https://learn.microsoft.com/en-us/azure/architecture/patterns/deployment-stamp) / [Tenancy models](https://learn.microsoft.com/azure/architecture/guide/multitenant/considerations/tenancy-models)
8. Azure Architecture Center: [Multitenancy and Azure Blob Storage](https://learn.microsoft.com/en-us/azure/architecture/guide/multitenant/service/storage)
9. PostgreSQL: [Table Partitioning](https://www.postgresql.org/docs/current/ddl-partitioning.html) / [ALTER TABLE](https://www.postgresql.org/docs/current/sql-altertable.html)
10. PgBouncer: [Configuration](https://www.pgbouncer.org/config)
11. Microsoft Learn: [Reliability in Azure HorizonDB](https://learn.microsoft.com/en-us/azure/reliability/reliability-horizondb)

