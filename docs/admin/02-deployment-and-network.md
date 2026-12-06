# 2. Azure インフラ構築・閉域ネットワーク・ID 管理ガイド

**[English](en/02-deployment-and-network.md)** | **日本語**

本書は、管理者が Azure サブスクリプション上に HorizonDB EDI フレームワークの基盤（閉域 VNet、HorizonDB PostgreSQL 17、Blob Storage、Service Bus Premium、Key Vault、Managed Identity）をプロビジョニングし、初期設定を行う手順を説明します。

---

## 2.1 前提ツールと Azure サブスクリプション要件

### 管理端末に必要なツール
- **Rust ツールチェーン**: Rust 1.85+（Edition 2024 対応）
- **PostgreSQL クライアント**: PostgreSQL 17 系 `psql`, `pg_ctl`, `initdb`, `pg_basebackup`
- **Azure ツール**: Azure CLI (`az`), Azure Developer CLI (`azd` 1.40+), Bicep CLI (`bicep` 0.49+)
- **Python**: Python 3.11+（管理・検証スクリプト実行用）

### Azure リソースプロバイダーとリージョン要件
対象サブスクリプションで以下の Resource Provider が `Registered` であることを確認してください（推奨リージョン: `japaneast`）。
- `Microsoft.HorizonDb`（PostgreSQL 17、2 vCore 以上、本番 HA 構成は 2 ノード `ZoneRedundant`）
- `Microsoft.Storage`（`Standard_ZRS` 推奨）
- `Microsoft.ServiceBus`（Private Link 利用のため `Premium` SKU 必須）
- `Microsoft.Network`（VNet, Private Endpoint, Private DNS Zone, NSG）
- `Microsoft.ManagedIdentity`（User-Assigned Managed Identity）
- `Microsoft.KeyVault`（Private Endpoint 有効、RBAC 認可モデル）

---

## 2.2 パターン A: 標準構成（`shared_rls`）のデプロイ

### ステップ 1: Bicep の静的検証と What-If プレビュー
既存の共有ネットワークやリソースグループとの衝突を防ぐため、必ず専用のリソースグループ名を指定して事前検証を実行します。

```bash
az bicep build --file infra/main.bicep
azd provision --preview
```

### ステップ 2: リソースのプロビジョニングと冪等性確認
```bash
azd provision
# 同一入力で再適用し、想定外の作成・変更・削除が 0 件であることを確認
azd provision --no-state
```

### ステップ 3: データベースと RLS スキーマの初期化
閉域 VNet 内の管理ホスト（または承認済みブートストラップ VM）から HorizonDB Writer エンドポイントへ TLS 1.3 (`sslmode=verify-full`) で接続し、テナントロールと `0001_p2_edi.sql` を適用します。

```bash
psql "host=<cluster>.rw.<guid>.japaneast.horizondb.azure.com port=5432 dbname=edi_p2 user=<entra-admin> sslmode=verify-full sslrootcert=/etc/ssl/certs/ca-certificates.crt" \
  -v ON_ERROR_STOP=1 \
  -f db/migrations/0001_p2_edi.sql
```

---

## 2.3 パターン B: Database-per-Tenant Stamp（`database_per_tenant`）のデプロイ

より厳格なテナント分離を行う場合は、`deployments/database-per-tenant/` 配下のテンプレートと管理スクリプトを使用します。

### ステップ 1: Stamp インフラの配備
`deployments/database-per-tenant/infra/main.bicep` は、1 つの Stamp に対して以下を一括構成します。
- 専用 VNet（`/24`、Stamp スロット番号 `0..255` でアドレス空間 `10.241.<slot>.0/24` を決定）
- HorizonDB クラスター、Storage Account (`Standard_ZRS`)、Service Bus (`Premium`)
- 3 つの Private Endpoint（SQL `.4`、Blob `.5`、Service Bus `.6`）
- **4 つの Private DNS Zone**（`privatelink.horizondb.azure.com`, `privatelink.blob.core.windows.net`, `privatelink.servicebus.windows.net`, `privatelink.servicebus.azure.net`）
- 最小権限に分割された **10 個の User-Assigned Managed Identity（UAMI）**（管理用・ランタイム用、およびテナント `a`/`b` それぞれの DB・Blob・Queue 送信用・Queue 受信用）

```bash
cd deployments/database-per-tenant
az bicep build --file infra/main.bicep
```

### ステップ 2: 管理プレーン統制と 4 Private DNS ゾーンの読み戻し検証
配備完了後、データプレーンを接続する前に `scripts/snapshot-storage-controls.py` を実行し、パブリックアクセス遮断・4 つの Private DNS Zone の A レコードと Service Bus の `requiredZoneNames` の整合性・診断設定・Defender for Storage 状態を検証します。

```bash
python3 deployments/database-per-tenant/scripts/snapshot-storage-controls.py \
  --subscription <SUBSCRIPTION_ID> \
  --tenant-id <TENANT_ID> \
  --stamp <STAMP_NAME> \
  --suffix <13_CHAR_SUFFIX> \
  --stamp-slot <SLOT_INT> \
  --output initial-controls.json
```
- Storage 作成から 24 時間経過後に `--final` フラグを付与して再実行することで、組織ポリシーによる Microsoft Defender for Storage (`datascanners/storageDataScanner`) の遅延反映も含めた最終統制スナップショットを取得できます。

### ステップ 3: Entra Principal バインディングとテナント専用 DB・スキーマの登録
閉域 VNet 内の管理ホストから `scripts/register-principals.py` を段階的に実行します。このスクリプトは ARM からクラスター Writer FQDN と UAMI の `principalId`（Object ID）を読み戻して照合した上で、`psql` を `verify-full` で呼び出します。

```bash
# 1. Entra テナント UAMI (edi_tenant_a / edi_tenant_b) の PG カタログ登録
python3 deployments/database-per-tenant/scripts/register-principals.py \
  --stamp <STAMP_NAME> \
  --cluster <CLUSTER_NAME> \
  --subscription <SUBSCRIPTION_ID> \
  --tenant-id <TENANT_ID> \
  --admin-role <ADMIN_PRINCIPAL_NAME> \
  --admin-object-id <ADMIN_OBJECT_ID> \
  --sslrootcert /etc/ssl/certs/ca-certificates.crt

# 2. テナント専用データベース (edi_dbt_a / edi_dbt_b) の作成
python3 deployments/database-per-tenant/scripts/register-principals.py \
  ...（同上の引数）... \
  --create-databases

# 3. 各テナント専用データベースへの EDI スキーマ導入
python3 deployments/database-per-tenant/scripts/register-principals.py \
  ...（同上の引数）... \
  --install-schema a

python3 deployments/database-per-tenant/scripts/register-principals.py \
  ...（同上の引数）... \
  --install-schema b
```

---

## 2.4 閉域実行ホスト（`held` 4 段階閉域構成）と組織ポリシーへの適合

### 閉域 VM の 4 段階構築（`labs/p3/edi-ha/`）
インターネットへのアウトバウンド通信を完全に遮断した環境でワーカー VM を運用する場合、以下の 4 段階で構築します。
1. **`foundation`**: VNet、14 個の UAMI、Service Bus Premium、Private DNS Zone を作成し、`verify_held_foundation_readback.py` で検証。
2. **`dependencies`**: HorizonDB 2 ノード HA、Blob Storage、Service Bus キュー・RBAC、3 つの Private Endpoint（固定 IPv4）を作成。
3. **`full`（ブートガード導入）**: Managed Identity 未付与の状態で VM を起動し、`prepare_held_boot.py` で生成した nftables ブートガード（IMDS `169.254.169.254` への非 root プロセス通信遮断と起動順序保証）を導入し、`verify_held_install.py` で検証後に VM を一旦 Deallocate。
4. **`closed`（完全閉域化）**: NAT Gateway を切り離し、NIC とサブネット双方の NSG でインターネット宛通信を全面拒否に設定。`held_closed_collect.py` と `held_closed_readback.py` により、シリアルコンソール上の暗号学的レシート（`0 < guard_active_us < networkd_start_us < imds_probe_completed_us`）を検証。

> **閉域 VM 運用時の注意事項**:
> - 閉域 NSG 適用後の VM は Azure WireServer / `AzureCloud:443` へのゲストエージェント通信も遮断されるため、稼働中（`PowerState/running`）の ARM `provisioningState` が `Updating` のままとなる場合があります（Deallocate すると `Succeeded` に戻ります）。本フレームワークの検証スクリプトはこの挙動を正規状態として扱います。
> - 組織の Azure Policy（例: Service Bus の診断設定自動付与や Private Endpoint サブネットへの NSG 自動追設、Defender for Storage の `resourceAccessRules` 自動追加）が有効なサブスクリプションでも、本フレームワークのスコープ検査・読戻し検証器はそれらを正規のガバナンス統制として認識・検証します。
