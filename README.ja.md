# Azure HorizonDB マルチテナント EDI システム構築フレームワーク

**[English](README.md)** | **日本語**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Release: v1.0.0](https://img.shields.io/badge/Release-v1.0.0-green.svg)](Cargo.toml)

本リポジトリは、**Azure HorizonDB（PostgreSQL 17 互換マネージド DB）** をトランザクション正本（System of Record）として、高信頼・閉域・マルチテナント対応の EDI（電子データ交換）システムを構築・運用するための公式リファレンスフレームワーク（v1.0.0）です。

> **フレームワーク実装の完了状況について**  
> 基本設計 v0.4 およびデプロイメント計画で定義された **P0〜P6 の全フェーズ（コア台帳・テナント分離・IaC・形式検証・閉域ネットワーク・監査 WORM・証明書ローテーション・ゾーン HA・同一リージョン PITR 4 系統復旧・AS2 / UN/EDIFACT / ANSI X12 プロトコル・マルチセル移行・Supply Chain Graph / AI ガバナンス境界・段階カナリアリリース統制）** のフレームワーク実装およびローカル／Azure 実機検証はすべて完了しています。  
> システム管理者は、本フレームワークをベースとして、自組織の取引先接続先・本番 ACR/GitHub OIDC・実当番通知チャネルを設定することで本番 EDI システムを構築できます。

---

## 主な特長（管理者向けハイライト）

1. **厳格な EDI トランザクション不変条件（`INV-01`〜`INV-08`）の強制**
   - **原本先行保存（Raw-before-ACK）**: 生バイト列を Azure Blob Storage と DB 受領台帳に永続化するまで受領 ACK（HTTPS `202` / AS2 MDN）を返しません。
   - **二重効果ゼロ・無断再送ゼロ**: 並行ワーカー、ブローカー再配信、プロセス強制終了（SIGKILL）時でも業務効果を 1 回に制限し、非冪等な外部送信先への結果不明（`UNKNOWN`）な自動再送を禁止します。
   - **形式手法による裏付け**: Lean 4（`spec/lean/`）と TLA+/TLC（`spec/tla/`）による仕様記述と PostgreSQL 17 トレース照合をテストスイートに統合しています。
2. **選択可能な 2 つのテナント分離モデル**
   - **`shared_rls`（既定）**: 共有 DB 上で PostgreSQL の `ENABLE` / `FORCE ROW LEVEL SECURITY` と非管理者ロールによりテナントを分離。
   - **`database_per_tenant`（Deployment Stamp）**: テナントごとに専用 DB・専用 Entra Managed Identity・専用 Blob コンテナを割り当てる高保証分離モデル（`deployments/database-per-tenant/`）。
3. **完全閉域ネットワークとマネージド ID（パスワードレス）運用**
   - HorizonDB、Blob Storage、Service Bus Premium、Key Vault のすべてを Private Endpoint + Private DNS Zone 経由で接続し、パブリックネットワークアクセスを無効化。
   - 閉域 VM の起動順序と IMDS 非 root アクセス遮断を暗号学的レシートで検証する 4 段階閉域ブートガード（`labs/p3/edi-ha/`）を同梱。
4. **実証済みの HA / 同一リージョン PITR 復旧プロトコル**
   - ゾーン冗長（Zone HA）Writer フェイルオーバー時の無重複自動再開に加え、時点復元（PITR）時に**独立 4 系統（SQL 台帳・Blob 原本・監査 WORM・取引先受領記録）**を照合・補修し、永続ルーティング Epoch の CAS 更新で安全に経路を切り替える復旧ランブックと検証器（`labs/p3/recovery/`）を提供します。
5. **国際プロトコル（AS2 / UN/EDIFACT / ANSI X12）・Supply Chain Graph・AI 安全境界・段階リリース統制**
   - AS2 1.1（SHA-256 MIC / 署名付き MDN）、欧州・APAC 標準の **UN/EDIFACT D.96A `ORDERS` / `CONTRL` / `ORDRSP`**、および北米標準の **ANSI ASC X12 `850` / `997` / `855`** の双方を同一 canonical ドメインモデル（`JPY`, `USD`, `EUR`, `GBP` 等）に正規化し、4 軸独立 ACK 状態機械とマルチセル移行フェンスを提供します（`src/p4_protocol.rs`）。
   - 台帳従属の Supply Chain Graph 投影（会社間グラント即時失効）と、基幹 EDI を一切阻害しない Fail-Open / 人間承認必須の AI・Copilot 境界（`src/p5_graph_ai.rs`）。
   - `R01`〜`R18` 受入条件ゲート（グローバル単一リージョン `SingleRegionPrimary` / `SingleRegionJapanEast` / 地域 DR 必須 `RegionalDrRequired` 対応）、事業・セキュリティ・SRE の 3 者承認検証、および 1 セル限定カナリアからの異常時自動ロールバック統制（`src/p6_readiness.rs`）。

---

## 管理者向けドキュメント一覧

本フレームワークを利用して EDI システムを構築・運用する管理者は、以下の順でドキュメントを参照してください（英語版は [`docs/admin/en/`](docs/admin/en/01-architecture-and-tenancy.md) に収録されています）。

### 構築・運用ガイド（`docs/admin/`）
1. **[1. アーキテクチャとテナント分離方式の選定ガイド](docs/admin/01-architecture-and-tenancy.md)** ([English](docs/admin/en/01-architecture-and-tenancy.md))
   - セル（Cell）アーキテクチャ、コンポーネント責務、不変条件 `INV-01`〜`INV-08`、`shared_rls` と `database_per_tenant` の比較・設定方法。
2. **[2. Azure インフラ構築・閉域ネットワーク・ID 管理ガイド](docs/admin/02-deployment-and-network.md)** ([English](docs/admin/en/02-deployment-and-network.md))
   - `infra/`（標準構成）および `deployments/database-per-tenant/`（Stamp 構成）のプロビジョニング、4 Private DNS Zone 読戻し検証、Entra UAMI 登録、閉域 VM ブートガード構築手順。
3. **[3. 運用・監査 WORM・証明書ローテーション・HA/PITR 復旧ガイド](docs/admin/03-operations-ha-and-recovery.md)** ([English](docs/admin/en/03-operations-ha-and-recovery.md))
   - 監査 WORM エクスポートと当番署名付き ACK、Private Key Vault での mTLS 証明書交代・切戻し、ゾーン HA 監視、同一リージョン PITR 4 系統照合とルーティング Epoch 切替手順。
4. **[4. プロトコル拡張・Supply Chain Graph / AI 統制・本番リリース判定ガイド](docs/admin/04-protocols-ai-and-release-governance.md)** ([English](docs/admin/en/04-protocols-ai-and-release-governance.md))
   - AS2 / UN/EDIFACT / ANSI X12・4 軸 ACK・マルチセル移行フェンス、Supply Chain Graph と AI ガバナンス境界、R01–R18 受入ゲートと段階カナリアリリース、および**実本番移行時の最終チェックリスト**。

### 設計原典・ADR・実機検証記録
- **[基本設計書 v0.4](docs/horizondb-edi-design.md)** / **[アーキテクチャ説明資料 (PPTX)](docs/horizondb-edi-architecture.pptx)**
- **[Database-per-Tenant Stamp アーキテクチャ ADR](docs/edi-horizondb-database-per-tenant.md)**
- **[Azure 配備・実機検証計画および証跡一覧](.azure/deployment-plan.md)** / **[開発セッション引継ぎ記録](HANDOFF.md)**

---

## リポジトリ構成

```text
.
├── Cargo.toml                         # Rust パッケージ定義 (v1.0.0, MIT License)
├── LICENSE                            # MIT ライセンス全文
├── README.md                          # 管理者向け README (English)
├── README.ja.md                       # 管理者向け README (日本語)
├── azure.yaml                         # Azure Developer CLI (azd) 定義
├── src/                               # フレームワーク Rust コア実装
│   ├── domain.rs                      # 注文ドメイン・定数時間検証・10進マイナー単位計算
│   ├── pipeline.rs                    # 受領・重複抑止・隔離・業務適用・配送状態機械
│   ├── raw.rs / azure_blob.rs         # 原本保管インターフェースと Azure Blob 実装
│   ├── broker.rs                      # Transactional Outbox / Service Bus 境界
│   ├── tenancy.rs                     # テナント分離モード (shared_rls / database_per_tenant)
│   ├── horizondb.rs                   # HorizonDB (PostgreSQL 17 / Entra TLS 1.3) アダプタ
│   ├── p4_protocol.rs                 # AS2 1.1 / EDIFACT D.96A / ANSI X12 850, 4軸 ACK, マルチセル移行, 容量/SLO 評価
│   ├── p5_graph_ai.rs                 # Supply Chain Graph 投影 (INV-06) & AI ガバナンス境界 (INV-07)
│   ├── p6_readiness.rs                # R01-R18 受入ゲート, 3者承認, 段階カナリア自動切戻し
│   └── bin/                           # ワーカー・監視バイナリ (broker, apply, dispatch, sql-observer)
├── docs/admin/                        # 管理者向け構築・運用ガイド (日本語 & docs/admin/en/ 英語)
├── db/migrations/                     # PostgreSQL 17 スキーマ・RLS・Stamp 専用 DB マイグレーション
├── infra/                             # 標準構成 (shared_rls) 用 Bicep モジュール群
├── deployments/database-per-tenant/   # Database-per-Tenant Stamp 用 Bicep・Entra 登録・統制検証スクリプト
├── spec/                              # 形式検証仕様 (spec/lean/: Lean 4, spec/tla/: TLA+/TLC)
├── labs/                              # 閉域 HA・同一リージョン PITR・監査 WORM・証明書交代・リリース検証ツール群
├── scripts/test-edi-local.sh          # 使い捨て PostgreSQL 17 によるローカル総合検証ハーネス
└── tests/                             # Rust 結合試験・P3/P4/P5/P6 エンドツーエンド受入試験
```

---

## クイックスタート（ローカル環境での全機能検証）

Azure リソースをデプロイする前に、管理端末上の使い捨て PostgreSQL 17 インスタンスを用いて、フレームワークの全機能と不変条件（`INV-01`〜`INV-08`）をオフラインで検証できます。

### 1. コア単体試験および P4/P5/P6 エンドツーエンド受入試験の実行
```bash
cargo test --locked --lib --test p4_p5_acceptance
```

### 2. PostgreSQL 17 を使ったテナント分離・障害注入・物理 PITR 復旧演習の実行
PostgreSQL 17 のバイナリディレクトリ（`initdb`, `pg_ctl`, `postgres`, `pg_basebackup`）を `PG_BIN` に指定して実行します。

```bash
# 1) shared_rls と database_per_tenant 両方式の DB ACL・RLS・Entra 登録契約試験
bash scripts/test-edi-local.sh --tenancy-contract

# 2) 2テナント結合・SIGKILL 強制停止・通信断・隔離（Quarantine）試験（14 シナリオ）
bash scripts/test-edi-local.sh

# 3) Service Bus ブローカー境界・HTTPS 配送 ACK 喪失時再送抑止試験
bash scripts/test-edi-local.sh --service-bus
bash scripts/test-edi-local.sh --p2-delivery

# 4) 物理 WAL アーカイブと pg_basebackup による同一リージョン PITR・4系統照合・Epoch 切替演習
bash scripts/test-edi-local.sh --p3-recovery
```

### 3. Database-per-Tenant Stamp 管理スクリプトの単体試験
```bash
python3 -EsB -m unittest discover -s deployments/database-per-tenant/tests -v
```

---

## ライセンス

本プロジェクトは **[MIT License](LICENSE)** の下で公開されています。
