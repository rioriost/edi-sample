# 3. 運用・監査 WORM・証明書ローテーション・HA/PITR 復旧ガイド

**[English](en/03-operations-ha-and-recovery.md)** | **日本語**

本書は、EDI システム稼働後の日常運用および障害対応として、① 改ざん防止（WORM）監査ログの保全と当番通知、② 取引先証明書・秘密情報のローテーション、③ ゾーン HA フェイルオーバー、④ 同一リージョン時点復元（PITR）と 4 系統照合による無重複再開の手順を説明します。

---

## 3.1 監査証跡の WORM 保全と監査通知キューの運用

### 1. 監査イベントの捕捉と WORM へのエクスポート
- **DB 内監査捕捉（`labs/p3/audit/capture/`, `labs/p3/audit-ddl/`）**:
  - 受注適用および配送 ACK 確定時に、同一トランザクション内で `audit` スキーマへイベントとペイロード SHA-256 を記録します（ロールバック時は監査行も残らず、再送時は重複計上されません）。
- **不変 Blob（WORM）への転送と定期読戻し照合（`labs/p3/audit/export/`, `labs/p3/audit-worm/`）**:
  - 時間窓（Window）ごとに確定済み監査イベントをエクスポートし、`Locked` 保持ポリシーが設定された Azure Blob Storage コンテナへ条件付き PUT で書き込みます。
  - 別ホスト・読取専用 ID から定期読戻しユニット（`labs/p3/audit/export/README.md#opt-in-scheduled-readback`）を実行し、チェックポイントダイジェストとの一致、保持ロック状態、および収集遅延（死活監視）を検査します。

### 2. 監査異常通知と当番エンジニアの署名付き ACK（`labs/p3/audit/sql-queue/`）
監査滞留やエクスポート収集障害が発生した場合、HorizonDB 内の監査通知キュー（`labs/p3/audit/sql-queue/`）を通じて重複なくアラートを発行します。
- **発行側の死活監視**: `publisher-health` コマンドで DB に負荷をかけずに最終発行成功時刻を監視します。
- **当番 ACK の記録とオフライン署名検証**: 当番エンジニアが通知を受領した際、`read-receipt --output` で受領証跡を出力し、Ed25519 / RSA 署名付き ACK によって「どの通知 ID に対して誰がいつ対応を開始したか」をオフラインでも検証可能な形で保全します。

---

## 3.2 取引先 mTLS 証明書・秘密情報のローテーション（`labs/p3/secret-rotation/`）

取引先との相互 TLS（mTLS）クライアント証明書や AS2 署名鍵は、Azure Private Key Vault 上でバージョン管理し、無停止で交代・切戻しを行います。

1. **新バージョンの登録と事前検証**:
   - Key Vault に新しい証明書／秘密バージョンを登録し、有効期限警告閾値とチェーン検証をループバックリハーサル（`labs/p3/secret-rotation/`）で確認します。
2. **段階的切替（ロールフォワード）**:
   - ワーカーに新バージョン参照を配布し、新証明書が提示され取引先から受理されることを確認します。
3. **緊急切戻し（ロールバック）と旧版の明示的拒否**:
   - 万一取引先側で新証明書の登録遅延等が発生した場合は、直前の承認済みバージョンへ即座に切り戻します。
   - 切替完了後は旧バージョンを Key Vault 上で `Disabled` に設定し、旧証明書による接続が確実に拒否されることを確認します。

---

## 3.3 ゾーン HA（Writer フェイルオーバー）と SQL オブザーバー

本番構成の HorizonDB は Japan East 等の同一リージョン内で 2 ノード `ZoneRedundant`（プライマリ Writer + ゾーン冗長スタンバイ）として構成します。

- **SQL オブザーバーによる常時監視（`edi-p3-sql-observer`）**:
  - `cargo build --locked --bin edi-p3-sql-observer --features p3-sql-observer` でビルドされる監視バイナリは、最小権限の監視用ロール（`owner-bootstrap=0`, 非スーパーユーザー）で接続し、カタログ整合性と Writer 応答性を検証します。
- **計画・非計画ゾーンフェイルオーバー時の挙動**:
  - Writer 切替中に発生した一時的な SQL 接続断に対し、Rust ワーカーはトランザクションを安全にアボートし、再接続後に `edi.inbox` / `edi.outbox` の CAS とリース期限に基づいて処理を再開します。
  - 実機検証では、ゾーン 2→1 の Writer 反転時も**データの欠落 0 件・二重業務効果 0 件**で書込が自動再開されることを確認済みです。

---

## 3.4 同一リージョン PITR（時点復元）と 4 系統照合による復旧手順（`labs/p3/recovery/`）

誤操作や論理障害等により HorizonDB を過去時点（`restore_point_utc`）へ Point-in-Time Restore（PITR）する場合、**「DB は過去時点に戻るが、外部の取引先には既に復元時点より後のメッセージが送信されている可能性がある」** という状態不整合（Late Confirmation）を必ず解消してから業務を再開する必要があります。

本フレームワークは、以下の **7 ステップの厳格な復旧プロトコル**を提供します（目標 RPO ≤ 300 秒、目標 RTO ≤ 3,600 秒、実機実測 RPO `0.0` 秒 / RTO `3,079.33` 秒）。

```mermaid
sequenceDiagram
  autonumber
  participant Admin as 管理者 / Runbook
  participant Old as 旧系 (Source Cell)
  participant New as 復元先 (Target Cell)
  participant Stores as 4系統 (DB / Blob / Audit / Partner)

  Admin->>Old: 1. 旧系の完全フェンス (Ingress 遮断 / DB NOLOGIN+切断 / Egress 遮断)
  Admin->>New: 2. 復元先 HorizonDB クラスタの PITR 作成 (新 Egress は Fenced のまま維持)
  Admin->>Stores: 3. 独立 4 系統の読戻しスナップショット採取
  Admin->>New: 4. 復元時点後の既送信分を Reconcile (再送を抑止して台帳を補修)
  Admin->>Admin: 5. verify_recovery.py --pre-resume で RPO・整合性を事前検証
  Admin->>New: 6. 承認照合 (--check-approval) と永続ルーティング Epoch の CAS 更新 (1 → 2)
  Admin->>New: 7. 新規受付・配送再開と verify_recovery.py 最終判定
```

### 復旧実行ステップ

1. **旧系の 3 層フェンス確立（`fence-source`）**:
   - 旧ゲートウェイの HTTPS/AS2 受付（Ingress）を停止。
   - 旧 HorizonDB でテナントロールのログイン禁止（`ALTER ROLE ... NOLOGIN` または `REVOKE CONNECT`）と既存セッションの強制切断（`pg_terminate_backend`）を実行し、新規書込を完全遮断。
   - 旧ワーカーの外部送信（Egress）を遮断し、`source.json`（v2 証跡）を封印。
2. **PITR クラスターの復元（`restore`）**:
   - `labs/p3/pitr-restore/` の Bicep テンプレートを用いて、指定した `restore_point_utc` から復元先 HorizonDB クラスターと専用 Private Endpoint をプロビジョニングします。**この時点では復元先の外部送信（Egress）は必ずフェンス（遮断）したままにします。**
3. **独立 4 系統の読戻し（Readback）**:
   - ① 復元先 SQL 台帳（`db-readback.json`）、② Blob 原本ストレージ（`blob-readback.json`）、③ 監査 WORM（`audit-readback.json`）、④ 取引先受領記録／ACK ログ（`partner-readback.json`）の 4 系統を読み戻し、`labs/p3/recovery/derive_checkpoints.py` で共通チェックポイントプレフィックスを算出します。
4. **遅延確定分（Late Confirmation）の台帳補修（`reconcile-target`）**:
   - 復元時点（`restore_point_utc`）より後に旧系で既に外部送信・ACK 確定していた注文を特定し、復元先 DB 上で外部へ再送信することなく完了状態へ補修（Reconcile）します（`INV-03`, `INV-04` の保護）。
5. **再開前の事前検証（`--pre-resume`）**:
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
6. **カットオーバー承認照合と永続ルーティング Epoch の CAS 切替（`resume-target`）**:
   - 承認ファイル（`approval.json`）の SHA-256 と現在 Epoch を検証し、永続ルーティング権威（Routing Authority）の Epoch を `1 → 2` へ原子的に進めます。
   ```bash
   python3 labs/p3/recovery/verify_recovery.py \
     ...（同上）... \
     --check-approval approval.json \
     --current-routing-epoch 1
   ```
7. **受付・配送の再開と最終検証**:
   - 復元先で新規注文の受付・配送・ACK 確定を確認し、旧系が引き続き遮断されていることを含めて `verify_recovery.py`（最終モード）で RPO/RTO 達成を証明します。
   - ローカル環境でのリハーサルは `bash scripts/test-edi-local.sh --p3-recovery` でいつでも再現できます。
