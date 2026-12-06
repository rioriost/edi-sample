# 4. プロトコル拡張・Supply Chain Graph / AI 統制・本番リリース判定ガイド

**[English](en/04-protocols-ai-and-release-governance.md)** | **日本語**

本書は、P4（AS2 / UN/EDIFACT / ANSI X12 プロトコル・マルチセル移行・容量評価）、P5（Supply Chain Graph と HorizonDB AI ガバナンス境界）、および P6（R01–R18 受入判定・3 者承認・段階カナリアリリース統制）の管理・運用方法と、実本番環境へ適用する際の最終チェックリストを説明します。

---

## 4.1 国際プロトコル（AS2 / UN/EDIFACT / ANSI X12）・4 軸 ACK・マルチセル運用（P4: `src/p4_protocol.rs`）

### 1. AS2 1.1、UN/EDIFACT D.96A `ORDERS`、および北米標準 ANSI ASC X12 `850` アダプタ
- **生バイト列に対する MIC（Message Integrity Check）照合**:
  - `verify_as2_and_parse_edifact`、`verify_as2_and_parse_x12_850`、およびフォーマット自動判別機能を持つ `verify_as2_and_parse_order` は、正規化前の**ワイヤー上の正確なバイト列**に対して SHA-256 MIC を定数時間比較し、署名付き MDN（Message Disposition Notification）を生成します。
  - パートナーヘッダに含まれる未認証のテナントヒント（`unauthenticated_tenant_hint`）は信頼せず、必ずサーバー側の認証済み契約（`PartnerAgreement`）からテナントを決定します。
- **UN/EDIFACT D.96A `ORDERS` および ANSI ASC X12 `850`（Purchase Order）の双方向サポート**:
  - **UN/EDIFACT D.96A `ORDERS`**（`parse_edifact_orders` / `format_edifact_orders`）: `UNB`, `UNH`, `BGM`, `CUX`, `QTY`, `PRI`, `UNT`, `UNZ` の各セグメントとトレーラ件数を厳密に検査します。
  - **ANSI ASC X12 `850`（004010/005010）**（`parse_x12_850` / `format_x12_850`）: 北米サプライチェーンで標準的に用いられる `ISA`, `GS*PO`, `ST*850`, `BEG`, `CUR`, `PO1`, `CTT`, `SE`, `GE`, `IEA` の 10 セグメントと管理番号（Control Number）を検証します。
  - いずれの規格も浮動小数点を使用せず、整数マイナー単位の同一 canonical `domain::Order`（`JPY`, `USD`, `EUR`, `GBP` 等）へ正規化されます。

### 2. 4 軸分離 ACK 状態機械（`MultiAxisDeliveryTracker`）
EDI 運用において「HTTP 202 や AS2 MDN が返ったこと」と「相手先 ERP で受注が確定したこと」を混同しないよう、以下の 4 軸を独立して追跡します。
1. **トランスポート受領 ACK**（`AckAxis::TransportMdn`: HTTPS `202 Accepted` / AS2 Signed MDN）
2. **構文・機能 ACK**（`AckAxis::FunctionalContrl`: EDIFACT `CONTRL` / `AckAxis::FunctionalX12_997`: ANSI X12 `997`/`999`）
3. **業務 ACK**（`AckAxis::BusinessOrdrsp`: EDIFACT `ORDRSP` / `AckAxis::BusinessX12_855`: ANSI X12 `855` Purchase Order Acknowledgment）
4. **配送状態**（`DeliveryAxisState`）

- 構文 ACK が `Rejected` の注文に対して業務 ACK `Accepted` を記録しようとした場合や、トランスポート ACK のみで業務確定とみなす遷移は `AckTransitionError` として拒否されます。

### 3. マルチセル移行フェンス（`CellRouter`）とテナント公平スケジューリング
テナントを別セルへ無停止・無重複で移行する際は、`CellRouter` の 4 段階状態機械に従います。
1. `Active`（通常稼働）
2. `Draining`（新規書込を停止し、仕掛り中の配送完了を待機）
3. `Fenced`（旧セルの DB 書込フェンスと外部 Egress フェンスの双方を確立し、最終差分コピーの SHA-256 一致を確認）
4. `Switched`（CAS によりルーティング Epoch を `+1` 更新し、移行先セルでの受付・送信を解放）

また、セル内のワーカーは `FairTenantScheduler`（優先度・テナント別バースト上限付き Weighted Round-Robin）により、特定テナントの大量送信が他テナントの p99 レイテンシを悪化させるのを防ぎます。

### 4. 容量・SLO 評価器（`evaluate_capacity_and_slo`）
- 標準ベンチマーク条件（20 KiB ペイロード、ピーク 2,000 msg/s、60 分持続、p99 受付 ≤ 500 ms・内部処理 ≤ 5,000 ms、セル間インバランス ≤ 15%）を自動判定します。
- **重要**: 単発の負荷試験合格をもって「月次可用性 SLO 99.95% 達成」と誤認させないよう、`monthly_slo_requires_rolling_window_review: true` フラグが強制されます。月次 SLO は実運用期間の SLI とエラーバジェット消費率で審査してください。

---

## 4.2 Supply Chain Graph と AI ガバナンス境界（P5: `src/p5_graph_ai.rs`）

### 1. Supply Chain Graph の順序保証投影と会社間グラント（`INV-06`）
- **連続 Watermark とステージング再構築（`SupplyChainGraphProjection`）**:
  - 台帳イベント（`LedgerGraphEvent`）に順序欠番（Gap）がある間は `gap_buffer` に保持して `contiguous_watermark` を進めず、順序が揃った時点で投影します。
  - グラフが破損・遅延した場合は、`rebuild_tenant_from_ledger_and_switch` により確定済み台帳イベントからステージング領域へ再構築し、原子的に切り替えることができます（目標鮮度 p99 ≤ 60 秒）。
- **会社間グラントと即時失効（`CrossCompanyGrant`）**:
  - バイヤー・サプライヤー間のグラフ横断参照は、明示的なグラント（有効期限・許可注文 ID スコープ付き）が存在する場合のみ許可されます。管理者が `revoke_grant` を実行した瞬間から、当該グラントを用いた参照は `GrantRevoked` で即座に遮断されます。

### 2. HorizonDB AI / Copilot の安全境界（`INV-07`）
- **Fail-Open（基幹 EDI 非阻害）**:
  - `AiGovernanceBoundary::enrich_order_fail_open` は、AI 基盤がタイムアウト・障害・無効化状態であってもエラーを伝播させず `FallbackSkipped` を返し、基幹 EDI の受注・配送を一切止めません。
- **秘密情報フィルタと人間による CAS 承認必須化**:
  - `Bearer `, `SharedAccessSignature`, `password=`, `api_key=` 等の秘密パターンを含むプロンプトは AI 実行前に拒否されます。
  - AI が生成した候補クレーム（`CandidateClaim`）は隔離保持され、確定済みドキュメントの引用照合（Citations）と人間のレビュアーによる CAS 承認（`approve_candidate_claim`）を経ない限り `approved_claims` へ昇格しません。
- **Copilot 読取専用境界（`CopilotReadOnlyService`）**:
  - ポータル／Copilot からのツール呼び出しは `get_order_summary`, `search_tenant_chunks`, `get_graph_lineage` の読取専用 3 操作のみに制限され、`approve_claim`, `write_ledger`, `delete_document` 等の変更系操作はすべて `MutatingToolForbidden` で拒否されます。

---

## 4.3 本番リリース判定・3 者承認・段階カナリア統制（P6: `src/p6_readiness.rs`）

### 1. R01–R18 トレーサビリティマトリクスと地域 DR ゲート
- `TraceabilityMatrix::evaluate_readiness` は、基本設計 §10 に定義された全 18 項目（`R01`〜`R18`）の証跡状態を検査します。
- 基幹 EDI の必須項目（重大度 `P0`/`P1`）に 1 つでも未検証項目がある場合、リリースは `Blocked` となります。
- **地域 DR（`R10`）とグローバル単一リージョン構成の扱い**:
  - 米国・欧州・英国・APAC 等の任意のプライマリリージョンで単一リージョン構成として運用する場合は `DeploymentTopologyScope::SingleRegionPrimary`（または Japan East 向けの互換エイリアス `SingleRegionJapanEast`）を指定することで、P0/P1 の全必須項目が検証済みであれば `R10` を待機扱いとして通過させます。
  - 複数リージョン DR を必須とする構成（`DeploymentTopologyScope::RegionalDrRequired`）を指定した場合は、`R10` の実機証跡（RPO ≤ 900 秒、RTO ≤ 14,400 秒、4 系統照合）が揃うまで `RegionalDrUnverified` で確実にブロックされます。

### 2. 事業・セキュリティ・SRE の 3 者承認（`StakeholderApproval`）
本番展開を開始するには、以下の 3 ロールすべてによる署名付き承認が必要です。
- **Business（事業責任者）**、**Security（セキュリティ責任者）**、**Sre（SRE 責任者）** の 3 者がそれぞれ異なる Principal ID で承認していること。
- 全員の承認が同一の証跡マニフェスト SHA-256（`evidence_manifest_sha256`）に束縛されており、かつ最終証跡採取時刻より後に署名されていること。

### 3. 1 セル限定カナリア展開と自動停止・切戻し（`StagedRolloutController`）
リリースは全セル一括で行わず、以下の段階を踏みます。
1. **CanarySingleCell**: 最初の 1 セルのみに署名済みコンテナ digest を配備し、最小観測期間（例: 60 分）のテレメトリを監視。
2. **ExpandedMultiCell / FullProduction**: カナリア観測期間を無違反で通過した場合のみ、段階的に対象セルを拡大。
3. **HaltedAndRolledBack（自動停止・切戻し）**:
   - カナリアまたは展開中に ① p99 レイテンシ超過、② エラーバジェット Burn Rate 超過、③ 二重業務効果（`> 0`）、④ `UNKNOWN` 配送の無断再送（`> 0`）、⑤ 監査欠落（`> 0`）、⑥ セル移行フェンス違反（`> 0`）のいずれかが検知された場合、即座にロールアウトを停止し、直前の既知の正常な署名済み digest（`previous_signed_digest`）へ自動ロールバックします。

---

## 4.4 フレームワーク導入管理者向け：実本番移行時の最終チェックリスト

本リポジトリのフレームワーク実装（P0〜P6 のコア実装・IaC・検証スイート・閉域/HA/PITR 実機実証）はすべて完了しています。管理者が自組織の本番環境を立ち上げる際は、以下の**環境固有の外部接続・組織設定**を実施してください。

- [ ] **本番 GitHub リポジトリと Entra OIDC フェデレーションの設定**（[`labs/p3/release/README.md`](../../labs/p3/release/README.md)）
  - 組織の正規 GitHub リポジトリの Protected Environment（承認者設定）と、本番デプロイ用 UAMI の Federated Credential（subject/issuer/audience）を紐付け、本番 ACR への署名済みイメージ昇格を有効化する。
- [ ] **実取引先エンドポイントと本番 mTLS / AS2 証明書の登録**（[`labs/p3/secret-rotation/README.md`](../../labs/p3/secret-rotation/README.md)）
  - 取引先と合意した接続先 URL/IP、AS2 Identifier、および商用 CA 発行の証明書を本番 Private Key Vault に登録し、切替窓口で疎通を確認する。
- [ ] **本番 WORM ストレージの保持期間設定と外部監視ホストの接続**（[`labs/p3/audit-worm/README.md`](../../labs/p3/audit-worm/README.md)）
  - 法令・契約に基づく保持期間で WORM コンテナをロックし、独立した監視ホストから定期読戻しタイマーと収集欠落アラートを有効化する。
- [ ] **実当番（On-Call）通知チャネルの接続**（[`labs/p3/audit/sql-queue/README.md`](../../labs/p3/audit/sql-queue/README.md)）
  - 監査通知キューまたは承認済み国内配信経路を運用チームのページング／インシデント管理基盤へ接続し、実当番による署名付き ACK 手順を運用開始する。
- [ ] **（将来オプション）Japan West GA 後の地域 DR 実証**
  - 国内第 2 リージョンで HorizonDB が GA となり、地域 DR を要件に含める場合は、別リージョンへの復元・4 系統照合（目標 RPO ≤ 900 秒 / RTO ≤ 14,400 秒）を実測した上で `DeploymentTopologyScope::RegionalDrRequired` を有効化する。
