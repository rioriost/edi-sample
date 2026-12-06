# EDI Azure デプロイ計画

Status: Validated
Validation scope: Historical, P3 Japan East HorizonDB PITR follow-up `restore` stage only. The lab was removed; this does not authorize another deployment.
recipe.type: azd
PITR outcome: The synthetic Rust EDI restore boundary passed; the dedicated resource group was removed on 2026-12-03 (see §7).
Trial outcome: The synthetic notification trial passed; its dedicated resource group was removed on 2026-12-02 (see §7).
The current subscription and tenant remain the target. The organization centrally exports Activity Log to its dedicated audit tenant. P3 application audit notices use the [HorizonDB queue](../labs/p3/audit/sql-queue/README.md). The prior Private Blob foundation remains a separate, unstarted optional trial; its validation record applies only to that trial.
The prior Service Bus split lab is removed. Its inherited diagnostics target a West US 2 workspace, outside the domestic-only requirement. Live idempotence remains unproved. See §7.
The P3 SQL diagnostic `p3-sqldiag-20261201t0156z` failed live closure and was removed. Do not reuse its run or approval (§7).

2026-11-26 | [基本設計 v0.4](../docs/horizondb-edi-design.md)

**P1 判定（2026-11-27 JST）**: 管理プレーンの実配備・再適用は合格。検証専用 RG は削除済み。VNet 内からの SQL 接続、Azure 上の EDI 処理、HA/DR、負荷、GitHub 上の CI/CD は未検証。

**P2 ローカル（2026-11-27 JST）**: 2 テナントの HTTPS 受付から PostgreSQL 17・模擬配送・認証付き HTTPS ACK までを検証。Lean による照合、強制停止・通信断からの復旧、TLC の有界モデルでの安全性と条件付き活性を確認。P2 全体の判定は未完了（[範囲と再現手順](#8-p2-ローカル実装と検証)）。

**P2-SQL（2026-11-27 JST）**: Japan East の HorizonDB で Private Endpoint 経由の TLS 1.3、非管理者マネージド ID 2 個のテナント分離、同一入力による azd/Bicep 再適用の冪等性を確認。専用 RG は削除済み。Mac Studio の公開経路は TCP 5432 のタイムアウト箇所を特定できず、P2-SQL 全体は未完了（[証跡 §9](#9-p2-azure-データプレーン検証計画)）。

**P2 messaging（2026-11-27 JST）**: Japan East の Blob／Service Bus で 2 テナントの SDK 実機試験と同一入力の再適用に合格。専用 RG は削除済み。Rust・HorizonDB・HTTPS/ACK の結合と障害復旧はこの単体ラボの対象外（[証跡 §7](#7-validation-proof)）。

**P2 E2E 初回（2026-11-28 JST）**: 専用 `rg-edi-horizondb-p2-e2e` の初回配備と直後の管理プレーン照合は合格。承認期限超過のため実機試験と再適用は未実施のまま打ち切り、別承認で専用 RG を削除（[証跡 §7](#7-validation-proof)）。

**P2 E2E 再実行（2026-11-28 JST）**: `foundation`／`full` の azd/Bicep 配備と、2 テナントの Private Link 経由の EDI 結合・障害注入試験が合格。未説明の構成指紋差が残ったため再適用は見送り。承認済みの専用 RG を削除し、ARM と Azure Resource Graph で残存 0 件を確認。結合環境の再適用と VNet 外からの TCP 5432 対照試験は未完了（[証跡 §7](#7-validation-proof)）。

**P2 判定（2026-11-28 JST）: 非公開の結合試験は合格。公開経路の拒否の特定が未達。** Japan East の再試験では、同一入力の azd/Bicep 再適用後も権限・設定・リソース ID が同一。2 テナントで既存の合成取引 6 件を重複効果なく再送し、新規 2 件が ACK まで到達した。今回の専用 RG は削除済み。別ラボの公開 TCP 5432 試行では正の対照が前後とも成功し、HorizonDB の公開アクセス無効を確認したが、writer へのタイムアウトの拒否点は特定できなかった。P2 全体は未完了（[証跡 §7](#7-validation-proof)、[残条件 §9](#9-p2-azure-データプレーン検証計画)）。

**P3 監査と資格情報（2026-11-28 JST）**: Japan East で、Rust → HorizonDB → 一日ロック済み WORM の結合、監査 DDL の再適用、Private Key Vault の合成 secret・X.509/mTLS の切替・切戻し・旧版拒否に合格。実取引先の証明書・通知、GitHub 承認/OIDC は未完了（[証跡 §7](#7-validation-proof)、[残条件 §10](#10-p3-ローカル準備と実機の残条件)）。

**P3 復旧（2026-11-28 JST）**: Japan East の同一リージョン PITR と、閉域・TLS 1.3 での計画 writer 切替後の SQL 書込再開に合格。切替はゾーン 2→1、成功応答 276 件の欠落・二重効果は 0 件。失敗を挟んだ SQL 成功応答の間隔は 9.031 秒。Rust EDI 全経路の切替と、同一リージョン復旧での EDI 全体の RPO/RTO は未検証（[証跡 §7](#7-validation-proof)）。

**P3 PITR 追試（2026-12-03 JST）**: Japan East の HorizonDB を別クラスタに時点復元し、Rust の合成 EDI で指定時点前の 2 件を保持、後の 2 件を除外した。復元適用開始から読取照合の受領まで 17 分 41 秒。EDI 全体の復旧時間ではない（[証跡 §7](#7-validation-proof)）。

**P3 同一リージョン PITR・4 系統復旧照合と新規 HTTPS ACK 実測（2026-12-06 JST）**: Japan East の `rg-edi-horizondb-p3-ha-pitr`（`p3-pitr-live-20261205-r1`、`run_id = 88ae6d7d-e83a-408b-9827-ad16d314b2a3`）で source（`azhdp3haevfcl6a4o53xe`）から restore（`azhdp3restoreevfcl6a4o53xe`、復元点 `2026-12-05T13:52:48Z`）へ復元し、旧受付・旧 DB・旧送信の遮断、4 系統（SQL・Blob 原文・監査 WORM・取引先）の実読戻しと補修、永続 epoch `1 → 2` の比較付き切替、新規 HTTPS 注文から機能 ACK（`deliveryId: b6707909-9d01-4347-93f4-d35e67d6f89f`）確定までを実機完走。v2 判定で **RPO `0.0` 秒（目標 ≤ 300 秒）、RTO `3,079.332218` 秒（目標 ≤ 3,600 秒）**を達成し、専用 RG は完全撤去済み（[証跡 §7](#7-validation-proof)）。

**P3 管理 SQL 診断・EDI HA 7 台閉域起動検証・空 Stamp 24 時間観測の実機完走と全資産の完全撤去（2026-12-06 JST）**: Japan East の `rg-edi-horizondb-p3-sql-diagnostic`（`p3-sqldiag-20261205t0920z`）で閉域 PG17 カタログ観測と再適用・ランタイム閉域再起動を完走・撤去し、続く `rg-edi-horizondb-p3-edi-ha`（`p3-ediha-20261206t0107z`）で組織ポリシー下の自動設定（`setByPolicy-MCAPSGovernance`・PE サブネット NSG）を整合のうえ `foundation` → `dependencies` → `full`（7 台並列導入）→ `closed`（7 台閉域起動検証 `closed-boot-readbacks-verified`）を実機完走して完全撤去した。さらに空 Stamp `r3`（`dbt-20261204t1152z-bc6c-empty-20261205-r3`）も初回（`initial`）・中間（`interim`）・24 時間後（`final`、`final-controls.json` SHA-256 `552a4963cc95af43e9d1cfb6fc88506fbb756332c8046d356977e5240e25a1d0`）の統制観測すべてに合格して自動撤去（`teardown_verified`、`live-run.jsonl` SHA-256 `477edebc320aeccebc09580489be215a2ba04f9fb71593098ad8ad63057615c5`）を完了。WORM ラボを含む全 10 専用 RG の不在・論理削除 Key Vault 0 件・サブスクリプション deployment 全 103 件の削除を確認し、現行サブスクリプション内のプロジェクト資産が **0 件**であることを確認した。

**P4・P5・P6 ローカル実装と E2E 受入検証（2026-12-06 JST）**: P4（AS2 1.1／UN/EDIFACT D.96A `ORDERS` 20 KiB アダプタ、MIC 検証、4 軸分離 ACK 状態機械、マルチセル移行フェンス、テナント公平スケジューラ、容量・SLO 評価器 [`src/p4_protocol.rs`](../src/p4_protocol.rs)）、P5（Supply Chain Graph 順序保証投影・ステージング再構築・会社間グラントと即時失効 `INV-06`、HorizonDB AI 統制・候補クレーム承認境界・Fail-Open 境界・読取専用 Copilot 境界 `INV-07` [`src/p5_graph_ai.rs`](../src/p5_graph_ai.rs)）、および P6（基本設計 §10 `R01`〜`R18` トレーサビリティ・未達必須条件の遮断、事業・セキュリティ・SRE 3 者承認検証、1 セル限定カナリアからの段階展開と閾値逸脱時の自動停止・切戻し統制 [`src/p6_readiness.rs`](../src/p6_readiness.rs)）を実装し、E2E 受入試験 [`tests/p4_p5_acceptance.rs`](../tests/p4_p5_acceptance.rs) と単体試験 17 件すべてに合格。

## 1. 対象、制約、構成

- 新規実装。作業開始時に存在したのは設計と説明資料のみで、Git リポジトリ、アプリ、IaC、実行済み CI/CD はない。
- 最初は非本番の単一セルで HorizonDB の管理プレーンを検証する。本番設計は 1,000 テナント・日量 1,000 万件・ピーク 2,000 件/s を仮置きし、P4 で見積もりを更新する。非本番の結果を本番性能に外挿しない。
- Rust API/worker/job を Azure Container Apps に置き、HorizonDB writer、Blob 原文、Service Bus、ACR、Key Vault、Monitor を組み合わせる。試験用は最小構成、本番は Private Link 対応 SKU とゾーン冗長を選定。外部接続は HTTPS の合成取引から始め、AS2/その他のプロトコル、追加セル、AI は後続フェーズとする。
- Azure リソースは azd/Bicep。`azure.yaml`、`infra/main.bicep`、`infra/main.parameters.json`、セル等の Bicep modules を作る。AVM の azd 向け pattern → resource/utility の順に評価し、採用版を固定。HorizonDB は対応 AVM がない場合に公式 ARM schema と provider の実測から Bicep module を定義する。
- 合成データのみ。既存リソースの変更、外部取引先への送信、公開 DB、許可されていない GitHub リポジトリへのアップロードは行わない。

## 2. フェーズと完了 Criteria

| ID / 依存 | 実装・担当 | 完了 Criteria（すべて必須） |
|---|---|---|
| P0 / なし | 設計・プラットフォーム・セキュリティ: 契約/運用要件、対象環境、構成、費用、脅威モデル | HorizonDB の API・SKU・リージョン、Policy・RBAC・クォータを確認。クォータの値を取得できない場合は契約側の制限有無を確認し、provider validation と別途の作成承認を必須にする。サブスクリプション、地域、リソース/費用/時間上限と片付け方をユーザーが承認。規格適合・データ所在・CMK・SLO/保存は未合意なら本番のみブロック |
| P1 / P0 | IaC・CI・試験: HorizonDB/private network の小規模基盤、CI の静的検証・IaC CD の雛形 | Bicep build/lint、Azure preview、承認済み隔離 RG への実配備が成功。クラスタ/プールと許可した認証方式が `Succeeded`、public access 無効、Private Endpoint `Approved`、DNS link/zone group の構成一致。同じ条件で再 provision し、リソース ID・構成に差がなく、二度目の差分で想定外の作成・削除・変更が 0 件。Azure 運用証跡を保存。これは管理プレーン試験であり SQL 接続・HA を証明しない |
| P2 / P1、P2 のローカル実装は P0 後に並行 | DB・アプリ・検証: RLS/台帳、Rust core、Blob/Service Bus、HTTPS から模擬相手先までの縦切り、Lean/TLA+ | VNet 内から Azure HorizonDB に Entra + TLS で接続し、権限不足/越境/公開経路は拒否。2 テナントの合成取引で INV-01～05/08、receipt→原文・DB・outbox→配送→ACK の相関を実証。再送・競合・commit/送信前後の停止シナリオごとに二重業務効果 0、非冪等先への UNKNOWN の無断再送 0。Lean/TLC/SQL trace の結果を保存 |
| P3 / P2（ローカル準備は SR 回答待ちと並行） | SRE・セキュリティ・リリース: OIDC/Policy、監査、証明書ローテーション、ゾーン HA、同一リージョン PITR | GitHub 環境承認と OIDC を実行し、同一 digest の昇格・切戻し、旧版互換 migration、失敗時の自動停止を実証。監査イベントが WORM に到達し、再現試験で欠落・秘密値・原文露出 0。サンプルは現行環境の HorizonDB キューで監査滞留・収集障害の各通知を重複なく受領する。本番の通知経路は別途、同じ ID の認証済み当番 ACK を確認。Private Endpoint/DNS、鍵更新、writer failover 後の実 EDI の受付・配送再開、同一リージョンでの隔離 PITR、旧 egress fence と復旧照合を試験。同一リージョンの EDI 復旧で承認された RPO/RTO を測定して達成し、Critical/High の未処理所見 0 |
| P4 / P3 | プロトコル・容量: AS2/EDIFACT 優先の相互運用、他規格と ERP は契約順、複数セルと負荷 | 優先取引先の合成データで署名/MIC、別軸 ACK、エラー/再送規則を確認。20 KiB でピーク 2,000 件/s の 60 分持続試験、p99 受付 ≤500 ms・内部処理 ≤5 s、セル偏り・再配送・実コストを記録。セル追加・移動で INV-01～04 とフェンスを維持。99.95% 月次 SLO は負荷試験で証明せず、合意した観測期間の SLI とエラーバジェットをリリース会議で審査 |
| P5 / P2、機能の本番公開は P3 後 | Graph/AI: AGE、検索、Foundry、Copilot。EDI 本番化のクリティカルパス外 | 機能別 readiness、INV-06/07、失効・削除・watermark、無権限の読み取り/書き込み 0、p99 graph freshness ≤60 s を確認。プレビュー不採用でも基幹 EDI が稼働し、利用承認と評価結果が揃った機能だけを公開 |
| P6 / P4、公開する場合のみ P5 | 本番準備: 運用移管と段階リリース | 事業・セキュリティ・SRE が[基本設計 §10](../docs/horizondb-edi-design.md#10-レビュー指摘と受入条件のトレーサビリティ)の重大度 P0/P1 の証跡、契約、費用、SLO、監査、復旧方針を承認。地域 DR に依存する本番構成には、別途の設計判断・実機検証・承認が必要。1 セルの限定公開から増やし、閾値逸脱時は停止・切戻し。未達の必須条件を完了扱いにしない |

**Azure 地域 DR（P6 完了後の任意項目）**: Japan West の HorizonDB は未 GA のため、Azure 上の地域 DR は未実施。P3 から P6 までの共通の完了条件には含めない。P6 完了後かつ Japan West の GA 後に、国内復旧先と復旧方式の適格性を確認し、別途承認を得た場合のみ[基本設計 §9.5](../docs/horizondb-edi-design.md#95-復旧と切戻し)の受入条件で実測する。地域 DR に依存する本番構成は、この検証と承認まで対象外とする。

### 並列化と統合

P0 で environment/cell ID、Bicep module I/O、認証 role、SQL/イベントの schema、テスト fixture を共有契約として固定する。各エージェントの変更範囲を分け、Git リポジトリ準備後は独立ブランチ/PR で統合する。

| トラック | 編集範囲 | 並列に進める内容 |
|---|---|---|
| A: プラットフォーム | `infra/`, `azure.yaml` | Network/HorizonDB を先行し、Blob/Bus/ACA は module 単位で分担 |
| B: データ/ドメイン | `db/migrations/`, `core/`, `spec/lean/` | DB の不変条件と Rust/Lean を fixture で照合 |
| C: 取引実行 | `adapters/`, `src/` | HTTPS・worker・模擬取引先。A/B の実体はローカル adapter で代替して先行 |
| D: デリバリー | `.github/workflows/` | OIDC/承認、IaC CD と App CD、証跡の保存。環境の変更は統合後のみ |
| E: 検証/SRE | `tests/`, `spec/tla/`, 運用 runbook | 不変条件、障害・監査・DR の試験を先に定義。他トラックの成果を実機で横断検証 |

統合担当が共有契約、順序、criteria の証拠を取りまとめる。クラウド操作を各担当に分散せず、対象環境の承認とデプロイは一人/一つの CI 経路に限定する。移行、更改、DR 演習も同一環境では直列化する。

## 3. 初回の Azure 実機検証（P1）

**作成承認済み（2026-11-27 JST）**: Mac Studio から確認済みの非本番サブスクリプションの `japaneast` に、専用 RG `rg-edi-horizondb-lab` のみを新規作成し、再適用を検証する。検証終了・失敗時は事前承認済みの範囲で新規専用 RG を片付ける。

**検証した構成**: 新規専用 RG に HorizonDB PostgreSQL 17、Intel Generation 1、2 vCore、writer 1 ノード、HA/AI/geo backup 無効、public access 無効、サービス管理鍵。Entra-only とし、初回計画では Azure CLI のユーザーを専用クラスタの管理 principal に指定。VNet/Private Endpoint/DNS を構成する。GA サービスと区別して管理 API を `2026-10-01-preview` に固定。

| リソース | 初回の必要数 | 観測・開始条件 |
|---|---:|---|
| 専用 RG | 1 | 空の専用 RG。環境名、所有者、失効日時をタグに付け、サブスクリプションとスコープを確認 |
| `Microsoft.HorizonDb/clusters` と子リソース | 新規 cluster 1、pool 1、2 vCore、Entra 認証と管理 principal | provider 登録済み、Japan East に既存 cluster 4、追加後は 5 の想定。Capabilities で 17、Intel 2 vCore を確認。ユーザー申告は「クォータ制限の設定なし」。`az quota list` は `BadRequest` のため Azure サービス既定の上限・空きは未観測。preview/validation でエラーなら中止し、作成が実容量の最終確認となる |
| VNet と subnet | 各 1 | Japan East の VNet 利用 3 / 上限 1,000、追加後 4。新規 VNet の subnet は 1 / 上限 3,000 |
| Private Endpoint | 1 | Japan East の利用 4 / 上限 65,536、追加後 5 |
| Private DNS zone/VNet link/zone group | 各 1 | ARG 観測のゾーン 4、追加後 5 / [上限 1,000](https://learn.microsoft.com/azure/dns/private-dns-privatednszone#limits)。新規 zone の VNet link は 1 / 上限 1,000。既存共有ネットワークや DNS は変更しない |

ユーザー指定の費用上限は 3,750 USD。初回稼働は最大 4 時間に限る。2026-11-26 の [Retail Prices API](https://learn.microsoft.com/rest/api/cost-management/retail-prices/azure-retail-prices) の Japan East 従量メーターで、HorizonDB の compute は約 32.66 円/vCore 時間。2 vCore × 4 時間で約 261 円（compute のみ、税・契約等は別）。[HorizonDB](https://azure.microsoft.com/pricing/details/horizondb/) のストレージ/バックアップ、Private Link/DNS と終了処理までを含めて初回規模を制限する。Azure Budget/通知はハード上限ではない。P2 以降の compute、broker、ストレージ、復旧先は別の見積もりと承認を要する。

**Policy と資格情報**: Azure MCP の Policy 照会は `403`、Mac Studio の Azure CLI で代替し、Defender の SQL/オープンソースデータベース向け組み込み initiative 3 件を確認。実行前の provider validation / what-if で対象への影響を確認する。azd は専用 `AZD_CONFIG_DIR` で `auth.useAzCliAuth` を有効にし、Azure CLI 認証を再利用する。共有の既定設定は変更しない。ローカル環境値は Git から除外し、管理者識別子は標準ログに出さない。

1. 対象 subscription/location/RG、Policy、費用上限、終了時刻とクォータ確認結果を記録。azd environment と `az account` の対象を照合し、既存 RG との衝突で中止する。
2. Bicep lint/build と `azd provision --preview`。想定外の操作を中止し、Azure 側の差分と対象を承認してから `azd provision` を実行する。
3. ARM GET で成功状態と期待設定を記録。リソース ID と構成を記録して再 preview・再 provision し、no-op を確認する。再適用は `azd provision --no-state` を使用し、azd の変更なしキャッシュを回避する。SQL/RLS、DR と負荷は後続 gate で、一切合格扱いにしない。
4. 証跡を秘匿化して保存し、残置または専用 RG 削除を明示承認で実施。削除時は対象 RG の一覧・タグ・サブスクリプションを確認してから削除し、消滅と課金対象の残存有無を確認。既存 4 cluster には触れない。

中止条件は対象/名前の不一致、クォータ/Policy/権限のエラー、公開アクセス要求、想定外の追加/削除、予算/時間超過、デプロイの未確定状態。タイムアウトは Azure 側の処理を取り消すとは限らないため、deployment state と作成済みリソースを確認する。

## 4. 証跡の記録とアクセス

実施時は日時（UTC）、環境、commit/digest、テスト case/INV ID、Azure deployment/correlation ID、期待値、実測結果、判定と担当者を検証報告またはアクセス制御された CI artifact に残す。個人情報・資格情報・取引データは記録しない。

**静的ロール確認**: P1 は Azure RBAC role assignment や実行 ID を新設しない。HorizonDB の管理 principal は承認済みのユーザーを専用クラスターの子リソースにのみ指定。名前解決に必要な Entra object ID は ARM リソース名（資格情報ではない）に含まれるため、what-if では差分の件数・種類のみ表示し、principal 名は `securestring` を使う。GitHub 用の Azure RBAC/OIDC 設定は実機デプロイと分離する。

## 5. GitHub Actions の有効化

[Infrastructure CI](../.github/workflows/infra-ci.yml) はプルリクエストと `main` で Azure 認証なしに Bicep を lint/compile し、生成した ARM の構成とスコープを検査する。[Infrastructure CD](../.github/workflows/infra-deploy.yml) は保護された `main` の手動実行用。新規 lab の作成または既存 lab の変更なしだけを許可し、変更なしの場合はデプロイを送らない。既存環境の更新や本番リリースはこの workflow の対象外。実際の再適用試験は、作成承認後に `azd provision --no-state` で別に行う。

1. 承認済み GitHub リポジトリに `lab-infra-plan` と `lab-infra` environment を作る。両方を `main` に限定し必須レビュアーを設定。適用側では自分のデプロイの承認を禁止する。それぞれ別の user-assigned managed identity に `repo:<OWNER>/<REPO>:environment:<ENVIRONMENT>` の OIDC federation（issuer `https://token.actions.githubusercontent.com`、audience `api://AzureADTokenExchange`）を設定。
2. `lab-infra-plan` の ID は Reader とサブスクリプションスコープでの `Microsoft.Resources/deployments/whatIf/action` に限定。`lab-infra` は専用非本番環境で、サブスクリプションデプロイ・RG 作成とテンプレートに列挙した HorizonDB/Network の書込だけを許可するカスタムロールを管理者が設定・検証する。権限の割当/削除や provider 登録、リソース削除は許可しない。既存の組織ポリシーで専用スコープを確保できない場合は apply を有効にしない。
3. 両 environment に `AZURE_SUBSCRIPTION_ID`、`AZURE_TENANT_ID`、`AZURE_LOCATION=japaneast`、`AZURE_ENV_NAME=edi-horizondb-lab`、`AZURE_HORIZONDB_ADMIN_PRINCIPAL_TYPE`、`AZURE_LAB_EXPIRES_AT`（4 時間以内の同一 UTC 期限）を設定し、`AZURE_CLIENT_ID` は各 ID の値とする。`AZURE_HORIZONDB_ADMIN_OBJECT_ID`、`AZURE_HORIZONDB_ADMIN_PRINCIPAL_NAME`、`AZURE_LAB_OWNER` はログの露出を避けるため環境 Secrets に保管する（Azure に接続する秘密鍵やパスワードは不要）。両環境の構成値が一致しなければ適用を停止する。期限タグは自動削除ではないため、片付けの承認と担当を別途確定する。
4. `apply` 無効でプレビューし、表示される差分と fingerprint を確認。作成が承認された実行でのみ `AZURE_LAB_APPLY_ENABLED=true` と `apply` を使う。適用側が Azure の差分を再計算し、不一致、見慣れない変更、スコープ違いを拒否する。what-if と適用は不可分ではないため、実行中は Azure 側でも人・別パイプラインによる同対象の変更を止める。

本ワークスペースは GitHub リポジトリに接続されていないため、OIDC federation、環境保護、リモート CI/CD は未設定・未実行。既存ラボに対して実機で観測した ARM what-if の差分（§6）は、現行の CD ゲートでは適用を停止する。手動試験で行った差分の照合を CI の許容ルールには追加していない。

## 6. P1 Azure 実機検証結果

| 操作（UTC） | Azure deployment / correlation ID | 結果 |
|---|---|---|
| 修正版の新規配備、2026-11-26 23:37:36–23:56:30 | `edi-horizondb-lab-1795736260` / `7f91dbf2-4292-4637-9cdb-1ea8b6f0994d` | `Succeeded`。HorizonDB とネットワークの両子デプロイが成功 |
| 同一構成の再適用、2026-11-26 23:59:50–2026-11-27 00:05:58 | `edi-horizondb-lab-1795737595` / `9d7d1402-6e2c-4c0c-ac07-5c422b35cd5f` | `azd provision --no-state` が `Incremental` で実行され、`Succeeded`。テンプレートハッシュ `9285666535329799533` と入力値は同一 |
| 片付け、2026-11-27 00:07:33–00:09:51 | `rg-edi-horizondb-lab` | 対象のタグとリソース一覧、デプロイの終了状態を確認して専用 RG のみ削除。`az group wait --deleted` 完了後、`az group exists` が `false` |

- **構成確認**: PostgreSQL 17、2 vCore、writer 1 ノード、公開アクセス無効。Entra 認証有効、指定の管理者とパスワード認証無効を確認。`passwordMethod` の GET は `provisioningState` を返さないため、状態値は GET、処理の成功は ARM deployment operation で確認した。RG と配下への直接 RBAC 割当は 0 件。
- **Private Link**: writer 用 Private Endpoint は `Approved`、DNS zone group は指定のゾーンを参照し、VNet link は `Completed`・自動登録無効。Private DNS の A レコードと Private Endpoint が所有する NIC のプライベート IP は一致した。VNet 内クライアントからの名前解決や SQL 接続は未試験。`azd show` にアプリのエンドポイントはない。
- **べき等性**: 再適用前後で直接 ARM GET スナップショットはバイト単位で一致（SHA-256 `5d0386057a221a9972891e06cb6d090e3aba60cd245eab40376d356f6f3642d2`）。ARM Provider what-if の全 12 ID（宣言した 11 件と自動生成 NIC 1 件）と構成も一致。生の差分は前後とも `NoChange` 4、`Modify` 7、`Ignore` 1、`Create` / `Delete` 0。`Modify` はサービス既定値・読み取り専用値・未展開の `securestring` 式・DNS 子リソースのメタデータに限られ、実値と入力、参照先、再適用後の値を照合して未説明の構成変更 0 件を確認した。DNS の ETag 更新と what-if 上の NIC `kind` の省略は実設定の変更ではなく、NIC は直接 GET で `Regular` / `Standard` を確認した。

## 7. Validation Proof

**開発・テスト Service Bus `namespace` 事前検証（2026-12-04 08:50 JST）**: 現行 subscription の有効な割当 22 件と承認済み West US 2 workspace の正規 ID／`Succeeded` を照合。固定 `development-test` の専用 RG 不在、隔離 azd preview、Bicep 0.49.2 lint/build、独立 ARM Provider validation が成功（検証 4 件、診断 0、template hash `706770099320722046`）。完全 what-if は専用 RG と `sb-edidev-oe5czqyli4j22`／network rule set の `Create` 各 1 件だけ。公開／ローカル認証／trusted bypass の無効と RBAC 不在を照合。遅延する承認済み `allLogs` は配備後に別途照合する。完全 what-if SHA-256 `68f7ca9e97d381b55e64a496173e0ecea4aa2dc6adbbb92d3bd57eee3abeb5df`。`private-route`／`queue-rbac` の証明ではない。

**`namespace` の配備（08:52 JST）**: `azd provision --no-state --no-prompt` で `edi-horizondb-devtest-bus-1796341863` が `Incremental/Succeeded`。テンプレートハッシュと入力、専用 RG の資産一覧、名前空間と network rule set の公開アクセス無効、ローカル認証・trusted bypass 無効、TLS 1.2 以上、Private Link の group `namespace` と単一の必須 DNS ゾーンを ARM で照合した。診断設定は直後の一覧では 0 件。

**開発・テスト Service Bus `private-route` 事前検証（08:53 JST）**: 同一の Bicep lint/build 済みテンプレート（`706770099320722046`）、隔離 `azd provision --preview --no-state --no-prompt` と独立 Provider validation（`Succeeded`、12 件、診断 0）。`FullResourcePayloads` の完全 what-if は §10 の正確な `Create` 11 件と既存 RG／名前空間の変更なし `Ignore` 2 件だけ。接続先の namespace ID／group、専用サブネットと DNS 参照、既定の外向きアクセス無効を照合。RBAC、削除、既存設定の変更はない。what-if SHA-256 `c12a2a28b041ff31b0667976437997934de1d400c97fbb78e56d58b5677c9d6a`。配備の直前には承認済み診断設定の実読戻しを別途必須とする。

**`private-route` の診断ゲート（09:02 JST）**: `setByPolicy-MCAPSGovernance` が 1 件だけ作成され、`allLogs` が有効、承認済み West US 2 workspace の正規 ID と一致することを独立 ARM GET で確認。ポリシーは `allLogs` だけを宣言し、ARM が返す個別の `audit` と `AllMetrics` は無効、追加宛先なし。組織ポリシーは未変更、実ログの取込は未試験。診断設定読戻し SHA-256 `b9ef5e2d793ed1e8c93c043a21dae4607cee21eb226e6cb23b054c725794b9ab`。09:01 JST に取得した完全 what-if は同一バイト、隔離 azd の入力と再ビルド済みテンプレートも前述の証跡に一致した。

**`private-route` の配備（09:05 JST）**: `edi-horizondb-devtest-bus-1796342595` が `Incremental/Succeeded`。入力、テンプレートハッシュ、両側の Private Link 承認、隔離サブネットと専用 NIC、DNS リンク／A レコード（`10.77.0.4`）、2 キューの設定と 4 UAMI の相異なる principal ID を ARM で照合した。通常インベントリ 10 件、追加接続・トピックなし。キュー／名前空間／RG の直接割当と、4 プリンシパルへの割当はともに 0 件。ホスト接続やメッセージ送受信は実施していない。

**開発・テスト Service Bus `queue-rbac` 事前検証（09:06 JST）**: 隔離 azd preview、Bicep 再ビルドおよび独立 Provider validation（`Succeeded`、5 件、診断 0、template hash `706770099320722046`）。完全 what-if は正規の 4 principal ID に対する `outbox-a`／`outbox-b` の Data Sender／Receiver の `Create` 各 1 件だけ。割当 ID・対象キュー・組込みロール・principal ID を照合し、Provider 投影で省略される `principalType` はテンプレートで `ServicePrincipal` と確認した。広域付与・他資産の変更・削除なし。入力 SHA-256 `0d00f3d53b6ec15edbe51eaa14b2845dc64445768c467f459abb97ba82034cf9`、完全 what-if `e39942be593034b752e857d582531927c2344969feda4e3e9ccd931e47f1a8eb`。

**`queue-rbac` の配備（09:07 JST）**: `edi-horizondb-devtest-bus-1796342851`（correlation `e2d6931b-16a3-afef-287e-17331fa1730f`）が `Incremental/Succeeded`。テンプレートハッシュと固定入力が一致。ARM の両キュー直下に承認済み割当が各 2 件だけあり、4 ID の割当はそれぞれ目的の 1 件のみ。RG／名前空間への直接割当なし。配備後もネットワーク、キュー、診断設定の読戻しは合格。通常インベントリ 10 件の SHA-256 `1a31d7da8b4a3046862e68c94e3ba150fd6bb3a467e15bb663dde12365962754`。`azd show` はアプリなし、接続名は名前空間の ARM GET で確認。原本と検証ワークフローはセッションの `files/devtest-bus-20261204/` に保全。

**Service Bus 単体ゲストの配布候補の確認（2026-12-04 09:29–09:31 JST、適用なし）**: 追加するアップロード用 Managed Disk 案は ARM Provider validation／完全 what-if が `Succeeded`。差分はディスク（`publicNetworkAccess=Enabled`／`networkAccessPolicy=AllowAll`、Entra 認証必須）と、同ディスクに限定したアップローダー用 RBAC 割当の各 1 件の `Create`。承認済みの5資産の範囲外であり、管理面の結果は SAS 発行・転送の可否、VM の配備や実効診断先を証明しない。配備履歴に同名の記録は 0 件。完全 what-if SHA-256 `4b91b56e783af1e8d0309ac76284c2f65dec6c71450acd322ef5fbeaeeaa6c4d`。独立 ARM 読戻しでは既存 10 資産、PE `10.77.0.4`、2 キューと4個のキュー単位 RBAC、承認済み West US 2 宛の `allLogs` が維持されていた。診断設定 SHA-256 `b9ef5e2d793ed1e8c93c043a21dae4607cee21eb226e6cb23b054c725794b9ab`。原本はセッションの `files/devtest-bus-runner.IKHQEp/` に保全。これはゲスト工程の `Validated` や送受信の合格ではない。

**IMDS 配布候補のオフライン適格性と初回配備（09:44–09:48 JST）**: 固定 SDK SHA-256 `4f26742c8b356bb3bfc78c43759aac9b24ef7a60bedf48c93fa0454af6fb49c2`。署名済み Ubuntu amd64 で全25フレームの再構成と SDK の起動前チェックが合格（端末記録 SHA-256 `22f965b176e0263eaa78229a11a538f63dd7c4ac4ab9748e32470eb9fe8576ce`）。最初の `held` 配備は Provider 事前検証で検出されなかった `SecurityRuleInvalidAccessType` で停止し、試験用5資産は全て不在。`AzurePlatformDNS` と `AzurePlatformIMDS` のタグは明示的な拒否専用のため、これらの `Allow` 規則を除く。必要な [Azure プラットフォーム通信](https://learn.microsoft.com/azure/virtual-network/network-security-groups-overview#azure-platform-considerations)は標準のホスト経路を使い、明示的な NSG の許可は PE `/32:443` のみとする。その他の経路付き通信の拒否と既定の外向きアクセス無効を維持する。

**閉域ゲストの実機 `held` と SDK 転送の打切り（09:50–09:55 JST）**: 修正版の Bicep lint/build、隔離 azd preview、独立 Provider validation／完全 what-if は合格（テンプレート SHA-256 `2ff23192f0c361957428b04bbb3b20a0c7ea2df0b7d4f9123ac2cbd7ebbd5bb5`、what-if `6bd09e2e4f8870dbc1a166bc91264e4597cd090cda90c641900ed24a3af334f7`）。`edi-bus-probe-compact-1796345389` は `Incremental/Succeeded`。ID なしの VM、実効サブネット NSG の PE `10.77.0.4:443` 以外の経路付き通信の拒否と、Network Manager の拒否専用 IPv6 ルール、Azure マネージド Boot diagnostics を独立読戻しした。第1フレームは 30.80 秒で正しい受領を確認。第2フレームは ARM `userData` が固定バイトと一致したが、40 秒の上限内に受領を観測できず停止した。09:55:25 JST の事後シリアルに、同じ run／boot の第2フレームのハッシュ一致受領が遅れて現れた（SHA-256 `d4595a453ade203966975c678676cbc770bd36c280a73ec83cf7d91bfeeb2947`）。遅延が IMDS 反映、ゲスト処理、診断反映のどこで生じたかは分離できていない。追加転送、`release` の検証・配備、ID 付与、Service Bus のデータ面操作はなし。原本は `files/devtest-bus-runner.IKHQEp/` に保全。

**試験資産の撤去とブローカーの再確認（09:56–09:57 JST）**: VM の割当を解除し、VM・OS ディスク・NIC・NSG・追加サブネットの5 ID が ARM で不在と 09:56:48 JST に確認。独立読戻しでは既存10資産、4 件のキュー単位 RBAC、Private Endpoint／DNS と承認済み West US 2 宛の `allLogs` が維持されていた。事前・事後の27件の ARM 読戻しは VNet と既存サブネットの ETag を除き一致（一覧の並び順は比較対象外）。診断設定 SHA-256 は `b9ef5e2d793ed1e8c93c043a21dae4607cee21eb226e6cb23b054c725794b9ab` のまま。両キューの管理面 Active／DLQ は各 `0/0`。空キューの実証ではなく、purge やログ取込の検証は実施していない。

**再試験の閉域 SDK 搬入（10:07–10:35 JST）**: 隔離 azd preview、Bicep lint/build、独立 ARM Provider validation／完全 what-if は試験用4宣言と付随する OS ディスクだけを確認。テンプレート SHA-256 `26b0ad08b085c443510017b58f670300966f15ed92124425794975d23c3bff47`、`held` 完全 what-if `97513db83917df7dd6efbdb7a7418ea06d1f0050b0527a8d9ebd3ddfb76f2723`。`edi-bus-probe-retry-1796346419` の成功後、ID なしの VM、実効 NSG、マネージド診断を読戻しした。第12フレームで診断 CLI 読取りを中断したが、再読取りで元の VM／boot の連続12件と ARM の最終フレームを照合し、再送も全体期限の延長もせず第13フレームから続行。最初の書込みから `EDI_BUS_GUEST_HELD` の確認まで 1,557.29 秒で、全24フレームの順序・各ハッシュ・全体ハッシュ・SDK インポートが一致。証跡 SHA-256 `b037af060a0782842b36de2c2df604c17b74c1d3874955e4c382f06f36f5d8c8`。各フレームが例外なく90秒以内だったことの証明ではない。

**再試験の `release` と組織による NSG 追設（10:35–10:41 JST）**: ID なしの VM を割り当て解除してから別途 Provider validation、完全 what-if と隔離 azd preview を通した。what-if のディスク容量／SKU 差分は、同じ既存 OS ディスクを直接読戻しして既に 32 GiB／StandardSSD_LRS であることを確認（完全 what-if SHA-256 `1f2a1d9a9bf777e1aaa21a2748676269df33a36fe8cd67cf86a4d48cf3989daa`）。`edi-bus-probe-retry-1796348238` の実オペレーションは VM のみ。解放前の構成から、既存4 UAMI と `userData` 以外に VM の変更はなかった。10:14 JST に `MCAPSGovernance-AutomationApp` が `snet-endpoints` 用の既定ルールのみの NSG を作成して関連付けたことを ARM Activity Log の2操作で確認。関連付けは同じ PE 側サブネットだけで、PE ネットワークポリシー `Disabled`、Private Endpoint と DNS の実体・試験側の拒否規則は不変。組織側資産を変更・削除しない。再試験の原本は `files/devtest-bus-retry-20261204/` に保全。

**再試験のデータプレーン結果（10:40–10:50 JST、部分確認・受入未達）**: 解放済み VM を 10:40:26 JST に一度だけ起動。ゲストで名前空間が Private Endpoint の IP に解決され、同 IP への TLS 接続に成功した。試験時間内の Azure Monitor の `outbox-a` メトリクスは `IncomingMessages=2`、`OutgoingMessages=2`、`AbandonMessage=1`、`CompleteMessage=1`。実送受信・ロック解除（Abandon）・処理完了（Complete）は観測できたが、集計値はメッセージ単位の照合や重複抑止・再配信の証明ではない。10:49:56 JST の最終シリアル採取でも同じ boot の開始と `bus-network` のみで、`bus-a` 以降、ゲストの実行終了、`P2_SERVICE_BUS_ONLY_OK` は未確認。`outbox-b` と権限分離の受入証跡はなく、終端が得られなかった原因は未特定。`final-probe.serial` SHA-256 `0f8c2d4f813cb9e3ca69d4fd2df3c9e583b34d6126f7a5465ea15a577860ad1f`、`live-probe-settlement-metrics.json` SHA-256 `4b1d0c34d3da07c2896d7cb6d085836778f74df4dc29287fe58c49130c58d183`。

**再試験の撤去と既存構成の比較（10:51–10:53 JST）**: 期限前の 10:51:33 JST に試験用 VM・OS ディスク・NIC・NSG・子サブネットの全5 ID が ARM で不在。10:53:43 JST に事前・事後の27件の読戻しを比較し、既存10資産と自動追加の組織 NSG 1件、Private Endpoint／DNS・RBAC・承認済み West US 2 宛の診断設定を確認した。キューの時刻メタデータの差は起動前に確認済み。VNet で明示された空の `dnsServers` は起動前から同じで、Azure 提供 DNS に変化はない。診断設定 SHA-256 は `b9ef5e2d793ed1e8c93c043a21dae4607cee21eb226e6cb23b054c725794b9ab`、両キューの管理面 Active／DLQ は各 `0/0`（空キューの証明ではない）。再実行・purge・実ログ取込の検証は行っていない。`live-cleanup.log` SHA-256 `64cf44fd7dc98820d1c94231aa31db8564cc13fb331290a0b2984feffee1b461`、最終 `post-cleanup/baseline-comparison.json` SHA-256 `db72294c4e5b329c66145f56114b6e756e9fc135e27c12817a7caf0e6f5f6377`。

**SR 用の閉域再試験の配備（2026-12-04 11:18–11:49 JST）**: `held` と `release` の隔離 azd preview、独立 ARM Provider validation／完全 what-if、Bicep lint/build に合格。独立 ARM で `edi-bus-sr-probe-1796350837` の専用4宣言と付随 OS ディスクへの配備、`edi-bus-sr-probe-1796352553` の対象が同じ VM 1 台だけであることを確認した。ID なしの閉域ゲストで SDK 全24フレームの順序・ハッシュと SDK のインポートを確認し、フレーム再送なしで割当解除した。解放後の独立読戻しで VM の差分は既存4 UAMI と `userData` のみ。継承 Policy 22 件と承認済みの診断先は不変。テンプレート SHA-256 `12627f9b4ed4c7b281f81d03f0a5ffb059c5f78504ae40e2c01b4d2f09bc7ff3`、`release` 完全 what-if `f8a7a907951948f956174a39ddfd8413d139c09e2554fe23ea31369ebc97daed`。

**SR 用再試験の結果（11:49–11:59 JST、単体受入未達）**: VM の起動を1回に限定し、Activity Log の Started／Accepted／Succeeded が同じ相関 ID `c75d7301-e929-4655-9c6f-7140884c0826` であることを確認。ゲストの `bus-network`（Private DNS／TLS）は成功し、最後の操作記録は **`02:50:21.052Z` の `bus-a/sender-open begin`**。`02:59:24Z` までにその `ok`、420 秒のウォッチドッグ出力、実行終了または `P2_SERVICE_BUS_ONLY_OK` を得られなかった。最終読戻しの VM は `running`、1 分 CPU サンプルは6点（観測最大 `1.02%`）。同じブートのシリアルに対象ユニットの終了・失敗、カーネル OOM・panic の定型記録はなかったが、ゲストの正常動作を証明するものではない。

**SR 用のクラウド側照合と撤去（12:01–12:02 JST）**: 承認済み West US 2 のログを名前空間に限定して読取り、今回の `02:49:00Z–02:59:42Z` で9行（Runtime Audit 4行）を採取。`outbox-a` の Authorization と AMQP ConnectionOpen／Close は成功（同一 Activity ID `e83c4656-bef0-4bb9-a3e9-96ef8ebf1374`）だが、今回の同キューの送受信・Abandon・Complete の観測メトリクスはすべて0。Resource Health は `Unknown`。前回の別窓 `01:39:00Z–01:51:00Z` の22行（Runtime Audit 11行）と非ゼロの送受信・settlement は別資料として保全した。同じ停止の再現や、クライアント処理とシリアル出力欠落との切り分けは未確定。12:01:27 JST に試験用5 ID の不在、12:01:40 JST に既存11資産と27件の ARM 証跡の比較に合格。組織 NSG・既存 RBAC・診断先を保全し、追加起動・purge・SR 起票や添付は行っていない。提出前確認用の22ファイルは `~/.copilot/session-state/d398daaf-beb8-4538-bc32-dcb05e67dde6/files/devtest-bus-sr-20261204/sr-review.zip`、SHA-256 `69a4111201bf14b99eca1493561920d51865c9253790068e700e0e2a608ef23a`。

**公式 SDK の最小対照試験（2026-12-04 13:47 JST、事前条件で中止）**: Azure CLI と ARM API `2024-01-01` の直接読取りで、`outbox-a` は `Active`、管理面の Active／DLQ 等の件数がすべて0、`deadLetteringOnMessageExpiration=true` であることを確認。[Microsoft Learn](https://learn.microsoft.com/azure/service-bus-messaging/service-bus-dead-letter-queues#time-to-live) のとおり、未受信で期限切れとなったメッセージは DLQ に移り、そこでは TTL による自動削除がない。既存キューを変更せず送信専用 ID だけで試験メッセージを残さない条件を満たせないため、配備・起動・送信は行わなかった。`04:47:49Z` からの ARM 照合で試験用5 ID は不在。シリアルとは別の終端観測も、前回の `sender-open` 停止原因も未確認。読取証跡はセッションの `files/devtest-bus-control-20261204/`、`preflight-queue.json` SHA-256 `7a4063270badafff8fba2285173b44a2a55a09bdb9592ebfa3d1bb74a3157596`。

**一時キューを用いる公式 SDK の対照試験（2026-12-04 14:28 JST、送信合格）**: Japan East の同じ名前空間・Private Endpoint TCP 443 と既存の送信 Managed Identity 1 個を使用。隔離 azd preview、独立 ARM Provider validation／完全 what-if は両段階で合格。ID なしの VM で全24 SDK フレームと Azure の独立スクリーンショットを確認してから、同じ VM に送信 ID を付与して一度だけ起動した（相関 ID `688fcb1f-69c6-438b-8ca3-9c954e38c2d5`）。Private DNS／TLS は38 ms、トークン取得398 ms、送信リンク確立619 ms、合成1件の送信79 ms。クローズまでの6操作が成功し、`05:28:26.795Z` の `rc=0` を同じ実行のシリアルと独立スクリーンショットの両方で確認した。

**ブローカー照合と撤去**: `05:28:00Z–05:30:35Z` の Runtime Audit に、一時キュー限定で `SendMessage`／`Success`／`Count=1`（Activity ID `f667fb55-50b9-47e6-9787-517c4b13dd1c`）を確認。Azure Monitor の `IncomingMessages` は同じ窓の再読取りでも0であり、送信成立の根拠には用いない。管理面の Active 件数は送信前0、送信後1、`05:30:56.845Z` の削除前に0、DLQ は0。受信・settlement・purge は実施していない。`05:32:32.833Z` に一時キュー、送信権限、ゲスト資産5個の不在を確認。既存11資産・27件の ARM 証跡・継承 Policy 22件は一致した。セッションの `files/devtest-bus-control-queue-20261204/run-disposition.json` SHA-256 `da27c35088a046fa83b01eb0b5b6fee07150533d35f58431d208c4fb2c221fed`。この結果は `outbox-a` 固有の挙動、前回停止の原因、P3 統合の合格を示さない。

**送信リンクだけの A/B 対照（2026-12-04 15:28–15:29 JST）**: 同一の閉域 VM、Private Endpoint TCP 443、既存送信 Managed Identity と Python SDK `7.15.0` を使用。`outbox-a`（A）と一時キュー（B）の非メタデータ設定14項目が一致し、同じ送信ロールをそれぞれのキュースコープで確認した。`ABBAABBAABBA` 順で各回のプロセスと SDK オブジェクトを新規作成し、アプリ側のトークン先取りなしで送信リンクだけを開閉。**両方6/6成功、タイムアウト0件**。確立時間の中央値は A **531 ms**（526–1,271）、B **539.5 ms**（529–702）。A の最初の回だけが1秒を超え、ペア差の方向は一定でない。起動は1回（Activity Log 相関 ID `cea56e1e-5e2c-4d96-bba4-42dede573561`）。試行順はシリアルで確認し、全12件の結果と終端はシリアルと独立スクリーンショットで一致した。実装は送信・受信・settlement を呼ばず、両キューの前後の管理面件数は全項目0。遅延後のブローカー診断58行（Runtime Audit 25行）には両キューの認可成功・AMQP 接続の記録があり、メッセージ操作は観測されなかった。診断件数やメトリクスだけで不在を証明したわけではない。

**切り分けと観測の限界**: この条件で `outbox-a` 固有の恒常的な送信リンク障害は再現しなかった。旧プローブの DNS ループ・認証 HTTP トランスポート、間欠事象、旧シリアル経路の影響は未分離で、「たまたま」とは判定しない。ID を持たない準備段階で第12 SDK フレームの正しい記録が発行から約217秒後に同じ boot で初めて読めた。期限延長・再送なしで、照合済みの続きから全24フレームを搬入した。IMDS 到達・ゲスト処理・診断反映のどこで遅延したかは不明。[Microsoft Learn](https://learn.microsoft.com/en-us/troubleshoot/azure/virtual-machines/windows/boot-diagnostics) はコンソール出力と画面の反映に最大10分かかり得るとしており、旧試験のウォッチドッグ出力欠落だけでは実行停止を立証できない。次の切り分け候補は `outbox-a` を固定し、旧プローブの DNS ループと認証 HTTP トランスポートを一つずつ比較し、トークン取得・リンク・独立終端を別々に記録すること。

**A/B 撤去・保全**: `06:31:51.694730Z` に試験用7 ID の不在を確認し、独立確認でも不在。既存11資産の ARM 読戻し27件と継承 Policy 22件を照合し、既存のキュー設定・権限・承認済み West US 2 診断先は不変。`outbox-a` の `createdAt`／`updatedAt` の応答差は同一 ID で A/B 開始前にも観測した組と一致し、今回の管理操作の記録なし。生の差分と過去証跡を保全した。固定した証跡はセッションの `files/devtest-bus-link-ab-20261204/run-disposition.json`（SHA-256 `dd3e376d5e37ba3cc1a20ebba46d9d0bec617e34d82d30d552996e56fed64f14`）。SR 起票・添付や P3 統合配備は未実施。

**旧プローブの要因分離（2026-12-04 15:52 JST、ローカルのみ）**: [リンク専用ワーカー](../labs/p2-messaging/sender_link_factors.py)を追加し、`outbox-a` を固定して標準・旧 DNS のみ・旧認証 HTTP のみ・両方を凍結 SDK とローカル代替で比較した。Service Bus `7.15.0` の PyAMQP は WebSocket と AMQP/CBS の準備の後にトークンを要求する。全4条件で TLS の事前確認は成功し、WebSocket の拒否は `sender-open` 開始後かつ `token` 開始前に記録された。AMQP の準備完了を代替した全4条件では、ループバック IMDS への要求とトークン取得、リンク終了の各記録が分離した。認証の拒否とトークン取得後の失敗も別の記録になった。実行環境は macOS／Python 3.15.2（固定の純 Python SDK、ホストの cryptography）。対象 Python 3.12 は構文確認まで。旧ランチャー／旧プローブは変更せず、Azure 通信・配備は実施していない。`files/devtest-bus-link-factors-20261204/local-disposition.json` の SHA-256 は `840d02a8bd9b8d069ed6e3b2faa18aa75fa3c5b66674a16d1146acf4c666868f`。

**旧試験の読み直し**: `02:50:21.052Z` に `sender-open` 開始、`TimeGenerated=02:51:37.7651037Z` の Runtime Audit に同じ Activity ID の AMQP 接続と `outbox-a` 認可成功がある。この認可が旧ワーカーの当該試行に対応するなら、その試行は DNS・トークン取得より後まで進んだ。ゲスト記録と Activity ID の直接対応はなく、集計の `TimeGenerated` もリンクの所要時間ではない。次は「トークン開始前」「トークン取得中」「取得後にリンクが開かない」「リンク成功だが記録が欠落」を分離する。原因は未特定。

**旧プローブの閉域比較（2026-12-04 16:42 JST、再発なし）**: 専用 VM を `held` と `release` で別々に azd preview／ARM Provider validation／完全 what-if にかけた。ID なしの `held` で閉域と全24 SDK フレームの受領・Python 3.12 でのインポートを独立確認し、`release` は同じ VM・OS ディスクのまま、既存 `outbox-a` の送信 ID 1 個と起動マーカーのみを変更。起動は1回（Activity Log 相関 ID `bf4128f4-b848-4941-bcb6-3c25da8454db`）。同じ Private Endpoint TCP 443 と固定 Service Bus SDK `7.15.0` で、各試行を新規プロセス・25秒の外部ウォッチドッグで実行した。トークンを先取りせず、メッセージを送信・受信・settle しない。標準／旧 DNS のみ／旧認証 HTTP のみ／両方は各 **3/3成功**、タイムアウト **0件**。送信リンク確立時間の中央値は順に **530／520／522／517 ms**（全体 515–935 ms）。

**独立終端と比較の限界**: `07:42:27.116Z–07:42:51.536Z` の全12件と終了コード0が、シリアルと独立した Azure マネージド画面で一致。2件目はシリアルのログインプロンプトと同じ行に結合して自動抽出から漏れたが、原文を保全し、その固定プレフィックスだけを除いて照合できた。この現象は旧試験の記録欠落の原因を特定するものではない。ブローカー診断 `07:41:30Z–07:45:08Z` の69行中 Runtime Audit 32行には `outbox-a` の認可成功8行と AMQP 接続の成功があるが、個々の試行には紐付けない。メッセージ操作は実装上なく、監視メトリクスと前後の管理面件数も全項目0。

**撤去と調査終了**: `07:46:36.973682Z` に試験用5 ID の不在を確認し、別照合でも不在。既存11資産・ARM 証跡27件・継承 Policy 22件を比較し、キュー設定、RBAC、承認済み West US 2 診断設定を保全した。旧事象は今回の条件では再発せず、原因不明のまま記録して追加の Service Bus 調査を終了する。SR 起票・添付や P3 統合配備・受入は行っていない。結果と原本のチェックサムはセッションの `files/devtest-bus-link-factors-live-20261204/run-disposition.json`（SHA-256 `4d999c1186177c0aba2334f38c85ae0494840a4ddc24cbb5a4892125661136ff`）。

**All validation checks pass（P3 同一リージョン PITR 追試、`identities` のみ、2026-12-03 13:00 JST）**

- [x] 1–5. azd 1.40、安定版スキーマ、隔離 azd 環境、`azd auth login --check-status`、承認先／Japan East、ARM／ARG で専用 RG 不在。run `p3-pitr-20261203t0359z`、打ち切り `06:59:31Z`、期限タグ `07:59:31Z`。
- [x] 7–8. Bicep 0.49.2 lint/build、静的 source／restore ゲート、`azd provision --preview --no-state`、独立 ARM Provider validation と完全 what-if（`03:59:39–04:00:31Z`）。専用 RG／UAMI の `Create` 各 1 件だけで、診断・権限変更 0。what-if SHA-256 `e5d1b688284c7170da7d0642010f6b4f8a5669c19044591893b04bd9b8202907`。
- [x] 11. 適用 Policy 3 件、provider 4 種登録済み、Provider validation `Succeeded`、template hash `7762923828182317477`。固定イメージ／SKU と PG17 グループ掲載、VM 2 vCPU の余裕、専用 RG の削除権限を確認。HorizonDB の実容量は配備でのみ確定。
- 対象外: 6・12（Aspire）、9・10（IaC のみ）。

**`identities` 配備**: `edi-horizondb-p3-ha-pitr-1796270511` が 28 秒で成功。ARM で今回の所有・期限タグと専用 UAMI 1 件だけを照合。RG 直下の Azure RBAC と、UAMI の継承割当はいずれも 0 件。

**All validation checks pass（P3 同一リージョン PITR 追試、`sql-open` のみ、2026-12-03 13:06 JST）**

- [x] 1–5. azd 1.40、安定版スキーマ、隔離 azd 環境、承認先／Japan East、専用 RG のタグと今回の既存 bootstrap UAMI を照合。
- [x] 7–8. `bicep lint/build/snapshot`、`azd provision --preview --no-state`、独立 ARM Provider validation と完全 what-if（`04:03:44–04:06:49Z`）。Bicep snapshot と照合して対象内の `Create` 15 件、RG `NoChange`、UAMI `Ignore`。NSG の配列順だけを正規化し、ルールの内容は一致。what-if SHA-256 `1f95e8844e5f5eaf288c813f9694127dfea089c284526b5cc1cbb9217e26881d`。
- [x] 11. Provider validation `Succeeded`、template hash `7762923828182317477`、診断 0。静的ロール確認: VM は今回の専用 UAMI だけを使用し、HorizonDB の Entra 管理 principal だけを構成。実際の差分に Azure RBAC の追加・変更はない。
- 対象外: 6・12（Aspire）、9・10（IaC のみ）。

**`sql-open` 配備**: `edi-horizondb-p3-ha-pitr-1796270876` は azd で 21 分 41 秒、ARM で 21 分 8 秒。親／子のテンプレートハッシュ、入力・出力と実資産 19 件を照合。PG17 の writer はゾーン 1、reader はゾーン 2。公開 SQL／パスワード認証は無効。Private Endpoint の NIC・正規 writer 名・DNS A が同じ IP に対応し、runner は公開 IP なしで稼働。Azure RBAC の専用 RG 直下と UAMI 継承割当は各 0 件。一時 HTTPS を含む実効ルール 5 件を照合した。合成データ投入は閉域化後に限る。

**All validation checks pass（P3 同一リージョン PITR 追試、`closed` のみ、2026-12-03 13:39 JST）**

- [x] 1–5. `sql-open` と同じ隔離 azd 環境、承認先／Japan East、専用 RG のタグと bootstrap UAMI を照合。VM で署名済み依存物・固定 Rust 1.100.0 により locked/offline ビルドが成功。バンドル SHA-256 `e4b52c25e7a3a7c0771f396a7504db9b6c6687badd4f6b36fac1c76faad65b6c`、バイナリ `74801fe6f1c1c1b57ec1f89ec10a901740a49e812e35212ac2fc0e866a75ca86`。
- [x] 7–8. `azd provision --preview --no-state`、独立 ARM Provider validation と完全 what-if（`04:38:27–04:39:30Z`）、Bicep lint/build。`Modify` 11、`NoChange` 5、既知の `Ignore` 3、作成・削除・診断 0。`review-close.py` でサービスの既定値／読み戻し差を実値と照合し、意図した永続差分は `AllowInstallInternetHttps` の除去のみ。what-if SHA-256 `c9ea5f2eea389bc6b69bbfd813a35054258a046209c8578d02e9ccf406a59aea`。
- [x] 11. Provider validation `Succeeded`、template hash `7762923828182317477`。同一テンプレートに対し `allowInstallHttps: false` だけを変更（解決済み入力 SHA-256 `8b7aea2f8de97581f8dd1c20e2e1ab3bfca3523f1337c07358b26d3c4faa42a9`）。静的ロール確認で Azure RBAC 変更なし。適用後に実効 NSG と ARM 状態を独立照合するまで、SQL／IMDS トークン取得を実行しない。
- 対象外: 6・12（Aspire）、9・10（IaC のみ）。

**`closed` 配備**: `edi-horizondb-p3-ha-pitr-1796272841` は azd で 6 分 22 秒、ARM で 5 分 47 秒。`04:46:58Z` に完了を記録。親子 ARM 配備と永続構成 19 件を独立照合し、一時 HTTPS ルールの削除以外に差分なし。VM は稼働し、実効 NSG は閉状態の 4 規則と組織の IPv6 拒否のみ。RG 直下／UAMI 継承の Azure RBAC は各 0 件。閉状態の構成証跡 SHA-256 `e7a1e015b3e56f35bb8bbbf28c4ba6793464da3689ecf6e7895668944ced8c2c`。

**合成 EDI の初期化**: 最古の復元点は `04:08:33.4232177Z`。初回 bootstrap では native migration の確定後、HorizonDB の管理者が付与前から持つ `USAGE` を新規継承として検知し停止した。読取専用の台帳確認と `ROLLBACK` 固定の対照試験で、両テナントとも付与前後で `USAGE` は不変、追加したメンバーシップは `SET` のみ、切替後のテナントは非管理者・RLS 有効と確認（対照証跡 SHA-256 `658b3c761693798888189613401010ad05b701c3ddb081a21561a2e323e52be6`）。カタログの継承経路を検査する修正版を、HTTPS を再開せず固定依存から offline ビルドした（バンドル `f7cc9d9df042cc783c5f830cc06130d6a6580dd9769a1b87354d98c9a948d890`、バイナリ `836ffd85e4de5207a76ef454f65049662883cfb9ce0c73a4e2f842c3e4c71ed6`）。実効 NSG を再確認し、DB 作成・migration は再送せず未確定の fixture 初期化だけを完了した。通常の Rust 接続認可と migration は未変更。

**source の復元境界**: Private Link／Entra／TLS 1.3 で、2 テナントに先行・後続を各 1 取引、計 4 取引を実 Rust で確定した。テナント間は同一グループで同じメッセージキーを使用。先行の確定後に観測した DB UTC は `05:04:11.022442Z`、指定復元点は `2026-12-03T05:04:12Z`。後続の書込前は `05:04:42.082701Z`、確定後は `05:04:42.350968Z`。別の読取専用セッションで、4 取引の処理効果・配送試行 UUID（すべて別）・ACK と DB 指紋を前の観測と照合した。合成 fixture ID は `d12106f5-4f5e-4eee-8651-17551a2e41ea`。

**All validation checks pass（P3 同一リージョン PITR 追試、`restore` のみ、2026-12-03 14:10 JST）**

- [x] 1–5. azd 1.40.1、安定版スキーマ、隔離 restore 環境、`azd auth login --check-status`、承認先／Japan East と専用 RG のタグを照合。ライブ source の最古の復元点は `04:08:33.4232177Z`。`05:09:17.699895Z` に指定点が 305.7 秒前で保持範囲内、既存 restore なしと確認。
- [x] 7–8. `azd provision --preview --no-state`、独立 ARM Provider validation／完全 what-if（`05:09:22–05:10:03Z`）、Bicep lint/build。新規 target とその子・別 PE／DNS の `Create` 7 件、既知の `Ignore` 14 件。既存資産の変更・削除、診断 0。what-if SHA-256 `7c449f1996fd7645444dd4e6847f9182a4377f03d7358c769bfafb38cce7d5f4`。
- [x] 11. Provider validation `Succeeded`、template hash `6529290620503999980`、解決済み入力 SHA-256 `f4e512f365df30380f21624b24933f108f7615e8c5844d5ccb866279a2204bc0`。`PointInTimeRestore`、指定 source と時刻、2 vCore 1 ノード、公開／パスワード認証／geo backup 無効、専用の Entra 管理 principal を照合。Azure RBAC の追加・変更なし。
- 対象外: 6・12（Aspire）、9・10（IaC のみ）。

**HorizonDB の同一リージョン PITR で合成 EDI の復元境界に合格**: [復元配備](https://portal.azure.com/#view/HubsExtension/DeploymentDetailsBlade/~/overview/id/%2Fsubscriptions%2F67c417f3-5a13-446c-afb9-40cd87f2fdb7%2Fproviders%2FMicrosoft.Resources%2Fdeployments%2Fedi-horizondb-p3-pitr-restore-1796274643) は `05:10:37Z` に適用開始、`05:27:26Z` に azd 完了を記録（開始から 16 分 49 秒、azd 表示 16 分 46 秒、ARM 16 分 34.485 秒）。子配備の作成成功 7 件を照合。終端の API は要求元 ID／時刻を返さなかったため、親子のテンプレートハッシュ、解決済み入力、対象 ID と作成操作で `2026-12-03T05:04:12Z` の要求を確定した。これは正確な WAL 到達位置の計測ではない。ARM 証跡 SHA-256 `9a07dd0c941481271da54fa89c7fc7a60c737d76d4af0586d9b64bef33fad1c9`。

- **読取照合**: source の正規 writer、PE、ゾーンは不変。復元先は独立の writer 名と別 PE（`10.65.0.69`、source は `10.65.0.68`）、公開 SQL／パスワード認証なし。実効 runner NSG と Azure RBAC 0 件を再確認。Private Link／Entra／TLS 1.3 の読取専用セッションで、先行の 2 件は元の DB 指紋・配送試行 UUID・ACK 時刻まで一致、後続 2 件は対象テーブルの全件数が 0 で source の存在対照と区別できた。読取結果は `05:28:17Z` に受領（適用開始から 17 分 41 秒）。結果 SHA-256 `a69d909a93f983d86950562f361f84b7f8836df3036acf516c82beaa01f0e077`。
- **範囲**: 原文ファイルと模擬相手先は検証 VM 内のみ。旧 writer／外部送信フェンス、独立した DB・原文・監査・取引先の照合、復元先への昇格と新規 HTTPS ACK は行っていない。測定値は適用から照合結果受領までであり、EDI 全体の RPO/RTO、HA 切替、地域 DR ではない。

**専用 RG の撤去完了**: 棚卸しはトップレベル 17 件、親配備 4 件と RG 内配備 13 件の終端、ゲスト操作 30 件の終了を確認。最初の棚卸しは IaC にない NSG 1 件を検知し停止した。Activity Log の `Created` と成功記録、タグ、ARM の両方向の関連付けから、この試験中にガバナンスの自動化が作成し、試験用 PE 専用 subnet だけに接続された資産であることを確認した。組織の設定は変更せず、承認済み専用 RG の削除だけを `05:30:09Z` に一度受理。`05:34:28Z` に ARM の RG 不在、Resource Graph の `Resources`／`ResourceContainers` 各 0 件を確認。既存 WORM、共有資産、組織監査には変更なし。棚卸し SHA-256 `9392580977e1e0d6496ba4c09f60f1870b57b2a36dccf9e4f2d14fed32cd74c9`、不在証跡 `07e8544cb0e5dee95419d30ee5d79b91898fe589a2ada03124a68fe76b4f02a1`。

**`p3-pitr-live-20261205-r1` / 優先度 2 同一リージョン PITR・旧系フェンス・4 系統復旧照合・新規 HTTPS ACK 実測・撤去完了（2026-12-05 21:20 JST – 2026-12-06 01:13 JST）**:
- **全 4 段階の実機配備と復元境界の確定**: 新規実行 `p3-pitr-live-20261205-r1`（fixture `run_id = 88ae6d7d-e83a-408b-9827-ad16d314b2a3`、証跡 `~/.copilot/session-state/f1da82ec-720a-42fd-85ca-1db727c02e4d/files/p3-pitr-live-20261205-r1/`）で、専用 RG `rg-edi-horizondb-p3-ha-pitr` に (1) `identities`（`edi-horizondb-p3-ha-pitr-1796444606`）、(2) `sql`（`edi-horizondb-p3-ha-pitr-1796444720`、source `azhdp3haevfcl6a4o53xe` PE IP `10.65.0.68`）、(3) `closed`（`edi-horizondb-p3-ha-pitr-1796446493`）を順次検証・配備。閉域化と ARM 読戻し（`source.arm-readback.json`）確認後、Rust バイナリで `mark-a`（2 テナント先行 2 取引、`13:52:47.742992Z` 前確定）、復元点 `2026-12-05T13:52:48Z`、`mark-b`（後続 2 取引、`13:53:46.308681Z`–`13:53:46.566664Z`）を確定し、`verify-data.py source` で `seed.qualified.json`（SHA-256 `005e0bfa09b8d78ed01a0adef116c345208cbfb6fb24d92f99279cedd83c6c65`）を取得した。
- **旧経路の遮断（`fence-source`）と同一リージョン PITR（`restore`）**: `fence-source` により旧 HTTPS 受付の停止、旧 DB テナントロールの `NOLOGIN` 化と全セッション切断、旧送信中継の TLS 前遮断を実行し、source 証跡 v2（`sourceVersion: 2`、`committedFloorUtc = incidentUtc = 2026-12-05T13:52:47.181629Z`）を封印。(4) `restore`（`edi-horizondb-p3-pitr-restore-1796449852`、restore `azhdp3restoreevfcl6a4o53xe` PE IP `10.65.0.69`）を配備し、`restore.arm-readback.json` と `verify-data.py restore`（`restore-data.qualified.json` SHA-256 `8e067aee6800a5b6f1604cb2a69ebec3277f0ea800a6d6fe3d0a1cb464b33139`）で先行 2 取引の保持と後続 2 取引の完全除外を確認した。
- **4 系統照合・永続経路 epoch 切替・新規 HTTPS ACK と RPO/RTO 達成**: 同一リージョン目標ファイル `objectives.json`（`maxRpoSeconds: 300`, `maxRtoSeconds: 3600`, `targetCutoverEpoch: 2`）を source 証跡に束縛。`reconcile-target` で復元先送信を遮断したまま SQL・Blob 原文・監査 WORM・取引先受領の 4 系統を照合・補修し、独立チェックポイント（`derive_checkpoints.py`）による事前検証に合格。承認（`approval.json`）照合後の `resume-target` で永続経路状態の epoch を `1 → 2` に原子的に進め、新規 HTTPS 注文を受付・配送して機能 ACK（`deliveryId: b6707909-9d01-4347-93f4-d35e67d6f89f`）を確定した。4 系統エクスポートと `verify-data.py recovery` による最終受領 `recovery-data.qualified.json`（SHA-256 `0ff9243564e514a6051d642ba18f43353e7eaaafe6d7915be8797fd0333984df`）は `status: "pass"`、**`rpoSeconds: 0.0`（≤ 300 秒、`rpoTargetMet: true`）**、**`rtoSeconds: 3079.332218`（≤ 3,600 秒、`rtoTargetMet: true`）** で合格。
- **専用 RG の撤去完了**: `cleanup.py attest` で 24 資産・親配備 4 件・RG 配備 20 件・Run Command 終端を棚卸し（`teardown.reviewed.json` SHA-256 `ee1d9b6b311e62f9b1e70d67beb4d0338c4b13e8ca239b3e16e7ef6c9f04c427`）、`cleanup.py delete`（`teardown.accepted.json` SHA-256 `967c82a6d8a0d5b773b9cf8367f552d6b1ef7ec5a8b396167837bc3b5d18c87e`、`16:05:40Z`）および `cleanup.py verify`（`teardown.verified.json` SHA-256 `f17f93f6ba637aaacefa10af7d68c3c1101d4bde8b4560328021707627d0f230`、`16:13:08Z`）で ARM の RG 不在と Resource Graph の `ResourceContainers: 0`／`Resources: 0` を確認した。

**P3 同一リージョン PITR 追試の事前確認のみ（2026-12-03 12:03–12:05 JST）**

- 現行 CLI の承認先／Japan East、provider 4 種登録済み、適用 Policy 3 件、`default_pg17`、固定 Ubuntu x64/Gen2 イメージと `Standard_D2as_v5` を確認。VM vCPU は Japan East 40/101、DASv5 0/101 使用。HorizonDB の Quota API は `BadRequest` を返し、実容量は未確認。
- source／restore の azd スキーマと Bicep を検証。隔離 azd 環境の `identities` だけで `azd provision --preview --no-state`、ARM Provider validation、完全 what-if を実行。Provider validation `Succeeded`、template hash `7762923828182317477`。専用 RG と専用 bootstrap UAMI の `Create` 各 1 件だけで、診断・範囲外変更は 0 件。what-if SHA-256 `22918507f16fdc0bd101cb7613ddd1afe8d182689bf5d26945a8a196495c3ebf`（証跡 `p3-pitr-preflight.6y2zFBUU`）。実 ID を要する `sql`／`closed`、実 source／時刻を要する restore の Provider validation は未実施。
- この事前確認時点では専用 RG の削除が未承認。プール停止だけではストレージやネットワークの課金が残り、合意した 4 時間／USD 10 の枠で片付けを確定できないため、実配備は開始しなかった。`2026-12-03T03:04:44Z` に ARM で RG 不在、Resource Graph で RG／配下資産各 0 件。その後、当日 12:58 JST の終了時削除承認を受けて、上記の実機追試を別 run として実施した。

**All validation checks pass（現行 P3 サンプル `identities` のみ、2026-12-02 JST）**

- [x] 1–5. azd 1.40、安定版 manifest スキーマ、隔離 azd 環境と Azure CLI 認証、対象 subscription／Japan East／専用 RG 不在。
- [x] 7–8. Bicep 0.49.2 lint/build、azd preprovision／preview、同一入力の `FullResourcePayloads` what-if。正確な RG と 9 UAMI（発行・受領を含む）の `Create` のみ、所有タグ一致、診断 0。what-if SHA-256 `cc45b0c5b372657216e06a0b4fcc54e322d4bc6b7d10b9494f84c96d9dae0`。
- [x] 11. Policy 3 件、ARM Provider validation `Succeeded`、template hash `17671225749065924473`。Azure RBAC、VM、DB、ネットワーク差分なし。
- 対象外: 6・12（Aspire）、9・10（IaC のみ）。

**現行サンプル `identities` 配備**: `edi-horizondb-p3-notice-sql-1796205450` が 28 秒で成功。`p3-ddl-20261202t0953z`／期限 `2026-12-02T12:53:45Z` の新規専用 RG と別 UAMI 9 件を ARM で確認。同一テナント、別 client/object ID、試験 ID への実効 Azure RBAC なし。

**All validation checks pass（現行 P3 サンプル `sql` の依存準備のみ、2026-12-02 JST）**

- [x] 1–5. 検証済み azd スキーマ／認証、同一 subscription・Japan East、専用 RG のタグと 9 UAMI。
- [x] 7–8. azd preprovision／preview、Bicep lint/build、解決済み入力と完全 ARM what-if。`Create` 15、既存 UAMI `Ignore` 9、RG `NoChange` 1、診断 0。15 件の正確な ID、専用 Private Link/DNS、Entra 専用の単一 writer、VM に公開 IP なし、準備用 HTTPS を照合。what-if SHA-256 `957046f8f1298f4e7250d1038d01702d5ac31b8cdcecbe57416a1dedc0d4203e`。
- [x] 11. Azure Policy 3 件、ARM Provider validation `Succeeded`、template hash `17671225749065924473`、Azure RBAC 差分なし。
- 対象外: 6・12（Aspire）、9・10（IaC のみ）。

**現行サンプル `sql` 準備配備**: `edi-horizondb-p3-notice-sql-1796205745` が `10:24:28Z` に `Succeeded`。承認した Bicep 入力、テンプレートハッシュ、出力 16 ID、ARM の通常インベントリ 21 件を照合。Japan East の Entra 専用 writer／Private Endpoint／DNS、非公開 VM と 9 ID、依存導入用 HTTPS を確認。VM に署名済み `psql` 16 と指紋を固定した公式 CA 2 本を導入（`P3_HA_PREPARE_PASS client=16 roots=2`）。SQL とトークン取得は未実行。

**All validation checks pass（現行 P3 サンプル `closed` のみ、2026-12-02 19:29 JST）**

- [x] 1–5. 同じ隔離環境・認証・所有タグ・UAMI 9 件。署名済み依存だけを準備済みの同一 VM と、実効 NSG の組織側 IPv6 拒否を読取確認した。
- [x] 7–8. azd preprovision／preview、Bicep lint/build、解決済み入力と Provider `FullResourcePayloads` what-if。`Modify` 11、`NoChange` 5、`Ignore` 11（既存 UAMI 9 と派生ディスク・PE NIC）、作成・削除・診断 0。管理者名の未展開 securestring、DB のサービス既定値、ディスクと NIC 等の読戻し値を元の入力と実 ARM で照合。一時 `AllowInstallInternetHttps` の除去以外の実効変更は許可しない。what-if SHA-256 `748f7544418a6930d38b97fc6351a058c0df5274215c08a9bc80cda45c78ce7d`。
- [x] 11. Azure Policy は subscription に 3 件、専用 RG に直接割当 0。独立 ARM Provider validation `Succeeded`、template hash `17671225749065924473`、Azure RBAC 差分なし。
- 対象外: 6・12（Aspire）、9・10（IaC のみ）。

**現行サンプル `closed` 配備**: `edi-horizondb-p3-notice-sql-1796207406` が `10:36:49Z` に `Succeeded`。承認した Bicep 入力・テンプレートハッシュと出力 16 ID が一致。構成 29 件の独立 ARM 読戻しで、一時 `AllowInstallInternetHttps` の除去以外に実効変更なし。VM の実効 NSG も照合し、公開 IP なし、Private Endpoint の 5432 と Run Command の `AzureCloud:443` だけを当ラボの NSG で許可。組織側は IPv6 の拒否のみ。writer／DNS と Entra 専用の認証は不変。

**現行サンプルの実機受領（2026-12-02 19:37–19:45 JST）**: 9 UAMI の IMDS と Entra ID の対応、Private DNS、CA とホスト名を検証する TLS 1.3、bootstrap の読取接続を確認。初回の収集 CLI は VM と DB の時計差により `future_observation` で停止した。読取専用の照合で未割当の合成イベント 1 件、キュー行・受領行 0 件を確認。同期 SQL の滞留判定を DB の同じスナップショット時刻に揃え、DDL や合成イベントを再投入せず、同じ DB・空キューから再開した。

| 理由 | 元の合成通知 ID | 独立した DB 読戻し |
|---|---|---|
| `backlog_age_exceeded` | `ecb2dfef-c2b0-4032-844f-2555cfb74c8d` | 受領確定 1 件 |
| `collector_unavailable` | `68f8731b-ae5e-43ce-928c-cc5ff4e75202` | 受領確定 1 件 |

集計権限の一時停止と復旧、新しいカーソルからの全件再送、受領ロールバック、権限外の発行／受領／直接テーブル読取の拒否を確認した。所有者の読戻しは、元の通知 ID・理由と受領時刻を受信側の応答と照合した。`10:45:52Z` の完了証跡は `P3_NOTICE_SQL_PASS`。実行スクリプト SHA-256 `1d54279c1f09fa19e3b1e9be32ab9a8929045d278cad2a2ed0c61e78f654e23a`。DB 内受領の確認であり、実当番 ACK やホスト間の ID 隔離ではない。

**現行サンプルの撤去（19:46–19:49 JST）**: デプロイと Run Command の終端、承認タグ、ARM・ARG の 21 件、ネスト・派生資産、UAMI の割当、ロック・外部依存なしを照合。`2026-12-02T10:46:38Z` に専用 `rg-edi-horizondb-p3-notice-sql` の削除を開始し、`2026-12-02T10:49:57Z` に ARM の RG 不在と ARG の `ResourceContainers=0`／`Resources=0` を確認。既存 WORM や組織監査経路は変更していない。管理プレーン、実機応答、撤去の原本は `~/.copilot/session-state/d398daaf-beb8-4538-bc32-dcb05e67dde6/files/p3-notice-sql.yi5PeFSY/`。

**P3 Private Blob 基盤の All validation checks pass（2026-12-02 JST、非変更の事前検証）**

- [x] 1–2. azd 1.40.0 と Azure MCP の stable `azure.yaml` スキーマ検証。
- [x] 3–5. 隔離 azd 環境と CLI 認証、従来の試験 subscription／Japan East、前後の専用 RG 不在を照合。計算された `stp3notice7skzh2agbxccw` は Storage の名前検査でも利用可能だった。
- [x] 7–8. `azd provision --preview --no-state --no-prompt`、Bicep 0.49.2 lint/build、CI 構成検査に合格。独立 `az deployment sub validate --validation-level Provider` は 10:44:48 JST に `Succeeded`、テンプレートハッシュ `848324429265419476`、同一入力 4 件、専用リソース 8 件＋子デプロイ、診断 0。Provider の `FullResourcePayloads` what-if は専用範囲の `Create` 8 件のみ。新規 Storage の空 ACL リスト 3 項目は Azure が省略したため、コンパイル済みテンプレートで空を照合し、初回プレビューの省略だけに対応した。明示的な `null`、規則追加、`Deny`／`None` の逸脱や再適用差分は引き続き拒否する。
- [x] 10. `azd package --no-prompt` 成功、アプリサービスなし。Bicep に ID、ロール、割当の追加なし。
- [ ] 11. 適用 Policy 22 件と Defender for Storage v2 の設定は前回の ARM 読み取りと一致。費用上限は当試験の配備条件から除外し、撤去の対象は専用 RG に限定した。管理操作ログと Defender の処理／保持・自動追加の組織確認は未了（§10）。
- 対象外: 6・12 Aspire 検証、9 Docker build context（基盤のみ）。

事前確認専用のタグ期限 `2026-12-02T02:44:09Z` は稼働開始・配備入力ではない。実機試験の配備入力が確定したら、その入力で取り直す。SHA-256（ARM／入力／完全 what-if）: `d5944fd6d7e435435aea80f92fd9fec0dfc1a9c2aa5349080a1cc2a32cbd79d6`／`f8196e6ce01022469e61f49ff999e8c75d76804e696aaccce00c29585662167b`／`2ec0b09fdcbf11ebd884b7f68b95f3b7c54e127bf62e136ceca0b4c7bccbc18b`。配備・再適用・撤去は送信していない。

**P3 国内監査通知 `namespace` の All validation checks pass（2026-12-01 JST）**: 専用 RG と非公開 Premium 1 MU (`sb-p3notice-ue27ilepy7yp2`) の作成／同一入力再適用、専用 RG のみの終了時削除を別項目で承認。Japan East、試験 subscription `67c417f3-5a13-446c-afb9-40cd87f2fdb7`、`labOwner=p3-audit-notices-lab`、期限 `2026-12-01T12:00:00Z`、開始から最大 4 時間、運用上限 USD 5 を拘束する。`private`、キュー、RBAC、送信・受信、実行ホストおよび当番宛先は対象外。

- [x] 1–5. azd 1.40.0、Azure MCP の stable `azure.yaml` スキーマ、隔離 azd 環境、既存 CLI ログイン、承認済み subscription・Japan East の一致を確認。
- [x] 6・9・10・12. インフラ専用のため Aspire、コンテナ build、アプリ package は対象外。
- [x] 7–8. 承認値での隔離 `azd provision --preview --no-state --no-prompt`、Bicep lint/build、CI 構成検証、独立の完全 what-if に合格。承認前のプレビューと同一の Create 3 件、RBAC の追加 0 件。承認直後の Provider what-if はバイト単位で同じ。
- [x] 11. `az deployment sub validate --validation-level Provider` の `Succeeded`、template hash `8799070526290283770` と 4 検証対象、診断 0。Policy 3 件、対象名の空き、RG 不在、期限を承認後に再確認した。

**国内通知 `namespace` 実機（2026-12-01 16:28–16:30 JST）**: 隔離 `azd provision --no-prompt --no-state` で `edi-horizondb-p3-audit-notices-1796110137` が `Incremental`／`Succeeded`。承認済み入力 5 件、template hash `8799070526290283770`、専用 RG と名前空間の出力が一致。ARM GET で Premium 1 MU／1 partition、名前空間と rule set 両方の公開アクセス無効、SAS 無効、TLS 下限 1.2、trusted bypass 無効、IP／VNet 規則なしを確認。キュー、トピック、Private Endpoint、直接の RG／namespace RBAC は 0 件。既定の `RootManageSharedAccessKey` はメタデータのみ確認し、キー取得なし。`azd show` にアプリサービスなし。独立 ARM GET は Private Link `groupId=namespace`、`requiredMembers=["namespace"]`、`requiredZoneNames=["privatelink.servicebus.windows.net"]` を返した。

**厳格な読戻し判定は未達**: PUT の構成と初回 what-if は `defaultAction=Deny`、ライブ ARM GET は `Allow` を返した。`check_namespace.py` は `notice_network_rules_mismatch` で停止。直後の同一入力の Provider what-if は `NoChange` 2（`sku.tier` の `NoEffect` を含む）、`Modify` 1（`defaultAction: Allow → Deny` のみ）、診断・作成・削除なし。[Azure の公開仕様](https://learn.microsoft.com/azure/service-bus-messaging/service-bus-ip-filtering#default-action-and-public-network-access)上、`publicNetworkAccess=Disabled` は操作を Private Link に限定するが、この候補で別に要求した `Deny` の読戻しとは区別する。本試験で公開経路からの疎通や非公開のデータプレーンは試していない。ゲートは緩和せず、再適用、`private`、送信を見送った。ARM デプロイ／ルール読戻し／配備後 what-if の SHA-256 は順に `302bce2ddc1ed5c69a769165bd0bcc5eccc34a974f828dd9fac9eaaa28ac8f52`、`bca6b509bd2a9cc939a78d35d4adc76b4cc5998639e41ba4f9b5257f252d0a19`、`eca5764f1026234fe3f019cb8fa584846687a7d4266f1feed5657c14a60fc81e`。

**国内通知 `namespace` 撤去（2026-12-01 16:31–16:34 JST）**: 直前に専用 RG の承認タグ、名前空間 1 件だけの通常インベントリ、ロック・キュー・トピック・Private Endpoint 0、子配備の終端状態を照合し、別承認済みの専用 RG だけを削除。`07:34:03Z` に ARM で不在、独立確認で namespace の ARM GET が `ResourceNotFound`、Azure Resource Graph で RG／リソース 0 件。最初の作成操作から 5 分 12 秒で不在を確認した。実請求額は未確認。P2・本番と保持中 WORM のリソースは対象外。

**国内通知の再試験候補（2026-12-01 JST）**: 既定の `Deny` と厳格な読戻しを維持し、別途承認する場合に限り `Allow` を明示した Private Link 専用の試験モードを追加した。両方の公開ネットワーク設定が無効、SAS と trusted bypass 無効、IP／VNet 規則が空であり、かつ RG と namespace に同じ `noticeNetworkMode=PrivateLinkOnly` がある場合だけ `--private-link-only` で照合を通す。P2 のテンプレートは変更しない。CI と同じ構成検証と 14 件の模擬テストが合格。実 Azure の Provider validation は 2 モードとも診断 0、template hash `2787968887993840510`。完全 what-if は両モードで専用スコープの Create 3 件だけで、明示モードでは両公開設定は `Disabled` のまま、タグと `defaultAction=Allow` が一致。隔離 azd preview も成功し、前後とも RG は不在。ARM SHA-256 `2a3808357360416277c6391ad2127c0714778167f49aa19ad9f94a975218a0da`、代替モード what-if `cc9426f21fa0b0883ab82f0e141c81aae5bdfdac14e8fecd9125a4e747afc2c8`。本番への採用には公開有効化を拒否する運用ガードも必要。

**`PrivateLinkOnly` 再試験: All validation checks pass（2026-12-01 JST）**: 専用 RG `rg-edi-horizondb-p3-audit-notices` と名前空間 `sb-p3notice-ue27ilepy7yp2`、既存試験 subscription／Japan East。`labOwner=p3-audit-notices-preview`、期限 `2026-12-01T12:15:00Z`、開始から最大 4 時間、運用費上限 USD 5。`Allow` の明示、資格情報なしの公開対照、条件を満たした場合の再適用 1 回と終了時の専用 RG 削除を新たに個別承認。キュー・Private Endpoint・RBAC・送信は対象外。

- [x] 1–5. azd 1.40.0、stable `azure.yaml` スキーマ（変更なし）、隔離環境と CLI 認証、承認済み subscription・Japan East の一致を確認。
- [x] 6・9・10・12. インフラ専用のため Aspire、コンテナ build、アプリ package は対象外。
- [x] 7–8. 隔離 `azd provision --preview --no-state --no-prompt`、Bicep lint/build、CI に合格。承認直後の Provider 完全 what-if は承認前とバイト単位で同じ。`Create` 3 件、RBAC なし。
- [x] 11. Provider validation の `Succeeded`、template hash `2787968887993840510`、診断 0。Policy 3 件、対象名の空き、RG 不在、期限を再確認した。

**`PrivateLinkOnly` 初回・再適用（2026-12-01 16:47–16:50 JST）**: 隔離 `azd provision --no-prompt --no-state` の `edi-horizondb-p3-audit-notices-1796111229` と `-1796111404` はともに `Incremental`／`Succeeded`。同一テンプレート・6 入力・出力・出力リソース ID を照合した。4 つの ARM GET は、公開アクセス・SAS・trusted bypass 無効、2 つのフィルター空、`defaultAction=Allow`、Private Link の `namespace` と `privatelink.servicebus.windows.net` を確認。`--private-link-only` の成功結果は同一。生の ARM 応答は JSON のキー順だけを正規化し、RG・namespace・networkRuleSet・Private Link メタデータ・通常インベントリに差分 0。再適用前後の完全 what-if はバイト単位で一致し、`NoChange` 3（`sku.tier` の `NoEffect` を除き差分なし）。再適用実行証跡 SHA-256 `b59dd3e59aaeeba23bb21a03818cd713c2751ff0c5c4ef147ae87312c2cd9f0b`、完全 what-if `6f107360f9fc2ac42e607e3bdd67eafb0e17835a0376bf82ea09f59f6b8059d2`。

**公開対照**: Mac Studio から、通常の名前空間名を公開 IPv4 に解決し、プロキシ・資格情報なし、正規ホストの証明書検証付きで HTTPS GET を実行。初回・再適用後とも明示的な IP 接続拒否と HTTP 401 を確認した。単なる認証失敗の 401 とは区別する。本対照は公開 HTTPS のみ。Private Endpoint、AMQP、キュー、RBAC、DLQ、当番 ACK の実機試験ではない。

**`PrivateLinkOnly` 撤去（2026-12-01 16:51–16:53 JST）**: 直前に専用 RG の承認タグ、名前空間 1 件だけの通常インベントリ、ロック・キュー・トピック・Private Endpoint 0、子配備の終端状態を照合し、別承認済みの専用 RG だけを削除。`07:53:22Z` に ARM で不在、名前空間の直接 GET は `ResourceNotFound`。Resource Graph に一時残った RG の索引行は `07:53:44Z` に消え、RG／リソース 0 件になった。実請求額は未確認。`private`、実行ホスト、送受信・当番 ACK は別途の承認と検証が必要。

**`private` 管理面試験計画（承認候補、2026-12-01 JST）**: 同じ試験 subscription／Japan East の専用 RG・名前空間で、`PrivateLinkOnly` の `namespace` を再構成し、ライブ ARM 読戻しの一致後に限り `private` をプレビューする。第 2 段階は同 RG 内のキュー 1、未接続 UAMI 2、キュー限定の Sender／Receiver 2 割当、隔離 VNet 1、Private Endpoint 1、専用 Private DNS zone／VNet link／zone group だけ。Provider が生成する NIC・DNS レコード・接続は所有関係を照合。Policy による追加や未確定差分は承認済みとみなさず、完全 what-if の別承認まで適用しない。VM、実行 ID の接続、外部ネットワーク連携、実データ・送信、共有資産は対象外。

候補は owner `p3-audit-notices-private-lab`、期限 `2026-12-01T11:30:00Z`（20:30 JST）、開始から最大 3 時間、作業打切りは開始から 2 時間と期限 1 時間前の早い方。参考費用は Service Bus 1 MU（既確認 USD 0.9275/時）と Private Endpoint・Private DNS を含め概ね USD 3.5 以下、運用上限 USD 5（税、契約差、課金の丸め、Policy の追加を除き、Azure の強制上限ではない）。両段階で azd／Provider validation と完全 what-if、配備後の独立読戻しを要求し、同一入力の再適用は説明不能な差分がない場合だけ行う。試験用 RG の片付けは別承認。前回の承認は使用しない。

**`private` 試験の `namespace` 前段: All validation checks pass（2026-12-01 JST）**: 開始 17:30 JST まで、上記 subscription・Japan East の専用 RG と名前空間の作成・次段階プレビュー、承認範囲に限る専用 RG の撤去を個別に承認。

- [x] 1–5. azd 1.40.0、stable `azure.yaml` スキーマ（変更なし）、隔離環境と CLI 認証、実 subscription／Japan East の一致を確認。
- [x] 6・9・10・12. インフラ専用のため Aspire、コンテナ build、アプリ package は対象外。
- [x] 7–8. 新しい期限・タグで Bicep lint/build、CI、隔離 azd preview を確認。完全 what-if は対象内 `Create` 3 件、RBAC なし。
- [x] 11. 承認後の Provider validation `Succeeded`、template hash `2787968887993840510`、診断 0。完全 what-if は承認前と同じ（SHA-256 `eed54cc25d6f3a83d27200c61d8d5ba26f45549b6a06fa2088cdedc3c1fe4bfd`）、Policy 3 件、名前空間名の空き、RG 不在、期限を再確認した。

**`private` 試験の `namespace` 実機（2026-12-01 16:58–17:01 JST）**: 隔離 `azd provision --no-prompt --no-state` の `edi-horizondb-p3-audit-notices-1796111928` が `Incremental`／`Succeeded`。承認済みの 6 入力・出力 ID・template hash `2787968887993840510` を照合した。4 つの ARM GET は `PrivateLinkOnly`、両方の公開アクセス無効、SAS と trusted bypass 無効、Private Link の `namespace` と `privatelink.servicebus.windows.net` を確認。`azd show` のサービスは 0 件。Azure MCP の RG 棚卸しは `403 AuthorizationFailed` のため、承認済みの既存 Azure CLI ログインによる ARM で確認した。

**`private` のプレビューと停止判定（2026-12-01 17:01–17:02 JST）**: `deploymentStage` だけを変更。隔離 azd preview と Provider validation（`Succeeded`、診断 0、子配備を含む検証対象 15 件）は成功。Provider 完全 what-if は専用 RG 内の `Create` 10 件、既存 `NoChange` 3 件（`sku.tier` の `NoEffect` を除き差分なし）。キュー単位の Sender／Receiver のロールと決定的な割当 ID は一致したが、両方の `principalId` は未作成の UAMI を指す `reference(...).principalId` のままで、付与先の実 UUID は確定できなかった。`private` は適用せず、キュー・UAMI・ネットワーク・RBAC・送信は未実施。入力 SHA-256 `664b2a9dc0ab56d94d43895359e5939149e54cf92cdb328a2a912bbdbfe0c2ff`、完全 what-if `5cb0c809ff3fc59b68c11aa07970a0aeebcae326c7058cf8e4f3c25ff2f2217b`。次の候補ではキュー・閉域ネットワーク・未接続 UAMI の作成と RBAC を分離し、ARM で実 principal ID を確認後、2 件のキュー限定割当だけを別途プレビュー・承認する。

**`private` 試験の `namespace` 撤去（2026-12-01 17:02–17:05 JST）**: 承認タグ、名前空間 1 件だけの通常インベントリ、ロック・キュー・トピック・Private Endpoint 0、終端状態の子配備 1 件を再確認。個別承認済みの専用 RG のみ削除し、`08:05:00Z` に ARM で RG 不在と namespace の `ResourceNotFound`、`08:05:13Z` に Resource Graph で RG／リソースとも 0 件を確認。試験開始から ARM 不在まで 6 分 16 秒。実請求額は未確認。共有環境・P2・WORM は対象外。次回の試験は新しい承認が必要。

**国内通知の工程分割（2026-12-01 JST）**: 旧 `private` を、キュー・ネットワーク・未接続 UAMI の 8 件だけを配備する `private-route` と、同じキューの直接割当 2 件だけを配備する `private-rbac` に分割した。どちらも名前空間の ARM ID を固定し、RG・名前空間を再作成・変更しない。`--private-route` は閉域構成・キュー設定・両 UAMI を照合し、キュー割当 0 件かつ両 UAMI の直接上位割当なしの場合だけ principal ID を返す。`private-rbac` は実 UUID を入力とし、azd の事前フックが ARM で再読込して不一致・部分付与・期限切れを拒否する。閉域 IP は両割当まで照合する `--private` だけが返す。Bicep 0.49.2 の lint／再現ビルド・CI 構成検証、17 件の ARM 模擬テストと、実 azd 1.40.0 のフック起動・ID 未指定時の停止を確認した。

**工程分割後の `namespace` 非変更プレビュー（2026-12-01 17:11 JST）**: 独立 Provider validation（`Succeeded`／`Incremental`、診断 0、検証対象 4 件、template hash `17755451071543812100`）と隔離 azd preview が成功。完全 what-if は専用 RG・名前空間・既定ネットワーク設定の Create 3 件だけで、試験用の owner／expiry タグを除き前回と同一。前後の RG 不在と名前空間名の空きを確認し、Azure への適用は行っていない。ARM SHA-256 `791a93062f64aed6149154e3b98517387cc255315e834adf4157bc9693bf007d`、完全 what-if `222aedbc66a6d52fe5e78589ba9f052494ed41ba4e57522b4607a25119ed6023`。次の実機ゲートは、別承認の `private-route` の Provider what-if（作成 8 件、RBAC なし）と配備後読戻し、その実 UUID に固定した `private-rbac` の Provider what-if（想定 2 件だけ）の承認・配備・読戻し。再適用は別途承認し、同一入力で有効差分なしを確認する。実行ホスト、送受信、国内経路、当番 ACK は別試験。

**工程分割後の `namespace` 前段（開始期限超過、2026-12-01 JST）**: 試験 subscription／Japan East の専用 RG・名前空間のみ。`PrivateLinkOnly`、owner `p3-audit-notices-split-preview`、期限 `2026-12-01T11:00:00Z`（20:00 JST）、開始は 17:45 JST まで。試験打切りは開始から 1 時間または 19:00 JST の早い方、運用費上限 USD 5。専用 namespace の作成・読戻しと `private-route` のプレビュー、承認範囲の専用 RG の終了時撤去を個別に承認。閉域リソースと権限の適用は含まない。

- [x] 1–5. azd 1.40.0、隔離環境と CLI 認証、実 subscription／Japan East を承認前プレビューで確認。POSIX フックが必須ピンのない RBAC を停止。
- [x] 6・9・10・12. インフラ専用のため Aspire、コンテナ build、アプリ package は対象外。
- [x] 7–8. 隔離 azd preview、Bicep lint／再現ビルド、CI、Provider の完全 what-if に合格（範囲内 `Create` 3 件、RBAC なし）。
- [ ] 11. 承認受領後の実時計が `08:50:04Z`（17:50:04 JST）で、開始期限 `08:45:00Z` を過ぎていた。最初の期限ゲートで停止し、承認後の Provider 検証・配備・削除は行っていない。この承認は再利用しない。

**工程分割後の `namespace` 実機: All validation checks pass（2026-12-01 JST）**: 同一試験 subscription／Japan East の専用 RG・名前空間、`PrivateLinkOnly`、owner `p3-audit-notices-split-live`、期限 `2026-12-01T15:00:00Z`（12 月 2 日 00:00 JST）。開始は `12:00Z`（21:00 JST）までで、試験は開始後 2 時間、撤去確認は開始後 3 時間とタグ期限の早い方まで。Service Bus の参考額は最大約 USD 2.79（税・契約差等を除く）、運用上限 USD 5。`namespace` の作成・読戻し、`private-route` のプレビュー、承認範囲の専用 RG の終了時撤去を個別に承認済み。閉域リソースや権限の適用は別承認。

- [x] 1–5. azd 1.40.0、隔離環境と CLI 認証、実 subscription／Japan East を承認前プレビューで確認。POSIX フックが必須ピンのない RBAC を停止。
- [x] 6・9・10・12. インフラ専用のため Aspire、コンテナ build、アプリ package は対象外。
- [x] 7–8. 隔離 azd preview、Bicep lint／再現ビルド、CI、完全 Provider what-if に合格（範囲内 `Create` 3 件、RBAC なし）。
- [x] 11. `08:55:02Z`、承認後の Provider validation `Succeeded`、template hash `17755451071543812100`、診断 0。完全 what-if は承認前とバイト単位で同じ（SHA-256 `84f612d337c389d3f47f18ddf184671049fed664ae09c20692fd49115e4499f3`）。Policy、名前空間名の空き、RG 不在、期限を再確認。パラメータ SHA-256 `30530a09b6551967408e89845b285ffad9c71e2f300221221077a46d8b02511e`。

**工程分割後の `namespace` 実機（2026-12-01 17:55–17:57 JST）**: 開始 `08:55:31Z`、試験打切り `10:55:31Z`、撤去確認期限 `11:55:31Z`。隔離 `azd provision --no-prompt --no-state` の `edi-horizondb-p3-audit-notices-1796115337` が `Incremental`／`Succeeded`。9 入力、出力 ID、template hash が一致。ARM の 4 GET で非公開設定、SAS と trusted bypass 無効、Private Link の正規ゾーン・対象を確認。通常インベントリは名前空間 1 件だけ、キュー・トピック・Private Endpoint 接続・ロック・azd サービスは 0 件。

**分割後の `private-route` プレビュー（2026-12-01 17:57–17:58 JST、適用未承認）**: Bicep は同一。入力に stage と正規 namespace ID だけを追加／変更。azd preview と独立 Provider validation（`Succeeded`／`Incremental`、診断 0、子配備を含む検証対象 9 件）が成功。完全 what-if の `Create` 8 件は、キュー 1、未接続 UAMI 2、VNet（サブネットを内包）1、Private Endpoint 1、Private DNS zone／VNet link／zone group 各 1。旧候補の RBAC を除いたペイロードと owner／expiry を除き一致。`Ignore` はテンプレートから意図的に外した既存 RG・namespace の 2 件だけで、before／after が一致し、未対応理由・差分なし。変更・削除・RBAC なし。入力 SHA-256 `3d567f38742f004209e15dd94fd2e14d231b9e8c0c59953ca44e7ad4663cab4a`、完全 what-if `d696279c23aae0a1495141dbae8c77f4b182d42ca848c9792532985601e5445b`。実機でも provider 生成 NIC・接続・A レコードを独立確認する。Apply と拡張インベントリの撤去にはこのプレビューへの別承認が必要。

**`private-route`: All validation checks pass（2026-12-01 JST）**: 上記 8 件の適用・読戻し、読戻し合格かつ有効差分なしの場合に限る同一入力再適用 1 回、読戻し合格後の `private-rbac` プレビュー、指定 RG と照合できた同範囲の追加資産・生成子リソースの撤去を個別に承認済み。試験打切り `10:55:31Z`、撤去確認 `11:55:31Z` は延長しない。権限の適用、実行ホストへの ID 付与、送受信は対象外。

- [x] 1–5. 同一の隔離 azd 環境、承認済み subscription・Japan East、既存 RG／namespace の正規 ID と安全設定の実機読戻しを確認。
- [x] 6・9・10・12. インフラ専用のため Aspire、コンテナ build、アプリ package は対象外。
- [x] 7–8. 同一 ARM ハッシュの Bicep lint／再現ビルド・CI、隔離 azd preview、独立 Provider validation と完全 what-if、RBAC 0 件を確認。
- [x] 11. `09:05:00Z`、承認後の Provider validation `Succeeded`、template hash `17755451071543812100`、診断 0。完全 what-if は承認前とバイト単位で同じ（SHA-256 `d696279c23aae0a1495141dbae8c77f4b182d42ca848c9792532985601e5445b`）。Policy、所有タグ、名前空間だけのインベントリ、期限を再確認。

**`private-route` 実機（2026-12-01 18:05–18:08 JST）**: 隔離 `azd provision --no-prompt --no-state` の `edi-horizondb-p3-audit-notices-1796115929` は `Incremental`／`Succeeded`。9 入力、出力 ID、template hash を照合。`--private-route --private-link-only` は両側の Private Link 承認、隔離サブネットと専用 NIC、DNS リンク／A レコード、専用キュー設定、タグと用途が一致する別々の UAMI を確認。独立 ARM GET でもキュー直接割当と両 ID の上位直接割当は 0 件。ホスト接続・メッセージなし。実機読戻し SHA-256 `b4180dc2d5f46531ad7a3787c47138808b8e1856f97d71b75827e6ed94a90c32`。

**再適用・権限の停止判定（2026-12-01 18:09 JST）**: 同一入力の完全 what-if は `Modify` 6 件（UAMI の `isolationScope` 2、PE の `ipVersionType`、DNS zone group 配列、VNet の `privateEndpointVNetPolicies`、キューの既定値 4 項目）。推測で無効差分とみなさず再適用しなかった。完全 what-if SHA-256 `3a392c6c0462b48f0a44d6e895da2c7ac1efe3c546dbdb76600b364414978031`。`private-rbac` は実 UUID をピン留めした azd 事前フックと azd preview まで。Provider の完全プレビューおよび権限の適用は未実施。

**想定外の診断経路（2026-12-01 18:09 JST）**: `PolicyDeployment_9816819401292273319` の成功操作は名前空間直下の診断設定 `setByPolicy-MCAPSGovernance` の作成のみ。独立 GET で `allLogs` が有効、同じ subscription の専用 RG 外の Log Analytics workspace を参照することを確認した。Activity Log では管理グループ割当 `MCAPSGovDeployPolicies` の `AzTB 12 - Enable Security Logging in Azure Service Bus` が `DeployIfNotExists` で実行され、`09:06:14Z` に診断設定の書込みが成功した。これは初回 namespace 作成のおよそ 10 分後で、Provider what-if および subscription／RG の割当一覧には現れなかった。参照先へのアクセス・変更、実ログ配送・地域の確認はしていない。残りの試験を停止した。

**専用 RG の撤去（2026-12-01 18:35–18:37 JST）**: 診断設定 1 件を含む削除を別途承認。通常インベントリ 8 件、子配備 3 件、承認タグ、ロックなし、診断設定 1 件、専用キュー・閉域接続と割当未付与を再照合し、専用 RG だけを削除。`09:37:33Z` に ARM で RG・namespace・診断設定の不在、`09:37:46Z` に Resource Graph で RG／リソース 0 件を確認。ワークスペース・管理グループポリシー・共有環境・P2・WORM は変更していない。実請求額は未確認。

**診断経路の停止ゲート（2026-12-01 JST）**: ARM の名前空間診断一覧が完備かつ空の場合だけ読戻しを合格とし、権限の事前フックも同じ判定に従う。CI と同一手順で Bicep lint／構成検証と ARM 模擬テスト 19 件に合格。一時点の空一覧では遅延適用を除外できない。次の Azure 試験には、管理グループを含む継承ポリシーを管理者が確認し、診断の構成・所在が承認済みの試験環境が必要。管理者の承認なしにポリシー・共有ワークスペースを無効化・変更しない。再適用差分も別途検証する。

**`private-route` の既定値固定（2026-12-01 JST、適用なし）**: ARM の書込みスキーマと前回のライブ値を照合し、6 件の `Modify` のうち 5 リソースで報告された書込み可能な既定値（UAMI の `isolationScope=None` 2 件、PE の `IPv4`、VNet の PE ポリシー `Disabled`、キューの `enablePartitioning=false`／重複検出ウィンドウ `PT10M`／メッセージ上限 1,024 KB／キュー上限 1,024 MB）を Bicep と ARM 読戻しの両方に明示。ブローカー重複検出は引き続き無効。残る DNS zone group の差分は同じ `servicebus` マッピングに付く provider 管理フィールド（ID、type、ETag、provisioningState）で、書込み対象に含めない。what-if の自動除外も行わない。ローカルで再現ビルド・CI 構成検証・20 件の模擬テストに合格し、変更箇所の値が前回の実値と一致、`namespace`／`private-rbac` のコンパイル済み資産定義に変更がないことを確認。ARM の `--validation-level Template` は `Succeeded`、診断 0、親から見える子配備 1 件。RG 不在のため Provider 検証・実機再適用は未実施。template hash `2286278796187972947`、ARM SHA-256 `91758e014fbfbf2812b8c0533b53b12d7edd60796b648878d70f07fd778ea8d7`。前後の RG 不在を確認した。

**再試験の subscription 適格性（2026-12-01 JST、読取のみ）**: 指定されたのは前回と同じ `67c417f3-5a13-446c-afb9-40cd87f2fdb7`。`Enabled`、Service Bus 登録済み、名前空間の対応地域に Japan East、専用 RG 不在を確認した。前回の Activity Log が示した管理グループ割当の直接 ARM GET は認可拒否。診断先・データ所在の管理者確認記録は未提示であり、この環境を再試験可能とは判定しない。配備、ポリシー変更、診断先へのアクセスは行っていない。

**組織指定診断先の地域確認（2026-12-02 JST、読取のみ）**: 前回の `setByPolicy-MCAPSGovernance` 診断設定に記録された正規 workspace ID を、ARM GET と subscription を指定した Azure Resource Graph の 1 件に照合した。いずれも **West US 2**、ワークスペース既定の分析保持 **30 日**。テーブル固有の保持や過去のログ到達を確認したものではない。日本国内処理を要する監査通知には、同じ診断が継承される Service Bus 構成を採用しない。Azure 側のログ本文・共有キーは取得せず、診断・ポリシー・共有ワークスペースを変更していない。管理面証跡 SHA-256（ARM／ARG）: `21e75e6b11cf55d3bc0004bb3d79aaae915f9de6ded1c3fa929abc462210d2a2`／`d0c8e74683907559f47d0a23989ff73e17316f3711a06f5d986af434a717e06c`。

**P3 SQL 診断 `identity` の All validation checks pass（2026-11-30 JST）**: 専用 `rg-edi-horizondb-p3-sql-diagnostic`／Japan East の配備・実機検証を個別承認済み。最長 3 時間、概算 USD 3、運用上限 USD 10。確認対象 `p3-sqldiag-20261130t0105z` は `2026-11-30T03:05:50Z` まで。撤去は別途実棚卸しと確認、WORM／校正／共有リソースは除外。

- [x] 1–5. azd 1.40.0、Azure MCP stable schema、隔離 env／既存認証、個別確認済み subscription／Japan East。
- [x] 7–8. `azd provision --preview --no-state`、Bicep lint/build、独立 ARM Provider validation／完全 what-if。厳密な差分は専用 RG と専用 UAMI の `Create` のみ。template hash `5296318619724187476`、診断 0。証跡 SHA-256 `272c5cca2e5bf25c8b273ea76f980f9a78994385cecc46982b97828fb2897ef0`。
- [x] 11. Azure MCP と `az policy assignment list --filter 'atScope()'` は 22 ID で全件一致。静的・実効プレビューに RBAC 付与なし。
- 対象外 6・9・10・12: Aspire、Docker、azd アプリなし。後続段階には別の Provider 検証と独立完全 what-if が必要。

**`identity` 実配備（2026-11-30 10:11 JST）**: `edi-horizondb-p3-sql-diagnostic-1796001064` が `Succeeded`、template hash `5296318619724187476`。Azure MCP と独立 ARM の棚卸しは専用 UAMI 1 件。継承の 53 割当のいずれにも専用 ID はなく、RG の割当は 0 件。証跡 SHA-256 `250e2c1dea7f7f47a431dd6d576b91cbe5c892b08848862912e5c2a5145936a3`。

**P3 SQL 診断 `private` の All validation checks pass（2026-11-30 10:13 JST）**: 最初の Provider 検証で AVM NAT の ID 整形ネストに `NestedDeploymentShortCircuited` が 1 件あり、配備を見送った。診断用 NAT とその専用 IPv4 を同じ API・SKU・構成の直接 Bicep リソースに置き換え、ID 参照を静的に解決した。

- [x] 1–5・11. `identity` と同じ Azure コンテキスト・隔離 azd・承認条件、追加 RBAC なし。
- [x] 7–8. 新ソースの Bicep lint/build、5 段階の構成テスト、`azd provision --preview --no-state`、独立 ARM Provider validation／完全 what-if。template hash `10694721051427798304`、検証 17 件、診断 0。専用範囲の `Create` 13、既存 UAMI `Ignore` 1、RG タグ `sqlDiagnosticStage` 変更 1。非公開 PG17、Entra 専用、VM なし、NAT は送信専用で閉じた NSG 配下。証跡 SHA-256 `c51ab8dd2f63cefc74cd08c34ad47ca5e75d6bf9ccef737ac9f0e4ddc4ec5e0c`。
- 対象外 6・9・10・12: Aspire、Docker、azd アプリなし。

**`private` 実配備（2026-11-30 10:37 JST）**: `edi-horizondb-p3-sql-diagnostic-1796001275` が `Incremental`／`Succeeded`、template hash `10694721051427798304` と全 8 入力一致。22 分 5 秒。azd の一般的な予約語検査は組み込みの認証子名 `microsoftEntra` に警告したが、Provider validation と実配備は成功した。独立 ARM で PG17、2 vCore 1 ノード、公開無効、Entra 専用と正確な管理者 1 件、PE `Approved`、PE NIC `10.65.0.68` と専用 DNS A の一致を確認。Azure MCP と ARM の資産一覧はともに 10 件、VM 0 件、専用 RBAC 割当 0 件。証跡 SHA-256 `ce37da12a2fdffb5814baeda8a30ec5e12e7194c266f794573b0c72032ca1584`。

**P3 SQL 診断 `install` の All validation checks pass（2026-11-30 10:40 JST）**: 最初の Provider 検証は AVM が出力する VM `identity.type: null` を拒否したため配備せず、診断専用 VM と NIC の直接 Bicep を使用した。`install` の `None` と `ready` の単一 `UserAssigned` を明示し、同じ固定イメージ／Trusted Launch／OS ディスク／非公開 NIC を維持する。

- [x] 1–5・11. 同じ Azure コンテキスト・隔離 azd・承認条件。固定 Noble x64 Gen2 イメージと SKU／容量を再確認。追加 RBAC なし。
- [x] 7–8. Bicep lint/build、5 段階の構成テスト、`azd provision --preview --no-state`、独立 ARM Provider validation／完全 what-if。template hash `10176002009625211831`、検証 6 件、診断 0。VM／NIC の `Create` のみ、RG ステージタグと NSG の `Modify` のみ。ID なし、公開 NIC なし、着信拒否。送信は PE `10.65.0.68:5432` と一時的な `AzureCloud:443` のみ。証跡 SHA-256 `0b50077bc34d8b22fbd6b8379fb64b60896855e4981edb168941fef6a4bd68a9`。
- [x] Noble の署名インデックスと承認済みミラーから 3 パッケージの正確なバイトを再照合。独立レビューで `postgres`、実 ARM の FQDN／IP／ID、承認 CA・SQL、資格情報を含まない 29,399 バイトのスクリプトを照合。SHA-256 `32354ba70a517d8dfc8fcf2c46c3ecb3980dd50dac9f13a3ae026672ddec169a`。一度の runtime 窓は `01:58:30–02:05:50 UTC`。
- 対象外 6・9・10・12: Aspire、Docker、azd アプリなし。

**`install` 実配備とゲート不合格（2026-11-30 10:43 JST）**: `edi-horizondb-p3-sql-diagnostic-1796002863` が `Incremental`／`Succeeded`、template hash `10176002009625211831` と全 8 入力一致。VM は ID／公開 NIC／拡張機能なし。固定 OS、Trusted Launch、静的 private NIC、NSG と VM エージェントの準備を独立確認した。Action Run Command 1 回は終了し、Azure 側の状態は成功でも、ゲストの実出力は `p3-sqldiag-install-rejected stage=package-dependencies`。`apt-get --simulate --no-download` の終了または計画が一致せず、具体的な不足依存は未確定。合格の受領記録なし、再試行・パッケージ追加・ID 付与・SQL 実行なし。VM の割り当てを解除した。ARM 証跡 SHA-256 `5701ef76c35d6da669e3d81b76857abf9418d55146cf4cebe2fe3cbd46243402`、Action 応答 SHA-256 `5fbb3581cac161c200ec04976930b9c909fa71b1b9a052770b7f0f57ef3d2087`。

**P3 SQL 診断 `closed` の All validation checks pass（2026-11-30 10:44 JST）**: 一時 HTTPS を閉じるための IaC 検証のみ。

- [x] 1–5・11. 同じ Azure コンテキスト・隔離 azd・承認条件。VM は ID なし／割り当て解除済み、追加 RBAC なし。
- [x] 7–8. 新ソースの Bicep lint/build と 5 段階テスト、`azd provision --preview --no-state`、独立 ARM Provider validation／完全 what-if。template hash `10176002009625211831`、検証 3 件、診断 0。既存 12 件を変更せず、RG ステージタグと NSG の `Modify` のみ。`AzureCloud:443` を除去、プラットフォーム DNS とその他送信は拒否、PE `10.65.0.68:5432` のみ許可。証跡 SHA-256 `906e60c4e5973d468e3374edc868f137c99f4bb5ab377c88af727f39dc5e3db6`。
- 対象外 6・9・10・12: Aspire、Docker、azd アプリなし。失敗したインストールを前提に VM は再起動せず、実効 NSG の実行時測定・`ready` は不合格のまま。

**`closed` 実配備と撤去前照合（2026-11-30 10:46 JST）**: `edi-horizondb-p3-sql-diagnostic-1796003135` が `Incremental`／`Succeeded`、template hash `10176002009625211831` と全 8 入力一致。割り当て解除済み、ID を付けていない同一 VM。ARM で `AzureCloud:443` の削除、正確な PE:5432 のみの許可、DNS／その他送信および全着信の拒否を確認。ARM／Resource Graph の資産 ID は 13 件で一致。直接ロール割当、適用されるロック、未終端配備なし。棚卸しマニフェスト SHA-256 `1f485273672bf32214f887a5f7534c0bcae829dada3186ddd049c2427be4724f`。`ready`、IMDS、TLS、SQL、EDI、切替は未実施。新しい診断 run の前に固定イメージ上で依存解決を確認する。現ラボの再開放・再試行は行わない。

**個別承認後の撤去（2026-11-30 10:54 JST）**: Japan East の `rg-edi-horizondb-p3-sql-diagnostic` に限り、承認された 13 件の ID、閉域ルール、VM の ID なし／割り当て解除、ロック・未終端配備なしを直前に再照合。`01:48:55Z` に削除要求を一度だけ送信し、`01:54:19Z` に ARM の RG 不在、Resource Graph の RG・資産 0 件を確認。WORM、校正および共有環境は対象外。撤去証跡 SHA-256 `fc699cde9ef163907c432ad9c4ae791fbe1143b3f056475b1ea583af9ceee3ce`。

**新しい診断資材のオフライン適格性確認（2026-11-30 JST）**: Canonical 署名済み Ubuntu 24.04 amd64 を NIC なしで起動。Ubuntu 署名インデックスの固定 2 パッケージから `psql` と `libpq.so.5` を抽出する 28,697 バイトのスクリプトを検証した（試験スコープの SHA-256 `fa2417bdd36aa211cf62a29704559af888ed7457b4480ce70e1cebd22c335dfd`）。実ローダーが専用 libpq を選択し、`psql` 16.15 を起動した。Perl なし・dpkg データベース不変のまま初回導入と同一入力再適用が成功。取得したパッケージの改変を導入前に拒否し、配置済み libpq の改変も拒否した。systemd の早期レシート時は試行マーカーなし。ローカルのプロトコル試験では TLS 1.3／password 方式が成功し、誤 CA・ホスト名不一致・TLS 1.2・認証要求なしを拒否した。証跡マニフェスト SHA-256 `2d12600ff680b55fd260cb10060dfd2d928b5fe5cf1b7cc86d18758954ae1a4d`。固定 Azure イメージ上のローダー適合性、実効 NSG、Azure IMDS／HorizonDB は未検証。

**再試験候補 `identity` の非変更プレビュー（2026-11-30 JST、配備承認前）**: `MCAPS-Hybrid-REQ-51508-2023-rifujita` (`67c417f3-5a13-446c-afb9-40cd87f2fdb7`)／Japan East、run `p3-sqldiag-20261130t0204z`、期限 `2026-11-30T04:34:18Z`。隔離 azd の `provision --preview --no-state`、独立 ARM Provider validation は成功（検証 3 件、診断 0、template hash `10176002009625211831`）。完全 what-if は専用 RG と専用 bootstrap UAMI の `Create` 各 1 件だけ。前後の ARM 照会で RG 不在。証跡マニフェスト SHA-256 `af1675d0a6121b70c0b8c24532b25db70fa79d1fb50e56ffa13dd7a72efc6091`。後続段階の検証ではない。

**再試験の配備・実機範囲の個別承認（2026-11-30 11:08 JST）**: 上記の対象・期限で、新しい資材での `identity` → `private` → `install` → `closed` → `ready` と `postgres` の一回観測のみを承認。最長 3 時間、概算 USD 3、運用上限 USD 10。Japan East の CLI Quota と使用量照合で compute 残 37 vCPU（DAsv5 family 残 93）、VNet 残 995、Standard IPv4 残 994、NAT 残 495、Private Endpoint 残 65,530。HorizonDB は初回同等の PG17・2 vCore 1 ノードで、個別の Provider 検証後にのみ適用する。固定イメージ上で導入に失敗した場合は ID を付けずに閉域化し中止する。撤去は別途実棚卸しと承認、WORM／校正／共有リソースは除外。

**再試験 `identity`: All validation checks pass（2026-11-30 11:11 JST、`identity` のみ）**

- [x] 1–5. azd 1.40.0、Azure MCP stable schema、隔離 env と認証、個別承認済み subscription／location。
- [x] 7–8. 承認後の `azd provision --preview --no-state`、独立 `az deployment sub validate --validation-level Provider` と完全 what-if、Bicep 0.49.2 lint/build。`Succeeded`、3 件、診断 0、template hash `10176002009625211831`。専用 RG と専用 UAMI だけが `Create`、承認タグ一致、確認後も RG 不在。証跡 SHA-256 `950e431688a79dc0c7415598d146b0f412b85a529ce7e3d79560fd56b859441d`。
- [x] 11. Azure MCP／CLI の Policy 22 ID が一致（`Default` 20、`DoNotEnforce` 2）。IaC で Azure RBAC 付与なし。
- 対象外 6・9・10・12: Aspire、Docker、azd アプリなし。

**再試験 `identity` 実配備（2026-11-30 11:12 JST）**: `edi-horizondb-p3-sql-diagnostic-1796004722` は `Incremental`／`Succeeded`、template hash と全入力は事前検証と一致。独立 ARM の棚卸しは専用 UAMI 1 件だけ。object/client/tenant ID、RG と期限タグ、専用および当該 ID の継承 RBAC なしを照合。証跡 SHA-256 `7e1bd7e71e99444f1fa892b86665fc7631147c24d394ba16053ae2aff08744a1`。

**再試験 `private`: All validation checks pass（2026-11-30 JST、`private` のみ）**

- [x] 1–5. 同一 azd・スキーマ・隔離 env・認証・承認済みコンテキスト。今回実配備した専用 UAMI の object ID を入力。
- [x] 7–8. `azd provision --preview --no-state`、独立 ARM Provider 検証・完全 what-if、Bicep 同一性確認。17 件／診断 0、template hash `10176002009625211831`。専用 `Create` 13、既存 UAMI `Ignore`、RG のステージタグだけ `Modify`。公開無効の PG17、Entra 専用、2 vCore 1 ノード、専用 Private Link／DNS と閉じた NSG。VM、削除、範囲外なし。証跡 SHA-256 `e4ac362485b3e7ef3faf4cd9aef075eb87f51838182092f4dcaa29057cb8fbdf`。
- [x] 11. 同一コンテキストの Azure Policy、ARM Provider 検証、Azure RBAC 付与なし。
- 対象外 6・9・10・12: Aspire、Docker、azd アプリなし。

**再試験 `private` 実配備（2026-11-30 11:37 JST）**: `edi-horizondb-p3-sql-diagnostic-1796004904` は `Incremental`／`Succeeded`、template hash と全入力一致。22 分 12 秒。組み込み認証子名の azd 警告は、Provider 検証・実配備とも成功した。Azure MCP と独立 ARM の棚卸しは 10 件、VM 0 件。非公開 PG17、2 vCore 1 ノード、Entra 専用の正確な管理者 1 件、専用 PE `Approved`、PE NIC `10.65.0.68` と専用 DNS A の一致を読戻し確認。証跡 SHA-256 `cd7144a6f9da1bed346194b6495644af0958696ede8601c0309527b0bba24ea4`。

**再試験 `install`: All validation checks pass（2026-11-30 JST、`install` のみ）**

- [x] 1–5. 承認済みの同一 azd・スキーマ・環境・認証、実 PE と固定 Ubuntu x64 Gen2 イメージ／`Standard_D2as_v5`。
- [x] 7–8. `azd provision --preview --no-state`、独立 ARM Provider 検証・完全 what-if、Bicep 同一性確認。6 件、診断 0、template hash `10176002009625211831`。VM／NIC の `Create` のみ、RG ステージタグと NSG の `Modify` のみ。ID・公開 NIC なし、着信拒否、送信許可は PE `10.65.0.68:5432` と一時的な `AzureCloud:443` のみ。証跡 SHA-256 `d9db1017ce0a04c4056315cb9c815f2c1e4a7b45567fcc91b39d347815ba543d`。
- [x] 11. 同一コンテキストの Azure Policy、ARM Provider 検証、Azure RBAC 付与なし。
- 対象外 6・9・10・12: Aspire、Docker、azd アプリなし。

**再試験 `install` 実配備（2026-11-30 11:40 JST）**: `edi-horizondb-p3-sql-diagnostic-1796006363` は `Incremental`／`Succeeded`、template hash と全入力一致。ARM の直接 GET で固定イメージ／Trusted Launch、専用 VM の ID・拡張機能・公開 NIC なし、サブネットと正確な NSG、RBAC 付与なしを確認。読戻しマニフェスト SHA-256 `9e150b8443a8c1670a40793c1f494073a15511ec5fff0aec49f83a9586548f99`。`ready` には閉域と受領記録の両方が必要。

**再試験 `install` Azure ゲスト導入合格（2026-11-30 11:43 JST）**: Ubuntu の署名インデックス、AzureCloud Japan East の公式ミラーと 2 パッケージの HTTPS バイト検証を独立照合（SHA-256 `3fa3f14a4969fe08d8bae96f03a05f7ebac918d26fd29fc18acabc1941ec28f7`）。正確な PE／ID／CA／SQL と結果 challenge に結び付けた 28,761 バイトの資材を独立承認（SHA-256 `2d84142fe91bbee9daeefde092a74ef1ec8720e43793231235a7097d40e818e4`）。固定 Azure イメージ上で Action Run Command 1 回が `install-ok` を返し、専用ライブラリを使うローダー／バージョン、unit 有効・試行マーカーなしのゲートを通過。直後に割り当てを解除した。証跡 SHA-256 `d1036af49dfdced8ab675d56dec2c0b702ec39b7f5728941b4d7b56d106cff77`。診断の開始、ID 付与、SQL 実行はまだ行っていない。

**再試験 `closed`: All validation checks pass（2026-11-30 JST、`closed` のみ）**

- [x] 1–5. 承認済みの同一 azd・スキーマ・環境・認証、ID なし・割り当て解除済みの同一 VM。
- [x] 7–8. `azd provision --preview --no-state`、独立 ARM Provider 検証・完全 what-if、Bicep 同一性確認。3 件、診断 0、template hash `10176002009625211831`。変更は RG タグと NSG のみ。臨時 HTTPS を除去し、DNS／その他送信および全着信を拒否、指定 PE:5432 のみ許可。証跡 SHA-256 `cdffc5b7455faa761480e7cc7503d8a854d673e6524c4399a6ac2a522bfefc80`。
- [x] 11. 同一コンテキストの Azure Policy、ARM Provider 検証、Azure RBAC 付与なし。
- 対象外 6・9・10・12: Aspire、Docker、azd アプリなし。

**再試験 `closed` 実配備と実効 NSG ゲート未達（2026-11-30 11:49 JST）**: `edi-horizondb-p3-sql-diagnostic-1796006707` は `Incremental`／`Succeeded`、template hash と全入力一致。割り当て解除・ID なしの同じ VM で一時 HTTPS の除去、PE:5432 のみの許可、DNS／その他送信および全着信の拒否を ARM で確認。同じ 32 GiB Standard SSD はディスクリソースから直接確認（割り当て解除時に VM 側の表示から詳細が省略された）。読戻し SHA-256 `eff941a11a6d0a8dc560c8d9a3310f54cabc8b5be46f542ccf656d20e798d407`。

閉域確認用の起動は `02:46:13Z` に Azure が受付。同期 CLI が 150 秒以内に戻らず、実効 NSG の照会は送信しなかった。`02:49:14Z` に割り当て解除を確認し、管理ブートログから今回の早期レシート 1 行と実行結果の不在を確認した。これはゲストの実行窓前スキップの証跡であり、実効 NSG の代替ではない。証跡 SHA-256 `14e713d30ba88a6694b877349df1d1585ca15fa717a98f0b9ebae54c21b80d17`。再起動、`ready`、ID 付与、SQL、EDI および切替は行わない。棚卸しは ARM／Resource Graph で専用 13 件一致、適用されるロック・専用ロール割当・未終端配備なし（証跡 SHA-256 `1059ae960681d36e8823b8fbcf17e3d6ae92f5004bfe185a32fb2c8f1289ba35`）。

**再試験の個別承認後の撤去（2026-11-30 12:11 JST）**: 直前の棚卸しで承認済みの専用資産 13 件と閉域構成の一致を確認（SHA-256 `44cc62a20238dc207c1651f3afd5b154db0596ded1b261d2c958b1c12a1fc716`）。`03:06:55Z` に専用 RG の削除要求を一度だけ送信。`03:11:15Z` に ARM の RG 不在と Resource Graph の RG・資産 0 件を確認（撤去証跡 SHA-256 `867eaca00a9820cde4c4c4ddaac54691e659144f27776883abfa3cc53bb0433f`）。WORM、校正および共有環境は対象外。

**次の SQL 診断の範囲（2026-11-30 18:59 JST、未承認）**: Azure MCP の同一 subscription・tenant の読み取りで、専用 RG は `ResourceGroupNotFound`。新しい実行では Japan East の同じ専用 RG のみに `identity` → `private` → `install` → `closed` → `ready` を適用する。上限 3 時間、従来の概算 USD 3・運用上限 USD 10（課金のハード上限ではない）。期限は承認時に確定する。修正済みの非同期起動で ID なしの稼働 VM の実効 NSG を採取し、割り当て解除を確認してから ID を付与する。`ready` の同一入力再適用を照合後、`postgres` で固定の読取り専用診断を一度だけ行う。過去の承認・what-if は流用せず、資産撤去は当該 run の実棚卸しと個別承認が必要。EDI、切替、校正・WORM・共有環境への変更は対象外。

**SQL 本実行の一回起動と証跡公開（2026-11-30 JST、ローカル実装）**: [診断採取器](../labs/p3/edi-ha/sql-observer/diagnostic/closed_boot.py)の `--runtime` は、適用済み `ready`、同一スコープの閉域証跡と既定の UAMI、今回の早期レシートと本実行結果の不在を確認する。承認窓内に一度だけ非同期起動し、稼働時の実効 NSG と本実行レシートを取得する。窓終了前に割り当て解除を読み戻した場合だけ診断行を公開する。タイムアウトや不確定な起動は再送しない。Azure CLI の模擬試験であり、実機の挙動、`ready` の再適用、SQL 診断は未確認。

**新実行の承認（2026-11-30 20:45 JST）**: subscription `67c417f3-5a13-446c-afb9-40cd87f2fdb7` の Japan East、専用 `rg-edi-horizondb-p3-sql-diagnostic` に限り、`p3-sqldiag-20261130t1145z` の段階配備・同一 `ready` 入力の再適用・`postgres` の一回読取り観測を承認。期限 `2026-11-30T14:44:39Z`、ゲスト作業打切り `13:44:39Z`、概算 USD 3、運用上限 USD 10。毎段階の個別 Provider 検証・完全 what-if・独立読戻しを要求する。校正・WORM・共有環境、EDI、切替は対象外。撤去は当該 run の実棚卸し後に別承認。Azure MCP は開始前の `11:44:40Z` に専用 RG 不在を確認。

**新実行 `identity`: All validation checks pass（`identity` のみ）**

- [x] 1. AZD Installation — azd 1.40.0。
- [x] 2. Schema Validation — Azure MCP の stable schema に適合。
- [x] 3. Environment Setup — 新しい隔離 azd 環境。
- [x] 4. Authentication Check — 同一テナントの Azure CLI 認証を再利用。
- [x] 5. Subscription/Location Check — 承認済みの専用範囲。Japan East の compute 残 37 vCPU（DAsv5 残 93）、VNet 残 995、Standard IPv4 残 994、NAT 残 495、Private Endpoint 残 65,530。固定 x64 Gen2 イメージと D2as_v5 の SKU を確認。
- [x] 7. Provision Preview — azd preview、独立 ARM Provider validation 3 件、診断 0。完全 what-if の `Create` は専用 RG と専用 UAMI だけ。承認タグが一致し、プレビュー後も ARM で RG 不在。証跡 SHA-256 `26384dd6cc1261658bda23716f7a0384a774e3baa564987e2d95fd1766ae9f88`。
- [x] 8. Build Verification — Bicep lint/build、テンプレート同値と入力照合。template hash `10176002009625211831`、Azure RBAC 付与なし。
- [x] 11. Azure Policy Validation — Azure MCP で継承を含む 22 件（`Default` 20、`DoNotEnforce` 2）を取得。対象の Provider 検証は成功。
- 対象外 6・9・10・12: Aspire、Docker、azd アプリなし。

**新実行 `identity` 実配備（11:50:48–11:51:25 UTC）**: `edi-horizondb-p3-sql-diagnostic-1796039454`／`1fe8cf01-b203-c9ae-17ae-8781a0884f93` は `Succeeded`、ARM の全入力とテンプレートハッシュは事前検証と一致。専用 RG に UAMI 1 件、専用または当該 ID の継承 RBAC 付与なし。独立読戻しマニフェスト SHA-256 `0b198f8a8a644c8c4be2fa1a05cbcbfb58ec3fc4f5d3a7606541c95e8f50e15e`。

**新実行 `private`: All validation checks pass（`private` のみ）**

- [x] 1–5. 検証済み azd／スキーマ、同一の承認済み環境・認証・サブスクリプション／リージョン。新実行で作成した UAMI のみを入力。
- [x] 7–8. `azd provision --preview --no-state`、独立 ARM Provider validation 17 件／診断 0、完全 what-if と Bicep lint/build。`Create` 13、既存 UAMI `Ignore` 1、RG のステージタグだけ `Modify`。公開無効、Entra 専用の PG17、2 vCore・1 ノード、専用 Private Link／DNS と閉じた NSG。VM、削除、範囲外なし。証跡 SHA-256 `c9311a8cb165c1188bfbd8767beb8d643348c0ef304f0fa92e367796ab50a025`。
- [x] 11. 同一の Azure Policy、ARM Provider 検証は成功、Azure RBAC 付与なし。
- 対象外 6・9・10・12: Aspire、Docker、azd アプリなし。

**新実行 `private` 実配備（11:54:16–12:14:31 UTC）**: `edi-horizondb-p3-sql-diagnostic-1796039664`／`4ad669dc-695e-06ba-4bf0-3033a34856e2` は `Succeeded`、ARM の全入力とテンプレートハッシュは事前検証と一致。独立読戻しで非公開 PG17、2 vCore・1 ノード、Entra 専用の管理者 1 件、専用 Private Endpoint `Approved`、PE NIC と専用 DNS A の一致、VM 0 件、専用資産 10 件を確認。読戻し SHA-256 `28a1422b91f1eee73f97aa538f1056592202f51dbdb5ab46fcd34edb31e1bc74`。

**新実行 `install`: All validation checks pass（`install` のみ）**

- [x] 1–5. 検証済み azd／スキーマ、隔離環境と承認済み認証・サブスクリプション・リージョン。実 PE、固定 Ubuntu x64 Gen2 イメージと D2as_v5 を使用。
- [x] 7–8. `azd provision --preview --no-state`、独立 ARM Provider validation 6 件／診断 0、完全 what-if と Bicep lint/build。`Create` は ID なしの専用 VM と非公開 NIC、`Modify` は RG タグと NSG のみ。許可する送信は PE `10.65.0.68:5432` と一時的な `AzureCloud:443`。証跡 SHA-256 `8642f51d63a3b8ad2b2d480368f49a02001add5d789b59c4ac3feda7cea15410`。
- [x] 11. Azure Policy、ARM Provider 検証は成功、Azure RBAC 付与なし。
- 対象外 6・9・10・12: Aspire、Docker、azd アプリなし。

**新実行のゲスト資材確認**: Ubuntu 署名済み `noble-updates` インデックスの固定 2 パッケージと、Japan East の `AzureCloud` タグに含まれる公式ミラーの HTTPS 応答を独立照合（SHA-256 `f7e6f4215ef0ef63b69af4339ba5de61089926c3b55af2480c6629ad91bad74b`）。新規 ARM 読戻しの正確な ID、PE、writer と `postgres`、固定 CA・SQL、`12:53:00–13:07:00 UTC` の 14 分窓を 28,761 バイトの資格情報なし資材に固定。独立 verifier がスコープ SHA-256 `0a44ebd3707c3df96baac871d46ca3b7a0de7b351dfeb94d980ffd05fbc3b51e` と資材 SHA-256 `bec668b7bd35eb56601dcd24483937dda2f9ef4ade54309820da9bcbdc5e6537` を照合。

**新実行 `install` 実配備**: `edi-horizondb-p3-sql-diagnostic-1796041316`／`b2292f76-9196-e93a-ac86-56bc27644d8f` は `Succeeded`、ARM の全入力とテンプレートハッシュは事前検証と一致。独立 ARM で固定イメージ／Trusted Launch、ID なし、公開 NIC なし、正確な送受信規則、専用資産 13 件を確認。読戻し SHA-256 `24734b38d42329dd407afae9a2449a52cb257573e8447a38480009f49a1a8f76`。

**新実行 `install` ゲスト導入合格（12:24:23–12:25:09 UTC）**: Action Run Command 1 回で固定クライアントと systemd unit の `install-ok` を取得。Azure の VM 割り当て解除を確認。レシート・解除証跡 SHA-256 `e98ce32fe2afd83813c9e9042f27390238af8333e33ce9c82555487948fc08dd`。SQL、ID 付与は未実施。

**新実行 `closed`: All validation checks pass（`closed` のみ）**

- [x] 1–5. 検証済み azd／スキーマ、同一の承認済み環境・認証・サブスクリプション／リージョン。ID なし・割り当て解除済みの同一 VM。
- [x] 7–8. `azd provision --preview --no-state`、独立 ARM Provider validation 3 件／診断 0、完全 what-if と Bicep lint/build。変更は RG タグと NSG のみ。臨時 HTTPS を除去し、DNS・その他送信および全着信を拒否、指定 PE:5432 のみ許可。証跡 SHA-256 `d2696fbef141875868e9833d760fa5f834d408e5294b53e45c1553ea5e5d9009`。
- [x] 11. Azure Policy、ARM Provider 検証は成功、Azure RBAC 付与なし。
- 対象外 6・9・10・12: Aspire、Docker、azd アプリなし。

**新実行 `closed` 実配備・実効 NSG ゲート未達**: `edi-horizondb-p3-sql-diagnostic-1796041621`／`b0822e02-4861-3d44-9f82-e93313e999b6` は `Succeeded`、ARM の全入力とテンプレートハッシュは事前検証と一致。一時 HTTPS の除去、ID 未付与のまま割り当て解除済み、宣言 NSG と専用資産 13 件を照合（SHA-256 `d54e11b4ee2813320e5b8c7d6d04d22c6a38b45c8bb83bc1e87e3df7fd63b70a`）。

`12:27:50Z` に非同期起動を受理したが、直後の instance view には電源状態がなく、実効 NSG と早期レシートの採取前に停止。`12:28:22Z` に `PowerState/deallocated` を確認し、直後の独立 ARM 読戻しも ID なし／割り当て解除済み（失敗証跡 SHA-256 `5a5d5e3e0de7c1f2e237860ada5bbc96de9cf7a86de4c26aa2ab227ab63a4f52`）。`verified` は未生成。再起動、`ready`、ID 付与、SQL、EDI および切替は行っていない。棚卸しは ARM／Resource Graph とも専用 13 件、対象ロック・専用ロール割当・未終端配備なし（SHA-256 `0439024bf0d6b3758acc1e3dca87dbab17351d4e2128f3687e325783192ae41e`）。撤去は別承認。

**修正（ローカルのみ）**: exact VM／ID の照合後、起動待機中だけ電源状態なしを既存の期限内で再照会。先頭の欠落応答は証跡に保存し、`running`、実効 NSG、レシート、割り当て解除の要件は維持。状態が複数・不正な場合や、前提確認または割り当て解除で状態がない場合は停止する。この修正は今回の起動試行の再実行を許可しない。

**新実行の撤去承認**: 上記の ARM／Resource Graph 棚卸し SHA-256 `0439024bf0d6b3758acc1e3dca87dbab17351d4e2128f3687e325783192ae41e` に対応する Japan East の専用 RG と専用資産 13 件だけ、ユーザーが個別に削除を承認。直前の再棚卸しと構成照合を必須とする。校正・WORM・共有リソースは除外。

**新実行の撤去完了（12:36:26 UTC）**: 直前の ARM／Resource Graph の再棚卸しで、承認済み専用資産 13 件、RG タグ、NSG 構成と ID なし／割り当て解除済みが一致（SHA-256 `ade23e083a2e0f89d1e0c3e025bfca1d54262e19c864677a852d7cec7fbe3924`）。`12:31:06Z` に専用 RG の削除要求を一度だけ送信。ARM の RG 不在と Resource Graph の RG・資産 0 件を確認（撤去証跡 SHA-256 `c28d0cf0ff731b7189af8402d049bcdc2b5901a23a10cde5ea1abeeb6f6682ae`）。実効 NSG、`ready`、SQL の確認には新たな承認済み run が必要。

**次回の閉域採取手順（ローカルのみ）**: [閉域確認ヘルパー](../labs/p3/edi-ha/sql-observer/diagnostic/closed_boot.py)は適用済み `closed` と導入レシートを照合し、`az vm start --no-wait` を 1 回送信して、正確な VM の `PowerState/running` 後に NIC の実効 NSG と早期レシートを採取する。期限前に割り当て解除を確認した場合に限り証跡を公開する。`ready` とその再適用は同じ `closed-boot/verified` 内の確定証跡を要求し、仮出力や完了記録欠落を拒否する。遅延起動、タイムアウト、不正証跡、解除遅延時の拒否を模擬 CLI で確認した。実効 NSG・`ready`・Azure SQL は新しい承認済み run での実証が必要。

**SQL 診断の VM 同一性の照合（ローカルのみ）**: ARM の VM 一覧と instance view で Azure の `vmId`（VM 固有の UUID）を一致させる。`closed` と `ready` の起動前、稼働証跡の採取前後、割り当て解除後に、期待した ID 状態を持つ同じ VM を要求する。`closed-ok` をチャレンジと `vmId` の両方に結び付け、同じ ARM パスで作り直した VM への ID 付与や `ready` の再適用を拒否する。起動前の不一致では起動せず、起動後に稼働を再確認できない場合も結果を公開しない。

**SQL 診断の `ready` 再適用ガード（ローカルのみ）**: 診断起動前に、`closed` の割り当て解除後に成功した初回適用・再適用それぞれの配備記録を ARM から読み戻す。別々の配備名、実行順序、専用 subscription／Japan East、`Incremental`／`Succeeded`、Provider 検証で固定したテンプレートハッシュ、当該 run の 8 個の Bicep 入力すべてが一致しなければ起動しない。配備記録は診断証跡に保管する。完全 what-if と実構成の独立比較は引き続き別途必要であり、実機での再適用・SQL は未実施。

**SQL 診断の `ready` 実構成比較（ローカルのみ）**: [独立採取手順](../labs/p3/edi-ha/sql-observer/diagnostic/README.md#guest-launch-and-evidence)に基づき、初回適用と再適用後の ARM モデルから専用 RG、同じ `vmId`、NIC、接続中の OS ディスクを照合する。ARM モデルの更新用 `etag`・`systemData` 等だけを比較対象から除外し、構成に差があれば診断を進めない。一致時は対象 run・VM・構成ダイジェストを記録する。この比較は読戻し 4 資産に限定し、完全 what-if や棚卸し・NSG・電源の独立確認を代替しない。

`--runtime` は独立レビューで固定した構成ダイジェストを両方の読戻しから再計算し、起動前に ARM から同じ 4 資産を再取得して照合する。不一致なら起動せず、一致時の現行モデルとダイジェストは非公開の診断証跡に保存する。これは順次読取りであり、実験中の変更凍結は引き続き必要。

独立採取には起動操作を持たない `--snapshot-ready` を使用できる。適用済み `ready` と同一スコープの閉域証跡を照合し、同じ VM・UAMI の割り当て解除を読取り前後に確認してから、4 資産の ARM 応答と両端の instance view を `verified` に公開する。初回適用後と再適用後に別々の採取先を使う。

**次の SQL 診断の承認候補（未承認、2026-11-30 JST）**: `p3-sqldiag-20261130t1255z`。`MCAPS-Hybrid-REQ-51508-2023-rifujita` (`67c417f3-5a13-446c-afb9-40cd87f2fdb7`)／Japan East の `rg-edi-horizondb-p3-sql-diagnostic` のみ。Azure MCP と独立 CLI で専用 RG 不在を確認。承認受付の打切りは `2026-11-30T13:15:00Z`、run 期限は `15:53:00Z`、ゲスト作業打切りは `14:53:00Z`。概算 USD 3、運用上限 USD 10（課金の強制上限ではない）。承認後に現在クォータ、固定イメージ、署名付き導入資材を再確認。既存の azd/Bicep 診断プロジェクトで `identity` → `private` → `install` → `closed` → `ready` を各段階の個別 Provider 検証・完全 what-if・独立読戻しを経て適用する。ID なし閉域起動で実効 NSG・早期レシート・期限内割り当て解除に合格した場合のみ `ready` に進み、同一入力で一度再適用し、配備記録と再適用前後・診断直前の構成の一致を確認する。その後 `postgres` で固定の読取り専用診断を一度実施し、期限内に VM を割り当て解除する。不合格なら進めない。校正・WORM・共有環境、EDI、切替は対象外。RG 削除は実棚卸し後に別承認。過去の承認・配備・証跡は流用しない。

**個別承認（2026-11-30 21:53 JST）**: ユーザーが上記 `p3-sqldiag-20261130t1255z` の subscription、Japan East、専用 RG、費用／期限および配備・観測・割り当て解除の範囲を承認。Azure MCP で subscription が `Enabled`、専用 RG 不在、azd stable スキーマ適合を確認した。Quota CLI と VM 使用量でリージョン残 85 vCPU／DAsv5 残 93、VNet 残 995、Standard IPv4 残 994、NAT 残 495、Private Endpoint 残 65,530。`Standard_D2as_v5` に SKU 制限なし、固定 Ubuntu イメージは x64 Gen2。azd 1.40.0 と Bicep 0.49.2 の隔離環境を作り、認証と承認した環境値を照合した。削除は未承認。

**`p3-sqldiag-20261130t1255z` `identity`（期限切れで中止）**

- [x] 1–5. azd、スキーマ、隔離環境、認証、個別承認済み subscription／location。
- [ ] 7–8. 新 run の azd プレビュー、独立 Provider 検証・完全 what-if、Bicep lint/build。
- [ ] 11. Azure Policy と静的ロール確認。対象外 6・9・10・12: Aspire、Docker、azd アプリなし。

`identity` の事前ガードは承認期限外として停止した。直後の Mac Studio は `2026-12-01T00:08:20Z`、Azure MCP の HTTP `Date` は `00:08:29Z` で、ともに承認期限 `2026-11-30T15:53:00Z` 後。CLI と Azure MCP が専用 RG 不在を再確認。配備・起動は送信していない。この run の期限変更や承認の再利用はしない。

**再承認候補（未承認）**: 現在の Azure 時刻に基づく新規 `p3-sqldiag-20261201t0010z`。subscription、Japan East、専用 RG、操作範囲、概算 USD 3・運用上限 USD 10・撤去の別承認は前候補と同じ。承認受付の打切り `2026-12-01T00:25:00Z`、ゲスト作業打切り `02:08:00Z`、run 期限 `03:08:00Z`。承認がなければ配備しない。

**個別承認（2026-12-01 09:09 JST）**: ユーザーが `p3-sqldiag-20261201t0010z` の subscription、Japan East、専用 RG、費用／期限および配備・観測・割り当て解除の範囲を承認。Mac Studio の UTC `00:09:59Z` により承認受付期限内であることを確認し、隔離 azd 環境を新規作成。削除は未承認。

**`p3-sqldiag-20261201t0010z` `identity`: All validation checks pass**

- [x] 1–5. azd 1.40.0、stable スキーマ、隔離環境、認証、個別承認済み subscription／location。
- [x] 7–8. 新 run の `azd provision --preview --no-state`、独立 ARM Provider validation は 3 件、診断 0、template hash `10176002009625211831`。完全 what-if の `Create` は専用 RG と専用 bootstrap UAMI のみで、run/期限タグ一致。Bicep lint/build と作業ツリーからの同一出力を確認。
- [x] 11. subscription の Azure Policy と独立 Provider 検証、Azure ロール割当なし。プレビュー後も専用 RG 不在。証跡 SHA-256 `25d66e7c9445f0ec4e02af81ecd366c5d5144a7680bf03c316d4acf6d91b26dd`。対象外 6・9・10・12: Aspire、Docker、azd アプリなし。

**`identity` 実配備・独立確認（2026-12-01 JST）**: `edi-horizondb-p3-sql-diagnostic-1796083933` が `Incremental`／`Succeeded`、template hash と全 8 入力一致。専用 RG と専用 UAMI 1 件、run/期限、UAMI の tenant・object・client ID、専用範囲の直接 RBAC なし・UAMI への継承 RBAC なしを照合。証跡 SHA-256 `3381daedb8cb1de288d2114f3746fcf48adbaab6fcd538c86716fca09e3fa7a7`。同日 `00:09:48Z` 時点の署名済み Ubuntu 索引と日本東の公式ミラー上の固定 2 パッケージを独立照合（公開資材の証跡 SHA-256 `f6dce3cc9e287f4f7c121149cfa2c44701c1d066562e9ef735f983911c80dd87`）。

**`p3-sqldiag-20261201t0010z` `private`: All validation checks pass（2026-12-01 09:15 JST）**

- [x] 1–5. 承認済み scope、同じ隔離 azd 環境、今回作成して独立確認した UAMI を指定。
- [x] 7–8. `azd provision --preview --no-state`、独立 ARM Provider 検証（17 件、診断 0、template hash `10176002009625211831`）、完全 what-if、Bicep lint/build。`Create` は非公開 HorizonDB/Entra、dedicated VNet/NSG/NAT/PE/DNS の 13 件のみ。既存 UAMI の `Ignore` 1 件、専用 RG の stage タグのみ変更、ロール割当・削除・範囲外変更なし。VM なし。
- [x] 11. Azure Policy は Azure CLI の subscription 直下 3 件が `Default`、専用 RG 直下 0 件。Azure MCP の RG インベントリは権限エラーのため ARM/CLI で照合。証跡 SHA-256 `3dd46b52a191f152da0d400e745be7a39d7431b837af89bba5e2470168dadec2`。対象外 6・9・10・12: Aspire、Docker、azd アプリなし。

**`private` 実配備・独立確認（2026-12-01 09:36 JST）**: `edi-horizondb-p3-sql-diagnostic-1796084161` は `Incremental`／`Succeeded`、template hash と全 8 入力一致。必須の子リソース名 `microsoftEntra` に対する azd の予約語警告は ARM の配備と authentication の読み戻しで解消を確認。非公開 PG17、専用 Entra 管理者 1 件、専用 PE と writer A レコード、NAT 外向き専用 IP、資産 10 件、VM/RBAC なしを独立照合。証跡 SHA-256 `6504020fe14fecef48532ef6788bb7ba6fb6e9ea25ddc99d5fd6b21eba247650`。同一 run の公開資材再検証は Ubuntu 署名からパッケージまで照合し、ミラーの日本東サービス タグを確認（`8782030c60e6e03a4b1f8988fb4e760cdd2334457eac6dc66d540b2d09682401`）。

**`p3-sqldiag-20261201t0010z` `install`: All validation checks pass（2026-12-01 09:37 JST）**

- [x] 1–5. 承認済み scope、同じ隔離 azd 環境、今回作成して独立確認した UAMI・クラスタ・PE/DNS と使い捨て公開鍵を指定。
- [x] 7–8. azd preview、独立 ARM Provider 検証 6 件・診断 0、完全 what-if、Bicep lint/build。`Create` は ID なしの固定 VM と公開 IP なしの runner NIC。変更は RG stage タグと NSG の固定 PE:5432／一時 AzureCloud:443 規則のみ。既存資産 9 件は `Ignore`、削除なし。
- [x] 11. 同じ Policy 範囲、ロール割当なし。証跡 SHA-256 `e40827a27eb60ae9aae75796014a239271620dbc3c9655be2565e786fc997f66`。対象外 6・9・10・12: Aspire、Docker、azd アプリなし。

**今回のゲスト入力**: `2026-12-01T01:17:00Z`–`01:31:00Z` の一回限り。scope SHA-256 `59e5f1ada6d11444e2e7f5d6fbb91d3d71926c266b9db811453409d6495f268b`、インストーラ SHA-256 `a3c7ee45e1315d5b0904a1151ec962f5916c6c47d03c2e834cb68a515c635913`。独立展開でファイル、unit、固定 SQL／CA、パッケージ、ワンショット challenge の一致を確認。

**`install` 実配備・独立確認（2026-12-01 09:39 JST）**: `edi-horizondb-p3-sql-diagnostic-1796085506` は `Incremental`／`Succeeded`、template hash と全 8 入力一致。固定イメージの Trusted Launch VM、同じ ARM/instance `vmId`、ID なし・公開 IP なし・追加 RBAC なし、既存 private 資産に VM/NIC/OS disk の 3 件追加を照合。証跡 SHA-256 `b4bb2563d61f2381ed76f91d5e29339e118212051cd70226dd79ccc73238b270`。

**`p3-sqldiag-20261201t0010z` `closed`: All validation checks pass（2026-12-01 09:42 JST）**

- [x] 1–5. 承認済み scope、同じ隔離環境、同じ private endpoint と VM。配備直前に `PowerState/deallocated` を独立確認する。
- [x] 7–8. azd preview、独立 ARM Provider 検証 3 件・診断 0、完全 what-if、Bicep lint/build。`Modify` は RG stage タグと NSG の 2 件のみ。一時 AzureCloud:443 を取り除き platform DNS を拒否、PE:5432 のみ許可。VM を含む既存 12 件を変更せず、作成・削除なし。
- [x] 11. 同じ Policy 範囲、ロール割当なし。証跡 SHA-256 `806a53eda4b3504125e222188e50048f9a5c9334d66ce0c866246cbadb696b28`。対象外 6・9・10・12: Aspire、Docker、azd アプリなし。

**ゲスト導入と割り当て解除（2026-12-01 09:41 JST）**: 一回限りの導入で署名に紐づく固定クライアントを展開し、今回の challenge に一致したレシートを検証。同じ ID なしの VM が `00:41:43Z` に割り当て解除済み。証跡 SHA-256 `ef0575f91a87b980e474209113c5081b7e053b8a7d552933cde17fc90ba2ed02`。

**`closed` 実配備と停止（2026-12-01 09:46 JST）**: `edi-horizondb-p3-sql-diagnostic-1796085813` は `Incremental`／`Succeeded`、template hash と全 8 入力一致。割り当て解除済みの同一 ID なし VM と一時 HTTPS 削除を ARM で確認（構成 SHA-256 `320fd07a3b90a5fcc07057925c32d7f5a29be1ee5a639343c5510a8baa73a67b`）。唯一の閉鎖起動は `00:44:18Z` に送信。最初の状態欠落を待って `00:44:36Z` に `running` を読み、実効ルールを取得した。応答に subnet NSG と `DefaultIPv6OutboundDeny` だけの別枠があったため、単一グループを前提にした検証器が拒否。早期レシートと後段の running 確認は取得せず、`closed-ok` は未発行。`00:45:49Z` に割り当て解除を確認し、`00:46:04Z` に同じ `vmId`、ID なし、`PowerState/deallocated` を独立再確認（失敗証跡 SHA-256 `60b6f31f3510980240bdf4bc033e52cd8c49a769c21819e469180863ae35f347`）。再起動、`ready` 配備・再適用、トークン取得、SQL は行っていない。

**閉鎖検証器の修正（ローカルのみ）**: IPv4 と IPv6 の全域を併記する Azure 応答を正規化する。追加の管理ルールは、同じ専用 RG の別枠で、文字どおりの IPv6 ホスト宛て送信拒否 1 件だけを認める。許可／NSG をバイパスするルール、IPv4、別スコープ、追加ルールは拒否する。実効 NSG の元データをオフラインで再検証しても `closed-ok` は発行しない。完全な閉鎖・SQL の受入には、新規個別承認 run が必要。

**SQL 閉域起動のシリアル基準（ローカルのみ）**: 割り当て解除済みの同一 VM から起動前シリアルを読み、空、形式不正、既存の診断マーカーを拒否してから 1 回だけ起動する。`ready` および再適用の hook も検証済みディレクトリの `before.log` を再検査する。不一致のシリアルは調査用に保全するが、合格証跡とはしない。旧 run の結果は変わらず、新規実機検証と `ready` は未実施。

**SQL 閉域起動のプロビジョニング待ち（ローカルのみ）**: 保存済み実機応答では、起動直後の電源状態欠落に続いて `PowerState/running` と `provisioningState: Updating` が同時に返った。今回の採取器はこの組み合わせを起動待ちとして保存し、`Succeeded` と明示的な `running` が揃うまで実効 NSG や早期レシートを読まない。読取り後の `running` と割り当て解除も `Succeeded` が必須。矛盾や失敗は拒否し、待機は初回起動時に限る。旧 run の証跡や判定は変更しない。

**`ready` 移行時の VM 状態証跡再検査（ローカルのみ）**: `closed-ok` だけでは移行・再適用を許可しない。hook が同じ VM UUID・ID なし・`Succeeded` のもとで、起動前の割り当て解除、採取前後の `running`、最終割り当て解除の生応答 4 件を再検査する。欠落、更新途中、別 VM の記録を拒否する。Azure 上の移行は未実施。

**撤去待ち（2026-12-01 09:46 JST）**: Japan East の同じ専用 RG について、ARM と Azure Resource Graph の 13 資産の ID・タグを照合し、lock／直接 RBAC なし、操作は terminal、VM 割り当て解除済み、一時 HTTPS なしを確認。撤去インベントリ SHA-256 `fb35557f239077695abfb41a5adf9977e06e6d163dd736c094d733fd3733bf16`。削除は別承認が必要で、タグ期限だけでは課金資産は消えない。

**個別承認と削除要求（2026-12-01 09:59 JST）**: ユーザーは上記の専用 RG と配下 13 件の削除のみ明示承認。直前の再棚卸し（SHA-256 `58c58911448f4b84b2d6ebb424427d9a24e0111dc95a59e6f69efdc727dcb990`）は ID、タグ、NSG と配備状態が一致。ARM 一覧の NIC `kind` 省略は同じ NIC への直接 GET で `Regular` のままと確認。NIC/disk の変更時刻等のメタデータ以外に差分なし。`00:59:30Z` に専用 RG の削除要求を一度だけ送信。共有・P2・WORM・校正環境は対象外。

**撤去完了（2026-12-01 10:05 JST）**: `01:05:56Z` に ARM の専用 RG 不在、Azure Resource Graph の RG・資産 0 件を確認。撤去証跡 SHA-256 `fdda654dc95ca2161910e3eb2fdb39daab29f787c9e4a39b0b949633d4e5ef59`。この run での再起動・再配備はしない。

**SQL 診断候補の読み取り専用事前確認（2026-12-01 10:26 JST、後に失効）**: `p3-sqldiag-20261201t0126z`、同一 subscription `67c417f3-5a13-446c-afb9-40cd87f2fdb7` の Japan East、専用 `rg-edi-horizondb-p3-sql-diagnostic` のみ。承認受付の打切り `01:45Z`、ゲスト作業打切り `03:25Z`、run 期限 `04:25Z`（いずれも当日 UTC）。Azure MCP は `ResourceGroupNotFound`、独立 CLI は RG 不在、Resource Graph は RG／資産とも 0 件。リージョン vCPU 残 85、DASv5 残 93、VNet／NAT／Standard IPv4／PE は各 995／495／994／65,530。`Standard_D2as_v5` は SKU 制限なし、固定 Ubuntu は x64／Gen2。HorizonDB は登録済みで、Japan East の capability は PG17 推奨、Intel Gen1／2 vCore 掲載。Policy 割当は `Default` 3 件。クォータ、SKU、capability の照会は割り当てや Provider 検証の代用ではない。

**候補の資材・費用・実行範囲**: Ubuntu `noble-updates` の署名付き索引（`2026-11-30T21:09:36Z`、Packages.xz SHA-256 `56aa86fb3802a285fbe2a4d1cff05a3f21b68e30c436a01580245718d499a3ba`）と、Japan East の `AzureCloud` タグに含まれる公式ミラーから TLS で取得した固定 2 パッケージの SHA-256・サイズが一致。Azure MCP の小売従量は VM USD 0.112/時、HorizonDB 2 vCore USD 0.412812/時。ネットワークとディスク込み概算 USD 3、運用上限 USD 10（課金の強制上限ではない）。個別承認後に時刻、RG、資材を再確認し、`identity` → `private` → `install` → `closed` → `ready` の段階ごとに Provider 検証・完全 what-if・独立読戻しを要求する。起動前シリアル、ID なしの起動中の実効 NSG と早期レシート、期限内の割り当て解除に合格した場合のみ `ready` と同一入力再適用へ進む。構成一致後に `postgres` で固定の読取り専用診断を一度実施し、期限内に VM を割り当て解除する。EDI、フェイルオーバー、校正・WORM・共有環境には触れない。RG 削除は実棚卸し後の別承認。これは読み取り専用の事前確認であり、配備検証済み・承認済みではない。期限を過ぎた候補は再使用しない。

**候補の失効と無変更の確認（2026-12-01 10:52 JST）**: 実行範囲の承認後、subscription／リージョンの最終確認時刻 `01:52:07Z` が承認受付打切り `01:45Z` を過ぎていたため、配備・起動を送信しなかった。`01:52:24Z` に Azure MCP と独立 CLI で専用 RG 不在、Resource Graph で専用資産 0 件を確認。この run ID と承認は再使用しない。

**新しい候補 `p3-sqldiag-20261201t0156z`（未承認）**: 対象は `MCAPS-Hybrid-REQ-51508-2023-rifujita` (`67c417f3-5a13-446c-afb9-40cd87f2fdb7`)／Japan East の `rg-edi-horizondb-p3-sql-diagnostic` のみ。承認受付打切り `02:22Z`、初回配備許可時間 `01:56Z–02:36Z`、ゲスト作業打切り `03:56Z`、run 期限 `04:56Z`（当日 UTC、各打切り時刻を含まない）。試験範囲・概算 USD 3・運用上限 USD 10・撤去の別承認は前候補と同じ。実行範囲と subscription／リージョンを同じ承認で固定する。現行 azd/Bicep・検証器・ゲスト資材を認証情報なしで新規のローカル作業領域へ複製し、Bicep 0.49.2 の生成結果が元ソースとバイト一致、RBAC 定義なし。ソース SHA-256 マニフェスト `006475afa870a9b64dc18fec92d6fcbc73b3b3e07309ae578975b2e76e28d8d9`、初段パラメーター SHA-256 `45ff6a64b93aea015779ff23980262ef0edbdb8fa530b3eb4f2a07d96e29c87f`。本項はローカル準備のみで、azd プレビュー・Provider 検証・配備は未実施。

**新規実行の個別承認（2026-12-01 10:54 JST）**: `01:54:36Z` に上記 subscription、Japan East、専用 RG、期限、費用、限定作業の一括承認を確認した。`identity` の検証から開始し、各段階は独立して検証する。RG の削除はこの承認に含まれない。

**`t0156z` / `identity`: All validation checks pass（2026-12-01 10:56 JST、IaC 専用）**

- [x] 1–5. 隔離 env の azd 1.40.0、Azure MCP の stable `azure.yaml` スキーマ、Azure CLI 認証、承認先 subscription／tenant／Japan East を照合。Azure MCP と独立 CLI で対象 RG は不在。
- [x] 7–8. `azd provision --preview --no-state --no-prompt`、独立 `az deployment sub validate --validation-level Provider`（`Succeeded`、3 件、診断なし、template hash `10176002009625211831`）、同じ入力の完全 what-if、Bicep 0.49.2 lint/build。`Create` は専用 RG と専用 bootstrap UAMI 各 1 件だけで、ID・リージョン・全タグ一致。削除、範囲外変更、ロール割当なし。
- [x] 11. Managed Identity provider は登録済み。Policy は直下 3 件を含む継承込み 22 件（`Default` 20、`DoNotEnforce` 2）で、禁止種別に RG／UAMI なし。証跡 SHA-256 `8c10f5122ab5f93c4911aa617c276642171942b38cb0e40da0759982b4471d3f`。
- 対象外 6・9・10・12: Aspire、Docker、azd アプリなし。

**`t0156z` / `identity` 実配備・独立確認（2026-12-01 10:59 JST）**: `edi-horizondb-p3-sql-diagnostic-1796090278` は Japan East、`Incremental`／`Succeeded`。承認した template hash と全 8 入力に一致。Azure MCP と独立 CLI で専用 RG と専用 UAMI 1 件だけを確認。VM、直接割当、専用 UAMI への subscription 内 RBAC 割当なし。証跡 SHA-256 `1d0a317d37b365239c4b18f10cde76cf245e1cb57ff15495e3a1edea7a4ef2b9`。

**`t0156z` / `private`: All validation checks pass（2026-12-01 11:01 JST、IaC 専用）**

- [x] 1–5. 承認済みスコープ、隔離 env、今回の bootstrap UAMI を照合。
- [x] 7–8. `azd provision --preview --no-state --no-prompt`、独立 ARM Provider 検証（`Succeeded`、17 件、診断なし、template hash `10176002009625211831`）、完全 what-if、Bicep lint/build。非公開 HorizonDB PG17、Entra と専用ネットワークの `Create` 13 件の完全ペイロードを照合。既存 UAMI は変更なしで RG の stage タグのみ変更。VM、削除、範囲外変更、ロール割当なし。
- [x] 11. Policy は継承 22 件で変化なし、RG 直下 0 件、禁止 57 種と予定の資産型の交差なし。HorizonDB／Network provider は登録済み。証跡 SHA-256 `42d97ae3b4bc152efa92b2370c3c67ceab05857b5dd4adb964d55098819d30d8`。
- 対象外 6・9・10・12: Aspire、Docker、azd アプリなし。

**`t0156z` の署名付き導入資材の再検証（2026-12-01 11:03 JST）**: 現行 Ubuntu Release（`2026-11-30T23:46:40Z`、固定署名鍵）の索引 SHA-256 は `806efb4b9531d7c19e1a7b097c1c8322ca41dc05bdb4eecccf39ee96322920be` に更新。署名済み索引から固定バージョン／amd64 の各レコードを 1 件ずつ照合し、実際に TLS 取得した 2 ファイルとも既存 SHA-256・サイズ（151,262／1,301,302 バイト）と一致。パッケージ／署名鍵は変更していない。公式ミラー `20.194.180.116` は Japan East `AzureCloud` タグ `20.194.128.0/17` に含まれる。独立証跡 SHA-256 `90fdcf6f8d81e778b1a773ab120179304280a6a4ddeb95bf283fb2c67b97d2a4`。

**`t0156z` / `private` 実配備・独立確認（2026-12-01 11:25 JST）**: `02:04:30Z` に `azd provision --no-prompt --no-state` を開始。`edi-horizondb-p3-sql-diagnostic-1796090678` が `Incremental`／`Succeeded`、template hash と全 8 入力一致。azd の `microsoftEntra` 予約語警告は必須のサービス子リソース名で、成功記録と認証設定の読戻しで確認。非公開 PG17、1 ノード、固定 Entra 管理者のみ、パスワード認証なし。専用 PE/NIC、DNS/rw レコード、NAT 外向き専用 IP、資産 10 件、VM/RBAC なし。証跡 SHA-256 `98bff9d3885598a42d0bab6a42806fbdfbfe27881bf0ccc78e1d405f00089e11`。

**`t0156z` / `install`: All validation checks pass（2026-12-01 11:26 JST、IaC 専用）**

- [x] 1–5. 今回の UAMI／PE／DNS／使い捨て公開鍵を独立照合。固定 `postgres` の一回限りのウィンドウ `02:59:34Z–03:13:34Z`、scope SHA-256 `68a34b03c933027001c2efe9774fddf7378fcfe56dc146eba78195985837018b`、インストーラ SHA-256 `42615c3453aec6e308c2f543687f9c3207db70f9afedb9560f700b92a0a9e9ac`。独立展開で 28,761 バイトのソース、unit、固定 SQL／CA、パッケージ、challenge とスコープ一致。
- [x] 7–8. azd preview、独立 Provider 検証（`Succeeded`、6 件、診断なし、template hash `10176002009625211831`）、完全 what-if、Bicep lint/build。ID なしの固定 VM と公開 IP なしの runner NIC の作成、RG stage タグと固定 PE:5432／一時 AzureCloud:443 規則だけを変更。残り 9 件は変更なし、削除なし。
- [x] 11. Policy は同じ 22 件で、禁止種別との交差なし。Compute provider 登録済み、固定 VM SKU 制限なし、ロール割当なし。証跡 SHA-256 `b647de75077d1bf6d3d1736b796928542dab06497c741259f5aea63d919e6786`。
- 対象外 6・9・10・12: Aspire、Docker、azd アプリなし。

**`t0156z` / `install` 実配備とゲスト導入（2026-12-01 11:29 JST）**: `edi-horizondb-p3-sql-diagnostic-1796092057` は `Incremental`／`Succeeded`、template hash と全 8 入力一致。追加資産は固定 Trusted Launch VM・private NIC・OS disk。VM の UUID は ARM と instance view で一致し、ID、公開 IP、VM extension、RBAC なし（構成 SHA-256 `7a2e1c0f0488d2af9a536a5c478dce84478f6eb3bd2a650f47566b37207f1141`）。署名付き固定クライアントの導入を 1 回実行し、今回の challenge の正常レシートと同一 VM の割り当て解除を確認（証跡 SHA-256 `295488aa18d552e5d025bbee7a265c44fd41527ecab4ea363d2fbb3703ca033f`）。一時 HTTPS は `closed` 段階で除く。ID 付与・SQL 未実施。

**`t0156z` / `closed`: All validation checks pass（2026-12-01 11:31 JST、IaC 専用）**

- [x] 1–5. ID なし／`Succeeded`／`PowerState/deallocated` の同一 VM と固定 PE を独立照合。
- [x] 7–8. azd preview、独立 Provider 検証（`Succeeded`、3 件、診断なし、template hash `10176002009625211831`）、完全 what-if、Bicep lint/build。変更は RG stage タグと NSG の 2 件だけ。一時 AzureCloud:443 を取り除き platform DNS を拒否、PE:5432 のみ許可。VM を含む既存 12 件を変更せず、作成・削除なし。
- [x] 11. Policy は同じ 22 件で、ロール割当なし。証跡 SHA-256 `86bb658defc8b8a4c88204ae870da6204af03c7b528b7eb3a6b85470b0fbaee6`。
- 対象外 6・9・10・12: Aspire、Docker、azd アプリなし。

**`t0156z` / `closed` 実配備と閉域起動の打切り（2026-12-01 11:38 JST）**: `edi-horizondb-p3-sql-diagnostic-1796092313` は `Incremental`／`Succeeded`、template hash と全 8 入力一致。同一の ID なし／割り当て解除済み VM と一時 HTTPS 削除を ARM で確認（構成 SHA-256 `9044ade85b4b3f4cdcde789d0df0d157613cf3fb7a3c0a6a3f100e12b7b6d8a8`）。起動前シリアル基準に合格し、`02:32:45Z` に唯一の起動を送信。電源状態欠落を経て `PowerState/running` と `Updating` を観測したが、5 分以内に `Succeeded/running` が揃わず打切り。実効 NSG 採取、早期レシート、合格証跡 `closed-ok` はない。`02:38:16Z` に同じ UUID の ID なし VM が `Succeeded/deallocated`、独立 Azure CLI 再棚卸しでも一致。失敗証跡 SHA-256 `3f5e7e4a128e9282d4c2b5e08e33f51472c636cf51b7772acb399f7edf5caed3`。閉域起動は再試行せず、`ready`、ID 付与、SQL、EDI に進まない。

**`t0156z` / Activity Log 照合**: Compute の start は `02:32:46.284Z` に `Accepted`、観測打切り後の `02:37:57.239Z` に `Succeeded`（約 311 秒）。その約 30 ミリ秒前に deallocate も `Succeeded`。この時系列は観測中の `Succeeded/running` やゲストの実行を証明しない。原因を推定して 300 秒の上限や安定状態ゲートは変更しない。Compute イベント SHA-256 `61c0340f4b4ecccb68d04b80915b33edd2304797b349f34aa734ed42b517138d`。

**`t0156z` / 撤去承認と実行（2026-12-01 11:42 JST）**: `02:38:51Z` の棚卸しで ARM と Azure Resource Graph の専用 RG・資産 13 件の ID を照合（SHA-256 `f46c6692db208decd5820126dd31497989cb9ff7f2e52061e01dd299b8fef60a`）。専用 RG と 13 件のみの削除承認後、`02:42:29Z` の再棚卸しで同じ ID・型・場所・タグ、RG/NSG、lock／直接 RBAC なし、終端の配備状態、停止済みで ID なしの同じ VM UUID を確認（SHA-256 `c67719458b449675cc9d7ef9f63405deaa072f6c897c77655f376bb798294a37`）。`04:56Z` の承認期限前の `02:42:47Z` に削除要求を一度だけ送信。共有・P2・WORM・校正は対象外。

**`t0156z` / 撤去完了（2026-12-01 11:47 JST）**: ARM は `02:46:52Z` に専用 RG 不在、Azure MCP は `02:47:04Z` に `ResourceGroupNotFound`、Azure Resource Graph は `02:47:19Z` に RG・配下資産とも 0 件。証跡 SHA-256 `fa574a63ac13f91e827747bd2359b156c9a7788ccdffe4e5a58e72136d1cfbf6`。この run は再使用不可。`ready` と同一入力再適用、固定 `postgres` の SQL 観測、実データベース `edi_p2` の observer 受入、EDI フェイルオーバーはいずれも未実施。

**`t0156z` / 事後調査とローカル修正**: Azure MCP の購読範囲の Service Health は対象時間帯の `ServiceIssue` 0 件。撤去済み VM の Resource Health と AppLens は `403` のため、Azure 基盤やゲスト起動の原因は未特定。`running/Updating` の保存済み応答には VM Agent の状態がなく、DNS や HTTPS の閉鎖が原因とは判定できない。[診断採取器](../labs/p3/edi-ha/sql-observer/diagnostic/closed_boot.py)は起動失敗時の最終過渡状態と、採取後に拒否した状態を `pending` に保存する。割り当て解除の応答が不確かでも、再送せず従来の時間枠内で同一 VM を読み戻す。この場合は `Succeeded/deallocated` を観測しても合格証跡に昇格させない。起動観測上限 300 秒、両側の安定稼働確認、実効 NSG の条件は変更なし。再配備・再起動は行っていない。

**`p3-sqldiag-20261205t0920z` / 優先度 1 管理 SQL 診断の全 5 段階完走・PG17 カタログ観測・撤去完了（2026-12-05 18:20–19:33 JST）**:
- **閉域 VM 稼働状態ゲートと `ready` 初回起動前 UAMI マップの整合**: 閉域 NSG（`AllowInstallAzureHttps` 削除＋`DenyPlatformDns` 適用）下の VM は `az vm start` 後、ゲストとワンショット systemd ユニットが起動してシリアル出力を完了している間も Azure ファブリック（`168.63.129.16`／`AzureCloud:443`）への VM ゲストエージェント疎通が遮断されるため、Compute RP の `VirtualMachines_Start` が既定タイムアウトまで `ProvisioningState/updating` + `PowerState/running` を維持し、再割り当て解除後に `ProvisioningState/succeeded` + `PowerState/deallocated` に戻る。また、割り当て解除中の VM に ARM で新規 UAMI を付与した直後（初回起動前）は `vm.identity.userAssignedIdentities[BOOTSTRAP]` が空オブジェクト `{}` で返り、起動開始時に `principalId`／`clientId` が展開される。これに合わせて [`verify_azure_readback.py`](../labs/p3/edi-ha/sql-observer/diagnostic/verify_azure_readback.py)・[`closed_boot.py`](../labs/p3/edi-ha/sql-observer/diagnostic/closed_boot.py)・[`infra/check-scope.sh`](../labs/p3/edi-ha/sql-observer/diagnostic/infra/check-scope.sh)（および 7 台構成の [`held_closed_readback.py`](../labs/p3/edi-ha/held_closed_readback.py)・[`held_closed_collect.py`](../labs/p3/edi-ha/held_closed_collect.py)）を更新し、起動前（`before`）と再割り当て解除後（`deallocated`）には厳密に `Succeeded` + `PowerState/deallocated` を要求しつつ、稼働中（`running`／`running-confirmed`）は `PowerState/running` + `provisioningState in ("Succeeded", "Updating")` を受理するよう整合した（単体試験 34/34 および P3 EDI HA 504/504 合格）。
- **全 5 段階の実機配備と同一入力再適用**: 新規 run `p3-sqldiag-20261205t0920z`（challenge `e6b6a075639285e208e3bfc22bb8a21f`、証跡 `~/.copilot/session-state/f1da82ec-720a-42fd-85ca-1db727c02e4d/files/p3-sql-diagnostic-live-20261205-r1/`）で、(1) `identity`（`edi-horizondb-p3-sql-diagnostic-1796433663`、UAMI `id-edi-horizondb-p3-edi-ha-bootstrap` `principalId: b9e1b3d1-430e-4870-8d2f-be4206d6d4d8` / `clientId: c08134ab-6148-481b-92a3-39f61b8ffbbe`、`identity-applied/proof.sha256`: `f0a36021847ebfa0eb65a6fe88e61651b46889ac4ed7faad4adec2b2345d7374`）、(2) `private`（`edi-horizondb-p3-sql-diagnostic-1796433770`、HorizonDB PG17 `azhdp3sqldiagwsu2annwbj26g`、PE IP `10.65.0.68`、`private-applied/proof.sha256`: `74b4bb39604a0b4c7592f7698a63f14c2a9233540f25de7f0359ad725ec005af`、`scope.json` SHA-256 `fb03a4166675af4c6b0327f3e43053e36b8bf4af22e04fb43b8ee0251458e192`）、(3) `install`（`edi-horizondb-p3-sql-diagnostic-1796435048`、VM `2def4989-5005-4708-99f6-30466dd4d554`、署名済み `psql`/`libpq.so.5` 導入レシート `p3-sqldiag-install-ok challenge=e6b6a075639285e208e3bfc22bb8a21f`、割当解除後 `install-applied/proof.sha256`: `8f1c05f11b76832c459cf26e9896dd45683568a258df8bfba563554b3579ae64`）、(4) `closed`（`edi-horizondb-p3-sql-diagnostic-1796435364`、`closed-applied/proof.sha256`: `1b38f555bb0b151dc9b3da063ff8304cdde2348244ac42da77595163a72753df`）および ID なし閉域起動照合（`runtime-evidence/closed-boot/verified`、早期レシート `p3-sqldiag:e6b6a075639285e208e3bfc22bb8a21f closed-ok`）、(5) `ready`（`edi-horizondb-p3-sql-diagnostic-1796436270`、`ready-applied/proof.sha256`: `7cd8e38ba97e8d8ca191fa6397deeb4201f3564c005b57e0f7dcfa427a7be5e7`）と同一入力再適用 `ready-reapply`（`edi-horizondb-p3-sql-diagnostic-1796436788`、`ready-reapply-applied/proof.sha256`: `49266d11033b4ca96e57a502d255cb6a0eb139c441c1f4048d3f22b44f72f051`、`ready_state_sha256`: `4e66be617f03c500230bdba0ae72c3dbb027bf16bd8cf9e41a72963317bbd99b`）にすべて合格した。
- **実機 HorizonDB PG17 カタログ能力観測結果**: 承認窓（`2026-12-05T10:15:00Z`–`10:29:00Z`）内で `closed_boot.py --runtime` を 1 回実行し、閉域実効 NSG・IMDS bearer 取得・固定 PE IP `10.65.0.68`・TLS 1.3 `verify-full` で `postgres` に対する [`capability.sql`](../labs/p3/edi-ha/sql-observer/managed/capability.sql) が完走（`runtime-evidence/runtime-boot/verified/observation.txt`）。観測行 `p3-sqldiag:e6b6a075639285e208e3bfc22bb8a21f observer-capability-observed owner-bootstrap=0 owner-catalog=1 owner-superuser=1 public-execute=1 public-usage=1` を取得し、実機 HorizonDB PG17 でも `pg_catalog.lo_create(oid)` の所有者は superuser のカタログ所有者（`owner-catalog=1`, `owner-superuser=1`）であり bootstrap 管理者ではなく（`owner-bootstrap=0`）、`PUBLIC` に `lo_create(oid)` の `EXECUTE`（`public-execute=1`）と `pg_catalog` の `USAGE`（`public-usage=1`）が既定付与されていることを実証した。これにより、非 superuser の `azure_pg_admin` では `lo_create(oid)` の `PUBLIC EXECUTE` を剥奪できないことが実機で確定し、[`sql-observer/managed`](../labs/p3/edi-ha/sql-observer/managed/README.md) のプロバイダー支援待ちゲートが裏付けられた。
- **専用 RG の撤去完了**: 13 資産・ロック 0・直接 RBAC 0 の削除前棚卸し（`deletion-inventory/proof.sha256`: `db0f5a79c39aec488bb494ae4b0a409c1579b4c363756932a28696466279bfed`）を封印後、`rg-edi-horizondb-p3-sql-diagnostic` と対象サブスクリプション deployment 6 件を削除し、ARM と Resource Graph で専用 RG・配下資産とも残存 0 件を確認して `deletion-verified/proof.sha256`（`32d056bcd3ca9f5388148757e33b2dd38fc6cfcda38d51d68feed430dd00f502`）を封印した。


**P3 EDI `held` foundation 事前検証（2026-11-29 20:10 JST、`p3-ediha-20261129t1108z`）**: Azure MCP の azd スキーマ検証、隔離 azd 1.40.0 の `provision --preview --no-state`、Bicep 0.49.2 lint/build と `legacy`／`held` の ARM 同一性検査が成功。独立 `az deployment sub validate --validation-level Provider` は `Succeeded`、template hash `6772312232455447497`。同入力の完全 what-if は専用 RG、UAMI 14 個、非公開 Service Bus Premium と network rule set 各 1 個の `Create` のみ。全 ID・ライフサイクルタグと公開アクセス／ローカル認証／trusted bypass の無効を照合。診断、削除、RBAC、範囲外差分はすべて 0 件。Azure Policy 3 件は `Default`。azd 要約に出ない ID は独立 what-if で照合した。ARM SHA-256 `a848ad67eb88375c3bae06e491099b9ebf9ae6ed70b6b381a52f4bcec914a6af`、入力 `50c3bc10a3c8bf7dcccec838b314d1a71c03886448962cfc6b6ed68b9f999f94`、what-if `1318a61b304d47632dcaf7981b932dddb0071469ee5c14fd40e4ebad8ec4bca3`。前後とも RG は不在で、リソースを作成していない。`full` の事前検証・配備・再適用は対象外。

**P3 EDI `held` foundation 実配備・照合（2026-11-29 20:15 JST）**: 同一の固定入力で azd を 1 回実行し、`edi-horizondb-p3-edi-ha-1795950791` が `Incremental`／`Succeeded`。ARM テンプレートハッシュ `6772312232455447497` と 10 入力が一致。Azure MCP と独立 ARM の棚卸しは UAMI 14 個（client/object ID 計 28 個が相異）と Service Bus Premium 1 MU、通常資産 15 件。namespace と既定規則は公開無効、ローカル認証・trusted bypass 無効、IP／VNet 例外なし。Private Link 要求は `privatelink.servicebus.windows.net` のみ。キュー、トピック、Private Endpoint 接続、専用範囲のロール割当、ロックは各 0 件。参照できた親継承 53 件のいずれにも専用 UAMI はない。`azd show` はアプリなし。独立読戻し一式の SHA-256 マニフェストは `8e6f814c41a91db46c9c80815b87cfa359a059a5512e1521d5cb32e61da625b5`。

**同一入力の再プレビュー（非変更）**: ARM Provider what-if は `NoChange` 2、`Modify` 15 のみ。差分は UAMI 14 個の provider 既定値 `isolationScope=None` の省略と、公開無効の Service Bus 規則での既知の `Allow`→`Deny` 表示のみ。what-if SHA-256 `4ca066c794b597a5fd66cc720316efa2a1f3ffa67b9386df245ccb5eaa95b2c1`。再適用・実効データプレーン検証は実施していない。

**P3 EDI `held` foundation の新実機プレビュー（2026-12-03 18:00 JST、`p3-ediha-20261203t0900z`）**: 個別に承認された固定 ARM／入力だけを用い、Japan East で `az deployment sub validate --validation-level Provider` と独立した完全 what-if を各 1 回実行。新 template hash `1961285019825589951`、`Incremental`／`Succeeded`、Provider 対象 19 件（予定資産 17 件と子 deployment 2 件）、警告・展開省略・診断 0。what-if は専用 RG、UAMI 14 個、非公開 Service Bus Premium と network rule set 各 1 個の `Create` 17 件のみ。VM・RBAC・変更・削除・対象外 0。公開アクセス、ローカル認証、trusted bypass は無効を照合。固定 Bicep 0.49.2 で再ビルドした原本は検証入力と一致し、公式 azd スキーマのローカル検証も合格。独立 verifier が合格し、ARM は前後とも専用 RG 不在（後確認 `09:00:43.387134Z`）。両コマンドの標準エラーは空。Provider SHA-256 `71bee369079dc626cf2af49e02e5381e72eb3df7880190544ecbeac41cab1635`、what-if SHA-256 `578e1dd5759c462e006fa002cf972c7792d4cd4ccd5d29c60f1f9ab07d28574b`、採取 manifest SHA-256 `d2077329c23d7cbd6d6edc42d976b1534e144ff822ff4315d9f8e67480028660`。原本と UTC 時刻は現セッション `files/p3-held-foundation-validate.Fa7Ce67Y/`。azd 独自 preview と独立ポリシー棚卸しは今回の承認範囲外。配備・削除・起動・データ面接続は未実施・未承認。

**同 `held foundation` の追加検証と配備停止（2026-12-03 20:49 JST）**: 同一 run・入力・専用 RG の追加検証、配備と試験後撤去を個別に承認。隔離 azd 環境、Bicep 0.49.2 lint と再コンパイルを確認し、承認済み ARM とパラメーター原本にバイト一致。`azd provision --preview --no-state --no-prompt` は `11:48:52–11:49:20Z` に成功し、表示は専用 RG と名前空間の `Create` のみ（全 17 件は上記の独立完全 what-if で照合）。

**Azure Policy は不合格**: `az policy assignment list --filter 'atScope()' --disable-scope-strict-match true` で現行 subscription の有効な割当 22 件（うち継承 19 件）を取得。管理グループの `MCAPSGovDeployPolicies` は有効で、割当の除外・上書きなし。initiative と `ServiceBus_Diagnostics_Enable` の正規 ARM GET、適用範囲の免除一覧、および固定入力の RG／名前空間タグを照合し、予定の名前空間は `DeployIfNotExists` の対象と判定。`allLogs` の宛先は前回の Service Bus 試験で実作成された診断設定と同じ、専用 RG 外の **West US 2** ワークスペース。今回のログ発生・配送を観測したものではない。完全 what-if はこの遅延適用を列挙しない。配備を止め、ARM で専用 RG がプレビュー前後とも不在と確認。撤去対象はなく、リソース・ポリシー・共有ワークスペースを変更していない。`Validated` へは進めない。原本 `files/p3-held-foundation-apply.RFfoTUQM/`、割当一覧 SHA-256 `a74fcdf25e4d91a738e760239b681d6f2aabbdda3b9458e7575a68577db2fc64`、policy definition `d0df1015ff38f443002b8a3d8ed934123676fd0614ce3e2d87773dfc6bf4f1e1`。

**診断設定の停止ゲート（ローカル）**: 現行の [v2 `foundation` 読戻し](../labs/p3/edi-ha/README.md#post-foundation-dependency-pins)では、通常の資産一覧に加えて名前空間の `Microsoft.Insights/diagnosticSettings` 一覧の原本を固定し、完全かつ空でなければ依存入力を発行しない。`held dependencies` と `full` の事前フックも再確認する。`closed` と緊急撤去はこの条件で止めない。旧 v1 原本にはこの一覧がなく、現在の受入証跡には使えない。空の観測は、配備前の遅延ポリシー評価に代わらない。

**P3 EDI `held` full install 非変更プレビュー（2026-11-29 20:20 JST）**: 固定した基盤、bootstrap object ID、実測 DNS 要件と検証専用一時公開鍵を入力。隔離 azd preview は成功し、独立 ARM Provider what-if は専用範囲の `Create` 55、基盤 15 件の `Ignore`、RG の `NoChange` 1。作成候補 VM 7 台に ID の付与はなく、HorizonDB の Entra bootstrap 管理者と、2 テナントのコンテナー／キューに限定した既存方式の RBAC 8 件を含む。Provider validation の結果はハッシュ `6772312232455447497`、10 入力一致、上位 `Succeeded` だが、`NestedDeploymentShortCircuited` 10 件（Private Endpoint、NIC 用 NSG、VM 7 台、AVM NAT の公開 IP ID 参照）を返した。このため、配備時に決まる参照先 IP／NIC とそれに依存する権限・ポリシーは未検証。Azure MCP は継承を含む 22 件（`Default` 20、`DoNotEnforce` 2）を返したが、継承の `NotAllowedResourceTypes` の詳細 ARM GET は `403`。実配備は送らず、基盤 15 件が変化していないことを後続 ARM GET で照合。証跡マニフェスト SHA-256 `1e75d63a98d4514633c55675f7d7a2fb98b0b11dcc74935c8fc83c6ef42a77a8`。

**P3 EDI `held` dependencies 非変更検証（2026-11-29 JST）**: 構成を分割し、確定できる Azure リソース ID は事前に組み立て、配備時に決まる PE IPv4 の取得を `full` の前提とした。Azure MCP の stable `azure.yaml` スキーマ、隔離 azd `provision --preview --no-state`、Bicep 0.49.2 と P2／P3 の CI 構成検査が成功。独立 `az deployment sub validate --validation-level Provider` は `Incremental`／`Succeeded`、template hash `12776972882722171714`、12 入力一致、検証対象 51 件、検証省略・警告 0 件。同一入力の Provider what-if 50 行は専用範囲の `Create` 34、既存 `Ignore` 15、RG の `ediHaStage=dependencies` タグ追加 1。VM、削除、範囲外変更は 0 件。ロール割当 8 件は対象コンテナー・キュー、role definition、実際の UAMI object ID を照合した。

政策は Azure MCP と `az policy assignment list --filter 'atScope()'` で照合。前回の直接 GET では読めなかった継承の `NotAllowedResourceTypes` を一覧経由で取得し、禁止 57 種と候補 17 種（PE の暗黙 NIC を含む）の交差は 0。単一の Public IP は NAT egress 専用で、個別の tenant 制限の対象となる `FirstPartyUsage` の指定はない。再棚卸しは基盤の UAMI 14 個と Service Bus 名前空間 1 個のまま。ロック、キュー、トピック、未完の RG deployment は 0 件。what-if SHA-256 `4408dfe6391a19d16b2e04764ff4c36f974882675a03a9f37422ed381f35a307`、証跡マニフェスト `437405605a657fc668a7d8be1beca24885c4c18640f9155f906b130aa06ba986`。`dependencies` の実配備、`full` の実 IP による事前検証、同一入力の実再適用は未実施。

**P3 Ubuntu ランタイム独立ゲート・初回配備の事前検証（2026-11-29 JST）**: Azure MCP の azd スキーマ検証、専用 azd 1.40.0 の認証・環境値・preview、Bicep 0.49.2 と CI 構成検査が成功。MCP の Policy 照会は `403`、Mac Studio の Azure CLI で 3 件を確認し、独立の ARM `Provider` validate でポリシー・権限エラーなし。完全 what-if は専用 RG、VM、NIC、NSG、VNet のみ `Create` 5 件、診断・範囲外・変更・削除なし。サブネットと OS ディスクは VNet と VM の構成に含まれる。azd preview の要約は RG と VNet のみのため、全 ID の判定には独立 what-if を使用。生成 ARM に ID・RBAC 割当なし。生成 ARM SHA-256 `6cba1aaf9ff90d49590ef188ed1154afe8e524a181d59498d5bd2e74a0608d4d`、入力 `58f2af495e6dda8c338247e29abf23a5a0ea6972fa505dd533bf897c559b5b76`、Provider what-if `b92d7543404bb28838fb975680629408b943473d03237f99fc3434a21728c5dd`。この時点では RG 不在、ゲストの実機機能は未検証。

**初回実配備と再適用の事前照合**: `edi-horizondb-p3-edi-runtime-1795928096` は `Incremental`／`Succeeded`、ARM ハッシュ `1494255698348108361` と入力値が一致。直接 ARM で固定 VM、ディスク、NIC、NSG、VNet の 5 件、割当・ロック 0 を照合。同一入力の Provider validation／azd preview が成功。完全 what-if は `NoChange` 3、`Ignore` 1（自動生成ディスク）、`Modify` 2（NIC の 5 既定値、VNet の `privateEndpointVNetPolicies`）。全 `Delete` 表示は宣言に含まれない既定値に限り、現在値・閉域設定を照合。VM で `NoEffect` とされた SKU は VM と添付ディスクの両方が `StandardSSD_LRS`。what-if SHA-256 `36d36131eea9537cc200a21405429d67763cc40cc9804fa68fbe50b2d89ddcd0`。これらの根拠は専用ラボの同一入力に限り、他の CD ゲートには流用しない。

**実機再適用**: `edi-horizondb-p3-edi-runtime-1795928360` の `azd provision --no-state` は同じ ARM ハッシュ・全入力で `Incremental`／`Succeeded`。再適用前後の独立 ARM 照合は ETag と `systemData` のみを除いてバイト一致（SHA-256 `7919a97f8e6914cd4dfedbdad79f323168e077e81c720050fb73c220be1659c5`）。VM の内部 ID、ディスクの一意 ID、NIC・セキュリティ設定を維持。シリアルログは追記のみで元のプローブが 1 件のまま、再実行を示す記録なし。拡張機能、Managed Run Command は各 0 件。ゲストの tracefs 不合格は再適用しても合格にはならない。

**静的書式の追試・事前検証（2026-11-29 14:06 JST）**: 初回ラボの ARM／Resource Graph 不在確認後、`p3-runtime-20261129t0504z` 用の custom data を個別検証した。Azure MCP の azd スキーマ、同じ承認済みサブスクリプションと Japan East、同じ固定イメージ／VM SKU、リージョン 85／DASv5 93 vCPU 空き、Azure Policy 3 件、登録済み provider 3 種を再確認。azd 1.40.0 の preview と CI の隔離構成検査、Bicep 0.49.2 の生成物照合、`az deployment sub validate/what-if --validation-level Provider` が成功。完全 what-if は専用 RG と VM／VNet／NSG／NIC の `Create` 5 件のみ、未解決差分・診断・権限追加 0。ARM SHA-256 `8462c0fd7dc2e77bbc8b61222592047e4b646681e61cd8a0dfbb9a33f6aa3439`、入力 `e9c071cc893781c298c3e3ca43187bb0c6c56505a4d54fb3343905a5d6022028`、what-if `49556e292b388e2a3fd00bc1038d68e911f1a5647c5eb2f6ddc4eae323eac5af`。静的書式の一致条件は変えず、シリアル診断のサイズ・ハッシュ・run ID を検証する。実取引データ・アプリ・アプリ用 ID は対象外。

**追試の配備と読戻し**: `edi-horizondb-p3-edi-runtime-1795928833` は `05:07:45Z` に `Incremental`／`Succeeded`。ARM ハッシュ `9222950164808224029` と 6 入力すべてが検証値と一致。独立 ARM の 5 資源・閉域設定・直接 RBAC 0・ロック 0 を照合（SHA-256 `e209498a3d166fa525e02491f9870eb0d89a0bdc938e4c1546e99fc9235279de`）。VM は ID／エージェントなし、拡張機能、Managed Run Command および azd アプリのエンドポイントは各 0 件。同一入力の実再適用は上記の初回 run で検証済み。追試は静的書式の採取用で、再適用は行っていない。

**追試の撤去**: 初回・撤去直前の独立 ARM スナップショットは同一。追試の専用 RG のみ `05:09:13Z` に削除し、`2026-11-29T05:11:26Z` に ARM の RG 不在、Resource Graph 残存 0 件を確認。追試先に EDI は配備せず、切替操作も送っていない。

**合成バイナリ採取の事前検証（2026-11-29 JST）**: `p3-runtime-20261129t0514z` の固定モード `trace-records` を Bicep 入力と RG タグで照合。Azure MCP の azd スキーマ、隔離した azd 環境、承認先の認証、SKU／固定イメージ／クォータ（リージョン 69、DASv5 93 vCPU 空き）と Policy 3 件、登録済み provider 3 種を確認。Bicep lint/build、CI の閉域構成検査、azd preview、独立の ARM Provider validation／what-if が成功。完全 what-if は専用 RG と専用 VM／NIC／NSG／VNet の `Create` 5 件のみ、診断・権限追加 0。ARM SHA-256 `a24ff59d8413da7891aa649854105cbdfe46394c637de8b3ccf3dac37bd8d913`、入力 `71c78080e0374e69dec61f9cd0addf001e608900b857e2c3a19c3274fd86329c`、what-if `4d8cba11f7363e600bad097c55e5fd84f45f07d0e22e31541d42ddcf195c590e`。採取成功の認定ではない。

**合成バイナリ採取・適用と同一入力の再適用**: `edi-horizondb-p3-edi-runtime-1795929358`（`05:16:49Z`）と `…-1795929576`（`05:19:53Z`）はいずれも `Incremental`／`Succeeded`、ARM ハッシュ `13227967039045586882` と 7 入力が一致。再適用の完全 what-if（SHA-256 `9c89b18440348316953d10b1c3c55378cdf6a319b058d865f880eb910067e2e6`）は初回ゲートの既定値差分とバイト単位で同じ（`NoChange` 3、`Ignore` 1、`Modify` 2、`Create`／`Delete` なし）。差分を実値と照合した後、`azd provision --no-state` を実行。独立 ARM の 5 資源・構成・ID は ETag と `systemData` を除きバイト一致（SHA-256 `5c84383a4ba30c903610344d5654226fc728a5f490b52d48f3009da6269f2f91`）。シリアルログは末尾 1,321 バイトの追記のみで、元の実機プローブ証跡は 1 件のまま同一。VM 拡張、Managed Run Command、アプリのエンドポイントは各 0 件。

**合成バイナリ採取ラボの撤去**: 撤去直前の独立 ARM 構成は初回・再適用後と一致。専用 RG のみ `05:20:57Z` に削除し、`2026-11-29T05:24:00Z` に ARM の RG 不在、Resource Graph 残存 0 件を確認。実 EDI を起動せず、切替操作も送っていない。

**All validation checks pass（P3 私設マーカー校正用インフラの初回配備、2026-11-28 23:12 JST）**

- [x] 項目 1–5: azd 1.40／Bicep 0.49.2、Azure MCP の stable `azure.yaml` スキーマ、隔離した azd 環境、承認済みの認証コンテキスト、Japan East の専用 RG 不在・対象 SKU／x64 Gen2 イメージ・クォータ（リージョン 41、DASv5 97 vCPU 空き）。
- [x] 項目 7・8・11: Bicep lint/build、CI 内の生成 ARM 構成検査、`azd provision --preview`、独立 `az deployment sub validate/what-if --validation-level Provider`。Policy 割当 3 件、登録済み provider 3 種を確認。azd 側と独立 Bicep の生成物はバイト単位で同じ（template hash `15240983728487960815`）。azd の要約は RG・VNet のみを表示したため判定は独立の完全 what-if による。専用 RG 内の `Create` 9 件のみ、変更・削除・診断 0。what-if SHA-256 `70c9a475812f39bf83314181c2cf88843d4bebe908a79a31b30ccad062669256`。
- [x] 静的 RBAC とネットワーク: 仮想マシンに実行時 ID、Azure RBAC 新設、公開 NIC、共有・外部リンクなし。`10.66.0.4` → `10.66.0.5:8443` 以外の非管理トラフィックを NSG で拒否。NAT の公開 IPv4 は Azure エージェントの外向き通信だけ。
- 6・9・10・12 は対象外（Aspire、コンテナーおよび配備アプリなし）。
- **初回配備（14:14:49Z に ARM 終端成功）**: `edi-horizondb-p3-edi-calibration-1795875169` のテンプレート、5 入力、3 出力、`Incremental` が事前証跡と一致。独立 ARM 読み戻しで VM／NIC／OS disk 各 2、VNet／NSG／NAT／外向き IP 各 1 の計 10 件、2 台の VM generation、固定 IP と NSG を確認（SHA-256 `389f4536006c873f335c1ee74c1601ccef42a53ab7275b7e9210edeb6468e428`）。VM はどちらも ID なし。鍵は各 VM の `/run` で生成し、ARM には公開 CSR・証明書以外を渡さない。
- **同一入力の再 what-if（書き込みなし）**: `Modify` 7、`NoChange` 2、`Ignore` 2（OS disk）で作成・削除・診断 0。管理者名の未解決の式、NIC・NAT・IP・VNet でプロバイダー既定／応答項目の省略が出た（SHA-256 `415f982073312a65609d09bcf2e11dbf562e6b453fab100c9c13e4b2678f80b0`）。実機の再適用は行っておらず、この結果だけで再適用時の実状態不変とはしない。
- **閉域マーカー経路の実機校正（14:19:04–14:19:52Z、合格）**: Azure 上の 2 VM は同じプログラム SHA-256 `af6e410cf7e8e78697ab2d8f68adae6a31a55a3b433d53f10cdfa61c699509d3` を検証。相互 TLS 1.3 と証明書ピンを使用し、独立観測 VM が送信終端前に 3 件すべてを受領。同期済み UTC の発行・受領時刻の差は **45.120 / 0.362 / 0.381 ms**（各 4 秒以内）。終端フレームと両ゲストの終端結果を照合した（受領証跡 SHA-256 `ab11794e51c4a9b727df51163162cdbd3942e31fbd5b3795b168f5d42384f710`）。Run Command は起動・終端取得だけに用いた。この値は VM 間の時刻差を含む観測値であり、実 EDI マーカーや切替の証跡ではない。
- **撤去前照合（14:24:12Z、読み取りのみ）**: 同一の 10 リソース、親配備 1 件・子配備 13 件の `Succeeded`、VM ごとに Run Command 3 件の終端と対応するローカル証跡を確認。保存型 Run Command、直接 RBAC、ロックはいずれも 0（SHA-256 `fce82fe879521a9aa7a127ea5429472eda21bb34a09914bb53fc28f6e11073fa`）。この確認では RG を削除していない。
- **期限後の読み戻し（2026-11-29 10:01 JST）**: 2 台とも Azure の割当解除操作が終端成功し、現在 `PowerState/deallocated`。専用 RG と元の 10 資源は残存。VM GET は OS disk の容量を返さない。直接 Disk GET で各 32 GiB と専用 VM への紐付けを確認したが、両ディスクの SKU は配備入力 `StandardSSD_LRS` に対し `Standard_LRS`。期限超過と未照合の構成差分があるため、再適用・削除は未送信（SHA-256 `24114c099fa401e549c50027e7b8169601e19d09ba83c7a27a38a54ad3630655`）。
- **ディスク差分の原因照合（2026-11-29 10:04 JST）**: 2 件の `Microsoft.Compute/disks/write` の終端を、各ディスクの ARG `sku.name` 変更 (`StandardSSD_LRS` → `Standard_LRS`) と correlation ID で照合した。いずれも校正後の VM 割当解除に続く別操作であり、Bicep 初回配備または再適用による変更ではない（SHA-256 `025a192243e484320edf73e63f8c59a4a93c2269649abd26fbb36bd630a38a6d`）。元の撤去期限は過ぎており、失効した許可を再利用しない。既存の変更を戻す処理も送っていない。
- **個別再承認による校正ラボ撤去（2026-12-01 14:23 JST）**: 最初の再承認は実行前に失効し、削除未送信。新しい承認期限は `08:30Z`。Japan East の `rg-edi-horizondb-p3-edi-calibration` と元の資産 10 件、割当解除済みの同一 VM 2 台、専用の 32 GiB `Standard_LRS` OS ディスク 2 本、ロック・直接 RBAC・保存済み Run Command・VM 拡張なし、子配備 13 件終端成功を再照合。承認棚卸し SHA-256 `5501098d1ca89abe09ce498e7697e68213df89825daa5e92417c47adcdf49ec2` と削除直前 SHA-256 `4d064eb567c26b0fde888ce7e663d20bb55720ab86f3dd2ba9b38d6e73327280` の構成は一致した。強制削除を使わず `05:21:02Z` に専用 RG の削除要求 1 回が受理。ARM は `05:23:07Z` に不在、Resource Graph は `05:23:20Z` に RG・配下資産とも 0、Azure MCP は `05:23:29Z` に `ResourceGroupNotFound`。WORM、SQL 診断、P2、共有・本番環境は対象外。校正データは EDI 切替の合格証跡ではない。

**All validation checks pass（P3 HorizonDB HA/PITR の `identities` のみ、2026-11-28 16:42 JST）**

- [x] 1–2. azd 1.40／Bicep 0.49.2 と Azure MCP の `azure.yaml` schema。
- [x] 3–5. 隔離環境で `azd auth login --check-status` と `azd env get-values`、CLI で承認先・Japan East・新規専用 RG 不在を照合。ラボの失効タグは 20:40 JST、19:40 JST に試験を打ち切る。
- [x] 7–8. `azd provision --preview --no-state`、独立の ARM full what-if、Bicep lint/build、静的構成と hook の検証。完全な差分は専用 RG と専用 bootstrap ID の `Create` 各 1 件だけ。RBAC、SQL、VM、ネットワークの作成なし。
- [x] 11. Azure MCP Policy は `403`、Mac の CLI で Defender 系割当 3 件、ARM Provider validation 成功、診断 0 件。
- 対象外: 6・12（Aspire）、9・10（infra-only なので Docker／アプリの package なし）。

**`identities` 適用結果**: `edi-horizondb-p3-ha-pitr-1795851790` を `azd provision --no-prompt --no-state` で適用。専用 RG と専用 bootstrap ID だけが作成され、直接 Azure RBAC と当該 ID の継承割当はそれぞれ 0 件。`sql` にはこの実 ID を使い、別途 Provider validation と完全な what-if を行う。

**All validation checks pass（P3 HorizonDB HA/PITR の初回 `sql`、2026-11-28 16:46 JST）**

- [x] 1–5. azd／Bicep、Azure MCP schema、実 bootstrap ID と対象・期限の照合。Japan East の DAsv5 2/101 vCPU、全体 58/101 vCPU。HorizonDB クォータは公開 capability GET で応答を得られず、2 ノードの実容量は配備でのみ確定。
- [x] 7–8. azd preview、独立の ARM full what-if、Bicep lint/build。`Create` 15（すべて専用 RG 内）、RG `NoChange`、既存 ID `Ignore`。公開 DB・公開 VM NIC・Azure RBAC なし、Internet TCP/443 は依存準備専用の 1 ルール。入力・Bicep・全変更 ID を照合。
- [x] 11. Policy は CLI で割当 3 件、ARM Provider validation 成功、診断 0 件。
- 対象外: 6・12（Aspire）、9・10（infra-only なので Docker／アプリの package なし）。

**初回 `sql` 適用結果（2026-11-28 JST）**: `edi-horizondb-p3-ha-pitr-1795852073` を 16:47:46 に開始、azd は 21 分 25 秒で成功。ARM で HorizonDB の writer はゾーン 1、reader はゾーン 2。正規 writer 名、クラスタ名を含まない PE NIC alias、private DNS の A レコード、PE の `10.65.0.68` が同じ経路と確認。`microsoftEntra` は P2 と同じ固定子リソース名で、一般的な予約語警告後も当該リソースの配備は成功した。閉域化と再適用の検証前には合成データを投入しない。

**All validation checks pass（P3 HorizonDB HA/PITR の `closed`、2026-11-28 17:13 JST）**

- [x] 1–5. 同一の隔離 azd 環境、専用 RG、bootstrap ID と実機 19 リソースの構成を照合。ゲストでは署名済み PostgreSQL クライアント 16 と指紋固定した公式 CA 2 個の準備のみ。ソース・合成データは未投入。
- [x] 7–8. 同じ Bicep バイト列と `allowInstallHttps: false` 以外同一の解決済み入力。azd preview と独立の ARM full what-if は 11 `Modify`、5 `NoChange`、3 `Ignore`（専用 ID、OS ディスク、PE NIC）。全差分を初回のテンプレート投影と実値で照合し、実効上の変更は準備用 Internet TCP/443 の削除だけ。
- [x] 11. 同じ Policy の範囲、ARM Provider validation 成功、診断 0 件。
- 対象外: 6・12（Aspire）、9・10（infra-only なので Docker／アプリの package なし）。

**`closed` 適用結果（17:20 JST）**: `edi-horizondb-p3-ha-pitr-1795853619` は 6 分 23 秒で成功。ARM から 19 リソースを独立に読み戻し、準備用 443 ルールの削除とサービス管理の ETag／更新追跡を除き、構成・ID・ノード配置・writer の正規名と PE IP がすべて一致。Azure MCP の RBAC 照会は `403`、Mac CLI で専用 RG の直接割当と bootstrap ID の継承割当はそれぞれ 0 件。

**All validation checks pass（P3 HorizonDB HA/PITR の `repeated`、2026-11-28 17:21 JST）**

- [x] 1–5. 同一の隔離 azd 環境、専用 RG、bootstrap ID と閉域構成を照合。
- [x] 7–8. `closed` と同一バイト列の入力・Bicep。azd preview、独立の ARM full what-if は 10 `Modify`、6 `NoChange`、3 `Ignore`、作成・削除 0。すべての差分を実値とテンプレート投影で照合し、実効変更は予定されていない。
- [x] 11. Provider validation 成功、診断 0 件。Mac CLI で対象 Policy 割当 3 件を再確認。Azure RBAC 新設なし。
- 対象外: 6・12（Aspire）、9・10（infra-only なので Docker／アプリの package なし）。

**`repeated` 適用結果（17:28 JST）**: `edi-horizondb-p3-ha-pitr-1795854118` は 6 分 6 秒で成功。`closed` と同一の入力・Bicep で、実リソース 19 件の構成・ID とノード配置・役割・writer 経路が一致した。閉域を確認後、合成マーカー 2 件を Private Link／Entra／TLS 1.3 で確定した。

**計画 failover の途中結果（2026-11-28 JST）**: 17:31 に単一の ARM `POST` が `202` を返した。署名付きのステータス URI は当初の監視が拒否したため、同一操作の GET だけで `Succeeded` を確認。元の 2 ノードはそのまま writer がゾーン 1 から 2 に移り、正規 writer 名と PE IP は同一。SQL 監視は 37 件の成功後に分類外エラーで終了した。切替後の独立した Entra／TLS 1.3 の読み取りで、前後のマーカー各 1 件、1〜37 の連続 ID と業務効果 37 件、余分な未応答効果 0 件を確認した。再接続と確定済み効果の保持は確認できたが、連続書込の再開・停止時間は未測定。`POST` を再実行せず、終端と復元点を確認して同一地域 PITR を独立した条件で続行する。

**All validation checks pass（P3 同一リージョン PITR の復元先のみ、2026-11-28 17:34 JST）**

- [x] 1–5. 別の隔離 azd 環境、対象 RG／Entra ID、source 1 件・target 不在を照合。復元点 `2026-11-28T08:28:09Z` は先行コミット観測後の `08:28:07.202555Z` と後続マーカーの `08:28:11.252667Z` の間、サービス上の最早 `07:48:30.0147651Z` 以降。5 分経過前はローカルガードで変更なしのまま停止し、経過後に検証した。
- [x] 7–8. 復元 Bicep の固定コンパイル結果、azd preview、独立の ARM full what-if。新規復元先のクラスタと子リソースのみ 7 `Create`、既存 14 `Ignore`、作成元の変更・削除 0。別名・別 PE、公開無効、Azure RBAC 新設なし。
- [x] 11. 同じ専用スコープの Policy を確認済み。Provider validation 成功、診断 0 件。
- 対象外: 6・12（Aspire）、9・10（infra-only なので Docker／アプリの package なし）。

**PITR 実機合格（17:35–17:55 JST）**: `edi-horizondb-p3-pitr-restore-1795854902` の単一適用は 17 分 56 秒で成功。クラスタ GET は `PointInTimeRestore` と公開無効を返したが、復元元／要求時刻を返さなかった。生成元と一致する ARM テンプレートハッシュ 2 件、両デプロイの入力、新規の 7 `Create` と出力で復元元・要求時刻・復元先を照合し、再適用はしていない。異なる正規 writer 名／専用 PE (`10.65.0.69`)、Entra-only／TLS 1.3 を確認し、先行マーカー 1、後続マーカー・切替試験の操作行・合計効果各 0。適用開始から検証結果の受領まで 20 分 02.793 秒（管理プレーン照合を含む）。これは合成 DB の隔離復元であり、実効バックアップ時刻を GET で確認した値でも、EDI の RPO/RTO でもない。

**HA/PITR ラボの片付け（17:59:36 JST）**: 許可済みの専用 RG のみ。削除前に failover・全デプロイ・ゲスト処理の終端と ARM の対象一覧を確認した。削除後、ARM の RG は不在、Azure Resource Graph の `Resources`／`ResourceContainers` は各 0 件。保持中の WORM ラボは変更していない。

**HA 再試験の scope（18:00 JST）**: P3 の作成・削除承認内で、消滅を確認した同じ専用名に新しい RG、UAMI、クラスタを作る。前回の証跡とは別の azd 環境と記録を使用し、前回の failover を再送しない。前回の PITR 合格は再試験しない。今回も `identities` → 依存準備用 `sql` → `closed` の各段に独立した Provider 検証を行う。同じ閉域構成の冪等性は前回確認済み。ゲストの診断は固定の分類・SQLSTATE のみとし、切替前後の書込成功と既知の不確定効果の照合がない限り、連続試験の合格としない。データ操作は 19:40 JST まで、20:40 JST のタグは自動削除ではない。

**All validation checks pass（P3 HA 再試験 `identities` のみ、18:03 JST）**

- [x] 1–5. azd 1.40、前回 MCP 検証済み `azure.yaml` とバイト一致、新規隔離環境の Azure CLI 認証、同一 subscription・Japan East、前回の専用 RG 不在を照合。
- [x] 7–8. Bicep lint/build、既知 ARM とバイト一致、`azd provision --preview --no-state`、独立の完全 what-if は専用 RG と UAMI の `Create` 2 件のみ。診断、削除、RBAC 変更 0。what-if SHA-256 `1e56488203b60275c7bf55cf35f1e888da363087d70e11ff796b1672c1c53423`。
- [x] 11. ARM Provider validation 成功（テンプレートハッシュ `7762923828182317477`）、provider 4 件登録済み、CLI Policy 割当 3 件、地域および DAsv5 に 2 vCPU 以上の空き。
- 対象外: 6・12（Aspire）、9・10（infra-only なので Docker／アプリの package なし）。

**HA 再試験 `identities` 配備**: `edi-horizondb-p3-ha-pitr-1795856682` が 31 秒で `Succeeded`。承認した入力と ARM 出力 ID 2 件を照合。通常インベントリは専用 bootstrap UAMI 1 件だけで、前回と別の object ID/client ID、RG 直下と bootstrap への継承 RBAC 各 0 件。

**All validation checks pass（P3 HA 再試験 `sql-open` のみ、18:07 JST）**

- [x] 1–5. 同一の検証済み azd スキーマ／認証・地域と新 UAMI。SSH は新しい合成公開鍵のみで、対応秘密鍵は廃棄済み。
- [x] 7–8. 同じ Bicep lint/build、`azd provision --preview --no-state`、独立の完全 what-if は `Create` 15、`Ignore` 1、`NoChange` 1。以前の承認済み構成との差は新しい UAMI object ID と合成公開鍵だけ。診断、削除、RBAC 変更 0。what-if SHA-256 `e9df658c0903813570c16a53c376439df47e478b52d4ce6e564fc9367593fc4d`。
- [x] 11. ARM Provider validation 成功（`7762923828182317477`）、CLI の Policy 割当 3 件。
- 対象外: 6・9・10・12。

**HA 再試験 `sql-open` 配備**: `edi-horizondb-p3-ha-pitr-1795856857` が 20 分 32 秒で `Succeeded`。承認した Bicep 入力・追加 15 ID と、生成物 2 件を含む独立した ARM 構成 19 件を照合。クラスタは `Create`、最古の復元点は今回の開始後。writer はゾーン 2、reader はゾーン 1、同じ専用ネットワーク内の Entra 専用 Private Endpoint／DNS を確認。新規 VM に署名済み PostgreSQL 16 クライアントと公式 CA 2 本のみを準備。閉域化前は合成データも投入しない。

**All validation checks pass（P3 HA 再試験 `closed` のみ、18:30 JST）**

- [x] 1–5. 同一の検証済み azd スキーマ／認証・地域と専用 ARM 19 件、ゲスト依存準備合格。
- [x] 7–8. Bicep lint/build、`azd provision --preview --no-state`、独立の完全 what-if は `Modify` 11、`NoChange` 5、`Ignore` 3。provider の出力／既定値を実状態と照合し、入力変更は `allowInstallHttps=false` のみ、期待する実効差分は Internet TCP/443 規則の削除のみ。作成・削除・診断・RBAC 変更 0 件。what-if SHA-256 `82912f7b634991ee706c7c02cf4694a1e56b7e87a82bb9fd3582e39fe68b6160`。
- [x] 11. 独立した ARM Provider validation 成功（`7762923828182317477`）、Policy 3 件、scope／継承の bootstrap RBAC 各 0 件。
- 対象外: 6・9・10・12。

**HA 再試験 `closed` 配備**: `edi-horizondb-p3-ha-pitr-1795858253` が 6 分 9 秒で `Succeeded`。承認した Bicep 入力・テンプレートハッシュを照合。独立した配備前後の ARM 19 件では、一時 HTTPS 規則だけを削除し、provider の変更時刻等を除く構成と ID、writer・ゾーンは一致。閉域化後の Entra／TLS 1.3 でのみ 2 個の合成マーカーを投入し、初期効果 0 件を確認した。

**HA 再試験（18:40–18:41 JST）**: 計画 failover 1 回は署名付き LRO の GET で 200 終了。元の 2 ノードとゾーン、writer FQDN／Private Endpoint IP を維持し、writer がゾーン 2→1 に反転。要求から反転の ARM 照合まで 63.041 秒であり、SQL 停止時間ではない。SQL watch は 36 件の書込応答後に SQLSTATE なしの `sql-permanent` で停止。切替後の独立した Entra／TLS 1.3 読み取りではマーカー 2 件と確定済み 36 件を連番で照合し、欠落・余分な効果 0 件。切替後の書込・停止時間は未証明。

**HA 再試験の片付け（18:46:22 JST）**: 専用 RG だけを一度削除し、終端後 ARM で不在、Resource Graph の `Resources`／`ResourceContainers` とも 0 件を確認。保持中の WORM は未変更。

**watch 診断の追加確認**: ローカルの隔離 PostgreSQL 17.12 を処理中に停止すると、実際の非対話 psql が終了コード 2 と `error: connection to server was lost` を出し、旧分類器はこれを未分類とした。PostgreSQL 16 のソースにも同じ末尾の診断がある。その完全一致と既知の停止警告だけを不確定な切断として再試行対象にし、権限・認証・証明書・不明エラーを再試行しない。Azure 側の今回の未分類エラーと同一とは断定しない。

**HA 切断対策の再検証範囲**: 直前の専用 RG の ARM／ARG 不在を確認してから、新規 azd 環境・UAMI・クラスタで同じ隔離構成を 1 回だけ再検証する。前回の failover を再送せず、閉域化後の合成 SQL のみ。初回 `sql-open` を 18:54 JST まで、閉域照合と seed を経て watch を 19:23 JST までに起動できなければ試験を打ち切る。watch の起動予約は 75 秒、計画 POST は 19:25 JST より前とし、残り 15 分以上を確保する。データ操作 19:40 JST、期限タグ 20:40 JST は変更しない。時間不足でも準備用 egress を残さず、終端と全資源を照合して対象 RG を片付ける。

**All validation checks pass（P3 HA 切断対策再検証 `identities` のみ、18:47 JST）**

- [x] 1–5. 直前の専用 RG は ARM／ARG で不在。再検証は新しい隔離 azd 環境、以前の MCP 検証済みスキーマ、同じ Japan East。
- [x] 7–8. Bicep lint/build の同一 ARM と `azd provision --preview --no-state`、独立の完全 what-if は専用 RG／UAMI の `Create` 2 件のみ、診断・範囲外・RBAC 変更 0 件。what-if SHA-256 `1e56488203b60275c7bf55cf35f1e888da363087d70e11ff796b1672c1c53423`。
- [x] 11. Provider validation 成功（`7762923828182317477`）、Policy 3 件、地域／DAsv5 に 2 vCPU 以上。
- 対象外: 6・9・10・12。

**HA 切断対策再検証 `identities` 配備**: `edi-horizondb-p3-ha-pitr-1795859271` が 28 秒で `Succeeded`。承認した ARM 入力と出力 ID 2 件を照合。通常インベントリは UAMI 1 件、過去 2 回とは異なる object/client ID、scope／継承の bootstrap RBAC 各 0 件。

**All validation checks pass（P3 HA 切断対策再検証 `sql-open` のみ、18:49 JST）**

- [x] 1–5. 検証済み azd スキーマ／認証、Japan East、新 UAMI と新規合成公開鍵（秘密鍵なし）。
- [x] 7–8. 新環境の Bicep lint/build と独立した azd/Provider preview。`Create` 15、`Ignore` 1、`NoChange` 1。承認済み構成との差は UAMI object ID と合成公開鍵のみ。what-if SHA-256 `9089f7f227fde64a67ca2b121c9b8987fb53821f0267626bb792bf98edbab75a`。
- [x] 11. Provider validation 成功、Policy／RBAC は変えない。
- 対象外: 6・9・10・12。

**HA 切断対策再検証 `sql-open` 配備**: `edi-horizondb-p3-ha-pitr-1795859409` が 23 分 23 秒で `Succeeded`。承認した Bicep 入力・追加 15 ID と ARM 構成 19 件を照合。writer はゾーン 1、reader はゾーン 2。以前とは異なる正規 writer 名を採用し、データ投入前に依存を準備して閉域化する。

**All validation checks pass（P3 HA 切断対策再検証 `closed` のみ、19:15 JST）**

- [x] 1–5. 新専用環境、ARM 19 件と署名済み PostgreSQL 16／公式 CA 2 本のみの準備を確認。
- [x] 7–8. 同じ Bicep lint/build、azd preview と独立した完全 what-if は `Modify` 11、`NoChange` 5、`Ignore` 3。入力および期待される実効差分は一時 Internet TCP/443 規則だけ。what-if SHA-256 `4f3918b769d4f2322d57811838a6b9dc9b15b8ebfd716ac703ac2a90e2f23d37`。
- [x] 11. Provider validation 成功（`7762923828182317477`）、Policy 3 件、scope／継承の bootstrap RBAC 各 0 件（MCP `403` のため CLI）。
- 対象外: 6・9・10・12。

**HA 切断対策再検証 `closed` 配備**: `edi-horizondb-p3-ha-pitr-1795860983` が 6 分 17 秒で `Succeeded`。承認した Bicep 入力・テンプレートハッシュを照合し、独立した配備前後の ARM 19 件では一時 HTTPS 規則だけを削除した。配備の終端取得が 19:22:37 JST となり、seed の開始期限 19:22:35 JST を越えたため、データ投入・watch・計画 failover は実施していない。パーサー修正の Azure 実証には数えない。

**HA 切断対策再検証の片付け（19:27:36 JST）**: 終端・対象 ID・ロック／RBAC・ゲスト処理を確認し、専用 RG のみを一度削除。ARM で不在、Resource Graph `Resources`／`ResourceContainers` とも 0 件。一時 HTTPS の再開、データ投入、failover の再送はいずれもなし。

**HA 書込再開の再試験範囲**: 前回の全撤去証跡を前提に、承認済み非本番の Japan East に同じ構成を新規 azd 環境、過去 3 回と異なる UAMI で再作成する。今回は過去の配備所要時間に余裕を持ち、`identities`／`sql-open` を 20:10 JST、`closed` を 20:45 JST より前に開始。閉域照合・seed・watch の起動を済ませ、watch の予約時刻は 20:55 JST 未満（起動は 20:53 JST 未満）。計画 POST は 21:15 JST のデータ停止より 15 分以上前に 1 回だけ送る。期限タグは 22:15 JST（自動削除なし）。閉域化の実効差分と終端を確認してから合成データを投入し、前後の ACK、連番、残高を照合する。間に合わない場合、または認証・権限・不明エラー時は打ち切り、状態確定後に当該 RG のみ削除する。

**All validation checks pass（P3 HA 書込再開再試験 `identities` のみ、19:30 JST）**

- [x] 1–5. 新専用 azd 1.40／CLI 認証、検証済み `azure.yaml` と同一、非本番 Japan East と前回の ARM／ARG 不在。
- [x] 7–8. Bicep 0.49.2 lint/build、azd preview と独立した完全 what-if は専用 RG と UAMI の `Create` 2 件のみ。他スコープ・RBAC 変更 0 件。what-if SHA-256 `0445492c8d44eabf0e919e10d09def2b681ccea6229ef2922f212ca1e9f5dae7`。
- [x] 11. Provider validation 成功（`7762923828182317477`）、Policy 3 件（MCP `403` のため CLI）、空きはリージョン 43／DASv5 99 vCPU。
- 対象外: 6・9・10・12。

**HA 書込再開再試験 `identities` 配備**: `edi-horizondb-p3-ha-pitr-1795861882` が 28 秒で `Succeeded`。承認した Bicep 入力と出力 ID 2 件を照合。通常インベントリは UAMI 一つ、過去 3 回とは異なる object/client ID。scope／継承の bootstrap Azure RBAC は各 0 件。

**All validation checks pass（P3 HA 書込再開再試験 `sql-open` のみ、19:33 JST）**

- [x] 1–5. 新専用 azd、非本番 Japan East と検証済み新 UAMI。署名済み依存の準備だけを許可し、閉域照合前にソース／データを投入しない。
- [x] 7–8. 固定 Bicep lint/build、azd preview と独立した完全 what-if は `Create` 15、`Ignore` 1、`NoChange` 1。前の環境との差は承認済み期限タグ、UAMI object ID、合成公開鍵のみ。what-if SHA-256 `1295960828e562a84cd40816419b1fb01b62863142d39f61d7f1f987270516c0`。
- [x] 11. Provider validation 成功（`7762923828182317477`）、診断・削除・RBAC 変更 0 件、Policy 変更なし。
- 対象外: 6・9・10・12。

**HA 書込再開再試験 `sql-open` 配備**: `edi-horizondb-p3-ha-pitr-1795862044` が 24 分 33 秒で `Succeeded`。承認した Bicep 入力、追加 15 ID と ARM の 19 構成を照合。writer はゾーン 2、reader はゾーン 1、新しい正規 writer 名を採用。実機 VM には署名検証済み PostgreSQL クライアント 16 と公式 root CA 2 本のみを準備した。

**All validation checks pass（P3 HA 書込再開再試験 `closed` のみ、20:00 JST）**

- [x] 1–5. 専用 Azure 環境、署名済みの依存のみを準備。閉域前のデータ投入なし。
- [x] 7–8. 固定 Bicep lint/build、azd preview と独立した完全 what-if は `Modify` 11、`NoChange` 5、`Ignore` 3。入力は `allowInstallHttps=false` のみ変更、期待する実効差分は一時 Internet TCP/443 規則だけ。what-if SHA-256 `4677ded9714bc0cace9c10620c1ac6560dc5e515df79e3c591f55638abb9fdce`。
- [x] 11. Provider validation 成功（`7762923828182317477`）、Policy 3 件、scope／継承の bootstrap RBAC 各 0 件（CLI）。
- 対象外: 6・9・10・12。

**HA 書込再開再試験 `closed` 配備**: `edi-horizondb-p3-ha-pitr-1795863694` が 6 分 16 秒で `Succeeded`。承認した Bicep 入力、テンプレートハッシュ、出力とリソース ID を確認。独立した ARM 19 件比較では一時 HTTPS 規則だけを削除。閉域化後の Entra／TLS 1.3 でのみ合成マーカー 2 件を作成し、初期の書込効果 0 件を確認した。

**HA 書込再開再試験（20:10–20:15 JST、SQL 合格）**: 計画 failover の POST は 1 回、同じ署名付き LRO の GET が HTTP 200。2 ノード、正規 writer 名、Private Endpoint IP は変わらず、writer がゾーン 2→1 に反転。要求から ARM の役割反転確認までは 63.449 秒。5 分の SQL watch は要求前と役割反転確認後の双方で成功し、連番の成功応答 276 件。最後の読取専用 SQL セッションで確定効果・残高各 276、合成マーカー 2 件、欠落・二重効果各 0 件を確認した。失敗試行 5 件（結果不確定 1 件）を挟んだ成功応答の最大間隔は 9.031 秒で、全成功応答の最大間隔も 9.031 秒。これは合成 SQL のサンプリング値であり、正確なサービス停止時間、Rust EDI の復旧時間、地域 DR の RTO ではない。今回、過去の未分類エラーと同じ診断が出たかは判定しない。

**HA 書込再開再試験の片付け（20:21:19 JST）**: 終端・対象 ID・ロック／RBAC・ゲスト処理を確認し、専用 RG のみを一度削除。ARM で不在、Resource Graph `Resources`／`ResourceContainers` とも 0 件。保持中の WORM は未変更。

**All validation checks pass（P3 合成 X.509 更新・初回のみ、2026-11-28 20:28 JST）**

- [x] 1–5. `azd version` 1.40、`azure.yaml` の構造、新専用 `azd env` と `azd auth login --check-status`。MCP の資格情報から対象サブスクリプションを確認できなかったため、承認済みの Mac CLI コンテキストを使用。Japan East、専用 RG 不在、ARM `checkNameAvailability` で vault 名が使用可能かつ同名の論理削除済み vault なし。
- [x] 7–8. `bicep lint/build`、CI と同じテンプレート検査、`azd provision --preview --no-state`、独立した ARM `what-if` が完全な 16 件の `Create` のみ。vault の非公開・削除保護、vault 限定・別 ID の Certificates Officer と Secrets User を確認。プレビューでは principal type が省略されるため、Bicep/生成 ARM で `ServicePrincipal` を確認し、配備後も実際の割当を照合する。
- [x] 11. Japan East で Provider validation `Succeeded`、template hash `5315609391867467170`。対象サブスクリプションの Policy 割当 3 件、地域 43／DASv5 99 vCPU の空き。既存の secret 試験 vault と WORM は対象外。
- 対象外: 6・9・10・12。

**合成 X.509 初回配備（20:31 JST）**: `edi-horizondb-p3-cert-rotation-1795865342` が 2 分 22 秒で `Succeeded`。承認した Bicep ハッシュ、入力、16 リソースの ID を ARM 終端と照合した。独立取得した構成で公開無効・RBAC・purge protection、PE/DNS `10.64.0.68`、異なる UAMI の vault スコープ 2 割当と VM 非公開を確認した。再適用の検証が完了するまで guest は未実行。

**All validation checks pass（P3 合成 X.509 同一入力再適用のみ、20:33 JST）**

- [x] 1–5. 同一の隔離 azd 環境、承認済み RG のタグ、Japan East、同じ解決済み入力。
- [x] 7–8. `azd provision --preview --no-state`、独立の ARM full what-if、Bicep lint/build。`Modify` 11（既知の provider 差分のみ）、`NoChange` 5、リンク済み OS disk／PE NIC の `Ignore` 2、作成・削除・診断 0。合成 vault の実 RBAC 2 件は別 UAMI の `ServicePrincipal`。what-if SHA-256 `cd6a497407739f7a34315dae46698e42689a88742442eb6a69827a4799e2ab17`。
- [x] 11. 独立した Provider validation が初回と同じハッシュ `5315609391867467170` で成功。
- 対象外: 6・9・10・12。

**合成 X.509 同一入力再適用（20:35 JST）**: `edi-horizondb-p3-cert-rotation-1795865603` が 1 分 52 秒で `Succeeded`。承認した Bicep ハッシュ、入力、ARM 出力と 16 リソースの ID の一致を確認。独立取得した実状態（派生 2 件を含む）の差は ETag 9 件と適用時間内の vault／RBAC 更新時刻 3 件だけで、実効構成・ID は不変だった。

**合成 X.509/mTLS の実機試験（20:35:30–20:36:01 JST）**: 非公開 VM から Private Link 経由で、別々の Entra UAMI を使って合成 PKCS#12 を 2 版 import し、版指定で backing secret を取得。ゲスト内の実 mTLS で旧版 baseline、新版 canary、旧版への切戻し、新版への復帰、新版の継続成功を確認した（受入 6 回）。受信側で旧版を許可リストから外し、まだ vault から読める旧版での新規認証を 1 回拒否。これとは別に旧証明書版を無効化し、旧 backing secret の取得が `403 SecretDisabled`、新版は再取得・再認証できることを確認した。読取 ID の証明書 import と PATCH はそれぞれ `403 ForbiddenByRbac`。合成キーはゲストの匿名メモリー内のみ、証跡にキー・トークン・版 ID は出力しない。実取引先、共有基盤、PKI 失効配布、自動更新・通知は未試験。受信側の拒否は TLS 接続上の許可リスト判定で、TLS ハンドシェイクそのものの失敗ではない。

**合成 X.509 ラボの片付け（20:40:46 JST）**: Run Command の終端と専用 RG の構成・ロック・権限を確認し、`rg-edi-horizondb-p3-cert-rotation` のみを一度削除した。ARM で不在、Resource Graph `Resources`／`ResourceContainers` とも 0 件。証明書試験 vault は purge protection を維持した論理削除状態、サービスの予定 purge は **2026-12-05 20:36:25 JST**。元の WORM ラボに変更なし（runner は割当解除済み）。

**All validation checks pass（P3 HorizonDB 監査 DDL `identities` のみ、20:46 JST）**

- [x] 1–5. azd 1.40、固定 manifest、認証確認、専用 azd 構成と対象 subscription・Japan East、同名 RG 不在。
- [x] 7–8. Bicep lint/build、azd preview、独立の完全 what-if は専用 RG と別 UAMI 7 件の `Create` のみ。入力に bootstrap object ID、SSH 鍵、Internet HTTPS がないことを確認。AVM のロール割当パラメーターは未指定、ARM 差分の RBAC 0。
- [x] 11. ARM Provider validation `Succeeded`、template hash `2801984605594053945`、Policy 3 件。HorizonDB provider 登録、地域 43／DASv5 99 vCPU 空き、`Standard_D2as_v5` に Japan East 制約なし。今回作成するのは ID のみ。
- 対象外: 6・9・10・12。

**監査 DDL `identities` 配備**: `edi-horizondb-p3-audit-ddl-1795866407` が 27 秒で `Succeeded`。承認した Bicep 入力・テンプレートハッシュと ARM 出力 ID 8 件を照合。異なる UAMI 7 件を同一 Entra テナント内で確認し、RG 以下の Azure RBAC 割当と当該 UAMI の継承割当はいずれも 0 件。証跡取得では `az role assignment list` の `--all` と RG 指定が排他のため、RG スコープの ARM API でも照合した。再配備は行っていない。

**All validation checks pass（P3 HorizonDB 監査 DDL `sql-open` のみ、20:50 JST）**

- [x] 1–5. 専用 azd manifest、承認済み subscription・認証と Japan East、同一の作成済み UAMI 7 件のみのインベントリを確認。
- [x] 7–8. 固定入力で Bicep lint/build、azd preview、独立の完全 what-if は閉域 HorizonDB と接続基盤の `Create` 15、RG の `NoChange` 1、別 UAMI の `Ignore` 7。新規 Azure RBAC 0。パスワード無効、Entra 有効、1 ノード、公開無効。一時 Internet HTTPS は署名済み依存の準備だけ。what-if SHA-256 `692bc5d1d25e0b35fcdba44a056cf1d08a250141c8daaf4d9bd1345ad69e7574`。
- [x] 11. 独立した ARM Provider validation `Succeeded`、template hash `2801984605594053945`、同一 scope の Policy 3 件、地域/SKU 上限内。
- 対象外: 6・9・10・12。

**監査 DDL `sql-open` 配備（21:14 JST）**: `edi-horizondb-p3-audit-ddl-1795866666` が 23 分 5 秒で `Succeeded`。承認した Bicep 入力・テンプレートハッシュと ARM 出力 ID 16 件を照合。別途 ARM で既存 UAMI と派生ディスク・NIC を含む 25 件、Entra 専用で公開無効の writer／Private Endpoint／DNS、非公開 VM と準備用 NSG を確認した。この時点で SQL は未実行。

**All validation checks pass（P3 HorizonDB 監査 DDL `closed` のみ、21:18 JST）**

- [x] 1–5. azd 1.40、検証済み固定 manifest、専用 azd 構成と認証、準備済みの同一 Japan East RG／UAMI を確認。VM に署名済み `psql` 16 と公式 root CA 2 本を導入（21:15 JST）。SQL は未実行。
- [x] 7–8. `stage.sh closed preview` で azd preview と独立の完全 what-if、Bicep lint/build。`Modify` 11、`NoChange` 5、派生リソースと UAMI の `Ignore` 9、資源の作成・削除・Azure RBAC 差分・診断は 0。Bicep 入力の変更は一時 Internet HTTPS の無効化のみ。管理者名の未展開パラメーターと DB の作成モード／保持既定値は、元入力と同一の live ARM readback に照合して表現差と確認。what-if SHA-256 `c3b666e7d75193f84a43d244a35bc00b28db7b71c31073ba8679108bb9c1812b`。
- [x] 11. 独立した ARM Provider validation `Succeeded`、template hash `2801984605594053945`。サブスクリプション割当 3、専用 RG の直接割当 0。許容する実効差分は一時 NSG rule の除去のみとし、適用後に独立して再照合する。
- 対象外: 6・12（Aspire）、9・10（IaC のみ）。

**監査 DDL `closed` 配備（21:25 JST）**: `edi-horizondb-p3-audit-ddl-1795868311` は 7 分 7 秒で `Succeeded`。承認した Bicep 入力・テンプレートハッシュ、ARM 出力 ID 16 件を再照合。独立取得した 25 件では、ETag と前回更新メタデータを除くと、実効差分は準備用 `AllowInstallInternetHttps` の除去のみ。writer、Private Endpoint/DNS、Entra 専用の認証、UAMI は不変だった。

**管理 HorizonDB での監査 DDL 合格（21:26–21:27 JST）**: 閉域で、7 UAMI の IMDS と Entra object ID、`pgaadauth` の形、PostgreSQL 17/TLS 1.3 を読み取りで先に確認した。別々の role manager／installer／runtime／exporter／reconciler でネイティブ監査を書き込み、2 テナントのキャプチャ、バッチ 2 件（SHA-256 確認済み 1、未確認 1）、不一致の確認拒否を検証。同じ SQL を再適用しても権限、件数、保留状態、ハッシュは不変。作業用の `SET`／ACL を解除後、実ログインで owner 切替・範囲外の書き込みや呼び出しを拒否した。VM は共有の試験 runner で、専用の本番ホスト境界や実 Rust／Blob 転送の証跡にはしない。

**監査 DDL ラボの撤去（2026-11-28 21:28–21:32 JST）**: インベントリと操作の終端を照合し、承認済みの専用 `rg-edi-horizondb-p3-audit-ddl` の削除を 1 回だけ開始。21:32:24 JST に ARM で RG が存在せず、Azure Resource Graph で `ResourceContainers=0`、`Resources=0` と確認した。

**All validation checks pass（P3 EDI HA `foundation` のみ、2026-11-28 21:35 JST）**

- [x] 1–5. azd 1.40、Azure MCP の stable `azure.yaml` schema、独立構成の環境と Mac CLI 認証、承認済み Japan East と専用 RG 不在を照合。MCP の対象 RG 列挙は `403` のため同じ subscription を CLI で照会。Japan East 全体／DASv5 の空きは 43／99 vCPU。
- [x] 7–8. Bicep 0.49.2 lint/build、固定テンプレート・入力で `azd provision --preview --no-state`、独立の ARM 完全 what-if が成功。専用 RG・UAMI 11 個・非公開 Service Bus と network rule set の `Create` 14 件のみ。what-if SHA-256 `39c598706a242c82009e38e975a876babd66d6aeb6f68431d402dc575a260322` は読み取り専用事前検証と同一。
- [x] 11. 独立 ARM Provider validation `Succeeded`、template hash `8584829463655911354`。対象 subscription の Policy 割当 3 件、RBAC・診断・専用 RG 外の差分 0。
- 対象外: 6・12（Aspire）、9・10（IaC のみ）。

**EDI HA `foundation` 配備（21:38 JST）**: 1 回の `azd provision --no-prompt --no-state` で `edi-horizondb-p3-edi-ha-1795869379` が成功。独立 ARM のテンプレートハッシュ、入力、出力 ID 14 件を予定と照合した。通常インベントリ 12 件、専用 ID への直接・継承 RBAC 0 件、Service Bus の `requiredZoneNames=["privatelink.servicebus.windows.net"]` を確認。HorizonDB・VM・データプレーンはこの段階では未配備。

**All validation checks pass（P3 EDI HA `full-open` のみ、2026-11-28 21:42 JST）**

- [x] 1–5. 同一の隔離 azd 環境、`foundation` のタグ、実 bootstrap ID、Service Bus Private Link のゾーン、Japan East の Ubuntu 24.04 pinned image／容量を照合。
- [x] 7–8. 固定入力で Bicep lint/build、azd preview、独立 ARM 完全 what-if が成功。`Create` 40、`Ignore` 12、`NoChange` 1、診断・不明差分・削除・スコープ外 0。8 RBAC はコンテナー／キューに限定し、各 role 定義・GUID・固定 ARM 参照先を既存の実 UAMI に照合。2 ゾーン構成、プライベートのみの PE 3 本と VM 3 台、認証／暗号化／境界を確認。what-if SHA-256 `a1f5469d4039cc436255c200ca5aa41b5e40c6c97bc46cf5307b235af451331e`。
- [x] 11. ARM Provider validation `Succeeded`、template hash `8584829463655911354`、既存サブスクリプション Policy と静的 RBAC を照合。`full-open` は署名付き依存の準備だけ。別の閉域適用と読み戻しまで EDI 書き込み、監査データ、failover は許可しない。
- 対象外: 6・12（Aspire）、9・10（IaC のみ）。

**EDI HA `full-open` 配備**: `edi-horizondb-p3-edi-ha-1795869784` の 1 回の azd 適用は 24 分 23 秒で成功し、`2026-11-28 13:07:21Z` に完了を記録した。`13:08:55Z` の独立 ARM 照合で出力 ID 41 件、Private Endpoint 3 本、専用 VM 3 台、限定 RBAC 8 件、writer／reader ゾーン 1／2 が一致。Service Bus の `defaultAction=Allow` は IP／VNet フィルタなしの実応答として記録し、[Microsoft の公開仕様](https://learn.microsoft.com/azure/service-bus-messaging/service-bus-ip-filtering#default-action-and-public-network-access)に従い namespace と rule set 両方の公開無効、trusted bypass 無効、Private Link、ローカル認証無効を必須のままとした。署名済み依存の準備だけを許可し、EDI 処理や failover の証跡とはしない。

**EDI HA 署名済み依存準備（13:22Z まで）**: 専用 VM 3 台で同一の SHA-256 封印ソースを組み立て、bootstrap は PostgreSQL クライアント、両 tenant runner は署名済み依存と Rust バイナリの準備を完了。SQL 初期化・注文・failover は未実行。

**All validation checks pass（P3 EDI HA `closed` のみ・13:24Z）**

- [x] 1–5. 同一の隔離 azd 環境と入力、承認済み Entra、Japan East、`full-open` の独立 ARM 証跡と全 VM の署名済み準備完了を照合。
- [x] 7–8. Bicep lint/build、`azd provision --preview --no-state`、独立の ARM 完全 what-if。開域の同一入力対照との差分は NSG の `AllowInstallInternetHttps` 除去だけ。閉域 `Modify 28 / NoChange 13 / Ignore 18`、生成・削除・診断 0。RBAC、VM、NIC、DB、キュー／Blob の既存投影は開域対照と同じで実適用後にも別途照合する。what-if SHA-256 `011b1aa9c80b2bd126c08019a6cb4e93846d2884377e27cbefd8daf75843f135`。
- [x] 11. `az deployment sub validate --validation-level Provider` の `Succeeded`、template hash `8584829463655911354` と `allowInstallHttps=false`、同一の既存限定 RBAC、前段の Policy 3 件を照合。閉域資格証跡 SHA-256 `c9ceeed9088489935d9505cda7b8b1b82ac644633ead771d79c2ad830a8c210c`。
- 対象外: 6・12（Aspire）、9・10（IaC のみ）。
- `13:25:42Z` に専用の閉域化を 1 回だけ azd で開始（`edi-horizondb-p3-edi-ha-1795872352`）。完了と独立差分の合格後に、無書込の観測経路だけを校正する。
- **閉域化は成功**。azd は 6 分 11 秒で成功（`13:31:58Z` に完了を記録）。初回の独立検証器は新しい配備 ID を読み取り許可しておらず、Azure への該当 GET 前に拒否。今回の配備 ID だけを許可し、配備を再送せず読み戻した。`13:33:45Z` の独立照合で実効差分は `AllowInstallInternetHttps` の除去のみ。41 出力 ID、8 限定 RBAC、3 PE・3 VM、writer／reader のゾーン 1／2、正規 writer 名は不変。証跡 SHA-256 `1675d0fd7ed39e8e0dd946e81e9693cde8dbde7031e222af1300f775ac8b4df6`。
- **EDI の切替観測経路は不合格**（`13:35:19Z`–`13:36:17Z`）。閉域の Managed Run Command 1 件は正常終了し、固有 nonce のマーカー 3 件をすべて `Running` 中に取得した。ただし初回観測遅延は順に 6.298／8.410／4.198 秒で、全点が上限 4 秒を超過した。証跡 SHA-256 `194efc1fdf7b26f8e293015e4d6dab2f457a95258d56db5d9b72c8fd0d9dae81`。これは管理経路の遅延で EDI の停止時間ではない。閾値を緩めず、注文・リハーサル・failover の POST は実行しない。別経路を使う場合は閉域化・別 ID を維持した上で切替なしの校正と全 writer の停止確認からやり直す。
- **今回の EDI 専用 RG は撤去済み**。SQL 初期化も送信せず、準備用 Action Run Command 51 件、校正用 Managed Run Command 1 件、専用子配備 48 件の終端、既知の資源・8 RBAC とロックなしを確認。`13:44:01Z` に専用 RG のみ削除を開始し、`13:49:05Z` に ARM の不存在、`13:49:23Z` に Azure Resource Graph で RG・配下とも 0 件を確認した。

**All validation checks pass（P3 HorizonDB→WORM `identities` のみ、2026-11-28 12:45Z）**

- [x] 1–5. Azure MCP の stable schema、`azd env new` と Mac CLI `az account show --subscription` の有効な対象 Entra、`az group exists=false` を照合。
- [x] 7–8. Bicep lint/build、静的両ステージと負例、`azd provision --preview --no-state`、独立 `az deployment sub what-if --validation-level Provider`。`Create 11` は新規専用 RG と専用 UAMI 10 個だけ、diagnostics 0、SHA-256 `f67d977981ff71f4960460a32cb93edb324710a8e84f8af191ab6b8f6682e434`。
- [x] 11. `az deployment sub validate --validation-level Provider` が `Succeeded`、template hash `401998250635643497`、Policy 3 件、RBAC 作成なし。`identities` は DB、Blob、VM、RBAC、保管ポリシーを作成しない。
- 対象外: 6・12（Aspire）、9・10（IaC のみ）。
- 実機 apply `edi-horizondb-p3-audit-worm-db-1795869932` は同じ hash／8 入力で `2026-11-28 12:45:58Z` に `Succeeded`。ARM の 22 出力中、有効値は専用 RG と専用 UAMI 10 ID のみ。全 UAMI の tenant・タグ・相異なる client/object ID、追加リソースと直下の RBAC なし、専用 ID への継承付与なしを独立照合した。

**All validation checks pass（P3 HorizonDB→WORM `full-open` のみ、2026-11-28 12:51Z）**

- [x] 1–5. 検証済み `identities` を再照合し、同じ Japan East azd 環境、bootstrap object ID、使い捨て公開鍵を凍結。
- [x] 7–8. `bicep lint/build`、静的ステージと負例、`azd provision --preview --no-state`、独立 `az deployment sub what-if --validation-level Provider`。`Create 31 / Ignore 10 / NoChange 1`、診断・削除なし。全 ID、専用コンテナー RBAC 4 件／カスタムロール定義 3 件、Private Link、認証／NSG を独立照合。what-if SHA-256 `a30585660f11e34cefe167eda264a478e2e9015246348a7b96a03920a245548d`。
- [x] 11. `az deployment sub validate --validation-level Provider` が `Succeeded`、template hash `401998250635643497`、Policy 3 件、Japan East 37 vCPU／DASv5 93 vCPU の空きと固定 x64 イメージを照合。Provider の評価省略警告 2 件は既知の runner と NAT 用整形モジュールのみ。完全 what-if と静的スナップショットは当該 VM、NIC、NAT を照合済み。ゲスト HTTPS は署名付き依存取得のためだけ。別の閉域適用まで SQL 注文、Blob 書込、保管ポリシーは実行しない。
- 対象外: 6・12（Aspire）、9・10（IaC のみ）。
- `2026-11-28 12:51:48Z` に専用 `full-open` を `azd provision --no-prompt --no-state` で 1 回だけ送信。ARM 配備 `edi-horizondb-p3-audit-worm-db-1795870317`。配備の完了・Azure RBAC・Private Link を独立照合してからゲスト準備を許可する。

**HorizonDB→WORM の準備配備は失敗（13:13:04Z）**: ARM の `network` 子配備が、HorizonDB Private Endpoint の NIC を出力で参照して `ResourceNotFound` となった。DB と両 PE は `Succeeded`、失敗後に PE が参照する同じ NIC も読み取れた。ゲスト、合成データ、ロックは未実行。同じ要求は再送せず、動的 NIC の出力参照だけを除去。実 IP は配備後に PE が参照する NIC と private DNS を独立照合する。修正適用前に新しいテンプレートと既存の部分配備に対して別の Provider validation／what-if を要求する。

**All validation checks pass（P3 HorizonDB→WORM `recovery-open` のみ・13:16Z）**

- [x] 1–5. azd 1.40、同じ Azure MCP stable schema の定義、`az account show --subscription` の承認済み Entra と `Enabled`、同一の隔離 azd 環境、既存専用 RG の Japan East、同じ 8 入力を再照合。
- [x] 7–8. Bicep lint/build、静的ステージと負例、`azd provision --preview --no-state`、独立の ARM 完全 what-if が成功。出力 2 個と生成元ハッシュ以外は同一テンプレート。旧／新の同一入力 what-if はバイト単位で同じ（`Create 2 / Modify 18 / NoChange 12 / Ignore 12`、削除・診断なし）。未作成の専用 VM／NIC のみを新規作成し、既存の変更投影は元の承認範囲だけ。what-if SHA-256 `4f2cb8f440c72f767cc314b1533243643b7c1b6c1da4ea918feeef261214c859`。
- [x] 11. `az deployment sub validate --validation-level Provider` の `Succeeded`、template hash `8245760007222614440`、Policy 3 件、同一の所属 ID・割当・ロール定義を静的照合。既知の runner／NAT 整形モジュールの評価省略警告 2 件だけで、完全 what-if は両モジュールを確認。資格証跡 SHA-256 `aa0e0dcdf006f0044f358c3b3e857e2436d88978e9d7741b36e79a5ea42d5894`。
- 対象外: 6・12（Aspire）、9・10（IaC のみ）。
- `13:17:00Z` に出力修正を同じ専用 RG に azd で 1 回だけ適用開始。ARM 配備 `edi-horizondb-p3-audit-worm-db-1795871828`。成功・閉域化・別 ID の読み戻しより前に、SQL／Blob データや WORM ポリシーは操作しない。
- **修正配備は成功**（`13:25:22Z` に完了を記録）。独立 ARM の 51 読み取りで、修正済み 21 出力、専用 VM／NIC、Private Endpoint 2 本と紐付く DNS、4 コンテナースコープ付与と 3 カスタムロール定義、保管ポリシー未設定を照合。HorizonDB の公開名にあるクラスタ接頭辞と private zone の A レコード名の違いを照合し、実 IP は動的 NIC から取得。ここではデータプレーンを合格としない。

**All validation checks pass（P3 HorizonDB→WORM `closed` のみ・13:41Z）**

- [x] 1–5. azd 1.40、Azure MCP の stable `azure.yaml` schema、同一の隔離環境と Mac CLI の承認済み Entra／Japan East を照合。修正済み 21 出力の独立 ARM 証跡 SHA-256 `02b95745c4cbc1dc98df73fafa18e778a2433a3d47528c169724a3070b97ef4f` に紐付け、唯一の VM に署名済み依存と Rust 1.100 の合成注文バイナリを準備した（16 段階）。
- [x] 7–8. 固定入力で Bicep lint/build、静的形状・scope の負例、`azd provision --preview --no-state`、独立 ARM 完全 what-if が成功。開域の同一入力対照との差分は `AllowInstallInternetHttps` の除去のみ。閉域 `Modify 21 / NoChange 11 / Ignore 13`、作成・削除・診断 0。what-if SHA-256 `6ef2175138eec92b97bd2d4f52282fc8b6a215816fd98c6a47b25718faa99a9c`。
- [x] 11. ARM Provider validation は `Succeeded`、template hash `8245760007222614440`、`allowInstallHttps=false` と他の入力不変、限定 RBAC と Policy 3 件を照合。既知の整形モジュールの評価省略警告 2 件を完全 what-if で補完した。閉域資格証跡 SHA-256 `edf3deff563cd40da83b2c4e6ffef6e2a26526c8d45f9754809e0e34256a91c6`。
- 対象外: 6・12（Aspire）、9・10（IaC のみ）。
- `13:42:03Z` に専用の閉域化を 1 回だけ azd で開始（`edi-horizondb-p3-audit-worm-db-1795873332`）。独立 ARM で閉域化と限定 RBAC を読み戻すまでは、データ投入・保管ポリシーを実行しない。
- **監査ラボの閉域化は成功**。azd は 7 分 24 秒で成功（`13:49:31Z` に完了を記録）。独立 ARM 51 読み取り（`13:49:36Z`）で一時 Internet HTTPS なし、AzureCloud の Run Command 経路のみ維持、writer／2 PE の IP と 4 限定 RBAC は修正配備から不変、保管ポリシー未設定を確認。証跡 SHA-256 `bd00be3c0a1ce90a5d850aa80aeadd50e91f64c8baf404e89ec101f0341753d2`。これを前提にゲストの空基線を調べる。閉域化そのものはデータプレーンの合格ではない。
- 最初のゲスト空基線は SQL の `fresh-scope` で停止（終端コード 1）。WORM ロック、SQL 注文、Blob 書込は未送信。元の実行は再送せず、条件ごとに結果を分けた読み取り専用診断を行う。
- **失敗の原因を特定**。独立した 2 回の読み取りで、`verify-full` と正規名／専用 IP を固定した libpq は TLS 1.3 を確認し、Entra DBA、PG17、空の注文 DB、書込のないトランザクション、principal API と登録状態はすべて期待どおり。一方、バックエンドは TCP 接続と `pg_stat_ssl` 行を報告しても TLS 1.3 を報告しなかった。誤ってバックエンドの条件をクライアント TLS の証拠にしていた。バックエンドの TCP ガード、クライアントの CA／正規名検証・TLS 1.3 を維持し、TLS の二重判定だけを修正した。元のバンドルは保存し、差分 1 ファイルを新しい閉域ゲストの作業ディレクトリに作成して SHA-256 を独立照合。元の実行の再送や Azure 側の発行権限・接続設定の変更は行わない。
- **修正後の空基線と WORM ロックを確認（UTC）**。`13:55:26Z` に専用 SQL と 2 コンテナーの空基線を閉域で確認（SHA-256 `d3a88726a2c927ac07995b5b31c84031eeaf50db7febeb47d48ebd075f241b26`）。最初のロック用事前確認は、ARM が未設定を 404 でなく `200 Deleted`・0 日・ETag なしで返したため、書込意図の記録前に停止。独立 GET で同じ応答とコンテナーのポリシー・リーガルホールドなしを確認した。厳密にその形だけを受理し、鮮度内の空基線を固定して 1 日の PUT と ETag 条件付きロック POST を各 1 回実行。36 秒待機後の `13:57:55Z` に `Locked`、追記例外なしを再確認（SHA-256 `07e79e4da165c177e61dc4a6a1e5810c9b99729be71cd0b95e953afe218e35b1`）。データプレーンでの保持の実効性は別判定。
- **Rust → HorizonDB → ロック済み Blob の実機結合は合格**。2 テナントに合成注文を 1 件ずつ適用し、`received`／`applied` 各 2 件を独立 SQL 観測で封印（注文側証跡 SHA-256 `22fe2e654a21c400790e968a677806bc78a09f2d1d38a8b85164baa4d7a167e7`）。元イベント 4 件と 1 バッチを照合し、全 4 件が確認済み。未割当・未確認・不整合・孤立は各 0。別の Entra 読取 ID が全件を列挙し、条件付き読み戻しで唯一の Blob（1,176 B、SHA-256 `d5f431af622a100c5dc5c3840198fc13739839b9f4dd0180d1dcbdd89ef23816`）を確認。同じ試験 ID で可変対照は上書き `201`／削除 `202`、WORM は両方 `409 BlobImmutableDueToPolicy`。試験後も WORM の件数・ETag・内容は不変。結果証跡 SHA-256 `ba2c0c28e1898ee19445bd6d6900b8b7046732530f60fd7c998bfa28370db64d`。

**All validation checks pass（P3 Key Vault ローテーション試験の初回配備、2026-11-28 16:27 JST）**

- [x] 1–2. azd 1.40、Bicep 0.49.2 と Azure MCP の stable `azure.yaml` schema。
- [x] 3–5. 隔離 azd 環境、Mac Azure CLI 認証、承認済み非本番 subscription と `japaneast`、専用 RG と競合する削除済み vault なし。Japan East の空きは全体 41／DASv5 97 vCPU。
- [x] 7–8. azd preview、同じ固定入力を使った独立の完全な ARM Provider what-if、Bicep lint/build。対象専用 RG 内の `Create` 16 件だけ、変更・削除・診断 0。ARM SHA-256 `38722ff9e39c1573a5a4110fa143c998e484acd5a8412fa3cf6f886326e55ce4`。ゲストのローカル検査 11 件が合格。
- [x] 11. CLI で Policy 割当 3 件、同一 ARM とパラメーターで Provider validation `Succeeded`。
- 対象外: 6・12（Aspire）、9・10（infra-only なので Docker／アプリの package なし）。

**静的ロール確認**: `Key Vault Secrets Officer` と `Key Vault Secrets User` を、別々の UAMI に新規 vault のスコープだけで割り当てる。公開アクセス・例外・従来の access policy は無効、purge protection と 7 日 soft delete は必須。IaC は secret 値を受け取らない。

**Key Vault 初回と同一入力再適用（16:30–16:34 JST）**: ARM の初回 `55411008-5118-fc4e-da03-8a10fe3dcd80` と再適用 `10e04163-abd6-a069-ef6d-433ec9b34152` はともに `Succeeded`、template hash `3509840572156409514` と入力・出力は一致。再 preview は `Modify` 11、`NoChange` 5、リンク済み OS disk／PE NIC の `Ignore` 2、作成・削除 0。実状態における差異は ETag 9 件と適用時間内のサービス時刻 3 件だけ。vault の公開無効・RBAC・purge protection、PE/DNS `10.64.0.68`、異なる UAMI の vault スコープ 2 割当を独立 ARM 読み戻しで確認した。

**Key Vault でのローテーション実機合格（16:35 JST）**: [専用 fixture](../labs/p3/secret-rotation/)を同一 runner で一度実行。合成値をメモリで生成し、2 バージョンを作成。明示的な新バージョンへの先行切替→旧版への切戻し→新版へ復帰、模擬相手先での旧値失効、Key Vault での旧版無効化を確認。成功 6 回、相手先の旧値拒否、reader の書込拒否、無効版の読取拒否を各 1 回。秘密値や version ID を証跡に出していない。実取引先・証明書・通知や自動化は未実施。

**All validation checks pass（P3 監査 exporter 結合ラボの初回準備配備、2026-11-28 16:12 JST）**

- [x] 1–2. azd 1.40、Bicep 0.49.2、Azure MCP の stable `azure.yaml` schema。
- [x] 3–5. 隔離 `azd env new`／`azd auth login --check-status`。承認済み非本番 subscription と `japaneast`、新規専用 RG 不存在。準備用 `allowInstallHttps=true` を隔離入力で明示。
- [x] 6. Aspire 対象外。
- [x] 7. `azd provision --preview --no-state --no-prompt` と、同じ解決済み入力の `az deployment sub what-if --validation-level Provider --result-format FullResourcePayloads`。専用 RG 内の `Create` 20 件のみ、変更・削除・診断 0。Bicep ARM SHA-256 `fc95adb66740d5d9dbdf4bb3778dfe870e6539f4f4661ea2e837b3ea412075f5`。
- [x] 8. Bicep lint/build、閉・開状態の正確な差分を含むローカルスナップショット、PostgreSQL 17.12 の 15 検査、固定版 SDK の 16 検査、ゲストスクリプトの ShellCheck。
- [x] 9–10. infra-only のため Docker build とアプリの azd package 対象なし。
- [x] 11. Policy の割当をローカル CLI で確認。同じペイロードで `az deployment sub validate --validation-level Provider` は `Succeeded`。
- [x] 12. Aspire 対象外。

**静的ロール確認**: `blobs/add/action` だけの custom role の割当可能範囲は専用 RG 一つ。writer と reader は異なる UAMI で、コンテナー `audit-worm` のみに各 1 割当。`audit-control` には割当なし。初回準備配備のみの検証であり、閉状態や Blob 到達の証明ではない。

**初回準備配備（16:15 JST）**: `azd provision --no-prompt --no-state` は `Succeeded`、ARM correlation `9d18cb8c-a0f3-bafd-e7fe-e98913591c26`、template hash `277382818180852847`。解決済みの全パラメーターが事前検証と一致。20 宣言リソースの ARM 読み戻しで、Storage の公開・共有キー無効、VM の公開 NIC なし、Blob Private Link の `10.63.0.68` と専用 DNS、作成専用ロール・読取ロールの 2 割当を確認。カスタムロール ID の ARM 正規形は subscription 配下だが、`assignableScopes` は専用 RG のみ。外向き HTTPS の一時許可中にアプリソースや試験データを投入しない。

**依存導入と閉状態への切替（16:17–16:19 JST）**: `Run Command` で署名検証済み PostgreSQL 17.12、Python 3.12.3、ハッシュ固定した Azure Identity 1.27.0／Blob SDK 12.31.1 を空の runner に導入。`allowInstallHttps=false` の Provider validation、azd preview、ARM what-if を実施。作成・削除は 0 件、`Ignore` 2 件は既存 VM の OS disk と既存 Private Endpoint NIC と実 ID で照合。反映は `Succeeded`（correlation `5daea950-6588-667a-3ace-b7fb016521e0`）。全リソースの前後照合で一時 Internet TCP/443 ルールだけが削除され、他の差分は ETag 22 件と操作時間内のサービス時刻 5 件。Run Command の AzureCloud TCP/443 と Blob Private Link は維持した。

**閉状態の同一入力再適用（16:19–16:21 JST）**: 閉状態の preview は `Modify` 13、`NoChange` 7、既知の関連 `Ignore` 2、作成・削除 0。`edi-horizondb-p3-audit-export-1795850374` が `Succeeded`、テンプレートハッシュと解決済み入力は閉域化時と一致。カスタムロール `updatedOn` の古い読み取り結果は上書きせず保持した。個別 ARM GET と同一配備の role operation で同じ ID・権限・範囲のまま適用時間内に進んだことを別途確認。これを含め ETag 11 件と操作時刻 5 件だけが異なり、実効設定・権限・ID に未説明差分は 0。

**初回 exporter 実機試験（16:25 JST、部分合格）**: 非公開 VM 上の隔離 PostgreSQL 17 で 2 テナントのコミット 2 件とロールバック 1 件を区別。条件付き PUT が Azure に達した後で応答喪失を模擬し、DB 確定を拒否してから、再 PUT せずに独立 reader の読み戻しで台帳を確定した。後続の権限対照の途中で停止し、成功マーカーはない。非変更の再照合で期待した 2 レコードだけを含む合成オブジェクト 1 件、writer の読取拒否を確認。試験完了・別内容の衝突拒否・対照コンテナー空とは判定しない。

**exporter の上書き拒否コード確認（16:31 JST）**: 元の Blob を変更しない別 ledger ID で再試験し、作成専用 writer の上書きは Azure が `403 UnauthorizedBlobOverwrite` で拒否することを確認した。前の検証器は他の操作と同じコードを期待して停止していた。上書きだけはこの固有コードを必須にし、操作ごとの診断を分けた。

**exporter の実機合格（16:33 JST）**: 先行試験の 2 オブジェクトを SHA-256・ETag で照合し、そのキーに再書込しない別 ledger ID で実行。2 テナントのコミット 2 件を Blob 1 件に転送して確定、ロールバック 1 件を除外。応答喪失模擬と台帳確定拒否後も条件付き作成は 1 回だけで、別内容の衝突は 1 件を未確定のまま保持した。writer の読取・上書き・削除・スコープ外書込と reader の書込の拒否 5 件を確認。確定 Blob SHA-256 `6e9d35278077d919d13808dafd33e526df39ac77fc496e839220fbb117c368ec`。片付けでは先行試験分も含めて合計 4 件の既知データと、対照コンテナーに対する一時の読取専用照合を予定。これは実 HorizonDB・ロック済み保管の受入証跡ではない。

**P3 監査保管ラボの初回事前検証（2026-11-28 15:41 JST、旧版）**

- [x] 1. AZD Installation — azd 1.40、Bicep 0.49.2。
- [x] 2. Schema Validation — Azure MCP の stable `azure.yaml` schema に適合。
- [x] 3. Environment Setup — 専用の azd 設定と隔離プロジェクトに入力を固定。
- [x] 4. Authentication Check — azd は Mac の Azure CLI 認証を再利用。
- [x] 5. Subscription/Location Check — 承認済みの非本番 subscription と `japaneast`、新規専用 RG。
- [x] 6. Aspire Pre-Provisioning Checks — Aspire ではないため対象外。
- [x] 7. Provision Preview — `azd provision --preview --no-state --no-prompt`、固定した ARM JSON と解決済みパラメーターでの Provider validation／FullResourcePayloads what-if に合格。対象 RG 内の宣言済みリソースは `Create` 23 件、削除・変更・診断 0 件。
- [x] 8. Build Verification — Bicep lint/build、Blob 検証コードの単体試験。
- [x] 9. Docker Build Context Validation — infra-only、Dockerfile なし。
- [x] 10. Package Validation — infra-only、パッケージ対象サービスなし。
- [x] 11. Azure Policy Validation — CLI で割当を確認。MCP の Policy 照会には権限がなかったが、確定した ARM ペイロードの `az deployment sub validate --validation-level Provider` は `Succeeded`。
- [x] 12. Aspire Post-Provisioning Checks — 対象外。

**静的ロール確認**: writer は指定 2 コンテナーだけの Storage Blob Data Contributor、reader は WORM コンテナーだけの Storage Blob Data Reader。両 ID を専用 runner のみに付与し、試験者の Azure CLI にはデータロールを追加しない。権限差は配備後に ARM と私設経路の正負の対照試験で確認する。検証は初回未ロック配備に限り、ロック・再適用・保持の実証を含まない。

**初回配備失敗（15:44 JST）**: 事前検証では検出されなかった NSG の `SecurityRuleInvalidAccessType` で ARM が失敗。DNS/IMDS の特別なプラットフォームタグは明示 `Deny` 専用で、通常は NSG の対象外。該当の `Allow` 3 件だけを除き、Blob Private Endpoint・AzureCloud HTTPS の許可と、それ以外の通常通信の拒否を維持する。ゲスト試験・データ書込み・WORM ロックは未実施。

同一入力の再配備で VNet PUT がサブネットを消さないよう、[ARM の増分配備ガイダンス](https://learn.microsoft.com/azure/azure-resource-manager/templates/deployment-modes#incremental-mode)に従い 2 サブネットの定義を VNet 内へ移動。CIDR、NSG・NAT の関連付け、Private Endpoint の IP は不変。

**All validation checks pass（P3 NSG 修正版 / 初回未ロック配備前、15:48 JST）**

- [x] 1–6. azd、スキーマ、隔離環境、認証、subscription/location、Aspire の対象外判定は初回と同じ。入力パラメーターは変更なし。
- [x] 7. Provision Preview — 旧ラボの未ロック・VM／Private Endpoint 不存在・専用スコープを確認して削除。15:48 JST、ARM と Azure Resource Graph の 2 テーブルで残存 0。修正版 `azd provision --preview --no-state --no-prompt` と ARM what-if は新規 21 リソース（サブネット 2 件は VNet のプロパティ）のみ。外部変更・削除・診断 0 件。
- [x] 8–10. Bicep lint/build とゲスト単体試験に合格。Docker・パッケージなし。
- [x] 11. Azure Policy Validation — 固定済み修正版で `az deployment sub validate --validation-level Provider` は `Succeeded`。
- [x] 12. Aspire Post-Provisioning Checks — 対象外。

**静的ロール確認**: 修正版の role assignment、サービス ID、スコープは初回と同一。

**修正版の実配備（15:50 JST）**: `azd provision --no-prompt --no-state` は `Succeeded`（Incremental、ARM correlation `f0ee1ab6-c535-4053-9085-715cf04a2beb`）。ARM GET で非公開ストレージ、ポリシー `Unlocked`／1 日、Blob Private Endpoint `Approved`、私設 DNS と IP、VM に公開 IP なし、コンテナーだけの RBAC 3 件を確認。Run Command の読み取り専用試験では、両 UAMI で対象コンテナーの空インベントリを確認した。

**同一入力再適用・事前照合**: what-if は `NoChange` 7、`Modify` 14、`Ignore` 2（実読取りでリンクを証明した OS ディスクと PE NIC）、作成・削除 0。14 件は宣言されていない provider 既定値／生成メタデータ、現行の NIC 動的 IP、または固定 Bicep の UAMI `reference()` 投影。予測値を個々の ARM GET・初回期待値と照合し、セキュリティ設定・対象 ID・ロール変更の予測はなし。リポジトリの厳格なガードは緩和せず、この実行に限り再適用後に構成指紋を再比較する。

**同一入力再適用・結果（15:54 JST）**: `azd provision --no-prompt --no-state` の 2 回目も `Succeeded`（Incremental、ARM correlation `b0605e1d-2141-4db6-9d09-1360ffc12ab3`）。ARM template hash `6746094446992726671`、解決済みパラメーター、対象 ID、構成、ロールは一致。完全な readback 比較に現れた 20 差分は ETag 11 と再適用時間内のサービス時刻 9 のみ（role の GET/list 両方を含む）。したがって、ゲストデータの作成前に未ロック構成の冪等性を確認した。

**未ロック実機対照（15:55 JST）**: 同一 writer は可変側で作成・上書き・削除ができ、WORM での同一キー条件付き再送と改変は拒否された。reader は既存の可変 Blob に `403 AuthorizationPermissionMismatch`、WORM の合成オブジェクトは独立して読み戻した。初回の最終リスト検査は実サービスの空の `OrMetadata` を受け付けず停止。書込みを再送せず、修正後の読み取り専用検査で WORM 1 個／可変側 0 個、同じ SHA-256・ETag・作成時刻を追加証明し、ロック前証跡とした。ロック直前の ARM スナップショットは再適用後と完全一致。

**ロックと実機判定（15:58 JST）**: Azure Storage の `immutability-policy lock --if-match` を現在の正確な ETag で 1 回実行し、独立 ARM GET で `Locked`／1 日を確認。同じ writer の上書きと削除はともに `409 BlobImmutableDueToPolicy`、可変側は作成・上書き `201`、削除 `202`。reader による読み戻しで作成時刻、ETag、SHA-256 が不変。WORM に最初の合成オブジェクト 1 個だけが残り、可変側 0 個。構成の再適用はロック前のみ。

| 日付 | 確認 | 結果 |
|---|---|---|
| 2026-11-26 | Azure MCP `get_azure_bestpractices`、IaC/CI/CD guidance、Microsoft Learn、Well-Architected | identity、IaC の差分承認、復元時の子リソース再作成、geo backup と CMK の排他を設計へ反映。MCP Bicep schema は HorizonDB 未収載のため公式 ARM 参照を利用 |
| 2026-11-26 | `az account show` / `az bicep version` / `azd version` | 既定サブスクリプション `Enabled`。Azure CLI 2.93.0、Bicep 0.49.2、azd 1.40.0 |
| 2026-11-26 | `az provider show` / HorizonDB `locations/japaneast/capabilities` / `parameterGroups/default_pg17` | 登録済み、候補 API と SKU、PostgreSQL 17 の既定 parameter group を確認。作成可否・空き容量は未確認 |
| 2026-11-26 | `az quota list`（HorizonDB） | `BadRequest`。空き容量の証明にはならない |
| 2026-11-26 | `az quota`（Network）/ Azure Resource Graph / Policy 照会 | VNet・Private Endpoint の利用枠あり。既存対象の件数と Defender initiative を読み取りで確認 |
| 2026-11-26 | `az bicep lint` / `az bicep build` / Azure MCP `validate_azure_yaml` | IaC 最小構成のローカル検証と azd スキーマ検証が成功 |
| 2026-11-26 UTC | `azd provision --preview --no-state` / `az deployment sub validate --validation-level Provider` / `az deployment sub what-if --validation-level Provider` | 成功。ARM what-if は専用 RG 内の `Create` 11 件、診断/未確定差分 0 件。Azure への変更なし |
| 2026-11-26 UTC | `actionlint` / `bash -n` / ShellCheck / ARM what-if レスポンスの再生 | workflow と ARM 構成確認スクリプトをローカルで検証。実レスポンスから同一 fingerprint を再生成し、不正な Private Link group ID を拒否することを確認。4 エージェントの変更を統合 |
| 2026-11-27 JST | 作成承認後の `azd provision --preview --no-state` / ARM Provider validation / ARM what-if | 専用 RG が存在しないことを確認し、承認範囲の `Create` 11 件のみを再確認。公開アクセスは無効 |
| 2026-11-27 JST | `azd provision --no-state` 初回 (`edi-horizondb-lab-1795735618`) | クラスタ作成後に `PoolTagsNotSupported`。プールへのタグ指定だけを Bicep から除外し、CI で再発防止 |
| 2026-11-27 JST | 部分作成状態での ARM what-if と隔離 RG の片付け | プール未作成時、HorizonDB provider が Entra administrator の照会に `BadRequest` を返し差分を算出できなかった。事前承認済みの専用 RG のみを削除し、修正版の新規作成 11 件を再検証して再試行 |
| 2026-11-27 JST | 実配備・再適用・ARM GET・ARM what-if・専用 RG 削除 | 管理プレーン合格。実測と証跡は §6 |
| P1 の対象外 | VNet 内からの HorizonDB SQL 接続、Azure 上の EDI 処理、HA/DR、負荷、GitHub 上の CI/CD 実行 | SQL 接続は下記の P2-SQL で検証。その他は未実施 |

**P2 E2E の事前検証（2026-11-27 JST）**: Azure MCP の azd スキーマ検証、Bicep 0.49.2 lint/build、読み取り専用 preprovision、隔離 azd 環境での `azd package` と `foundation` preview、ARM Provider validation／完全な ARM what-if が成功。what-if は専用 RG、UAMI 11 個、Bus 名前空間とネットワーク規則の `Create` 14 件のみ。診断・未対応・対象外操作は 0 件。前後で専用 RG は不存在。Policy MCP は `403`、同一サブスクリプションの Azure CLI で Defender 割当 3 件を再確認。`full` の Azure 事前検証には実在する `foundation` の ID と Private Link DNS 要求値が必要で、未実施。

**P2 E2E のローカル証跡**: コンパイル済み ARM で VM ごとの UAMI 1／5／5 と Blob／Bus のエンティティ限定ロール 8 件を静的照合。構成ゲートで公開 DB／NIC、共有鍵、Bus ローカル認証・バイパス、範囲外 RG・RBAC、テナント混在を拒否。preprovision、バンドル再生、writer DNS を含む ARM 応答フィクスチャ、テナント試験用の障害注入と HTTPS のローカル試験（計 20 件）が成功。Ubuntu ゲスト上の環境構築、Azure での再適用・データプレーン、リモート CI は未実施。

**`foundation` 適用直前の再検証（2026-11-27 22:13–22:15 JST）**: 許可された subscription・Japan East・隔離 azd 環境、対象 RG の不存在、ManagedIdentity／ServiceBus の provider 登録、CLI の Policy 割当 3 件を再確認。Azure MCP の azd スキーマ検証、Bicep 0.49.2 lint/build、静的 ARM/RBAC ゲート、`azd package`、`azd provision --preview --no-state`、ARM Provider validation／完全な ARM what-if が成功。`Create` 14 件のみ、権限変更・未確定・範囲外 0。期限タグは 2026-11-28 02:13:32 JST。プレビュー SHA-256: `f37ac82405407cc76a553220aaf1b0ea2e88c8729b6729f5a374b2362a580568`。

**`foundation` 配備・読み戻し（2026-11-27 22:15–22:18 JST）**: `azd provision --no-prompt --no-state` で `edi-horizondb-p2-e2e-1795785341` が `Succeeded`。ARM テンプレートハッシュ `11364600801822378935`、配備モード `Incremental`、全入力 8 項目は事前検証と一致。専用 RG、UAMI 11 個、Premium 1 MU の名前空間、既定ネットワーク規則を確認（通常の RG インベントリは 12 件、規則は子リソースを GET）。ロール割当、キュー、トピック、Private Endpoint は 0 件。[Service Bus](https://sb-edi-horizondb-p2-e2e-67c417f3.servicebus.windows.net/) の公開アクセス、ローカル認証、信頼済みサービスのバイパスは無効。最小 TLS は 1.2。`defaultAction` は provider が `Allow` に正規化したが `publicNetworkAccess=Disabled` で、IP／VNet 規則は空。ARM の Private Link 要求は `privatelink.servicebus.windows.net` の 1 ゾーン。`azd show` はアプリサービスなし。MCP は対象 subscription で `403` のため、実機構成と RBAC は CLI ARM GET で照合した。当初の期限は 2026-11-28 02:13:32 JST、試験打切りは 01:13:32 JST。Service Bus の概算は USD 0.93/時で、期限タグによる自動削除はない。

**`full` の読み取り専用事前検証（2026-11-27 JST）**: `foundation` の実在 bootstrap object ID と ARM が返した DNS 要求値で、azd preview、ARM Provider validation、完全な ARM what-if が成功。`Create` 42 件、既存 `Ignore` 13 件、変更・削除・診断・対象外 0。実応答に合わせ、自動生成される名前ではなく Bicep 指定の `nic-vm-*` 3 件、VNet 子のサブネット 2 件をゲートで厳密に照合するよう修正（IaC は変更なし）。各 VM の UAMI 1／5／5、公開 IP の非接続、エンティティ限定ロールの ID 8 件を確認。展開できない実行時値は配備後の ARM 照合対象。プレビュー SHA-256: `c4233bd559029b8353800aadd063c8c4758bb26b65496a9c1992b603e935eadc`。事前検証後も RG のインベントリと実配備履歴は `foundation` のみ。誤適用を防ぐためローカル azd の stage を解除した。

**`full` 初回作成直前の再検証（2026-11-27 22:21–22:24 JST）**: 確定済みの入力と Bicep 生成 ARM、`foundation` のインベントリ・ID・DNS・ロール、Policy 3 件は一致。Azure MCP の azd スキーマ、`azd package`、Bicep lint/build、静的構成/RBAC ゲート、`azd provision --preview --no-state`、ARM Provider validation／完全な ARM what-if が成功。承認時と同じ SHA-256 の `Create` 42 件、`Ignore` 13 件、変更・削除・診断・対象外操作は 0 件。

**`full` 初回配備（2026-11-27 22:25–22:46 JST）**: `azd provision --no-prompt --no-state` が 20 分 57 秒で成功。`az deployment sub show` で `edi-horizondb-p2-e2e-1795785921` は `Succeeded`、ARM テンプレートハッシュ `11364600801822378935`、配備モード `Incremental`。送信された全入力と配備結果のリソース ID 42 件が承認済みの入力・what-if と一致し、5 件の子配備はすべて成功。provider 固定の認証子名 `microsoftEntra` に対する azd の汎用予約語警告で配備は失敗せず、名前・認証・公開設定を変更していない。

**`full` 管理プレーン照合（2026-11-27 22:46 JST）**: `snapshot-arm.py` で専用 RG の通常インベントリ 39 件と子リソースを確認。HorizonDB PG17 の 2 vCore writer 1 台と Entra 専用認証、Blob の共有鍵／匿名アクセス無効、Service Bus のローカル認証／信頼済みサービスのバイパス無効を照合。3 サービスすべて公開アクセス無効、Private Endpoint 3 本は `Approved`、Private DNS ゾーンと VNet のリンクおよび writer A レコードと DB PE の IP 一致を確認。公開 IP なしの VM 3 台は起動済みで、UAMI は VM ごとに 1／5／5、エンティティ限定 RBAC は承認どおり 8 件。構成 SHA-256: `22bf632f72fcc8581d2d0cc8716b20951540a9b2aa0ac6025ff3c2fc0a5622f4`。`azd show` はアプリサービスなし。誤適用防止のためローカル azd の stage を解除した。VM 内の DNS／TLS／認可・EDI 処理は未試験。

**All validation checks pass（2026-11-28 P2 E2E 再実行、azd/Bicep）**

- `foundation`: azd 導入・スキーマ・環境・認証・subscription/region、実行 preview、Bicep build、package、Policy を検証。Aspire 前後検査と Docker build context は対象外。実施結果は下記。
- `full`／同一入力再適用: 先行段階の実在 Azure ID と構成を読み戻した後に別途検証。

**再実行 `foundation` 事前検証（2026-11-28 10:23–10:25 JST）**: `azd auth login --check-status`、承認済みローカル環境値の照合、Azure MCP スキーマ、Bicep lint/build、静的構成/RBAC ゲート（この段階の割当 0 件）、`azd package`、読み取り専用 preprovision、`azd provision --preview --no-state`、ARM Provider validation／what-if が成功。差分は `Create` 14 件のみ。プレビュー SHA-256 `84a09a5673bbeee4ba5ed76ea8425b37331169b435d8d0544fd2e648c6e8f270`。

**再実行 `foundation` 配備（2026-11-28 10:25–10:27 JST）**: `azd provision --no-prompt --no-state` の `edi-horizondb-p2-e2e-1795829165` は `Succeeded`。承認済み入力とリソース ID 14 件が一致（テンプレートハッシュ `11364600801822378935`）。専用 RG の標準インベントリは UAMI 11 個と Service Bus 名前空間 1 個のみ。実行 ID への RBAC、キュー、トピック各 0 件、Bus が必要とする Private Link DNS ゾーンは `privatelink.servicebus.windows.net` のみ。新しい bootstrap ID を ARM から取得。アプリサービスはなし。

**再実行 `full` 事前検証（2026-11-28 10:28–10:29 JST）**: ARM の実在 bootstrap ID と DNS 要求値を採用し、専用 azd の preview、静的構成/RBAC ゲート、Provider validation／完全な what-if に合格。差分は `Create` 42 件・`Ignore` 13 件・その他 0 件。プレビュー SHA-256 `4157a51ba6eda86641be162b5830ed3b1927fe81f35d398d9a68036f22279a54`。

**再実行 `full` 開始（2026-11-28 10:30 JST）**: 承認済み ARM、入力、プレビューと `foundation` のインベントリを再照合し、`azd provision --no-prompt --no-state` で `edi-horizondb-p2-e2e-1795829421` を開始。`microsoftEntra` は前回と同じ provider 固定名であり変更しない。終端と ARM 読み戻しまで合格としない。

**再実行 `full` 配備・照合（2026-11-28 10:51 JST）**: azd と ARM が成功し、送信した入力・追加 42 件のリソース ID は事前承認と一致。通常インベントリ 39 件、Private Endpoint 3 本の `Approved`、公開 IP のない VM 3 台の起動、UAMI の分離とエンティティ限定ロール 8 件、3 サービスの公開アクセス無効を照合。読み戻し時点では追加のサブネット NSG／Event Grid は未観測。構成 SHA-256 `69e81f2808c12ded02b5817c92fa89e049648f2b12ddc645e095e18cca7db339`。VM 実行前の管理プレーン証跡であり、実機試験の合格ではない。

**再実行のゲスト試験・中断（2026-11-28 10:51–11:05 JST）**: 3 台で同一バンドルの転送・SHA-256 とゲスト準備を確認し、初期化 VM で HorizonDB の Entra 登録と `edi_p2` マイグレーションが成功。両テナントで Private DNS、TLS、正しい DB ロールと他方の IMDS ID 拒否、実キュー／DLQ の空状態を確認。最初の合成注文の受付後、テナント試験用 Python 環境に Blob SDK が未導入のため中断した。読み取り専用の確認で、両者とも元ハッシュ一致の `pending` receipt のみ、効果・outbox・配送・ACK・チェックポイントなし、残りのケースとキュー／DLQ は空。SDK のピンと起動前インポート検査を追加した。

**再実行の結合試験（2026-11-28 11:18:33 JST）**: 2 台だけに修正版のバンドル `018a93bf9013104135022d7320d93d3ab85bbc55701034b4aa666428f8646124` を SHA-256 照合して配置し、Blob SDK の import を確認。SQL 初期化は再実行せず、最初の注文の再登録なしで両者の元の `pending` receipt と Blob の完全一致を再確認。両 VM で `verified-pending-resume` と `tenant-flow` の合格を受領し、6 件の合成取引で HorizonDB／Blob／Service Bus／HTTPS／ACK の相関を実証。テナント越境を拒否し、publish 応答喪失、commit 後の complete 前／後の応答喪失、相手先記録後の応答喪失・送信停止でも、二重業務効果・二重配送試行・`UNKNOWN` 自動再送は 0 件。Azure ネットワーク障害の再現ではない。

**再適用の判定（2026-11-28 11:19–11:25 JST、見送り）**: Bicep と全 8 入力は初回と一致。`azd provision --preview --no-state` と ARM の Provider validation は成功。独立した完全 what-if 2 回は同一で、`Ignore` 19・`Modify` 27・`NoChange` 15、作成・削除・診断は 0。早期の what-if との違いは `Ignore` となる Private Endpoint の自動生成 NIC 3 本で `kind` が省略されたことだけで、ARM GET は引き続き `Regular`。一方、39 件の ID、PE 3 本、エンティティロール 8 件は維持したが、構成 SHA-256 は `7183b0729891810913c1a899764d4236d5acba086fa22dbbcbc1a9b055334cb8` に変化した。Resource Graph で OS ディスク 3 本の `expiresAt` が同一 UTC 時刻の別表記に変更されたことを確認したが、それだけでは初回指紋を再現できない。未説明差分が残ったため、再適用と再適用後のデータプレーン試験は行わなかった。CI の判定は変更していない。

**再実行ラボの片付け（2026-11-28 JST）**: 承認済みの subscription／RG／タグ、通常インベントリ 39 件の全 ID、エンティティロール 8 件、子配備 49 件と Run Command 69 件の終端を照合。保存済み Run Command、ロック、今回の再適用配備は 0 件。11:25:42 JST に専用 RG の削除を開始し、11:29:58 に ARM の不存在、11:30:00 に Resource Graph の RG 0 件・配下 0 件を確認。専用 azd のステージを空に戻した。共有リソース・Policy・provider 登録は変更していない。

**再適用の調査対策**: 初回の集約指紋だけでは事後に差分を特定できなかったため、次回配備の前後で比較できる[項目別ハッシュの保存手順](../labs/p2-e2e/README.md)を追加した。合成 fixture で有意な項目差の検出、値の非保存、既存ファイルの上書き拒否を確認。今回の未説明差分の解消、再適用の実機確認ではない。

**新しい `foundation` の事前検証（2026-11-28 11:38:34 JST）**: 既確認の subscription・Japan East で両専用 RG の不存在、6 provider の登録、地域／DASv5 の 10 vCPU 以上の空き、Ubuntu 24.04 のピン留めイメージを確認。Azure MCP の azd スキーマ、Bicep 0.49.2 の lint/build、静的構成/RBAC ゲート、`azd package`、隔離 azd preview、独立の ARM Provider validation／what-if が成功。差分は `Create` 14 件のみ、ゲート SHA-256 `3a2050468f0b9e06e604af2c5857fff2064b17a7c7191a745c0ed481cca5f8e4`。結合ラボの打切りは 14:37:21 JST、期限は 15:37:21 JST。これは `foundation` の作成前の検証結果。

**新しい `foundation` の配備（2026-11-28 JST）**: `edi-horizondb-p2-e2e-1795833559` の `Incremental` 配備が 2 分 13 秒で完了。ARM が `Succeeded`、新しい入力 8 項目、テンプレートハッシュ、作成 14 ID は承認済みの what-if と一致。

**新しい `full` の事前検証（2026-11-28 11:43:17 JST）**: `foundation` の 12 件のインベントリ、11 UAMI、RBAC・キュー・トピックなしを確認。実 bootstrap object ID と `privatelink.servicebus.windows.net` の 1 ゾーンをバインド。Bicep と静的 RBAC、azd preview、独立の ARM Provider validation／what-if は合格。`Create` 42 件、`Ignore` 13 件、それ以外 0 件。ゲート SHA-256 `3e058108b80d9ca653ab0a339169f4afd6aa999f2d53a9a9ac9e42fd5c72378f`。

**外部経路対照の `addresses` 事前検証（2026-11-28 11:46:55 JST）**: Azure MCP スキーマ、Bicep lint/build、静的構成、既存サブスクリプションとリージョン、4 vCPU と Standard IPv4 2 個の空き、Policy、ピン留めした Ubuntu/SKU、合成試験、隔離 azd preview、独立の ARM Provider validation／what-if を確認。差分は対象 RG と未接続 IPv4 2 個の `Create` 3 件のみ、what-if SHA-256 `7569b04e244edd377ffa9917bef6353633c6ceb24b6541723a28c73ab72f0fc0`。対照ラボの打切りは 14:45:39 JST、期限は 15:45:39 JST。

**外部経路対照の `addresses` 配備結果（2026-11-28 11:47:57 JST）**: `azd provision --no-prompt --no-state` の `edi-horizondb-p2-public-control-1795834054` は `Succeeded`。承認入力・3 個の出力 ID・RG タグと、静的で未接続の Standard IPv4 2 個を ARM で照合した。この段階では VM や TCP リスナーを作成していない。`infra-ci.yml` に本ラボの認証不要な Bicep lint/build、テンプレート照合、ShellCheck、ローカル合成試験を追加し、同じコマンドをローカルで確認した。GitHub ホスト上では未実行。

**新しい `full` の配備（2026-11-28 12:04:54 JST）**: `edi-horizondb-p2-e2e-1795833847` が 20 分 45 秒で成功。ARM の入力と承認した作成 42 ID を照合し、初回読戻しで通常インベントリ 39 件、PE 3 本、ロール 8 件、公開 IP のない VM 3 台の起動を確認。初回構成 SHA-256 は `1ae23e1917c40170298799d900034d7753a9e4b2b6ce285d4319c62288ab891d`。ゲスト試験・再適用とは別の証跡。

**外部経路対照の `full` 事前検証（2026-11-28 12:05:51 JST）**: 対照 IPv4 2 個、HorizonDB の公開無効と承認済み PE／Private DNS が示す正規 writer、同じ名前の公開 DNS の一意の IPv4 を照合。Bicep lint/build とテンプレート固定、ロール定義・割当なし、azd preview、独立の ARM Provider validation／what-if は合格。`Create` 8・`Ignore` 3、その他 0、what-if SHA-256 `04957560ea66c542548c124c7fa24382a711bba962e4825f4c405cabb13dad60`。Provider が preview から省略した VM OS ディスク SKU と NIC `primary` は、固定テンプレートで必須の値を確認し、実機の読み戻しでも必須とする。

**外部経路対照の `full` 配備・読み戻し（2026-11-28 12:07:55 JST）**: `edi-horizondb-p2-public-control-1795835217` の入出力・テンプレートハッシュは承認済みの差分と一致。通常インベントリ 12 件、両 VM の起動と Azure Linux Agent、2 枚の 32 GiB Standard SSD、実効 NSG の IPv4 許可／拒否と `Internet` 経路を確認した。継承の Network Manager 拒否は IPv6 のみ。2 VNet はピアリングなし、対象 VNet の Private DNS リンクは 0 件（同じ照会で結合 VNet の 3 件を検出）。初回リスナー開始は空の `authorized_keys` を拒否して TCP を開く前に停止。SSH の 2 ユニットはマスク済み・停止中で、両 VM のファイルは 0 バイトだった。ゲストの事前検査を、鍵ファイルが存在しないかシンボリックリンクでない通常の空ファイルに限定した。Bicep、公開設定、権限は変更していない。

**結合ラボの構成安定性（2026-11-28 12:07:02–12:09:15 JST）**: `snapshot-arm.py --fingerprints-out` の独立サンプル 2 回とゲスト用入力作成時の読み戻しは、配備直後の構成・項目別ハッシュ・インベントリと一致。12:09:15 の読み戻しを再適用前の基準として確定し、その後にゲスト準備を開始した。

**外部経路対照の実機試験（2026-11-28 12:16:03–12:16:41 JST、未判定）**: 同一の隔離 VM／送信元 IPv4 から合成 TCP 5432 対照への新規接続を前後 2 回行い、実送信元と nonce を両方確認した。間に正規 writer が解決した唯一の公開 IPv4 に TCP 接続を 1 回試みたが、4 秒でタイムアウトした。試験前後の ARM では HorizonDB の `network.publicAccess=Disabled`。公開経路で接続できなかった事実とクライアント側の対照は確認したが、タイムアウトだけでは HorizonDB または Azure 側のどこが拒否したか特定できない。HorizonDB の公開化、SQL/TLS データの送信、別の宛先の試行は行わず、公開経路ゲートは未達とした。

**公開経路の追加診断（同日）**: Azure MCP AppLens は対象 subscription の読み取りが `403`。CLI で HorizonDB の `Succeeded` と公開無効を再確認したが、Resource Health API は対象型を未サポート。診断設定は 0 件で、列挙したカテゴリに公開 ingress 拒否専用のログはなかった。管理設定や診断経路を変更せず、今回の接続のサービス側拒否を示す証跡は取得できなかった。

**新しい `full` の結合試験（2026-11-28 12:21:36 JST）**: 3 台のゲストでバンドルの SHA-256 を照合して準備し、12:19:03 JST に Entra/SQL bootstrap が合格。今回は未処理取引の復旧ではなく、両テナントの新規 `initial` が合格。合成取引 6 件で HorizonDB／Blob／Service Bus／HTTPS／ACK を相関し、越境を拒否。worker・SDK・相手先での障害注入試験で二重業務効果、二重配送試行、`UNKNOWN` 自動再送は各 0 件。

**外部経路対照ラボの片付け（2026-11-28 JST）**: 対象の 12 資源、RG タグ、4 配備と Run Command 7 件の終端、ロール割当・ロック・永続 Run Command が 0 件であることを照合。リスナーは送信元を検証した 2 回の合成応答後に停止していた。12:19:59 に対象 RG のみを削除し、12:23:06 に ARM 不存在、12:23:49 に Resource Graph の RG・配下とも 0 件を確認。専用 azd のステージを空に戻した。

**結合ラボの再適用前検証（2026-11-28 12:26:26 JST）**: 同一 Bicep・8 入力に対し azd preview、独立の ARM Provider validation、完全な what-if 2 回が成功。どちらも `Ignore` 19・`Modify` 27・`NoChange` 15、作成・削除・診断 0 件。95 個の差分ノードを固定テンプレート・初回差分・ARM 実値に照合した。2 キューの [読み取り専用 `accessedAt`](https://learn.microsoft.com/rest/api/servicebus/controlplane/queues/get?view=rest-servicebus-controlplane-2024-01-01#sbqueue) だけが、未使用時の値からゲスト試験中の時刻に進んだ。元の項目別ハッシュに一致する未使用値を最新の全構成のコピー上でその 2 項目に戻すと、封印した全項目と集約 SHA-256 を完全に再現した。基準を上書きせず、実際の生の構成 SHA-256 `6ec9cd5b603f8457d314e98ce0a1fb36cca2288f794fa91e9930cae8a0837e90` も保存した。

**結合ラボの同一入力再適用（2026-11-28 12:27:09–12:33:21 JST）**: 承認済みの `azd provision --no-prompt --no-state` を 1 回実行し、`edi-horizondb-p2-e2e-1795836438` は ARM で `Succeeded`。初回 `full` と `Incremental`、テンプレートハッシュ `11364600801822378935`、8 入力、6 出力、42 出力 ID は一致。通常インベントリ 39 件とエンティティロール 8 件も維持された。

**再適用後の読戻し判定（未達）**: 再適用前の生の構成指紋に対し、Blob／Service Bus のロール割当 8 件の [`updatedOn`](https://learn.microsoft.com/javascript/api/@azure/arm-authorization/roleassignment#updatedon) と、Blob コンテナ 2 件の [`lastModifiedTime`](https://learn.microsoft.com/rest/api/storagerp/blob-containers/get?view=rest-storagerp-2025-06-01#blobcontainer) の計 10 項目だけが変化。すべて再適用中の時刻であることと、実値が項目別ハッシュに一致することを ARM GET で照合した。比較対象の権限、公開設定、Private Endpoint、DNS、およびキューの `accessedAt` に追加差分はなかった。再適用後の生の SHA-256 `7c7b2382e5ee87bc04a825c3d1fb6d1b3cceda865d02e0afed57ae6813dd2518` は前と一致しない。読み取り専用の時刻であっても事前に許可した差分ではないため、判定を変更せず、ゲスト再試験と 2 回目の適用は行わなかった。

**結合ラボの片付け（2026-11-28 JST）**: 対象 subscription／RG／タグ、通常インベントリ 39 件の全 ID、エンティティロール 8 件、RG 配備 49 件と同名系列のサブスクリプション配備履歴 7 件の終端を照合。ゲストの実行記録と Activity Log が示す Action Run Command 39 件はすべて終了済み。保存済み Run Command とロックは 0 件。12:35:28 に承認済みの専用 RG のみの削除を開始し、12:40:46 に ARM 不存在、12:41:04 に Azure Resource Graph の RG 0 件・配下 0 件を確認。専用 azd のステージを空に戻し、共有リソースと Policy は変更していない。

**時刻照合を追加した結合ラボ `foundation` の事前検証（2026-11-28 13:38:51 JST）**: 承認先の Japan East と対象 RG の不存在、6 provider の登録、地域・DASv5 の 6 vCPU 以上の空き、ピン留めした Ubuntu/SKU、Policy 割当 3 件を確認。Azure MCP スキーマ、Bicep 0.49.2 lint/build、静的構成/RBAC ゲート、ゲストバンドル生成、`azd package`、隔離 azd preview と独立の ARM Provider validation／what-if は合格。Bicep 生成物は前回と同一で、`Create` 14 件のみ。ゲート SHA-256 `ac8f7df8fb57bef0f332d0549db82e7d66547b64b4ef0830dd2fe445aecf09ff`。打切り 16:37 JST、期限 17:37 JST。

**時刻照合を追加した結合ラボ `foundation` の配備・読戻し**: `edi-horizondb-p2-e2e-1795840787` は 13:41:41 JST に `Succeeded`。13:42:34 に、同一テンプレートハッシュ、8 入力の値と型、14 作成 ID、通常インベントリ 12 件を照合。Service Bus の実 Private Link 要求値と bootstrap ID を取得し、対象スコープのロール、キュー、トピックは 0 件。

**時刻照合を追加した結合ラボ `full` の事前検証（2026-11-28 13:43:49 JST）**: `foundation` の実 ID と 1 個の要求 DNS ゾーンをバインド。Bicep 生成物、隔離 azd preview、独立の ARM Provider validation／what-if、静的 RBAC を照合し、`Create` 42・`Ignore` 13、その他 0。ゲート SHA-256 `f5054d007d367516ab9ccb1484854bde177a712ddd6694459deef62f38d31c11`。初回 `full` の作成に限る。

**時刻照合を追加した結合ラボ `full` の配備・読戻し**: `edi-horizondb-p2-e2e-1795841067` が 14:07:15 JST に `Succeeded`。14:07:28 に、隔離環境の `azd show` と ARM の同一テンプレート、8 入力、42 作成 ID、出力 6 項目を確認。再適用は別ゲート。

**初回の構成基準（2026-11-28 14:09:36 JST）**: 14:07:41 から 4 回の ARM 読戻しで同じ構成指紋 `ab8f8fbf107b7358ea75448fffece25233efb98d2cc90df7ed32b68a432275b1`。通常インベントリ 39 件、Private Endpoint 3 本、コンテナー RBAC 4 件・キュー RBAC 4 件。Azure MCP の RBAC 照会はサブスクリプション読み取り権限で `403` のため、厳格な Azure CLI／ARM GET で各実効スコープと ID を照合した。

**時刻照合を追加した結合ラボの初回実機試験**: 3 台のゲスト準備が 14:19:19 JST、SQL bootstrap が 14:21:50 JST、両テナントの `initial` が 14:24:22 JST に合格。再送による復旧は不要だった。Private Link 上で合成取引 6 件の受付、原文、DB、outbox、模擬 HTTPS 配送、ACK を相関し、越境アクセスの拒否を確認。試験用障害下でも二重業務効果・二重送信・`UNKNOWN` 自動再送は 0 件。

**時刻照合を追加した結合ラボの再適用前検証（2026-11-28 14:26:30 JST）**: 同一 Bicep・8 入力で隔離 azd preview と ARM Provider validation が成功。独立 what-if 2 回は `Ignore` 19・`Modify` 27・`NoChange` 15、作成・削除・診断は 0。95 差分ノードを宣言・実効値に照合した。キュー 2 件の読み取り専用 `accessedAt` のみで初回基準との差分が説明でき、初回指紋を再現。許可したロール 8 件・コンテナー 2 件の適用直前の時刻実値と全証跡を封印した。事前証跡 SHA-256 `c4b333857c95049c5bcde1a178c570ce7cbe498345431fd267813bffe7dc2fd4`。

**時刻照合を追加した結合ラボの再適用・管理プレーン判定**: 2026-11-28 14:27:03 JST に 1 回だけ `azd provision --no-state`。`edi-horizondb-p2-e2e-1795843632` が 14:33:08 JST に `Succeeded`。同一テンプレート、`Incremental`、8 入力・6 出力・42 出力 ID を確認。14:33:35 の照合では、ロール 8 件の `updatedOn` とコンテナー 2 件の `lastModifiedTime` だけが適用の時間内に進んだ。生の証跡を保持し、コピーで時刻実値を戻すと適用直前の指紋を、キュー 2 件の `accessedAt` も初回の値に戻すと初回構成指紋を再現できた。権限・設定・ID に未説明の差分は 0。事後証跡 SHA-256 `be6a0934f95bd77079ffc1b78090d689bc2b21bd672c938145dfe37b98f44a08`。ゲスト再試験は別判定。

**再適用後のデータプレーン（2026-11-28 14:34:46 JST）**: 事後証跡をバインドした `reapply` で A/B とも合格。既存の合成取引 6 件を再送しても同一結果を返し、業務効果・outbox 発行・模擬相手先への配送を追加しない。`UNKNOWN` は自動再送されず、テナントごとの新規 1 件（計 2 件）は ACK まで到達。RLS を再確認。結合ラボの同一入力再適用と再適用後の実機試験は合格。

**時刻照合を追加した結合ラボの片付け（2026-11-28 JST）**: 14:37:33 に対象タグ・リソース 39 件・ロール 8 件、配備の終端状態と 3 台の Action Run Command 41 件の成功を照合。ロック・保存済み Run Command は 0 件。承認済み専用 RG のみ 14:37:38 に削除開始。14:42:56 に ARM で不存在、14:42:58 に Azure Resource Graph で RG 0 件・配下 0 件を確認し、隔離 azd 環境の stage を空にした。共有設定は変更していない。

**期限超過後の読み取り専用確認（2026-11-28 10:10 JST）**: ARM と Azure Resource Graph に専用 RG 1 件・通常インベントリ 42 件。配備直後の 39 件に対し、同 RG の 2 サブネットに追加 NSG が各 1 件、専用 Blob に Defender のアップロード時マルウェア検査用 Event Grid システムトピックが 1 件（子の Webhook サブスクリプション 1 件）。VM 3 台は 00:46–00:47 JST に割り当て解除。HorizonDB 2 vCore の writer と Service Bus Premium 1 MU は残存し、NAT・IP・PE を含む時間課金は参考単価で約 USD 1.42/時（ディスク・ストレージ等別、実請求額ではない）。配備は終了状態、RG ロック・保存済み Run Command は 0 件。Azure への書き込みや再開は行わなかった。削除時は別承認の対象 RG と子リソースのみを取り除き、Policy、共有側の診断送信先・Webhook 宛先は変更しない。

**期限切れラボの片付け（2026-11-28 JST）**: 専用 RG と配下のみの削除を明示承認後、subscription、Japan East、所有・用途・期限タグ、42 件のリソース ID、Event Grid の関連付け、配備の終了、VM の割り当て解除を再照合。10:13:15 JST に `az group delete` を開始し、10:16:26 JST に ARM で `az group exists=false`、10:16:44 JST に Azure Resource Graph で RG 0 件・配下 0 件を確認。共有リソース、Policy、provider 登録、ラボ外の送信先は変更していない。ゲスト試験と再適用は未実施。

**P2-SQL の事前検証（2026-11-27 JST）**: `azd provision --preview --no-state` と ARM `validate --validation-level Provider` は成功。初版の完全な ARM what-if では専用 RG 内の `Create` 20 件のほか、`Unsupported` 1 件。HorizonDB の Entra administrator 子リソース ID に、まだ作成されていない管理 ID の `principalId` が必要。`Unsupported` は許容せず、作成は未実施（[対策と別承認の境界](#95-初回-what-if-の未確定差分への対策)）。

| P2-SQL の段階 | コマンドまたは判断 | 事前検証結果 |
|---|---|---|
| `identities` | `azd provision --preview --no-state`、ARM Provider validation、完全な ARM what-if | すべて成功。専用 RG と専用マネージド ID 3 個の `Create` 計 4 件のみ。診断、未確定差分、スコープ外の操作は 0 件 |
| `sql` | 2026-11-27 01:59 UTC: `azd provision --preview --no-state`、ARM Provider validation、完全な ARM what-if。Bicep lint/build、ARM 構成ゲート、`preprovision` と実在 ID の照合 | 成功。専用 RG のみ `NoChange`、専用 ID 3 個は `Ignore`、Entra administrator を含む予定どおりの `Create` 17 件。診断、削除、変更、未対応、スコープ外の操作は 0 件。Azure SQL の実行結果ではない |
| 修正版 `identities` | 2026-11-27 02:32 UTC: `azd provision --preview --no-state`、ARM Provider validation、完全な ARM what-if | 成功。初回 `identities` と同一の `Create` 4 件のみ。修正版 `sql` は再作成後の実在 ID による事前検証が必要 |
| 修正版 `sql` | 2026-11-27 02:35 UTC: `azd provision --preview --no-state`、ARM Provider validation、完全な ARM what-if、新しい管理 ID を実在照合 | 成功。`NoChange` 1、`Ignore` 3、`Create` 17、診断・未対応・その他 0。管理 ID の差を除くすべての差分ペイロードは初回と一致。what-if は NIC IP の式をインライン化しており、実行順序の検証は実機で行う |
| NSG 修正後 `identities` | 2026-11-27 03:05 UTC: `azd provision --preview --no-state`、ARM Provider validation、完全な ARM what-if | 成功。以前の `identities` と同一の `Create` 4 件のみ。修正版 `sql` の差分は新しい管理 ID の作成後に検証 |
| NSG 修正後 `sql` | 2026-11-27 03:12 UTC: `azd provision --preview --no-state`、ARM Provider validation、完全な ARM what-if、管理 ID 照合 | 成功。`NoChange` 1、`Ignore` 3、`Create` 17、診断・未対応・その他 0。前回からの差は新しい管理 ID、不要な 4 ルールの削除、残存 HTTPS ルール 2 件の優先度のみ |
| NSG 修正後 `sql` の実機試験 | 2026-11-27 03:47–03:56 UTC: `azd provision --no-prompt --no-state`、ARM GET、VM Run Command | デプロイと VNet 内の SQL 試験は成功。Entra-only、Private Endpoint、`verify-full` / TLS 1.3、対象 2 ID の非管理者ログインと RLS を確認。公開経路のタイムアウトだけでは拒否箇所を証明できない。詳細は §9.6 |
| 再適用の判定 | 2026-11-27 03:57–03:58 UTC: fixture の再実行、`azd provision --preview --no-state`、ARM what-if | fixture は同じ権限・行数で再実行に成功。IaC はサブネット設定に未解決の差分があり、再適用を見送った。詳細は §9.6 |
| 専用 RG の片付け | 2026-11-27 03:59–04:03 UTC: `az group delete`、`az group wait --deleted`、ARM と Azure Resource Graph の再照会 | 承認範囲の RG のみ削除。ARM で不存在、Azure Resource Graph で当該 RG のリソース 0 件 |
| サブネット設定の固定 | 2026-11-27 04:08 UTC: Azure MCP Bicep schema・`validate_azure_yaml`、Bicep lint/build、CI の ARM 構成ゲート、`actionlint` | 生成した ARM で両サブネットの `Disabled` と AVM の子リソースへの引き渡しを照合。片方ずつ値を省略または `Enabled` にした 4 件の負例を CI ゲートが拒否。ロール割当の追加なし |
| サブネット修正後 `identities` の読み取り専用確認 | 2026-11-27 04:08 UTC: `azd provision --preview --no-state`、ARM Provider validation、完全な ARM what-if | 専用 RG と専用 ID 3 個の `Create` 4 件のみ、診断・未対応 0。前後で専用 RG 不存在。Azure MCP の Policy 照会は `403`、同一サブスクリプションを CLI で照会し 3 件を確認。`sql` のプレビューと実機再適用は未実施 |
| ARM 再適用スナップショット | 2026-11-27 JST: Azure MCP の読み取り手順、`snapshot-arm.sh` の合成 ARM 応答によるローカル検証 | インベントリ 15 件の正常応答、順序・ETag の変化で出力不変、DNS TTL の違いをハッシュで検出。サブネット設定・DNS・NSG・RBAC・インベントリ・公開 NIC・期限の不一致はスナップショットを出さず停止。新規 Azure 配備と実機での採取は未実施 |
| 4 回目 `identities` | 2026-11-27 04:22–04:23 UTC: Azure MCP `validate_azure_yaml`、Bicep lint/build、Azure CLI で対象・容量・Policy、隔離 azd preview、ARM Provider validation / 完全な what-if | 対象 RG は不存在。Japan East のリージョン vCPU 残 45、DASv5 残 101、Policy 割当 3 件。`Create` は専用 RG と専用 ID 3 個の計 4 件のみ、診断・未対応・ロール割当 0。`sql` は新しい実 ID から別検証 |
| 4 回目 `sql` | 2026-11-27 04:25–04:27 UTC: 隔離 azd preview、ARM Provider validation / 完全な what-if、Bicep lint/build、新しい管理 ID と期限タグの照合、Network 容量確認 | 専用 RG `NoChange` 1、専用 ID `Ignore` 3、予定の `Create` 17 のみ。診断・未対応・ロール割当 0。両サブネットは `Disabled`、VM NIC に公開 IP なし。Japan East の VNet・公開 IP・NSG・NAT・Private Endpoint に空きあり。配備の結果ではない |
| 4 回目 `sql` の実機試験 | 2026-11-27 04:28–04:55 UTC: `azd provision --no-prompt --no-state`、ARM GET スナップショット、VM Run Command | 配備成功。読み戻した 15 リソースと両サブネットの `Disabled` を確認。VNet 内の TLS 1.3、2 ID の Entra 認証と RLS を確認。Mac Studio の公開 DNS は解決したが、TCP 5432 はタイムアウト。詳細は §9.6 |
| 4 回目の同一入力での再適用 | 2026-11-27 04:53–05:06 UTC: `azd` preview、完全な ARM what-if、`azd provision --no-prompt --no-state`、ARM GET、VM Run Command | 同一テンプレートハッシュ・入力で再適用に成功。15 リソースの実効設定と ID、補足 ARM 投影 8 件が前後で一致。再適用後も SQL fixture が同じ権限・行数で合格。公開経路の合否は別ゲート |
| 4 回目の片付け | 2026-11-27 05:07–05:10 UTC: `az group delete`、`az group wait --deleted`、ARM と Azure Resource Graph の再照会 | 承認済み専用 RG のみ削除。ARM で不存在、Azure Resource Graph で当該 RG のリソース 0 件 |

| P2 messaging の段階 | コマンドまたは判断 | 検証結果 |
|---|---|---|
| `namespace` (2026-11-27 10:50 UTC) | Azure MCP `validate_azure_yaml`、Bicep 0.49.2 lint/build、`azd package`、`azd provision --preview --no-state`、ARM Provider validation／完全な ARM what-if | すべて成功。専用 RG、Premium 1 MU 名前空間、既定 deny ネットワーク規則の `Create` のみ 3 件、診断・権限変更・対象外 0。公開アクセスとローカル認証は無効。SDK のローカル試験 10 件、生成 ARM ゲートの負例 5 件も合格。`full` の検証ではない |
| `namespace` 配備 (2026-11-27 10:52 UTC) | `azd provision --no-prompt --no-state`、Service Bus ARM GET、Mac Studio から公開 HTTPS 照会 | `edi-horizondb-p2-messaging-1795776684` 成功、テンプレートハッシュ `7750308312793880620`。Premium 1 MU、`publicNetworkAccess=Disabled`、`disableLocalAuth=true`、TLS 1.2 最低値、信頼済みサービス例外と IP／VNet 規則・RG ロール割当なし。投入した `defaultAction=Deny` は provider が `Allow` に正規化することを生 ARM と CLI の両方で確認。公開経路は [`publicNetworkAccess=Disabled`](https://learn.microsoft.com/azure/service-bus-messaging/service-bus-ip-filtering#default-action-and-public-network-access) で閉じ、Mac Studio からは HTTP 401 と明示的な IP 拒否を確認。`requiredZoneNames` は `privatelink.servicebus.windows.net` のみ |
| `full` 事前検証 (2026-11-27 10:55 UTC) | Provider validation、完全な ARM what-if、隔離 azd preview、生成 ARM 構成ゲートと RBAC 静的照合 | `Create` 37、`NoChange` 2、`Modify` 1 のみ。作成はすべて専用 RG、権限 8 件はコンテナー／キューに限定。変更は既知の Service Bus `defaultAction` の `Allow`→`Deny` のみ、公開アクセスは引き続き `Disabled`。診断・未対応・対象外 0 |
| `full` 配備 (2026-11-27 11:01 UTC) | `azd provision --no-prompt --no-state`、ARM GET、Mac Studio から認証なしの Blob HTTPS 照会 | `edi-horizondb-p2-messaging-1795776938` が `Succeeded`、テンプレートハッシュ `7750308312793880620`、承認済み入力 7 項目と一致。RG リソース一覧 25 件、エンティティロール 8 件。Blob は公開経路、匿名アクセス、共有鍵が無効。Mac Studio からは HTTP 403 `AuthorizationFailure`（資格情報なし）。Azure MCP の RBAC 照会は `403` のため同じスコープの CLI ARM GET で照合 |
| `full` の SDK 実機試験 (2026-11-27 11:08–11:10 UTC) | VM Run Command、`run-lab.py --run`、Private DNS・TLS の独立診断 | `P2_MESSAGING_OK`、20 ステージ成功。両サービスで証明書検証付き TLS 1.3 を確認。2 テナントで Blob 条件付き作成・バイト照合、Bus 重複抑止・再配信・完了、14 件の権限拒否を確認。Rust や HorizonDB はこの試験の対象外 |
| `full` 同一入力の再適用レビュー (2026-11-27 11:01 UTC) | `azd provision --preview --no-state`、完全な ARM what-if と実効構成照合 | `NoChange` 13、`Modify` 27、`Ignore` 3。作成・削除・診断・未対応・スコープ外 0。8 件の principal 参照は実在 UAMI と一致。残りは provider 既定値、読取専用値、VM 管理者パラメータの未解決表示、Service Bus firewall の正規化。`Ignore` は自動生成の OS ディスクと PE NIC 2 件 |
| `full` 同一入力の再適用 (2026-11-27 11:11–11:16 UTC) | Provider validation、`azd provision --no-prompt --no-state`、ARM GET・what-if、VM Run Command | `edi-horizondb-p2-messaging-1795777874` が `Succeeded`。テンプレートハッシュ、7 入力、ARM outputs、25 リソースの ID と構成投影、8 ロールが初回と一致。別の run ID で SDK 20 ステージと `P2_MESSAGING_OK` が再現 |
| 専用 RG の片付け (2026-11-27 11:17–11:20 UTC) | RG タグ・インベントリ・配備終了を照合、`az group delete`、ARM と Azure Resource Graph の再照会 | 承認済み RG のみ削除。ARM で不存在、Resource Graph で RG 0 件・配下リソース 0 件。別承認の `Microsoft.ServiceBus` の登録は維持 |

## 8. P2 ローカル実装と検証

対象は `order-v1` の合成 JSON 発注だけ。Rust は検証・金額の最小通貨単位での厳密な計算・取引の状態遷移を担当し、PostgreSQL 17 の複合キー／FORCE RLS／トランザクションで分離・整合性を保つ。受信原文はテナント別のローカルファイルへ先に永続化し、受信・業務効果・outbox・配送・ACK を同じメッセージキーで追跡する。同じ番号・異なる原文は隔離し、非冪等な模擬相手先への配送結果が不明な場合は `UNKNOWN` として再送しない。

| ローカル証跡 | 結果 |
|---|---|
| Rust 単体試験 | 既定で 8 件、`azure-blob` 有効時は 11 件。20 KiB 制限、入力／broker メッセージの厳格な検証、金額計算、取引先資格情報の検証を確認。Blob の 3 件は模擬 HTTP を使い、条件付き PUT、既存時のみの照合、過大・切り詰め・不正ハッシュの拒否を確認 |
| PostgreSQL 17.12 統合試験 | 既定で 13 件（Service Bus ワーカーの境界試験を含む）。境界追加前は `--lean` 付きで 13 件を確認。2 テナントで同一番号を再利用しつつ RLS で越境を拒否。競合・再送でも業務効果と送信許可は 1 回、旧フェンスでの確定は 0 件。書込途中の SQL エラーで全体がロールバックされること、明示タイムアウトを模擬した後も `UNKNOWN` が再送されないことを確認 |
| 業務 commit 前後の強制停止 | 監査 INSERT をロックで待たせて子プロセスを `SIGKILL`。業務効果・台帳・outbox に書込が残らず、リース期限切れ後の再取得で各 1 件だけ確定。commit 後の `SIGKILL` では再受付を重複と判定し、確定済み outbox を回収。いずれも再配送後の consumer 台帳は 1 件 |
| 非冪等先への配送中断 | 送信許可を確定した後、接続前と模擬相手先が全バイトを受信した直後に子プロセスを `SIGKILL`。実受信はそれぞれ 0 回と 1 回。別ケースでは全バイト受信後に相手先が ACK なしで TCP 接続を切断。全 3 ケースで `UNKNOWN`、試行 1 件、ACK 0 件、broker 再配送・セッション再作成後の再送 0 件 |
| HTTPS から模擬配送・ACK | 信頼されない証明書、不正／重複認証ヘッダー、本文でのテナント指定を拒否。20 KiB は受領し、1 バイト超過は拒否。2 テナントで同一注文番号を使い、別々の金額で配送・ACK まで進むことを確認 |
| 認証付き HTTPS ACK | 注文受付用トークン、別テナントの配送 ID、transport ACK の指定を拒否。同じ注文番号でも送信試行の UUID で区別し、同じ ACK の再受付では 1 件だけ保持、矛盾する再受付は拒否。業務拒否・機能成功・transport 成功を独立に記録し、機能 ACK を受けても `UNKNOWN` の送信状態は維持 |
| 原文ストア／broker 境界（2026-11-27 JST） | ローカル PostgreSQL 17.12 を使い、原文作成の応答喪失時は receipt 0、再試行後は 1、不一致時は業務効果と outbox が 0。broker 受理応答を喪失しても同じ `MessageId` で再送し、完了応答喪失後の再配信でも consumer 台帳と配送は各 1 件。他テナント、ID 不一致、outbox がないメッセージは complete しない。通信相手はテスト内の模擬であり、実際の Azure への疎通ではない |
| Service Bus ワーカーのプロセス境界（2026-11-27 JST） | `--service-bus` で実行ファイル・模擬子プロセスのパイプ・使い捨て PostgreSQL を結合。送信応答喪失後は同一 ID／本文で再送、complete 応答喪失後は consumer 台帳・配送・送信試行が各 1 件、他テナントの outbox は未変更、`UNKNOWN` は再送不可。固定版 SDK を入れた実アダプターでも、空の DB で 2 テナントの起動・終了と不正設定の拒否を確認。Azure への送受信はしていない |
| Lean 4.19.0 金額仕様（INV-05） | `order-v1` の符号付き整数で、受理した金額が数量×単価と厳密に一致し、範囲内であることを証明。111 ベクトルについて Lean と Rust を照合し、受理した 70 件の PostgreSQL 保存値と outbox を比較、範囲外などの 41 件は両者で拒否され DB に未登録。JSON パーサーや Rust/DB 実装全体の数学的証明ではない |
| Lean 4.19.0 業務台帳（INV-01～04 の一部） | 2 テナントで同じメッセージ番号と注文番号を使う 4 トレース・116 遷移で、操作結果、受信・隔離、リース、注文・効果台帳・outbox・監査の各状態が全ステップで一致。再受領、リース失効、古いフェンス・越境の拒否、業務キー競合、監査 INSERT 失敗時のロールバックを含む。古いフェンスによる拒否が純粋モデルの状態を変えないことを証明した。任意の並行履歴や実装全体の同値性は未証明 |
| Lean 4.19.0 配送・ACK | 2 テナントで同じメッセージ番号を使う 4 トレース・202 ステップで、outbox 公開状態、consumer 台帳、配送状態、試行の有無、ACK 3 軸を SQL から読み出して照合。Rust の試行 ID と DB の UUID も比較した。公開記録前の配信、broker 再配送、別テナントのイベント・配送 ID の拒否、遅延した送信結果、順不同・重複・矛盾 ACK を含む。純粋モデルでは `UNKNOWN` に対する送信開始が状態を変えず拒否されることを証明した。broker と相手先は模擬であり、実装の活性は未証明 |
| TLA+/TLC の安全性モデル | 公平性を仮定せず 57,121 の到達可能状態で反例なし。テナント分離、旧フェンス拒否、業務・outbox・監査の原子性、broker 再配送時の consumer 重複排除と `UNKNOWN` の再送防止を有限の抽象モデルで確認 |
| TLA+/TLC の条件付き活性（INV-08） | 同じ 57,121 状態を検査し、受領済みの有効な発注が配送確定または手動照合待ちの `UNKNOWN` に達する 2 つの性質（相手先の配送証跡が一切届かない場合を含む）に反例なし。2 テナント各 1 発注、リース失効 1 回まで、broker 配信 2 回まで、送信試行 1 回とし、各テナントで継続して実行可能な処理はいずれ実行されると仮定。送信結果の確定・`UNKNOWN` への移行だけを仮定から外すと、相手先に届いても証跡が得られず `sending` のまま停止する反例を検出。実時間上限、手動処理の完了、実装や Azure の活性は未証明 |

ローカル試験は非 root で実行する。Rust、PostgreSQL 17 サーバーバイナリ、PATH 上の `psql`、`curl`、OpenSSL 1.1.1 以降が必要。`PG_BIN` は `initdb`、`pg_ctl`、`postgres` が PATH にない場合に指定する。Lean 照合を含めるには `spec/lean/lean-toolchain` に固定した Lean 4.19.0 を使い、必要なら `LEAN_BIN` にその実行ファイルを指定する。

```bash
cargo test --locked --lib --bin edi-local-gateway
bash scripts/test-edi-local.sh --lean
```

`--lean` を外すと金額・業務台帳・配送の Lean 照合を除いて実行する。統合試験は一時ディレクトリ配下の Unix socket で使い捨て DB を起動・削除する。DB の `trust` 認証は所有者だけがアクセスできるローカル socket に限定する。障害試験で `SIGKILL` を送る対象は試験が起動した子プロセスだけで、相手先への通信は `127.0.0.1` の一時ポートに限定する。`db/migrations/0001_local_edi.sql` はこの使い捨て DB 専用で、共有／本番 DB には適用しない。

`bash scripts/test-edi-local.sh --service-bus` は `--lean` とは独立した CLI 結合試験で、Python 3 と別の使い捨て DB を使う。模擬子プロセスを使うため、Azure SDK や Azure 資格情報はこの試験には不要。Python アダプターのプロトコル、SDK エラー処理、明示的な settlement は[個別試験](../labs/p2-messaging/README.md#rust-outbox-integration)で検証する。

`edi-local-gateway` は `127.0.0.1` の一時ポートだけで TLS を終端する。`POST /orders` は資格情報ファイルの `tenant_a` / `tenant_b` の Bearer トークンでテナントを決定し、本文の指定は受け入れない。耐久受領は `201`、同一原文の再受領は `200`、同一番号で原文が異なる場合は隔離して `409`。

`POST /acks` は `partner_a` / `partner_b` の専用 Bearer トークンで認証する。両方省略すると受付を無効化し、片方だけ、またはトークンに重複がある設定は起動時に拒否する。本文は 1 KiB 以下の JSON `{ "delivery_id": "<UUID>", "kind": "functional" | "business", "accepted": true | false }`。認証したテナントと固定の `order-v1` 契約の送信試行だけを参照する。記録済みまたは同じ結果の再受付は `204`、他テナントまたは存在しない配送 ID は同じ `404`、同じ ACK 種別で異なる結果は `409`。機能・業務 ACK は配送状態や transport ACK を更新しない。

証明書とトークンは試験ごとに生成し、恒久保存しない。この認証はローカル専用であり、Entra や実取引先の認証・署名の代替ではない。broker と相手先は試験内の模擬処理で、実サービスへの送信は行わない。

TLC は Java と公式 `tla2tools.jar`（検証に使用したリリースは `v1.7.4`）で実行する。安全性は公平性を仮定せず、活性（INV-08）は別設定で確認する。

```bash
state_dir=$(mktemp -d)
java -Xmx1g -Djava.io.tmpdir="$state_dir" -cp /path/to/tla2tools.jar tlc2.TLC \
  -workers 2 -metadir "$state_dir/safety" \
  -config spec/tla/LocalEdi.cfg spec/tla/LocalEdi.tla &&
java -Xmx1g -Djava.io.tmpdir="$state_dir" -cp /path/to/tla2tools.jar tlc2.TLC \
  -workers 2 -metadir "$state_dir/progress" \
  -config spec/tla/LocalEdiProgress.cfg spec/tla/LocalEdiProgress.tla
```

負例は 2 番目のコマンドで `-config spec/tla/LocalEdiNoSettlement.cfg`、`-metadir "$state_dir/no-settlement"` を指定して再現する。期待する結果は TLC の終了コード `13` と `sending` に留まる反例であり、設定・構文エラーは合格扱いにしない。

このローカル試験では Azure リソースを操作していない。Azure 実行 ID と VNet 内の Entra/TLS による HorizonDB 接続は §9 に記録する。Azure Blob／Service Bus、Azure 上の HTTPS 受付・模擬配送・ACK の相関、タイムアウト時の照合と復旧は未検証。実取引先の認証・署名とプロトコル相互運用は P4 で検証する。

## 9. P2 Azure データプレーン検証計画

**状態（2026-11-27 JST）**: 最初の 2 回のネットワークエラーを修正し、3 回目で実配備と VNet 内の SQL 試験、4 回目で同一入力の再適用に成功（§9.6）。4 回目の専用 RG の削除を確認済み。サブスクリプション `67c417f3-5a13-446c-afb9-40cd87f2fdb7`、リージョン `japaneast`、4 回目は最大 4 時間・USD 10 の運用上限を適用。別の作成・片付けには新たな承認が必要。

### 9.1 先行検証: P2-SQL

対象は P1 と同じ非本番サブスクリプション `MCAPS-Hybrid-REQ-51508-2023-rifujita`、Japan East (`japaneast`)。専用 `azd` 環境 `edi-horizondb-p2-sql` と新規 RG `rg-edi-horizondb-p2-sql` のみに限定する。既存のクラスタ、ネットワーク、共有 DNS、Policy、権限は変更しない。扱うデータは 2 テナント分の合成行のみ。

| 対象 | 構成と読み取り専用の事前調査（2026-11-27 JST） |
|---|---|
| HorizonDB | P1 と同じ PostgreSQL 17、Intel Generation 1 / 2 vCore、writer 1 ノード、HA/AI/geo backup 無効、Entra-only、public access 無効、サービス管理鍵。管理 API は `2026-10-01-preview`。登録、SKU、`default_pg17` を確認。CLI の HorizonDB クォータ照会は `BadRequest`。Resource Graph と ARM で Japan East の cluster 2 件を観測（追加後は 3 件）。[公式 SKU 上限](https://learn.microsoft.com/azure/horizondb/overview/limits-in-azure-horizondb)はサブスクリプションの空き枠を示さない。provider validation は必須で、実容量は作成まで未確定 |
| 検証ランナー | Linux VM 1 台、`Standard_D2as_v5`（2 vCPU / 8 GiB）、Ubuntu 24.04 Gen2 x64 イメージ `24.04.202611170`、32 GiB Standard SSD LRS 1 本。軽量な `Standard_B2ats_v2`（2 vCPU / 1 GiB）より、パッケージ導入や Policy 由来のエージェントのメモリ余裕を優先。両 SKU に Japan East の制約表示なし。リージョン vCPU は残 93、DASv5 は残 101。SKU/イメージの掲載は割り当て可能性の保証ではない |
| ネットワーク | 専用 VNet 1、ランナー用・Private Endpoint 用 subnet 各 1、Private Endpoint 1、Private DNS zone/link/group 各 1、ランナー NIC/NSG 各 1。VM にパブリック IP を付けず、SSH を含め受信を許可しない。既定の外向きアクセスは無効。署名済み OS パッケージと CA の取得・VM agent に必要な通信のため、ランナー subnet のみ Standard NAT Gateway と外向き専用の Standard IPv4 各 1 を使用し、NSG で DB と必要な宛先・ポート以外を許可しない。NAT は FQDN フィルタではなく、短時間ラボに限る。VNet / PE / NSG / NAT / Standard IPv4 の残枠は順に 997 / 65,532 / 4,993 / 497 / 995 |
| 実行 ID と Azure Policy | 新規ユーザー割り当てマネージド ID 3 個（初期設定用 Entra 管理者 1、SQL テナント A/B 各 1）。DB ログイン用 ID に Azure RBAC は付与しない。Azure MCP の Policy 照会は `403`、CLI で Defender 関連割当 3 件を確認。対象 RG の不存在を確認済み。Policy の無効化・除外はせず、必須権限の不足や想定外のリソース／課金があれば停止する |

**費用と終了条件（承認候補）**: 最大 **4 時間**（最初の Azure リソース作成操作から）、**USD 10 の運用上限を提案**。[Retail Prices API](https://learn.microsoft.com/rest/api/cost-management/retail-prices/azure-retail-prices) と公式価格による概算は **約 USD 3 / 4 時間**。Japan East の HorizonDB 2 vCore は USD 1.65、VM は USD 0.45、[NAT](https://azure.microsoft.com/pricing/details/azure-nat-gateway/)、外向き IP、[Private Endpoint](https://azure.microsoft.com/pricing/details/private-link/) は約 USD 0.24。これに Standard SSD の利用時間・操作、[Private DNS](https://azure.microsoft.com/pricing/details/dns/)、DB とバックアップ各 1 GB 未満、少量の通信を見込む。容量・処理量は試験規模の見積もりであり課金制限ではない。税・契約差、課金の丸め、Policy による追加サービスは未算入で、USD 10 は Azure が強制するハード上限ではない。開始時に UTC の期限を記録し、完了・失敗時、遅くとも開始 3 時間で試験を打ち切って、事前に別途承認された専用 RG のみ削除に着手する。削除が 4 時間までに確認できない場合は未確定として状態を追跡し、残存リソース・課金リスクを明記する。

### 9.2 実装と開始ゲート

1. 独立した `azd` エントリポイント `labs/p2-sql/azure.yaml` を使用し、既存 P1 の既定動作を変えない。既存の HorizonDB モジュールを再利用する。Azure MCP のスキーマ検索は Entra administrator 子型を返さなかったため、[公式 ARM 定義](https://learn.microsoft.com/azure/templates/microsoft.horizondb/clusters/microsoftentraadministrators)と P1 の provider 実績を参照する。[AVM カタログ](https://azure.github.io/Azure-Verified-Modules/indexes/bicep/)に該当の HorizonDB＋VM 用 `azd` パターンはなく、新規基盤は `avm/res/compute/virtual-machine`、`avm/res/managed-identity/user-assigned-identity`、`avm/res/network/*` の該当モジュールを使用し、版を固定する。`azd -C labs/p2-sql` の専用環境だけを操作する。
2. IaC と SQL／証跡の実装は独立して進め、同じ契約で統合する。ラボ専用の SQL fixture を冪等に適用し、ローカル用 `db/migrations/0001_local_edi.sql` や trust/password 設定は流用しない。管理者 ID は初期化のみ、テナント ID は最小の DB 権限だけを付与する。同じ使い捨て VM で ID を切り替えるため、DB 認証・認可のみを検証し、実行環境間の ID 隔離は実証しない。[HorizonDB の公式文書](https://learn.microsoft.com/azure/horizondb/security/security-user-assigned-managed-identities)は非管理者のマネージド ID に対応している。トークン audience と非管理者の SQL 登録方法については、§9.6 の実測を使いつつ、実行ごとに HorizonDB 上の契約を読み取り専用で照合し、成立しなければ停止する。Flexible Server の手順をそのまま前提にしない。
3. CI では隔離したエントリポイントの lint/build とセキュリティ条件を検査する。CD は P1 の承認付き OIDC／差分照合の方針を継承し、暗黙に適用しない。実機では専用の `azd`/Azure コンテキストを使い、対象、RG の不存在、クォータ、Policy、費用を再確認し、`azd` preview と ARM provider validation / what-if を行う。想定外の追加・変更・削除、公開アクセス要求、権限やクォータの不足、未解決の費用増があれば適用しない。作成と片付けはそれぞれ明示承認を要する。

デプロイと試験が承認された場合は、既存の ARM 検証スクリプトを専用 RG と専用クラスタに対して実行する。正規接続先は HorizonDB の Overview にある writer endpoint（[Private Link の名前解決](https://learn.microsoft.com/azure/horizondb/network/concepts-network-private-link)）を使用する。DNS zone の `rw.*` の A レコードと Private Endpoint の NIC IP を照合する。ラボ VM の Run Command で `labs/p2-sql/scripts/run-in-vm.sh` を明示的に実行し、自動実行フックは使わない。引数は順に writer FQDN、期待 IP、管理 ID の名前と client ID、テナント A と B の各名前・client ID・principal ID、確認したトークン audience。トークンは VM 内で取得する。Run Command API の成功だけでは合格にせず、サニタイズ済みの SQL 試験結果を照合する。外側からの確認は同じラボの FQDN・TCP 5432 に限り、認証情報を送らない。

### 9.3 先行検証の完了 Criteria

| 観点 | 合格条件 |
|---|---|
| 経路と TLS | VNet 内で HorizonDB の正規 FQDN が Private Endpoint の IP に解決し、公式 CA と `sslmode=verify-full` で接続して TLS 1.2/1.3 を確認。誤ったホスト名と信頼できない CA は証明書検証で拒否される。ARM で public access と password auth の無効を確認し、VNet 外の Mac Studio から同じ FQDN に公開経路で SQL 接続できないことを確認する。クライアント側の通信障害と区別できない結果は合格扱いにしない |
| 認証と認可 | 2 つの非管理者 ID が各自の Entra トークンで接続し、自テナントの合成行のみを読み書きできる。トークンなしはログイン不可。テナント未設定・他テナント指定・必要権限のない操作で越境読み取りと業務効果は **0 件**。期待する行数・SQLSTATE を照合し、接続失敗や任意の SQL エラーで代用しない |
| 再現性と片付け | 同じパラメータで `azd` を再適用し、ARM の実効設定とリソース ID に意図しない差分がない。fixture 再適用でも権限と件数が増えない。証跡には試験 ID、時刻、結果、正規化した設定のみを記録し、トークン、個人情報、SQL の原文データを残さない。承認済み RG の消滅と課金対象の残存がないことを確認する |

**後続検証（別承認）**: Azure Blob／Service Bus と実行 ID を使い、合成取引の HTTPS 受付・配送・ACK および障害復旧を検証する。P2-SQL 合格だけで P2 全体を完了にしない。

#### Blob／Service Bus 縦切りの準備

当面はローカル実装・検証のみ。既存のローカル HTTPS と PostgreSQL 17 を維持し、原文ストアと broker の境界を切り出す。Azure 側の候補は Private Endpoint を備えた Blob Storage と Service Bus Premium。対象は `order-v1` の合成データ 2 テナントに限定し、前回のラボ承認は流用しない。

| 境界 | 次の完了条件 |
|---|---|
| 原文 | テナント別格納先へ条件付きで作成。重複時は保存済みバイトを照合し、保存または照合が成功した場合のみ durable receipt を作る。業務処理時の取得で欠損・不一致があれば業務効果を確定しない。同一番号・別原文の隔離を維持 |
| Broker | tenant／契約／メッセージキーに安定した `MessageId` を割り当てる。publish は broker の受理後、complete は consumer ledger と配送作成の DB commit 後だけ。応答喪失・再配信でも配送作成と送信許可は 1 件。broker の重複検出に正しさを依存させない |
| Azure 実機（別承認） | 専用の azd/Bicep 計画・費用／時限・実行 ID／RBAC・片付けを承認後、Private DNS、TLS、データアクセス拒否、合成取引の相関と障害時の二重効果 0、同一 IaC 再適用および削除を確認 |

次の専用ラボでは、Blob はテナント別コンテナーに書き込み／読み取り用マネージド ID をスコープし、Service Bus はテナント別キューに [Data Sender／Data Receiver](https://learn.microsoft.com/azure/service-bus-messaging/authenticate-application) を機能別にスコープする。アカウント共有鍵・SAS・公開アクセスへのフォールバックは設けない。Blob [条件付き PUT](https://learn.microsoft.com/rest/api/storageservices/specifying-conditional-headers-for-blob-service-operations) と Service Bus [Peek-Lock／settlement](https://learn.microsoft.com/azure/service-bus-messaging/message-transfers-locks-settlement) に対応させる。broker には `tenant`、`agreement`、`message_key` だけを載せ、原文や業務データ、認証情報は載せない。受信側はキューの割当から期待テナントを決め、本文と `MessageId` を照合する。無効メッセージを正常完了にはせず、隔離または DLQ への移動を運用証跡とする。

`azure-blob` 機能で `BlobRawStore::new(tenant, account, managed_identity_client_id)` を使用できる。公式 [Azure Blob Storage Rust SDK](https://docs.rs/azure_storage_blob/) で `raw-a`／`raw-b` の一方に固定し、Tokio の blocking pool から `Session::receive_with_store`／`apply_with_store` に渡す。20 KiB 以下の単一条件付き PUT、既存の場合のみ照合、取得時のサイズ・SHA-256 確認を行う。既存のローカル HTTPS バイナリはこの機能を使わない。SDK の模擬 HTTP 試験は `cargo test --locked --features azure-blob --lib` で再現できるが、Azure 内のマネージド ID 認証や Private DNS は未検証。

`edi-p2-broker`（`service-bus` 機能）は、[公式サポート対象](https://learn.microsoft.com/azure/service-bus-messaging/service-bus-messaging-overview#client-libraries)の Python SDK を子プロセスとして起動し、Rust の outbox／consumer 台帳につなぐ。認証はテナント・送受信別の UAMI、通信は証明書検証付き AMQP over WebSockets。子プロセスとは上限付きの標準入出力フレームで通信し、待受ポートを開かない。`publish` は未公開 outbox を最大 16 件処理し、broker の受理が確認できた行だけ公開済みにする。`consume` は Peek-Lock で最大 1 件を受け、DB commit 後だけ complete する。不正なエンベロープと他テナントのメッセージは DLQ に送り、outbox がない場合や DB エラーは未完了のまま返す。応答が不明な場合はエラーとし、再実行でも `MessageId` と台帳で重複効果を防ぐ。[実行手順](../labs/p2-messaging/README.md#rust-outbox-integration)。

既定の worker はローカル Unix socket の `edi_local` に接続する。Service Bus の実行 ID は専用の Azure VM 上の IMDS を前提とし、Container Apps の ID エンドポイントには未対応。常駐スケジューリングと Azure 上での SDK・業務処理の結合試験は未実施。次の結合ゲートでは、2 テナントの同じキーで receipt・Blob・HorizonDB の効果台帳・outbox・broker・配送 ID・HTTPS ACK を相関させる。受理応答喪失、commit 後の settlement 失敗、非冪等先への配送結果不明を個別に注入し、二重業務効果・配送試行の重複・`UNKNOWN` 自動再送をそれぞれ 0 件とする。新規 Azure 配備には別の承認が必要。

##### HorizonDB アプリ接続（P2 ローカル準備、2026-11-27 JST）

既存の P2 実装計画の範囲で、Rust の非管理者接続を Entra と証明書検証付き TLS に対応させた。ローカル socket の挙動は維持し、TLS 不成立・テナント不一致時は処理しない。Azure 上の新規配備・データプレーン試験は別承認であり、今回は実施していない。

[実行手順](../labs/p2-sql/scripts/README.md#p2-application-runtime-local-preparation)では、`horizondb` 機能で正規 writer FQDN と公式ルート CA を使い、[非管理者 UAMI](https://learn.microsoft.com/azure/horizondb/security/security-user-assigned-managed-identities)から取得した短命トークンを TLS 確立後の PostgreSQL 認証にだけ使う。`edi_p2` の `edi_tenant_a` / `edi_tenant_b` に固定し、パスワード・別 ID・暗号化なしの接続には切り替えない。Entra principal の登録と object ID 照合は管理用経路で実施し、DDL は専用 DB に限定する。テナント間で VM とアタッチ済み UAMI を分け、片方のゲストから他方のトークンを取得できる構成にしない。

`edi-local-gateway --azure-p2` はループバックの HTTPS で指定テナントだけを受け付け、Blob に原文を保存して HorizonDB に receipt を記録する。`edi-p2-apply` が同じ原文を読み、フェンスを確認して効果と outbox を確定する。`edi-p2-broker --horizondb` は同じ DB に接続して relay と consumer 台帳への確定を行う。配送と HTTPS ACK の接続手順は次節、専用 azd/Bicep と実機承認は結合ラボ計画に記す。

Mac Studio のローカル試験では、模擬 PostgreSQL の SSLRequest に続いて TLS 1.2/1.3 を確立し、ホスト名不一致・未信頼 CA・平文への切替を拒否した。SSLRequest、TLS、認証の各応答が停止した場合も接続はタイムアウトする。SDK の IMDS リクエストは模擬 transport で対象 ID／audience を照合した（`cargo test --locked --features horizondb --lib horizondb::tests`）。`bash scripts/test-edi-local.sh --p2-schema` で使い捨て PostgreSQL 17.12 を起動し、対象外 DB と未登録ロールの拒否、無関係なロールの `CONNECT` 拒否、2 テナントに同じキーを登録したときの RLS を確認した。`--azure-p2` のループバック HTTPS でも、他テナントの注文用・ACK 用の資格情報はデータプレーンへ接続する前に `401` となる。これらの試験は Entra の実トークンを使わない。

結合ラボの公開経路の負例では、`publicNetworkAccess` を有効化して比較しない。VNet 内の正規 FQDN／Private Endpoint 接続を正例にし、VNet 外の検査点は許可済み TCP 5432 対照への疎通も測る。拒否元を特定できないタイムアウトは引き続き未判定とする。

##### 合成相手先への配送（P2 ローカル準備、2026-11-27 JST）

既存 P2 の範囲で、配送許可を確定してから試験用 HTTPS 相手先に送信する経路を追加した。応答が確認できなければ `UNKNOWN` とし、自動再送しない。専用 Azure 結合ラボの作成・実機試験は引き続き別承認とする。

`edi-p2-dispatch`（`partner-https`）は配送試行 UUID を DB に commit してから、信頼したラボ CA で検証した `https://127.0.0.1:<port>/deliveries` へ outbox のバイト列を 1 回だけ送信する。`204` と同じ UUID の応答ヘッダーがそろった場合だけ transport ACK を記録する。プロキシ、リダイレクト、再試行は許さない。模擬相手先は UUID と受信バイト列の SHA-256 をディスクに記録してから応答するか、再現用に応答せず切断する。送信プロセスが処理途中で停止した場合は停止を確認した運用者が `--mark-interrupted-after-stop` で `UNKNOWN` に移し、配送には戻さない。詳細は[実行手順](../labs/p2-sql/scripts/README.md#synthetic-https-delivery)。

Mac Studio の使い捨て PostgreSQL 17.12 で `bash scripts/test-edi-local.sh --p2-delivery` が合格した。2 テナントそれぞれで、正常応答と相手先記録後の応答喪失を試験。相手先の記録は計 4 件で、すべて DB の UUID・outbox の SHA-256 と一致した。同じメッセージの再配信・配送コマンド再実行による二重業務効果、二重配送試行、`UNKNOWN` 自動再送は 0 件。応答喪失時の functional ACK は正しいテナントだけが登録でき、transport ACK は作成されなかった。停止済み試行の手動照合は既存 UUID を維持し、相手先への要求は 0 件。不正な送信先は試行作成前に拒否し、信頼外 CA は送信先での受付なしに `UNKNOWN` となった。broker と原文ストアはそれぞれ模擬境界とローカルファイルを使用しており、Azure 上での結合成立は未確認。

##### P2 結合ラボ計画（初回配備済み、2026-11-27 JST）

**承認対象**: 過去の単体ラボと同じサブスクリプション `67c417f3-5a13-446c-afb9-40cd87f2fdb7` の Japan East に、新規専用 `rg-edi-horizondb-p2-e2e`。`order-v1` の合成データ 2 テナントのみ。作成開始から最大 4 時間、計画上限は **USD 15（税・契約差を除く）**を提案する。21:54 JST に計画とローカルの IaC／試験実装を承認済み。作成・実機試験・同一入力再適用は検証結果を示して別承認。削除もこの RG に限って別承認を得る。過去ラボの承認や本書先頭の `Validated` は適用しない。

**構成**: HorizonDB PostgreSQL 17 Intel Gen 1 writer 2 vCore × 1、Service Bus Premium 1 MU × 1（キュー 2）、Blob StorageV2 `Standard_LRS` × 1（コンテナー 2）。VM は `Standard_D2as_v5`／Ubuntu 24.04 x64／32 GiB Standard SSD をテナント別に 2 台と初期化用 1 台。UAMI は計 11 個。初期化 VM には Entra 管理用 1 個だけ、各テナント VM には自テナントの DB・Blob 読み書き・Bus 送受信用の 5 個だけをアタッチする。同じ VM 内の役割分離は RBAC のスコープ確認であり、プロセス間で UAMI を隔離するものではない。

専用 VNet に runner・PE サブネット、Private Endpoint 3 本、Private DNS ゾーンと VNet link 各 3～4。DB 5432 は HorizonDB PE の IP に限定し、Blob／Bus は HTTPS でプライベート経路を使う。VM への受信はすべて拒否し、VM に公開 IP を付けない。NAT と送信専用 Standard IPv4 を各 1 付け、VM Agent とビルド依存取得のための送信 TCP 443 を許可する。NSG の Internet:443 は宛先 FQDN を制限しないため、本番の送信先制御を証明しない。注文／ACK と合成相手先は各テナント VM のループバックのみ。公開データアクセス、DB パスワード、Blob 共有鍵／匿名アクセス、Bus ローカル認証と信頼済みサービスのバイパスは無効。共有 VNet／DNS、サブスクリプションの feature／provider 登録、Policy は変更しない。

| 事前確認（21:46 JST 時点からの読み取り） | 現在 → 作成後 |
|---|---|
| 対象と Policy | `az group exists=false`。Azure MCP は一般・IaC・CI/CD 指針を取得済み。Policy MCP は `403`、同一サブスクリプションの CLI では Defender 系 3 件（既定 enforcement）を確認。免除は作らず、Provider validation と what-if で対象への影響を判断 |
| VM とイメージ | Japan East の `az quota`: 全体 vCPU 56 → 62 / 101、DASv5 0 → 6 / 101。`Standard_D2as_v5` に SKU 制約なし。`Canonical:ubuntu-24_04-lts:server:24.04.202611170` は x64／Gen2。クォータは瞬間的な在庫を保証しない |
| ネットワーク | `az network list-usages`: VNet 3 → 4 / 1,000、NAT 3 → 4 / 500、Standard IPv4 4 → 5 / 1,000、PE 3 → 6 / 65,536。ARG の Private DNS は 3 → 6–7 / [1,000](https://learn.microsoft.com/azure/dns/private-dns-privatednszone#limits) |
| Blob／Service Bus | Storage ネイティブ usage は 2 → 3 / 250。Service Bus の `az quota` は `BadRequest`。ARG で Japan East の namespace 0 → 1、[公開上限](https://learn.microsoft.com/azure/service-bus-messaging/service-bus-quotas)は 1,000。Premium の空きは未確認 |
| HorizonDB | `az quota` は `BadRequest`。ARG で Japan East の cluster 3 → 4。`2026-10-01-preview` の Capabilities は PostgreSQL 17／Intel Gen 1／2 vCore を返したが、割当上限・空きは未確認。使用する 6 provider は登録済み。実行直前に再照合し、DB／Bus の容量は Provider validation と承認後の作成結果で判定 |

**費用試算（USD、4 時間）**: [Retail Prices API](https://learn.microsoft.com/rest/api/cost-management/retail-prices/azure-retail-prices) の Japan East 単価で HorizonDB compute `0.206406 × 2/h`、Bus `0.9275/h`、VM `0.112 × 3/h`、IPv4 `0.005/h`。[NAT](https://azure.microsoft.com/ja-jp/pricing/details/azure-nat-gateway/) `0.045/h` と [Private Link](https://azure.microsoft.com/ja-jp/pricing/details/private-link/) `0.01 × 3/h` の公開参考単価を加え、時間課金は約 USD 7.03。3 ディスク、DB データ／ログ 100 GB、無料枠超過バックアップ 100 GB、Blob 1 GB を仮置きし、730 時間換算で約 USD 0.27。DNS 4 ゾーンは保守的に 1 か月分 USD 2、NAT 5 GB・PE 1 GB と少量の操作／転送に約 USD 0.34。合計 **約 USD 9.63**、時間課金が 1 時間延びる想定で **約 USD 11.39**。容量・転送量は見積もりの仮定で、上限額や `expiresAt` タグは Azure の強制停止を意味しない。開始から 3 時間で試験を打ち切り、残り 1 時間を片付けと残存確認のために確保する。

| 順序 | 手順と判定 |
|---|---|
| ローカル準備 | `labs/p2-e2e/` に専用 azd/Bicep と試験を置く。既存 HorizonDB と messaging の定義を再利用し、共有・単体ラボの構成を変えない。CI で Azure 認証なしに Bicep lint/build、ARM のスコープ／公開アクセス／ID の厳密な構成ゲートと負例、ゲスト試験のローカル再生を行う。GitHub 上の OIDC/CD 実行は環境設定・承認が別途必要 |
| `foundation` | RG、UAMI 11 個、private-only の Bus 名前空間とネットワークルールのみ。専用 `AZD_CONFIG_DIR` を使用。`azd provision --preview --no-state`、ARM Provider validation／what-if で未確定・範囲外差分 0 件を確認し、承認後に適用。ARM から全 UAMI の object/client ID、Bus の `serviceBusEndpoint` と `requiredZoneNames` を取得。DNS 設定や ID を推測しない |
| `full` | 実 ID と DNS 要求値を照合し、VNet／NAT、HorizonDB、Blob、キュー／エンティティ RBAC、全 PE、各 VM を追加。`foundation` の資源は既存参照とし、同一 RG 内の正当な追加だけを別の preview、Provider validation／what-if で許可。ARM で実際の ID 割当、全 PE の `Approved`、サービス側の公開無効を照合。VM から正規 FQDN が割当 PE に解決されること、CA／ホスト名を検証する TLS を確認 |
| 構成の安定性 | `snapshot-arm.py --fingerprints-out` で、集約指紋・インベントリ・項目別ハッシュを `0600` の別ファイルに保存する。初回配備直後と配備・Policy の書き込みが落ち着いた後で比較し、再適用の直前・直後も採取する。差分はリソース ID と項目に絞って ARM で確認し、値は証跡ファイルに保存しない。未説明差分があれば基準を上書きせず停止 |
| ゲスト準備 | [Azure VM Run Command](https://learn.microsoft.com/azure/virtual-machines/linux/run-command) を VM ごとに直列、別 VM では並列とする。秘密値を含まない許可リスト方式のソースだけをサイズ制限付きで渡し、ゲストで SHA-256 を照合する。転送サイズ・時間は先に試験し、公開アーティファクトや受信許可には切り替えない。Ubuntu x64 上でバージョンを固定して `cargo --locked` と隔離 Python 環境を使う。CA、鍵、合成資格情報は各 VM で生成または信頼済み配布元から検証して取得し、Run Command の入力／出力に秘密値を入れない。SQL は専用初期化 VM で信頼済み `pgaadauth` と role mapping、`CREATEDB`／`CREATEROLE` を照合してから `edi_p2` を初期化する。既存状態や権限が不一致なら中止 |
| 結合試験 | 下記の試験判定ごとに成功／拒否を記録する。同一入力で再 preview し、`azd provision --no-state` で実際に再適用。正規化した資源 ID・関連設定・8 件のロール割当を前後で比較し、同じ既存取引の再入力と新規キーの取引を再試験する。タイムアウトを失敗／成功の証拠にせず、Run Command の出力上限内に明示的な判定を残し、不明なら中止 |
| 片付け | 実行が終了したこと、対象 subscription／RG／タグ、資源一覧を確認して、別承認の専用 RG のみ削除。ARM の RG 不在と ARG の RG／資源 0 件を記録する。期限、権限、範囲に問題があれば止め、残存と課金の可能性を報告 |

**試験判定**: 2 テナントに同じキーの注文を入れ、receipt・Blob のハッシュ・HorizonDB 効果台帳・実キューの `MessageId` と consumer 台帳・配送 UUID／outbox の SHA-256・別資格情報による HTTPS ACK をテナントごとに相関する。試験用アダプターで実キュー受理後に worker への publish 結果を返さず、安定 ID を再使用しても効果が増えないことを確認する。DB commit 後の settlement では、complete 前に停止してロックを失効させるケース（実キューで再配信）と、complete 成功後に worker への結果を返さないケース（キューに残存なし）の両方を確認する。結果喪失を注入する位置は SDK と worker の間であり、Azure ネットワーク障害の再現ではない。合成 HTTPS で相手先記録後の応答喪失と送信プロセス停止を別々に試し、二重業務効果、二重配送試行、`UNKNOWN` 自動再送をそれぞれ 0 件とする。DB RLS、他テナントの Blob／キュー権限と ACK、他テナントの IMDS トークン取得の拒否を実測する。

**公開経路の負例は別ゲート**: 今回の構成には公開 TCP 5432 の対照を含めない。VNet 外の検査点から、所有者が許可した対照の TCP 5432 到達と、同じ検査点から DB の公開経路が拒否されることを確認するまで P2 全体は未完了。公開アクセス有効化、無許可の対照への接続、タイムアウトだけでの合格は認めない。

専用の [azd/Bicep とゲスト試験コード](../labs/p2-e2e/README.md)を追加し、追加承認の範囲で初回配備と管理プレーン照合まで完了した（§7）。2026-11-28 01:13:32 JST の試験打切り時刻、02:13:32 JST の期限を超過。結合試験・再適用は未実施のまま、同日 10:16 JST に別承認で片付け完了。次回の実機試験は、新しい期限・費用枠・片付け承認を配備前に確定し、後から適用される Policy／Defender の構成も含めて再検証する。差分を通すために Policy を無効にしない。

**2026-11-27 22:11 JST 以降の追加承認**: `MCAPS-Hybrid-REQ-51508-2023-rifujita`（`67c417f3-5a13-446c-afb9-40cd87f2fdb7`）、Japan East の専用 RG に `foundation` の 14 件を作成。Service Bus の概算は USD 0.93/時。

**2026-11-27 22:21 JST 以降の追加承認**: 同一 subscription、リージョン、専用 RG で `full` の新規 42 件のみ作成可。適用直前に `foundation` と差分を再照合する。ラボ全体の 4 時間概算は USD 9.63。ゲスト実行、再適用、削除は承認範囲外。

**2026-11-28 再実行の承認対象**: 同一 subscription `67c417f3-5a13-446c-afb9-40cd87f2fdb7`、Japan East、専用 `rg-edi-horizondb-p2-e2e` のみ。既存トポロジーの `foundation` 14 件・`full` 42 件に限り、毎回の Provider validation と正確な what-if を通して作成する。期限は最初の作成から最大 4 時間、試験打切りは 3 時間、残りを片付けに確保する。費用額による中止条件は設けない。合成データ 2 テナントの VM Run Command、両テナント初回合格後の同一入力 1 回再適用と再試験、成功・失敗・時間切れ時の当該 RG と子リソースの削除を承認対象とする。Policy による追加を直接照合し、未説明の変更、範囲外操作、稼働停止措置、公開化、異常なゲスト結果を検出したら新規書き込みを止める。VNet 外の TCP 5432 対照、共有設定の変更、Policy の無効化や停止措置の回避は対象外。

**再実行の承認・準備**: 同日 10:21 JST 以降に上記対象と、成功・失敗・時間切れ時の専用 RG 削除を一括で明示承認済み。試験打切りは 13:22:54 JST、期限タグは 14:22:54 JST。Azure CLI で対象 RG の不存在、Japan East の追加 6 vCPU（全体 8 / 101、DASv5 0 / 101）とネットワークの余裕、ピン留めした Ubuntu x64/Gen2 イメージと VM SKU、利用する provider 登録、Defender の Policy 割当 3 件を確認。Azure MCP の azd スキーマ、Bicep 0.49.2 lint/build、静的構成/RBAC ゲート、`azd package` と合成ゲストの許可リストバンドル生成は成功。

**P2 残ゲートの計画と承認（2026-11-28 11:35 JST）**: ユーザーは P2 に必要な Azure リソースの作成・削除を承認。対象を既確認の subscription の Japan East、同じ `rg-edi-horizondb-p2-e2e` と、対照専用の `rg-edi-horizondb-p2-public-control` に限定する。前者は既存 azd/Bicep の段階配備、後者は別 azd/Bicep の時限構成とし、どちらも正確な Provider validation、完全な what-if、終端での片付けを必須にする。既存の Policy や共有リソースは変更しない。

1. **結合ラボ**: 初回配備直後とプラットフォーム更新の収束後に構成指紋・項目別ハッシュを比較し、変化があれば ARM と変更履歴で特定する。両テナントの新規結合試験を合格させ、同一入力・範囲の差分を説明できる場合にのみ、1 回の再適用を実行する。前後の構成指紋・厳密な権限／接続と、既存取引の再送および新規取引を確認する。
2. **外部経路対照**: HorizonDB の VNet とピアリングせず Private DNS も共有しない検査点から、合成 TCP 5432 リスナーと HorizonDB の正規 FQDN を照合する。対照の受信は検査点の専用送信元 `/32` から TCP 5432 のみに限定し、HorizonDB の公開アクセスは無効のままにする。正の対照は同じ検査点から公開 IPv4 宛ての合成応答を確認する。公開 DNS と実際の接続結果を記録し、対照失敗・DNS 障害・単独の TCP タイムアウトを DB 側拒否とみなさない。第三者宛ての TCP 試験は行わない。
3. **終了**: 各ラボの最初の作成から 3 時間で試験を打ち切り、4 時間までを片付け確認に確保する。停止措置を回避しない。対象タグ・RG・子リソース・終端状態を照合し、専用 RG だけを削除して ARM と Resource Graph の 0 件を確認する。

**新しい `foundation` の検証手順（azd/Bicep）**: 現在の Azure CLI 認証・サブスクリプションと対象 RG の不存在、隔離 azd 環境、`azure.yaml` スキーマ、Bicep lint/build、静的構成と RBAC なし、`azd package`。新期限の `azd provision --preview --no-state`、ARM Provider validation／完全な what-if を行い、予定どおりの `Create` 14 件のみを許可する。Docker/Aspire は対象外。ゲスト環境・再適用・対照の判定とは分ける。

**新しい `full` の検証手順（azd/Bicep）**: 同一の隔離環境と Bicep コンパイル結果に、`foundation` の実 bootstrap object ID と Service Bus `requiredZoneNames` をバインド。既存の ID と名前空間に意図しない RBAC・キュー・トピックや書き込みがないことを確認し、`azd provision --preview --no-state`、Provider validation／完全な what-if、生成 ARM/RBAC ゲートを実行する。作成は承認済みの専用リソースのみ。

**外部経路対照の検証手順（azd/Bicep）**: [別の時限ラボ](../labs/p2-public-control/README.md)で `addresses`（RG と未接続 Standard IPv4 2 個）を先行し、`full` で 2 つの非接続 VNet／NSG／NIC／VM を実 IP にバインドする。前者は VM・通信設定なし。後者は受信許可を合成リスナーの TCP 5432 と対照用送信元 `/32` だけに限定する。Azure MCP の azd スキーマ、Bicep lint/build、静的構成と RBAC なし、ローカルの合成試験、認証・SKU・Policy、各段階の azd preview と独立の ARM Provider validation／what-if を必須とする。Docker/Aspire は対象外。

**All validation checks pass（P2 外部経路対照 `full`、azd/Bicep）**

- [x] 隔離 azd 環境、承認先、対象 RG と未接続 IPv4 2 個、HorizonDB の公開無効・正規 writer 名・公開 IPv4 の実照合。
- [x] Bicep lint/build とテンプレート照合、静的 RBAC なし、合成試験、`azd package`。
- [x] `full` の azd preview、独立の ARM Provider validation／完全な what-if、承認入力・資源と NSG ルールの完全一致（§7）。
- Docker、Aspire、アプリ配布は本段階の対象外。

**All validation checks pass（P2 E2E `foundation`、azd/Bicep）**

- [x] azd の版、`azure.yaml` スキーマ、隔離した環境設定、CLI 認証、対象 subscription／region。
- [x] `foundation` の azd preview、ARM Provider validation／what-if、Policy 照合（§7）。
- [x] Bicep lint/build と ARM 構成ゲート、静的 RBAC 照合、ゲストバンドルとローカル試験（§7）。
- [x] `azd package`。このラボには azd アプリサービス、Docker、Aspire の構成がないため、それぞれの専用検査は対象外。

- [x] `full` の azd preview、ARM Provider validation／what-if を `foundation` の実 ID と DNS 要求値で実施（§7）。これは読取結果であり、作成には別途承認と適用直前の再照合を要する。

**All validation checks pass（P2 E2E `full` 初回作成のみ、azd/Bicep）**

- [x] 隔離 azd 環境、承認先、`foundation` の実 ID・DNS・インベントリ、Policy、`azd package`。
- [x] Bicep lint/build、静的 ARM/RBAC ゲート、`full` の azd preview、ARM Provider validation／what-if で承認済み差分と一致（§7）。
- Docker、Aspire、アプリ配布は本段階の対象外。

**All validation checks pass（P2 E2E `full` 同一入力再適用、azd/Bicep）**

- [x] 両テナントの新規ゲスト試験、初回テンプレート・8 入力と構成基準を照合。
- [x] azd preview、独立の ARM Provider validation／完全な what-if 2 回、静的構成と 8 件のロールを照合。
- [x] 事前の項目別 ARM ハッシュを再取得。Service Bus の `accessedAt` を除き一致し、元の集約ハッシュも再現できた。Provider 差分を承認済み構成と事前の実値に照合（§7）。
- Docker、Aspire、アプリ配布は本段階の対象外。

**実機完了 Criteria の未達項目**

- **結合ラボ再試験の作成・削除承認（2026-11-28 13:34 JST）**: §9 の既確認のサブスクリプション、Japan East、専用 `rg-edi-horizondb-p2-e2e` のみ。既存 azd/Bicep を使い、`foundation` → `full` → 両テナント初回 → 同一入力を 1 回再適用 → 両テナントの再送と新規取引の順で検証する。試験打切りは初回作成から最大 3 時間、期限は最大 4 時間。終了・停止時はこの RG のみを削除する。外部対照ラボは今回再作成せず、共有設定の変更や Azure サポートへの送信は対象外。

**All validation checks pass（13:34 JST 承認枠、P2 E2E `foundation`）**

- [x] azd の版・Azure MCP スキーマ・隔離した azd 環境、CLI 認証と subscription／region。
- [x] `foundation` azd preview、独立の ARM Provider validation／what-if、Policy 照合。
- [x] Bicep lint/build、静的構成と `foundation` の RBAC なし、ゲストバンドル生成と検査、`azd package`。
- Docker、Aspire、アプリ配布は対象外。

**All validation checks pass（13:34 JST 承認枠、P2 E2E `full` 初回作成のみ）**

- [x] 隔離した azd 環境、承認先、`foundation` の実 ID・DNS・インベントリ、Policy、`azd package`。
- [x] Bicep lint/build、静的 ARM/RBAC ゲート、`full` の azd preview、独立の ARM Provider validation／what-if。
- Docker、Aspire、アプリ配布は対象外。

**All validation checks pass（13:34 JST 承認枠、`full` 同一入力再適用 1 回のみ）**

- [x] 初回の配備・安定読戻し、2 テナントの初回実機試験、隔離 azd 構成とテンプレート・入力・基準指紋。
- [x] azd preview、独立の ARM Provider validation／完全な what-if 2 回、全差分と実効 RBAC の照合、適用前の時刻実値と指紋の封印。
- Docker、Aspire、アプリ配布は対象外。

**再試験・公開経路の完了判定**

- [x] 再適用後の構成と 2 テナントの再送・新規取引。読み取り専用時刻のみを対象 ID・項目・時間窓で照合し、適用前と初回基準の指紋を再現した。生の証跡を保持し、権限・設定や未説明の差分は除外していない。既存 6 件の二重業務効果・二重送信は 0、新規 2 件は ACK まで合格。前回の試験は遡及合格にしない（§7）。
- [x] 今回の結合専用 RG の削除、ARM／Azure Resource Graph での残存 0 件、隔離 azd 環境の停止。
- [ ] HorizonDB 公開経路の拒否の特定。今回の対照と TCP タイムアウトを合格にせず、Azure 側の ingress 証跡または同等の証明を取得する。公開有効化や同じタイムアウトの再観測で代替しない。

**公開経路の照会（起票済み・回答待ち）**: [HorizonDB の公式仕様](https://learn.microsoft.com/azure/horizondb/network/concepts-network-private-link#private-endpoints-and-public-access)は `publicAccess=Disabled` で Private Endpoint のみを許可するが、個別の TCP 試行の処理結果までは示さない。[Azure Monitor の公開カテゴリ](https://learn.microsoft.com/azure/azure-monitor/reference/supported-logs/microsoft-horizondb-clusters-logs)に公開 ingress 拒否専用ログはなく、[集計指標 `FailedConnections`](https://learn.microsoft.com/azure/azure-monitor/reference/supported-metrics/microsoft-horizondb-clusters-metrics#category-errors)では接続単位で照合できない。

- **保存済みの照合情報**: 2026-11-28 `03:16:03–03:16:34 UTC` は送信側 Run Command の開始・返却時刻であり、TCP パケットの時刻ではない。クライアントの生の結果を、配備時のクラスタ ID、正規 FQDN、送信元・宛先 IPv4 と照合した。合成対照は前後とも成功し、受信側も正しい送信元への応答 2 件を記録。writer は TCP 5432 への接続呼び出し 1 回が 4 秒でタイムアウトし、送信元の一時ポートは未記録。ARM の再確認は `03:16:41 UTC`。照会の下書きと照合値は分けてローカルに保存し、照合値や生ログはリポジトリに追加していない。
- **起票（2026-11-28 15:12:13 JST）**: 別途承認後、対象サブスクリプションで [Azure Support REST API](https://learn.microsoft.com/rest/api/support/support-tickets/create?view=rest-support-2024-04-01) に `Azure HorizonDB` → `Connection to Server / ERROR: could not connect to server: Connection timed out` の技術ケースを 1 件送信。SR 番号と `Open` を読戻し確認した。重要度は `minimal`、高度な診断収集は `No`。照合に必要な値のみを送り、生ログの添付、新規プローブ、公開化、リソース変更は行っていない。ケース控えはローカル証跡に保存した。
- **再確認（2026-11-29 21:01 JST）**: 既存ケースは `Open`／`Minimal`。API で取得できた通信メタデータは起票時刻の 1 件のみ。対象 TCP 試行に対応する回答は確認できていない。追加送信や再試行は行っていない。
- **受付回答の確認（2026-12-01 14:31 JST、読み取りのみ）**: 既存ケースは `Open`／`Minimal`。11 月 30 日付の受付回答では、調査開始と 12 月 3 日 17:30 JST までの次回連絡予定を確認した。対象試行の Azure 側処理結果はまだ報告されていない。返信、追加資料の送付、再試行は行っていない。
- **回答の判定**: 保存済みの Azure 側証跡が対象試行に対応し、公開アクセス無効による拒否・破棄の実施箇所と理由を特定できた場合のみ合格。仕様の説明だけ、他の経路での停止、照合不能・証跡なしは未達のままとする。

##### Blob／Service Bus 単体ラボの構成（結合ラボとは別）

[専用 azd/Bicep ラボ](../labs/p2-messaging/README.md)は `namespace` で Service Bus Premium 1 MU を作成し、`full` で StorageV2 `Standard_LRS`、`raw-a`／`raw-b`、`outbox-a`／`outbox-b`、エンティティ単位の RBAC、PE、VNet、DNS ゾーンおよび VM を揃える。キューは重複検出 10 分、ロック 1 分、TTL 1 時間、最大配送 5 回、期限切れ時 DLQ。セッション順序はこの合成取引では要求しない。Service Bus の `requiredZoneNames` を ARM で読み、必要な legacy／partitioned DNS ゾーンだけを作成する。

Infrastructure CI は Bicep の lint/build と生成 ARM の構成ゲートを実行する。Bicep 0.49.2 で既存 P1/P2-SQL ステップとともにローカル再生し、Blob の共有鍵／匿名アクセス、Service Bus のローカル認証／信頼済みサービスのバイパス、PE への意図しない RBAC 付与の負例 5 件を拒否した。Azure の Provider validation と what-if は §7 に記録する。このラボの GitHub 上の CD は未実施。

実機承認前に、専用 azd エントリポイントで VNet／DNS／実行 ID をバインドし、Service Bus Premium の実容量と時間課金込みの上限を確認する。[Azure Retail Prices API](https://learn.microsoft.com/rest/api/cost-management/retail-prices/azure-retail-prices) の Japan East 価格（2026-11-27 JST）では Premium Messaging Unit 1 個が USD 0.9275/時（4 時間なら USD 3.71）。これは Service Bus だけの参考値で、DB・VM・ストレージ・ネットワーク・税は含まず、承認額でもない。作成と削除を別承認とし、Provider what-if で専用スコープ外や未説明の変更が 1 件でもあれば停止する。Azure MCP の同一サブスクリプションの Policy 読み取りは `403`、Azure CLI で Defender 系の割当 3 件を確認した。Policy 免除は作らない。ローカルの `trust` 接続や HTTPS ラボ用資格情報は Azure へ持ち込まない。

##### Blob／Service Bus 実機試験計画（2026-11-27 JST）

**作成・プロバイダー登録承認済み**: 2026-11-27 JST に `MCAPS-Hybrid-REQ-51508-2023-rifujita` (`67c417f3-5a13-446c-afb9-40cd87f2fdb7`) の Japan East、未作成の `rg-edi-horizondb-p2-messaging` の 4 時間・計画上限 USD 15 の実機試験と、サブスクリプション単位の `Microsoft.ServiceBus` 登録を個別に承認済み。登録は専用 RG 削除後も残る。DNS feature は変更しない。この試験には既存 SQL ラボの `Validated` を適用しない。

`az provider register --namespace Microsoft.ServiceBus` は確認済みのサブスクリプションだけで実行し、`Registering` から `Registered` に到達。10:46:46 UTC にラボ RG の不存在を再確認。19:47 JST に今回の専用 RG のみ、完了・失敗・時間切れで削除する承認を受領。

**対象**: データプレーン試験第一段階。既存の Rust コアや SQL ラボを変更せず、新規 Blob／Service Bus に合成 `order-v1` 2 テナントの SDK プローブを実行する。条件付き PUT と原文照合、同じ `MessageId` の再送、Peek-Lock での再配信と complete、他テナントおよび異なる操作の拒否を確認する。SDK プローブは Python の公式 Azure SDK と UAMI を使い、Rust 実行ファイル・HorizonDB・HTTPS/ACK の Azure 上の結合成立はこの段階の合格に含めない。

| 作成対象 | 予定と確認 |
|---|---|
| 専用 RG、StorageV2 `Standard_LRS` 1、Service Bus Premium 1 MU × 1 | Azure CLI で対象 RG 不在を確認。Japan East の既存ストレージ 2（アカウント上限 250）、Service Bus 名前空間 0（[公式上限](https://learn.microsoft.com/azure/service-bus-messaging/service-bus-quotas) 1,000、`az quota` は `BadRequest`）。Premium 実容量は Provider validation と作成結果で判定。各サービスのエンティティは 2 個 |
| `Standard_D2as_v5` × 1、32 GiB Standard SSD、NIC、VNet、2 サブネット、NSG | 地域 vCPU 56/101、DASv5 0/101 のうち 2 を使用。SKU の制約なし、前回の Ubuntu イメージも利用可能。VM に public IP、受信許可、パスワード認証は付けない。運用は Azure VM Run Command のみ。依存パッケージ取得と Azure VM Agent 用の送信 HTTPS に限り、NAT と送信専用 public IP を各 1 付ける |
| Private Endpoint 2、DNS ゾーン・VNet link 各 2–3、zone group 2 | 既存 VNet 3/1,000、NAT Gateway 3/500、PE 4/65,536、Private DNS ゾーン 4/1,000 に加えて新規ラボ内に作成。Service Bus が返す `requiredZoneNames` と `serviceBusEndpoint` を確認して legacy／partitioned DNS の必要なゾーンのみ作成する。共有 DNS／VNet には接続しない |
| UAMI 8、データロール 8 | 2 テナント × Blob 書込／Blob 読取／Bus 送信／Bus 受信。ロールは各コンテナー／キューに限定。Blob 書込に必要な既存バイト照合の読取は同じコンテナー内のみ。単一試験 VM に全 ID を付けるため、サービス側の RBAC は検証するが、実行環境間の ID 隔離は検証しない |

**費用・時限**: 4 時間まで、計画上限 USD 15（税・契約差を除く）。Japan East の従量見積もりは Service Bus USD 0.9275/時、VM USD 0.112/時、32 GiB ディスク USD 2.40/月、NAT 用 IP USD 0.005/時。4 時間の確認済みメーターは約 USD 4.20 で、NAT 本体、Private Link、DNS、少量データ処理分を含めて上限に余裕を持たせる。この金額や `expiresAt` タグは Azure の強制上限ではない。作成後に失敗または時間切れの場合も残存状況を確認し、専用 RG の削除は別承認。MCP Policy の `403` に対し、同じ対象で Azure CLI が Defender 系 3 件を確認。免除は作らない。

今回の期限タグは `2026-11-27T14:48:34Z`。正常終了・中止時は直ちに片付け、遅くとも `13:48:34Z` までに試験を止めて削除確認の時間を確保する。

1. 専用の `labs/p2-messaging/azure.yaml` と Bicep を用意。最初の段階では公開禁止・ローカル認証禁止の名前空間を作り、Provider が求める DNS ゾーンを読み取る。次の段階で既存の名前空間設定を維持したまま VNet、原文ストア／キュー、PE/DNS、VM と RBAC を揃える。段階ごとに Provider validation と azd what-if を実行し、対象外・未説明変更が 1 件でもあれば中止。
2. VM 内の名前解決が対象 PE の IP と一致し、証明書検証付き TLS で接続すること。両テナントの許可操作を実行した上で越境と操作権限の拒否を確認する。Blob の上書き禁止と同一バイト、Bus の一意の `MessageId`、再配信、complete 後の不在を検証する。原文・認証情報を出力しない。
3. 同一入力を再度 what-if・provision し、ARM 上のリソース ID と構成、それにデータプレーン結果が維持されることを確認する。P2 全体に必要な Azure 上の receipt→原文→HorizonDB→outbox→配送→ACK と障害復旧は別のゲートとする。

**All validation checks pass（`namespace` を先に検証）**

- [x] azd 起動、Azure MCP による `azure.yaml` スキーマ検証、専用 azd environment、認証、対象 subscription・Japan East の照合。
- [x] Bicep lint/build、`azd package --no-prompt`、Policy 確認。Aspire と Docker は対象外。`namespace` にデータロール付与はない。
- [x] Azure Provider validation、完全な ARM what-if、azd preview。`full` は名前空間作成後に別途検証。
- [x] `full`: 実在する名前空間の requiredZoneNames、同じグループ・期限、配備時のみ使う SSH 公開鍵を照合し、Provider validation／完全な ARM what-if／azd preview で全変更を確認。コンテナー／キュー単位の実行 ID を静的検証。

**初回実機の調整**: RG スコープの ARM ロール一覧は親スコープの継承割当も返した。ラボの 8 ID に親スコープでの直接割当がないことを確認し、RG 以下の割当のみを期待する 8 件と厳密に比較するようランナーを修正した。ゲストの Ubuntu 24.04 には `python3-venv` がなく、署名済み `main` のみでは候補が見つからなかった。ゲスト専用の一時 APT ソースに公式 `universe` を追加した。いずれの初回失敗も SDK によるデータ操作前で、Azure のネットワークや認証構成は変更していない。

**Private Link の切り分け**: SDK 環境準備後、到達性試験が TLS の切断待ちでタイムアウトした。VM 内の独立診断で Blob／Service Bus 双方が期待する PE IP に解決し、CA とホスト名を検証して TLS 1.3 が成立した一方、アプリケーションデータを送らない接続に対する TLS 切断応答がないことを確認した。ハンドシェイク専用接続は検証後すぐ閉じるよう修正し、証明書検証や DNS 照合は維持した。ARM の両経路は `InterfaceEndpoint`、Blob Resource Health は `Available`（Azure MCP の Health／AppLens は `403` のため CLI を使用）。

**SDK 実機結果**: 各テナントで Blob の初回作成 1 件、同一原文の再作成拒否、元のバイト一致 2 回、差し替え拒否。Service Bus に同じ `MessageId` で 2 回送信して新規配送 1 件、`abandon` 後に同じシーケンス番号かつ配送回数 +1 で再配信 1 件、`complete` 後の不在を確認。Blob は越境読み取り・越境書き込み・読み取り ID での書き込みを各テナントで `403 AuthorizationPermissionMismatch`、Bus は越境送受信・送受信ロールの逆操作を各テナントで `ServiceBusAuthorizationError` として拒否した。

**再適用結果**: azd と完全な ARM what-if の差分を実効値と照合した。ロール参照、VM パラメータ、および DNS zone group・NIC の配列を解決し、構成変更がないと判断した上で、同じテンプレート／入力を再適用。ARM 投影の SHA-256 は前後とも `355bbb164a56f467baa4bc6b7012466fb84657f177744237f42371ffb15a9fe5`。再適用前後の what-if 43 件は、更新メタデータと、自動生成された 2 PE NIC の `kind`（後の what-if だけ省略、直接 ARM GET では `Regular` のまま）を除いて一致した。再適用後も Private DNS/TLS と SDK 認可の全 20 ステージが同じ結果だった。

**片付け結果**: 対象の ID・Japan East・所有者・用途・失効タグ、25 リソースの ID、全デプロイと VM Run Command の終了を確認。2026-11-27 `11:17:17Z` に専用 `rg-edi-horizondb-p2-messaging` の削除を開始し、`11:20:37Z` に ARM の `az group exists=false`、`11:20:47Z` に Azure Resource Graph の RG 0 件・配下リソース 0 件を確認した。承認期限内に片付けを完了し、別承認で行った `Microsoft.ServiceBus` の登録は変更していない。

### 9.4 準備の証跡（2026-11-27 JST）

`labs/p2-sql` の専用 `azd` 環境をローカルでのみ設定した。既存 P1 の選択は変更していない。P1/P2 の CI ステップをローカルで再生し、Bicep 0.49.2 の lint/build と ARM 構成ゲート、P2 ランナーの構文と ShellCheck を通過。P2 の構成ゲートは、VM NIC に public IP の参照を追加した負例を拒否した。隔離した PostgreSQL 17.12 では合成ロールを使い、TLS の拒否、トークンなし相当の拒否、テナント分離、再実行、権限のドリフト検出を確認。HorizonDB の Entra 連携機構は未検証。Azure の専用 RG が存在しないことを確認済み。

- [x] All validation checks pass（P2-SQL / `identities` 限定）
  - [x] 1. AZD Installation
  - [x] 2. Schema Validation
  - [x] 3. Environment Setup
  - [x] 4. Authentication Check
  - [x] 5. Subscription/Location Check
  - 対象外: 6. Aspire Pre-Provisioning Checks
  - [x] 7. Provision Preview（`identities` の `azd` / ARM 両方。`sql` は別ゲート）
  - [x] 8. Build Verification（Bicep）
  - 対象外: 9. Docker Build Context Validation、10. Package Validation（アプリなし）
  - [x] 11. Azure Policy Validation（CLI 照会と `identities` の Provider validation）
  - 対象外: 12. Aspire Post-Provisioning Checks

### 9.5 初回 what-if の未確定差分への対策

専用 RG、マネージド ID 3 個、DB・VM・ネットワークの最終構成は変えず、同じ `azd` プロジェクトの適用を 2 段階に分ける。

1. `identities`: `AZURE_P2_SQL_STAGE=identities`、`AZURE_P2_SQL_BOOTSTRAP_PRINCIPAL_ID=00000000-0000-0000-0000-000000000000`。後者はこの段階で使わない。専用 RG と専用マネージド ID 3 個だけを適用対象にする。開始前に期限と差分を再確認し、作成と片付けを別途承認する。
2. `sql`: `AZURE_P2_SQL_STAGE=sql` に切り替え、`AZURE_P2_SQL_BOOTSTRAP_PRINCIPAL_ID` に承認済み専用 RG の ARM から読んだ管理 ID の `principalId` を設定する。`azd` の `preprovision` が 3 個の ID の名前と管理 ID を照合し、不一致なら停止。完全な what-if で Entra administrator を含む差分を再確認し、未確定 0 件と追加の作成承認が揃ってからのみ適用する。既存の ID を利用し、SQL 段階で作り直さない。最初の作成の直前に `AZURE_LAB_EXPIRES_AT` を更新し、両段階と再適用で同じ期限を使う。4 時間を延長しない。

**ロールの静的確認**: ラボ ID に Azure RBAC ロールを割り当てない。SQL 段階では管理 ID のみが当該クラスタの Entra administrator。テナント A/B は SQL fixture で当該 schema/table の最小権限だけを得る。P2 の GitHub CI は静的検証のみで、P2 を適用するリモート CD は未構成。

### 9.6 Azure 実行証跡（2026-11-27 JST）

`identities` の ARM what-if で承認範囲の `Create` 4 件のみを再確認し、`azd provision --no-prompt --no-state` で `edi-horizondb-p2-sql-1795744628` を適用。開始は `01:57:03Z`、失効タグは `05:56:13Z`（UTC）。ARM で `Succeeded`、Japan East の専用 RG と専用マネージド ID 3 個のみを確認した。HorizonDB、VM、ネットワーク、サービスエンドポイントは未作成。

`az role assignment list` で RG 内の直接割当と、3 個のラボ ID に対する同 RG での継承割当がいずれも 0 件であることを確認した。

`sql` のプレビューでは Azure の公開 DB アクセス・パスワード認証が無効、VM NIC に公開 IP の関連付けなし、明示的な受信許可なし、Private Link の接続先が専用クラスターであることを確認。外向き NAT 用の公開 IP は 1 個のみ。NSG の TCP 5432 宛先は作成後に Private Endpoint NIC の IPv4 `/32` を参照する式で、実 IP はプレビューに出ないため適用後に照合する。プレビュー対象外の自動生成 PE NIC、OS ディスク、DNS レコードも実機で確認する。AVM の任意 RBAC ロール・ロックには入力を渡さず、what-if でも作成なし。

`sql` の承認後に対象 RG のタグ・専用 ID 3 個・期限と ARM 差分を再確認。Bicep 再ビルド結果と `azd` の解決済み入力が検証時と同一であることを確認し、`azd provision --no-prompt --no-state` で `edi-horizondb-p2-sql-1795744966` を開始。試験の打ち切りと削除着手は `04:56:13Z` までとし、当初期限は延長しない。

- [x] All validation checks pass（P2-SQL / `sql` の事前検証のみ）
  - [x] 1. AZD Installation
  - [x] 2. Schema Validation
  - [x] 3. Environment Setup（実際の管理 ID と期限タグを照合）
  - [x] 4. Authentication Check
  - [x] 5. Subscription/Location Check
  - 対象外: 6. Aspire Pre-Provisioning Checks
  - [x] 7. Provision Preview（`azd` / ARM 両方）
  - [x] 8. Build Verification（Bicep）
  - 対象外: 9. Docker Build Context Validation、10. Package Validation（アプリなし）
  - [x] 11. Azure Policy Validation（CLI 照会と `sql` の Provider validation）
  - 対象外: 12. Aspire Post-Provisioning Checks

**初回 `sql` の結果**: サブスクリプション deployment は `Failed`。ARM の失敗操作は PE NIC の `Read` (`ResourceNotFound`、`02:21:11Z`)。明示的な `dependsOn` は NSG モジュールを待たせても、親テンプレートからの NIC 読み取りは先に発生した。PE モジュールはその後 `02:24:43Z` に成功し、同名の NIC を ARM GET で確認できた。クラスター、PG17 の 2-vCore writer、Entra 管理者、公開/パスワード認証無効、PE 接続の承認、DNS リンク、writer の DNS A レコードと PE NIC の IP 一致を確認した。正規化した ARM 構成の SHA-256 は `c562bfb90011d8e0bb873d0db8f0f29dca3a1de782b2f35abc7ec2f83359b5e1`。VM は未作成で、Entra ログイン、TLS、テナント分離、再適用は未実施。

**初回ラボの片付け**: 終了状態と専用 RG のタグ・インベントリを照合し、承認済み RG の削除を `02:25:57Z` に開始。`02:31:20Z` に `az group wait --deleted` が完了し、`az group exists` が `false` を返した。Azure Resource Graph でも当該 RG のリソースは 0 件。

**修正版**: PE NIC の読み取りを、PE モジュール完了後に実行する `private-endpoint-ip.bicep` に隔離した。NSG はその出力を使う。PE の命名、VNet、NSG の TCP 5432 `/32` 制限、その他のアクセス制御、料金対象リソースは変更しない。Bicep lint/build と `actionlint` は成功。CI の ARM 構成ゲートは修正版を受理し、初回テンプレートと NIC 読み取りの依存を除いた負例を拒否した。初回の `Validated` は引き継がない。新規 ID による `identities` と `sql` の再検証、再作成・片付けの承認が必要。

修正版の `identities`（同じ専用 RG と専用 ID 3 個）の再作成と、終了・失敗・中止・打ち切り時の当該 RG の削除は別々に承認済み。初回と同じ費用上限、打ち切り、失効タグを適用する。修正版 `sql` の再作成はこの承認に含まない。

`edi-horizondb-p2-sql-1795746813` で修正版の `identities` を適用。ARM で `Succeeded`、元の期限と専用 ID 3 個のみを確認。直接 Azure RBAC と、3 個の ID に対する継承割当は 0 件。修正版 `sql` の検証では再作成した管理 ID を使用し、初回に削除済みの ID は流用していない。

修正版の `sql` の作成・実機試験・成功時の同一構成の再適用は別途承認済み。初回と同じ費用上限、打ち切り、失効タグで、対象・差分・Bicep 再ビルド・解決済み入力を確認してから適用する。

**2 回目 `sql` の結果**: `edi-horizondb-p2-sql-1795747061` は `Failed`。PE と `endpoint-ip` が成功し、`03:00:10Z` に専用 PE サブネットの IPv4 を返したため、初回の依存順序エラーは解消を実証。NSG の PUT は `03:00:15Z` に `SecurityRuleInvalidAccessType`（`Allow` に対し `Deny` のみ許容）を返した。VM は未作成。

**NSG の修正**: [Azure のプラットフォーム通信仕様](https://learn.microsoft.com/azure/virtual-network/network-security-groups-overview#azure-platform-considerations)に従い、DNS と IMDS の明示的な `Allow` および不要な WireServer 許可ルールを削除した。Azure 提供のこれら 3 経路は通常の NSG フィルターの対象外。全受信拒否、DB の PE `/32` 宛 TCP 5432 と HTTPS の許可、その他の通常外向き通信の拒否は維持。CI は、過去 2 版および依存を除いた負例を拒否し、新版を受理した。

**2 回目の片付け**: 承認済み専用 RG の削除を `03:00:52Z` に開始し、`03:03:57Z` に ARM で不存在を確認。Azure Resource Graph でも当該 RG のリソースは 0 件。

**3 回目 `identities`**: 専用 RG と専用 ID 3 個の再作成および当該 RG の片付けを別々に承認済み。元の失効タグ、打ち切り、累計 USD 10 の運用上限を維持し、`edi-horizondb-p2-sql-1795749027` で適用。ARM で `Succeeded`、元のタグと専用 ID 3 個のみを確認。直接 Azure RBAC、専用 ID の継承割当はそれぞれ 0 件。`sql` は別承認。

**3 回目 `sql`**: 作成、実機試験、成功時の同一構成の再適用を承認済み。差分と解決済み入力を再確認し、`azd provision --no-prompt --no-state` で `edi-horizondb-p2-sql-1795749567` を開始。

**3 回目 `sql` の結果**（以下 UTC）: `03:19:20Z` に実行を開始し、`03:47:48Z` に ARM `Succeeded`（`Incremental`、テンプレートハッシュ `3053259806901748089`）。ARM GET でインベントリ 15 件、PG17 / 2 vCore の writer、Entra-only と管理 ID、公開アクセス無効、予期しない RBAC 割当 0 件を確認。VM は Trusted Launch、NIC に公開 IP なし、公開 IP は外向き NAT 専用。NSG のカスタムルールは 5 件、TCP 5432 許可先は PE の `/32` のみで、PE NIC と private DNS の IP は一致した。正規化した ARM 構成の SHA-256 は `a4cce400e25b7f2e674b94abfe09eeebd81e441ef03fe00dfb5c4160585e32a1`。公開アプリケーションのデプロイはない。

**VNet 内の SQL 試験**: `psql \conninfo` で実際のクライアント接続の TLS 1.3 を確認した。`sslmode=verify-full` と公式 CA の検証、ホスト名不一致・未信頼 CA の拒否、正規 FQDN の private DNS 解決、マネージド ID による bootstrap ログインは合格。初回の SQL 登録ゲートは Flexible Server と同一のシグネチャを要求し停止したが、読み取り専用の照会で HorizonDB の `pgaadauth` 拡張に 7 引数の登録関数（末尾の既定値は `tenantid = NULL`、`skipvalidation = false`）と管理者の登録情報を確認。検証を回避する引数は渡さず、サービス管理下の関数であることとシグネチャを照合するよう verifier を修正した。`03:56:37Z` に、`https://ossrdbms-aad.database.windows.net` 向けの 2 個の非管理者 ID でのログイン、トークンなしの拒否、限定 ACL と `FORCE ROW LEVEL SECURITY`、テナント未設定・他テナント指定時の越境行・更新効果 0 件、許可外 INSERT/DELETE の拒否を確認。検証対象は合成 2 行だけで、VM 間の ID 隔離や実運用 EDI は含まない。

**Mac Studio からの経路**: 正規ホスト名の公開 DNS が IPv4 へ解決することを確認し、認証情報を送らず TCP 5432 を試験したが 5 秒でタイムアウトした。送信元側のフィルタを排除できず、§9.3 の外部経路は合格扱いにしない。HorizonDB の公開アクセス無効はタイムアウトからの推定ではなく、ARM 設定で確認した。

**再適用の判定**: `03:57:22Z` に fixture を再実行し、同じ 2 ロール・限定 ACL・合成行各 1 件のまま、認証と RLS の試験に再度合格した。IaC は同一 Bicep ビルド・パラメータでプレビューし、ARM what-if は `NoChange` 8、`Ignore` 5、`Modify` 10（リソースの `Create`・`Delete`・`Unsupported` と診断は 0）。未展開の式やプロバイダーの補完項目のほか、`snet-runner` の `privateEndpointNetworkPolicies` に実機の `Disabled` から `Enabled` への差分が出た。初回の承認済み差分ではこの設定は未指定で、同一構成での実効値維持を確認できないため適用しなかった。P2-SQL の IaC 冪等性は未検証。

**3 回目の片付け**: 元の承認済み RG の ID・タグ、15 件のインベントリ、デプロイと VM Run Command の終了を確認し、`03:59:15Z` に `rg-edi-horizondb-p2-sql` の削除を開始。`04:03:29Z` に ARM で不存在を、`04:03:30Z` に Azure Resource Graph で当該 RG のリソース 0 件を確認した。打ち切り時刻より前に削除を完了した。

**次回検証向けの修正**: `snet-runner` の `privateEndpointNetworkPolicies` を、3 回目の ARM GET と同じ `Disabled` に Bicep で固定した。Private Endpoint は専用 `snet-private-endpoint` のみに置き、ランナーの NIC に適用する NSG、外向き NAT、TCP 5432 `/32` 制限は変更しない。CI は、両サブネットに対する値の省略と変更を拒否する。

次の実機試験には、期限・費用上限、`identities` の作成と片付け、`sql` の作成と同一構成の再適用について新規承認が必要。初回 `sql` の what-if では両サブネットの `Disabled` と変更スコープを確認する。適用後の ARM GET と再適用前の完全な what-if でも同じ値を照合し、他の差分も個別に照合する。未説明の差分が 1 件でもあれば停止し、一律の `Modify` 除外は行わない。再適用前後でサブネットの値を含む正規化した実効設定とリソース ID が同一で、SQL verifier が再び合格した場合にのみ、IaC 冪等性の合格とする。外部経路は送信元の TCP 5432 の通過を承認済みの正の対照で確認し、タイムアウトだけでは合格にしない。検証のために HorizonDB の公開アクセスを有効化しない。

[ARM スナップショットの手順](../labs/p2-sql/scripts/README.md#arm-readback-before-and-after-a-reapply)で再適用前後の実効設定を比較する。サブネットは what-if の予測ではなく子リソースの ARM GET から取得し、`Disabled` を確認する。両回の採取が成功した場合のみ、同じ版のスクリプトが出力した JSON を比較する。承認、what-if と SQL 試験は別ゲートとする。

**再作成の承認状況（2026-11-27 13:15 JST）**: 専用ラボの再作成を承認済み。対象は §9.1 と同じサブスクリプション、Japan East、`rg-edi-horizondb-p2-sql` のみ。新しい実行の終了・失敗・打ち切り時の RG 削除は未承認のため、作成操作を開始していない。`04:16:04Z` に Azure CLI で対象サブスクリプションが `Enabled`、専用 azd 環境が対象のサブスクリプション・リージョンと一致、RG が不存在であることを再確認した（Azure MCP の同スコープ照会は `403`）。前回の失効タグは延長せず、今回の期限は承認が揃ってから開始前に記録する。

**4 回目の片付け承認（2026-11-27 13:20 JST）**: 今回作成する専用 RG のみ、試験の完了・失敗・打ち切り時の削除を別途承認済み。最大 4 時間、USD 10 の運用上限を適用する。初回の書き込みより早い `04:22:19Z` を今回の時間枠の起点とし、`07:22:19Z` までに削除着手、失効タグは `08:22:19Z` とする。既存リソースを変更せず、前回の時間枠も延長しない。

**4 回目 `identities`**: `04:24:24Z` に `azd provision --no-prompt --no-state` を開始。`edi-horizondb-p2-sql-1795753470` の `Succeeded` と、同じ失効タグの専用 RG、専用 ID 3 個のみ、新規 ID の Azure RBAC 直接・継承割当 0 件を `04:25:08Z` に確認した。`sql` は再作成した管理 ID の実値を使用する。

**4 回目 `sql`**: `04:28:27Z` に開始し、`edi-horizondb-p2-sql-1795753713` が `04:50:42Z` に `Succeeded`。`Incremental`、テンプレートハッシュ `14575676018827904930`、入力 7 項目は承認済み事前検証と一致。`azd show` にアプリの公開エンドポイントなし。`04:52:33Z` の ARM スナップショットは 15 リソース、両サブネット `Disabled`、SHA-256 `1a51b5ccac7db8bcca88d77cb8f8be6075d7a1a4be4a5ccde802d31a668a996f`。NSG の HTTPS ルールは ARM GET が空の `destinationPortRange` と `destinationPortRanges: ["443"]` を同時に返すため、空文字のみ未指定として扱い、余分なポートを引き続き拒否する。

**4 回目の SQL・公開経路**: `04:53:43Z` の初回 VM 試験は TLS まで合格したが fixture 初期化で停止。失敗時に SQLSTATE だけを出す診断を追加し、同じ SQL を再実行したところ `04:55:23Z` に全ゲートに合格した。初回失敗の原因は未特定。`04:51:35Z` に Mac Studio の公開 DNS から IPv4 1 件を解決したが、TCP 5432 は 5 秒でタイムアウト。送信元の同ポートの通過を裏づける承認済み対照がなく、公開経路の拒否箇所は未証明。HorizonDB の公開アクセス無効は ARM で確認済み。

**4 回目の再適用前の照合**: `04:53:19Z` の完全な what-if は `NoChange` 9、`Ignore` 5、`Modify` 9。両サブネットは `NoChange` / `Disabled`。診断・未対応・リソースの作成／削除は 0 件。Azure の [what-if の既定値と参照式に関する制約](https://learn.microsoft.com/azure/azure-resource-manager/templates/deploy-what-if)を踏まえ、以下を個別に照合した。再取得した差分 23 件が同一で、ARM GET を再取得してから `04:57:41Z` に同一入力で再適用を開始した。

| 対象 | 差分の確認 |
|---|---|
| VM・Entra 管理者・NSG | 未展開の `adminUsername`、`entraAdminPrincipalName`、Private Endpoint NIC の `/32` 参照は、テンプレートの入力と実機の出力が同じ。VM の `StandardSSD_LRS` は関連 OS ディスクで確認。管理者の object ID と tenant ID は取得した管理 ID の値と一致 |
| HorizonDB クラスタ／プール | `earliestRestorePointUtc`、`state`、writer プール参照、パラメーター同期状態とシステム保守情報はサービスの出力。`creationMode` は `Create` の来歴を保持。`retentionDays` は [文書化された既定値](https://learn.microsoft.com/azure/templates/microsoft.horizondb/2026-10-01-preview/clusters)の 7 日であり、カスタム値はない |
| NAT・公開 IP・ランナー NIC | Standard NAT の `Public` / `Regional`、NAT 専用 IPv4 の `VirtualNetworkInherited` と `FirstPartyUsage:/Unprivileged` は初回の同じ入力で Azure が補完。DDoS プランやカスタム IP タグを指定していない。ランナー NIC は `Regular` / `Standard`、プライベート IP は動的割当、ロードバランサー紐付けなし。`allowPort25Out` の表示にかかわらず、NIC の NSG で TCP 25 を許可しない。これらの実値は別の ARM GET 投影でも比較する |
| Private DNS zone group | Azure が返す子構成の ID・型・成功状態・ETag の差分表示だけ。参照先 zone と GET で得た A レコードは別途照合。ETag は実効設定に含めない |

**4 回目の再適用結果**: `edi-horizondb-p2-sql-1795755467` が `05:05:42Z` に `Succeeded`。`Incremental`、テンプレートハッシュ `14575676018827904930`、入力 7 項目、出力が初回 `sql` と一致。`05:06:11Z` に前後の ARM スナップショットが同一バイト列であることと、クラスタ・プール・Entra 管理者・NAT・公開 IP・ランナー NIC・DNS zone group・VM の補足 8 投影がすべて一致することを確認した。`05:06:35Z` に同じ verifier の再実行が全ゲートに合格し、fixture の権限とテナントごとの 1 行が維持された。P2-SQL の同一入力による IaC 冪等性は、このラボ条件に限り合格。リモート CD での再適用を検証したものではない。

**4 回目の片付け結果**: デプロイと VM Run Command の終了、承認済み RG の ID・失効タグ、3 ID の同一性と 15 リソースのインベントリを確認。`05:07:27Z` に `rg-edi-horizondb-p2-sql` の削除を開始。`05:10:30Z` に `az group wait --deleted` と `az group exists=false`、`05:10:31Z` に Azure Resource Graph の対象 RG リソース 0 件を確認した。承認期限内に片付けを完了。他の RG を削除していない。

- [x] All validation checks pass（P2-SQL 4 回目 / `sql` の事前検証）
  - [x] 1. AZD Installation
  - [x] 2. Schema Validation
  - [x] 3. Environment Setup（実際の管理 ID と期限タグを照合）
  - [x] 4. Authentication Check
  - [x] 5. Subscription/Location Check
  - 対象外: 6. Aspire Pre-Provisioning Checks
  - [x] 7. Provision Preview（`azd` / ARM 両方）
  - [x] 8. Build Verification（Bicep）
  - 対象外: 9. Docker Build Context Validation、10. Package Validation（アプリなし）
  - [x] 11. Azure Policy Validation（`sql` の Provider validation）
  - 対象外: 12. Aspire Post-Provisioning Checks

- [x] All validation checks pass（P2-SQL 4 回目 / `identities` 限定）
  - [x] 1. AZD Installation
  - [x] 2. Schema Validation
  - [x] 3. Environment Setup（隔離した azd 環境、`identities`、管理 ID は初期値）
  - [x] 4. Authentication Check
  - [x] 5. Subscription/Location Check
  - 対象外: 6. Aspire Pre-Provisioning Checks
  - [x] 7. Provision Preview（`azd` / ARM 両方）
  - [x] 8. Build Verification（Bicep）
  - 対象外: 9. Docker Build Context Validation、10. Package Validation（アプリなし）
  - [x] 11. Azure Policy Validation（CLI と ARM Provider validation）
  - 対象外: 12. Aspire Post-Provisioning Checks

- [ ] All validation checks pass（P2-SQL サブネット設定の固定 / `sql`、新規 Azure 配備前）
  - [x] 1. AZD Installation
  - [x] 2. Schema Validation
  - [ ] 3. Environment Setup（新しく作成した管理 ID と期限タグを照合）
  - [x] 4. Authentication Check
  - [x] 5. Subscription/Location Check
  - 対象外: 6. Aspire Pre-Provisioning Checks
  - [ ] 7. Provision Preview（`azd` / ARM 両方。新しい管理 ID が必要）
  - [x] 8. Build Verification（Bicep）
  - 対象外: 9. Docker Build Context Validation、10. Package Validation（アプリなし）
  - [ ] 11. Azure Policy Validation（`sql` の Provider validation を含む）
  - 対象外: 12. Aspire Post-Provisioning Checks

- [x] All validation checks pass（P2-SQL 修正版 / `identities` のみ）
  - [x] 1. AZD Installation
  - [x] 2. Schema Validation
  - [x] 3. Environment Setup（管理 ID は初期値、期限は延長なし）
  - [x] 4. Authentication Check
  - [x] 5. Subscription/Location Check
  - 対象外: 6. Aspire Pre-Provisioning Checks
  - [x] 7. Provision Preview（`azd` / ARM 両方）
  - [x] 8. Build Verification（Bicep）
  - 対象外: 9. Docker Build Context Validation、10. Package Validation（アプリなし）
  - [x] 11. Azure Policy Validation
  - 対象外: 12. Aspire Post-Provisioning Checks

- [x] All validation checks pass（P2-SQL 修正版 / `sql` の事前検証のみ）
  - [x] 1. AZD Installation
  - [x] 2. Schema Validation
  - [x] 3. Environment Setup（再作成した管理 ID と期限タグを照合）
  - [x] 4. Authentication Check
  - [x] 5. Subscription/Location Check
  - 対象外: 6. Aspire Pre-Provisioning Checks
  - [x] 7. Provision Preview（`azd` / ARM 両方）
  - [x] 8. Build Verification（Bicep）
  - 対象外: 9. Docker Build Context Validation、10. Package Validation（アプリなし）
  - [x] 11. Azure Policy Validation
  - 対象外: 12. Aspire Post-Provisioning Checks

- [x] All validation checks pass（P2-SQL NSG 修正後 / `identities`）
  - [x] 1. AZD Installation
  - [x] 2. Schema Validation
  - [x] 3. Environment Setup
  - [x] 4. Authentication Check
  - [x] 5. Subscription/Location Check
  - 対象外: 6. Aspire Pre-Provisioning Checks
  - [x] 7. Provision Preview（`azd` / ARM 両方）
  - [x] 8. Build Verification（Bicep）
  - 対象外: 9. Docker Build Context Validation、10. Package Validation（アプリなし）
  - [x] 11. Azure Policy Validation
  - 対象外: 12. Aspire Post-Provisioning Checks

- [x] All validation checks pass（P2-SQL NSG 修正後 / `sql` の事前検証のみ）
  - [x] 1. AZD Installation
  - [x] 2. Schema Validation
  - [x] 3. Environment Setup（実際の管理 ID と期限タグを照合）
  - [x] 4. Authentication Check
  - [x] 5. Subscription/Location Check
  - 対象外: 6. Aspire Pre-Provisioning Checks
  - [x] 7. Provision Preview（`azd` / ARM 両方）
  - [x] 8. Build Verification（Bicep）
  - 対象外: 9. Docker Build Context Validation、10. Package Validation（アプリなし）
  - [x] 11. Azure Policy Validation
  - 対象外: 12. Aspire Post-Provisioning Checks

## 10. P3 ローカル準備と実機の残条件

**現行サンプルの監査通知**。組織による別テナントへの Activity Log 集約は全社監査の前提。サンプルは同一 subscription・テナントの [HorizonDB キュー](../labs/p3/audit/sql-queue/README.md)を採用する。通知用 Service Bus／Private Blob の配備、旧宛先の検査、別 subscription の選定はサンプルの開始条件から外す。以下に残す各ラボの承認・条件は該当する方式を再試験する場合に限る。

### 現行 P3 サンプル：HorizonDB 監査通知の実機再開

2026-12-02 18:47 JST に利用者が P3 サンプル検証に必要な Azure リソースの作成・変更・削除を承認。既存の試験 subscription `67c417f3-5a13-446c-afb9-40cd87f2fdb7` の Japan East、新規専用 `rg-edi-horizondb-p3-notice-sql` だけを対象とする。既存 WORM、共有・業務環境、組織の監査設定は変更しない。初期方針は既存の隔離 HorizonDB ラボを再利用する azd/Bicep による最小構成で、閉域の合成試験だけを実施する。

1. 新規 RG の不在、リージョン/SKU、環境別の実行 ID と Azure Policy を確認し、試験入力と撤去境界を固定する。
2. 監査 DDL ラボの固定モジュール（HorizonDB、NAT/VM/UAMI の既存 AVM、専用 Private Link/DNS）を使用する。段階は独立して再検証する。`identities` は 9 UAMI のみ、`sql` は小規模の PostgreSQL 17 単一 writer と使い捨て Linux VM。署名済み `psql` と検証済み公式 CA の依存導入に限り一時 HTTPS を許可し、閉域への再適用・実効ネットワークの確認後にだけ SQL を開始する。対象 writer／DB、同一テナント Entra と TLS 1.3、収集・発行・受領の別 DB 権限を確認する。共有の試験 VM はホスト単位の ID 隔離を証明しない。
3. 合成監査から滞留・収集障害を各 1 件発生させ、回復・再送・受領取り消し後に同じ 2 ID がそれぞれ 1 件だけ確定することを独立照合する。人の ACK、EDI の HA／DR、本番運用の代用にしない。
4. 新規専用 RG の識別子と全資産、ロック・外部依存を再照合し、承認範囲の撤去と不在確認を記録する。不明状態では停止し共有資産に触らない。

試験は最長 3 時間、末尾 30 分を撤去用に確保する。タグ期限は自動撤去を発動しない。Japan East の HorizonDB provider、`Standard_D2as_v5`、地域/DASv5 の vCPU 空き 57/97、適用される Policy 3 件、同名専用 RG の不在は Azure の読取で確認済み。上限は試験時間とこの最小構成に限定する。

**結果（2026-12-02 JST）**: 合成通知 2 ID の DB 内受領は各 1 件で合格、専用 RG の撤去も確認済み（[§7](#7-validation-proof)）。この結果で完了するのは HorizonDB キューのサンプル試験だけ。実当番 ACK、実 EDI の HA・同一リージョン復旧、リリース要件は引き続き別判定とする。

**空振りの発行監視（後続のローカル修正）**: 隔離 PostgreSQL 17 を停止すると、未発行通知がない場合でも発行 CLI が成功を記録していた。[キューの照合](../labs/p3/audit/sql-queue/README.md)を追加し、停止中、異なるキュー、読取専用接続ではカーソルと最終成功時刻を更新しない。さらに、同じキューに書込可能な接続でも、`enqueue` の実行権限だけを剥奪すると空振りは失敗する。復旧後は成功時刻だけが進み、カーソルと既存の受領行は不変だった。この変更の Azure 適用は未実施。

**発行の読取専用死活確認（ローカル）**: [`publisher-health`](../labs/p3/audit/sql-queue/README.md#発行のローカル死活確認) でキュー UUID、通知元の正規パスとデバイス・inode を照合する。別キュー、同一パスのファイル差し替え、未確定の成功時刻を正常判定に使わない。60 秒ちょうどと 1 µs 超過、隔離 PostgreSQL 17 の停止中の期限超過と復旧後の正常化を確認した。Azure への適用、別ホスト監視、当番 ACK の証跡ではない。

**別ホスト用の発行監視（ローカル）**: [SQL 専用 systemd タイマーと `sql-publish` プローブ](../labs/p3/audit/sql-queue/README.md#別ホストからの発行監視任意)を追加した。NIC なしの隔離 Debian 13 で、合成ジャーナル、実 systemd とループバックの固定 Ed25519 鍵 SSH を使い、未記録・正常・通知元の差し替え・タイマー停止・SSH 応答なしを確認。状態は不変で、監視ユーザーからの状態読取も拒否した。`p3-sql-watchdog-y8rpb8kt/results.log` の SHA-256 は `cb84505c3cd8f968d1bfba089e66fd4f58113af7a2aa082b007ad4fd61a10e36`。実環境のホスト間経路、監視スケジューラー、当番 ACK は未検証。

**発行 VM 停止の独立検知（ローカル）**: 別々のブート ID の Debian 13 VM を、外部経路なしの QEMU 専用リンクだけで接続した。監視 VM が固定鍵 SSH で `health_sample_current`（終了値 0）を受け取った後、発行 VM のみを強制停止。同じ監視 VM は再起動せず、停止操作から 4.080 秒で `probe_unavailable`（終了値 1）を報告した。合成ジャーナルを使用し、試験後に一時ディスク・鍵を除去。`p3-sql-two-guests-zi9ihond/results.log` の SHA-256 は `9a2ea6896b5cf80259afafd317329d7becf458d525610cb66a24406c12d0d068`。この時間はローカルの実測値であり、Azure の監視経路や実運用での検知時間を保証しない。

**監視側のスケジュールと結果欠落（ローカル）**: `edi-notice-sql-watchdog.timer` を追加し、承認済み `sql-publish` だけを実行する。NIC なしの隔離 Debian 13 で実 systemd、journal とループバック SSH を使い、別実行 ID で正常 2 回、SSH 停止中に終了値 1 を 2 回、復旧後に正常 1 回を確認した。監視タイマーのみの停止後、ゲスト外の試験収集が最後の結果から 30.016 秒で欠落を検出した。`p3-sql-scheduler-i76zi2ur/results.log` の SHA-256 は `2082dc58c1fe08bda9f012fdbeb4987f665f36ce6415c091882f5d363d215d7f`。実環境でのログ転送・欠落警報の設定と当番 ACK は未検証。

**独立した収集先での結果欠落判定（2026-12-03 JST、ローカル）**: [`check_sql_watchdog_results.py`](../labs/p3/audit/check_sql_watchdog_results.py) は、信頼された収集結果の監視ホスト ID・固定ユニット・実行 ID と元の journal 時刻を照合する。NIC なしの Debian 13 で生成した実 journal を VM 外で評価し、SSH 停止中の異常・復旧を確認した。監視 VM を起動したままタイマーを停止し、同じ実行の再送を入力に含めても約 30 秒後に期限超過を報告した。実環境の転送元認証、収集先、警報と当番への配信は未検証。

**監視結果の認証付き転送（2026-12-03 JST、ローカル）**: [別の相互 TLS 演習](../labs/p3/audit/sql-queue/README.md#認証付き転送のローカル演習)で、合成 journal の監視結果をループバックの独立した収集処理に渡した。承認した両証明書の組み合わせでだけ判定が正常となり、異なる送信元・収集先の証明書は拒否し、保存済み結果は変化しなかった。停止後は元の記録時刻から 3 秒を超えて `watchdog_result_overdue` を返した。実 journald のホスト間転送、承認先の信頼設定、欠落警報の外部配信は未実証。

**SQL 受領に対する署名 ACK（ローカル）**: [別権限での確定済み受領の読戻しとオフライン検証](../labs/p3/audit/sql-queue/README.md#当番-ack-の分離検証)を追加した。隔離 PostgreSQL 17 で受領のロールバック・別キュー・受領ロールからの読取を拒否し、確定した元の通知 ID に対して試験用 Ed25519 鍵で署名を検証した。受領ファイルの SHA-256 と内容、承認、SQL 専用署名名前空間を照合する。Azure の DB、配信先、実当番は使用していない。

**SQL 受領読取の最小権限化（ローカル）**: 新規の隔離 DB に `edi_notice.read_receipt` を追加した。専用ロールは指定したキュー・通知 ID の確定済み受領だけを関数で確認し、テーブルの直接参照・更新、発行・受領は拒否される。隔離 PostgreSQL 17 で所有者の出力とバイト単位で一致し、署名 ACK の検証と読戻し後の受領不変を確認した。既存 DB や Azure への適用は未実施。

**SQL 受領ファイルの保全（ローカル）**: `read-receipt --output` は照会成功後にだけ、実行ユーザー所有の `0700` ディレクトリ内へ `0600` のファイルを上書きせずに公開する。隔離 PostgreSQL 17 で元の 2 通知の保存内容が従来の標準出力と一致し、ロールバック済み受領・DB 停止時はファイルを作らないこと、既存ファイル・シンボリックリンクを置き換えないことを確認した。保存した受領で DB 停止中も署名 ACK を検証した。

**管理 DDL と同じ権限での確認（ローカル）**: 管理認証カタログを模擬した PostgreSQL 17 試験で、一時的な DB `CREATE` 権限が回収された後も、非スーパーユーザーのキュー所有者が受領読取関数の実行権限だけを付与・取り消せることを確認した。読取結果は元の 2 件の所有者読戻しと一致し、付与前・取消後や発行・受領ロールからの呼び出しを拒否した。読取ログインはローカル試験専用で、Azure の 9 ID 構成は変更していない。

**元の 2 通知に対するオフライン ACK 演習（ローカル）**: 別セッションの読取で、受領が未確定の間とロールバック後の両方で `queue_receipt_missing` を確認。元の滞留・収集障害の受領が確定した後は、試験鍵で署名した ACK を PostgreSQL 停止中に 1 件ずつ検証し、受領ファイルの入れ替えを拒否した。再起動後に同じ 2 件を読み戻し、停止前とバイト単位で一致した。実当番との試験ではない。

**P3 完了判定（2026-12-03 JST）: 未完了。** HorizonDB キューの隔離サンプルの合格と、以下の実機受入は別判定。以前の期限付き承認は新しい実機試験、保全中 WORM の変更、GitHub 設定や取引先への接続には使わない。

| 作業 | 検証済みの範囲 | 未実施の完了条件 |
|---|---|---|
| 監査／WORM | Azure で 2 テナントの Rust 注文から 4 元イベントを採取し、別 Entra ID で SQL／Blob を照合して 1 バッチをロック済み Blob に保持（§7）。[配送 ACK の捕捉](../labs/p3/audit/capture/#opt-in-delivery-ack-capture)、[転送](../labs/p3/audit/export/README.md#opt-in-delivery-ack-export-local-only)と[固定 Blob 宛先の候補](../labs/p3/audit/export/README.md#offline-delivery-ack-blob-candidate)、定期照合、[結果欠落判定](../labs/p3/audit/export/README.md#opt-in-journal-result-evaluation)と[認証付き転送](../labs/p3/audit/export/README.md#opt-in-authenticated-local-result-pull)をローカルで検証。追加項目は実 WORM へ未転送 | 実際の trace・ACK・承認／バージョン参照を含む監査を、新規に承認された WORM と独立照合先で検証。別ホスト／ID で定期照合し、全対象の欠落・余分・ハッシュ差・原文や秘密値の露出が 0。認証付きの完全な結果収集と結果欠落時の外部警報を実証 |
| 監査通知 | HorizonDB キューの隔離サンプルで滞留・収集障害の各 1 受領に合格（§7）。[一括 ACK 検証](../labs/p3/audit/sql-queue/README.md#当番-ack-の分離検証)は、両方の元 ID の受領と署名が同じ承認済み試験・キューに属する場合だけ成功 | 承認済みの国内配信経路と実当番への到達・同じ ID の認証済み ACK。独立先への認証付きの監視ログ転送、結果欠落時の外部警報を実証 |
| Japan East の HA／PITR | 計画 writer 切替は Azure の SQL 単体で確認。[同一リージョン PITR・4 系統復旧照合](#p3-同一リージョン-pitr-追試2026-12-03-jst)（`p3-pitr-live-20261205-r1`、`run_id = 88ae6d7d-e83a-408b-9827-ad16d314b2a3`）では、別クラスタへの時点復元、旧受付・writer・外部送信のフェンス、独立 4 系統（SQL・Blob 原文・監査 WORM・取引先）の実読戻しと補修、永続 epoch `1 → 2` による経路切替、新規 HTTPS ACK（`deliveryId: b6707909-9d01-4347-93f4-d35e67d6f89f`）を実機完走し、同一リージョン目標に対して **RPO `0.0` 秒（≤ 300 秒）・RTO `3,079.332218` 秒（≤ 3,600 秒）**を達成して専用 RG を完全撤去済み（§7） | 新しい隔離環境で、事前マーカーの基準を満たしてから実 EDI の計画 writer 切替（`labs/p3/edi-ha/`）を検証 |
| リリース | [ローカルリリースゲート](../labs/p3/release/)で同一 digest と revision の照合、expand 後の旧版互換、worker フェンスを演習。[OIDC 設定読戻し](../labs/p3/release/README.md#offline-github-to-entra-federation-preflight)は保護環境の承認済み設定と専用 UAMI の完全な資格情報一覧を照合 | 正規 GitHub リポジトリ／環境と ACR／Azure 対象を確定し、保護環境の承認と OIDC 交換、本プロジェクトの実 image の署名・provenance・SBOM、同一 digest の昇格／切戻し、互換 migration、失敗時の自動停止を実証 |
| 証明書 | Private Key Vault で合成証明書の切替・切戻し・旧版拒否を実機確認。[ローカル mTLS 演習](../labs/p3/secret-rotation/README.md#local-mtls-presentation-and-expiry-rehearsal)で双方の認証と提示リーフ指紋を確認し、交代前の期限警告から交代後の正常へ遷移 | 合意済みの取引先・接続先・切替枠で実証明書の交代、切戻し、旧版の拒否と期限通知の到達を実証 |
| 最終レビュー | 個別のローカル試験とサンプル実機証跡は上記のとおり | 受入対象に紐付けたレビュー所見を運用・セキュリティ責任者と照合し、未処理の Critical／High が 0 件と確定 |

**受入試験の実施可否（2026-12-03 JST、読取のみ）**: 現行 subscription の Japan East で HorizonDB の cluster／pool capabilities と、`Standard_D2as_v5` のゾーン 1–3 を確認。Compute の使用量／上限はリージョン 40／101、DASv5 0／101 vCPU。ARM と Resource Graph で `rg-edi-horizondb-p3-{edi-ha,sql-diagnostic,ha-pitr,pitr-restore,notice-sql}` の 5 専用 RG と配下の対象資産の不在を確認した。容量予約や今回の適用検証ではない。HA は ID なしの `closed` の後に全 7 台の閉域読戻しを実機で通し、実行用 ID の付与を別工程で検証する必要がある。管理 SQL の正確な Entra ロールと実効権限は未確認。EDI 全体の同一リージョン復旧には承認済みの目標値と、Azure 上の独立した 4 系統・旧経路遮断の実証が必要。条件が揃わないため新規配備・起動・切替・削除は実施せず、保全中 WORM と組織監査も変更していない。

**ローカルの物理 PITR（2026-12-03 11:50 JST）**: PostgreSQL 17.12 と Rust で、物理ベースバックアップから別インスタンスへアーカイブ WAL を再生した。指定時刻 `2026-12-03T02:50:18.355879Z` で読取専用に一時停止し、再生位置は `0/3000028` から `0/3000D28` に進んだ。先行 ACK の元 XID・コミット時刻を保持し、後続の配送試行と ACK は除外した。旧 DB は両テナントの接続を終了し再接続も拒否した。4 系統照合は再送を止め、補修後も古い配送を増やさず、新規 HTTPS ACK まで 1.782 秒。元 DB の最後の一致 ACK から模擬事故までの経過は、照合前 1/2 点で 0.327305 秒、補修後 2/2 点で 0.137243 秒。先行の論理復元での 1.200 秒とは別実行で、合成の 1,200 秒欠落試験は維持した。これらのローカル値を Azure のフェンスや EDI 全体の RPO/RTO の証拠にはしない。

**旧系フェンスと復元先の再開（2026-12-03 14:45 JST、ローカル）**: 旧 HTTPS 受付を停止し、旧送信・復元先送信を別々の loopback 経路で TLS 前に拒否した。旧 DB は別の SQL 操作で接続を遮断し、既存・新規の両方を拒否した。4 系統の照合後、復元先が新規の認証済み HTTPS 注文を受理し、送信開通後に取引先の記録が同じ試行 UUID・ペイロードハッシュで 1 件だけ増えた。模擬事故から DB の ACK コミットまで **1.799 秒**。旧系は再開後も受付・DB・送信を拒否。元 DB の一致 ACK の経過は 1/2 点で **0.295247 秒**、補修後 2/2 点で **0.131303 秒**。これはローカルの診断値で、合成 RPO 判定や Azure の目標達成とは別。

**復旧目標の証跡固定（ローカル）**: [同一リージョン用の目標ファイル](../labs/p3/recovery/README.md#pin-same-region-objectives)を旧系証跡の SHA-256 と新 epoch に束縛し、4 系統の読戻しと共に検証する。事前・最終判定は同じファイルを使い、最終承認にもその SHA-256 を要求。閾値境界、ファイル差替え、対象外の epoch を含む復旧検証 28 件と PostgreSQL 17.12 の演習に合格。演習の 30 秒／300 秒は試験値。本番相当の目標承認、実機の旧経路遮断と独立照合、新規 ACK の測定は未実施。

**元コミットでの RPO/RTO 判定（2026-12-03 14:58 JST、ローカル）**: [物理 PITR 演習](../labs/p3/recovery/README.md#local-rust-restore-test)に v2 の元証跡を使用。元 DB の事故時刻、実 ACK コミット、独立照合対象の件数、旧系フェンス後の証跡閉鎖時刻を固定し、事前・最終判定で同じ目標と 4 系統を照合した。原文不足の 1/2 点の RPO は **0.260783 秒**、補修後 2/2 点は **0.120380 秒**で、補修時刻ではなく元のコミットと一致。1/2 点で目標内でも経路は開放せず、2/2 点の照合後に再開し、新規 HTTPS ACK の確定までの RTO は **1.778944 秒**。旧系遮断、二重配送の抑止、開放前の送信記録の拒否を確認。1,200 秒の合成欠落も引き続き拒否した。復旧検証 34 件と P2 配送回帰に合格。現セッションの `files/p3-acceptance-local.mXySeCmz/` に記録。30 秒／300 秒は試験値で、Azure の目標や実測ではない。

**切替前の承認照合（2026-12-03 15:11 JST、ローカル）**: [v2 `--check-approval`](../labs/p3/recovery/README.md#check-cutover-approval-before-changing-routes) は、承認 SHA-256、同じ 4 系統と目標、照合完了後の承認時刻、独立に取得した現在の経路 epoch を開通前に検証する。隔離 PostgreSQL 17.12 では、既に進んだ epoch で同じ承認を拒否して復元先の送信を閉じたままにし、元 epoch の承認照合に合格後にだけ新規 HTTPS 受付を開始した。4 系統照合後の RPO **0.131830 秒**、新規 ACK 確定までの RTO **1.954062 秒**。復旧検証 36 件と P2 配送回帰に合格（現セッション `files/p3-cutover.Ty0HVorR/`）。Azure 上での経路の読戻し、切替時の排他制御、承認済み目標および実測は未実施。

**WORM の独立定期照合（2026-12-03 15:20 JST、ローカル）**: [任意の systemd タイマー](../labs/p3/audit/export/README.md#opt-in-scheduled-readback)は閉鎖済みのチェックポイントと読取 ID を独立した承認の SHA-256 で固定し、照合終了時の期限も確認する。固定 Blob SDK のオフライン試験で GET のみの一致判定、内容差、認可拒否を区別した。exporter 28 件と PostgreSQL 17 を含むチェックポイント発行 5 件がスキップなしで合格。NIC なしの Debian 13 では、実 systemd の別実行 ID で pin 不一致 1 回、期限切れ 2 回、SDK 不在 1 回の終了値 2 を journal に確認した。再実行間隔はゲスト内だけ 3 秒に短縮し、タイマー停止後は 8.010 秒間に追加結果なし。`files/p3-worm-timer.vqmznhM7/results.log` の SHA-256 は `6b85813d85d0081b575623f1fd1b9a2d1a0d27e4d889c56bfa4a77f44567b91f`。Azure 接続、管理 ID の最小権限、実 WORM の定期照合と結果欠落警報は未検証。保全中 WORM や組織設定は変更していない。

**経路 epoch の比較付き切替（2026-12-03 15:27 JST、ローカル）**: [物理 PITR 演習](../labs/p3/recovery/README.md#local-rust-restore-test)で、旧経路のフェンス前や誤った旧 epoch では切替を拒否した。復元先の HTTPS 受付、原文・DB 行の作成、送信は開通までなし。同じ承認を検証した 2 スレッドで競合させ、実際のループバック中継を制御する状態で 1 件だけが epoch を `1 → 2` に進めて受付を開いた。送信は新規受付後まで遮断し、勝者だけが開通。旧受付・DB・送信は遮断を維持した。この回の 4 系統照合後 RPO **0.130558 秒**、新規 ACK 確定までの RTO **1.987984 秒**（現セッション `files/p3-cutover-routing.4b8FaJO0/pitr-final.log`）。単一プロセスの試験であり、状態の永続化、Azure 上の分散経路・フェンスと実測は未検証。

**WORM 照合結果の欠落判定（2026-12-03 JST、ローカル）**: [オフホストの判定器](../labs/p3/audit/export/README.md#opt-in-journal-result-evaluation)は監視対象ホスト・固定ユニット・実行 ID と、現在の承認／チェックポイントの SHA-256 を照合し、元の journal 時刻を使う。NIC なしの Debian 13 が記録した実 journal をゲスト外で判定し、最新の SDK 不在を `blob_observation_failed`、同じ実行の再送を含む期限超過を `readback_result_overdue`、結果なしを `readback_result_missing` と判定。`files/p3-worm-journal.HoO7mSuR/observer-results.log` の SHA-256 は `c9ba4ee3a8c91e6b8531942138f6072711c5abb8971519082dfef3df5faa7fdc`。固定 SDK の exporter 36 件、PostgreSQL 17 を含むチェックポイント発行 5 件がスキップなしで合格。実環境の送信元認証・完全な収集・警報配信は未実証。Azure と保全中 WORM は未変更。

**経路状態の永続化（2026-12-03 15:38 JST、ローカル）**: [復元演習](../labs/p3/recovery/README.md#local-rust-restore-test)の経路 epoch と受付・送信状態を、両方の PostgreSQL データ領域から独立した専用ディレクトリに同期・保存した。受付切替後の別プロセスが epoch `2` を読み、旧承認での再切替を拒否し、新旧の送信が閉じた状態を確認した。新規 ACK 後、状態ファイルを退避すると読み直した HTTPS 受付と両送信の実中継が閉じ、既存ディレクトリの再初期化は拒否された。4 系統照合後 RPO **0.129427 秒**、新規 HTTPS ACK 確定までの RTO **2.034337 秒**（現セッション `files/p3-durable-routing.28ePZeJG/pitr.log`）。単一ホストの演習であり、古い有効な状態への巻き戻し、電源断、Azure 上の分散経路とフェンスは未検証。

**WORM 結果の認証付き転送（2026-12-03 15:47 JST、ローカル）**: [一回限りの TLS 1.3 相互認証付き pull](../labs/p3/audit/export/README.md#opt-in-authenticated-local-result-pull)を実装。ループバックで送信元と収集先の異なる固定証明書、承認・チェックポイントに紐付く判定を検証した。不正な相手や欠けた応答を拒否し、新しい異常を受領済みの場合は古い結果への巻き戻しを拒否する。隔離 Debian 13 の保存済み実 journal 4 件を 2 プロセス間で転送し、元の実行 ID・時刻・判定本文が一致した。最新の `blob_observation_failed`、古い結果だけの `readback_result_rollback`、再送時の `readback_result_overdue`、停止時の `readback_transfer_failed` を確認。固定 SDK の exporter 43 件と PostgreSQL 17 を含むチェックポイント発行 5 件がスキップなしで合格。現セッション `files/p3-worm-mtls.ptP3f5kf/archived-journal-transfer.log` の SHA-256 は `db848e9c460a2921f7371667dc09c8e2529ab1db9ff856cdbae3cc3304fdb3e1`。保存済み結果の再生であり、実環境のホスト間通信・収集元の来歴と完全性・外部警報は未検証。Azure と保全中 WORM は未変更。

**WORM 結果の直接採取（2026-12-03 16:04 JST、ローカル）**: `serve --live-journal` は相互 TLS の後で固定ユニットのローカル journal を取得し、転送全体 5 秒・最大 64 件／262,208 バイトを守る。NIC なしの Debian 13 で実サービスの `blob_observation_failed` を元のマイクロ秒・実行 ID・承認のまま取得。取得下限を元時刻から 1 マイクロ秒進めると `readback_result_missing` になり、正常な保存済み試験ファイルで代用しなかった。固定 SDK の exporter 47 件と PostgreSQL 17 を含むチェックポイント発行 5 件に合格。`files/p3-worm-live-journal.qHyUfstQ/rehearsal.log` の SHA-256 は `bff960f73a5178fceb50cd3ac4da6766fb13dabcf22dc78abbd4ddad341eac34`。別ホストの最小権限、実 WORM、完全な収集と外部警報は未検証。

**ローカルの ACK と回帰試験（2026-12-03 JST）**: EDI の配送 ACK は、同じメッセージキーを持つ異なる 2 テナントで、実 Rust による transport・functional・business の計 4 行を元の配送 UUID、原文ハッシュ、時刻と照合した。コミット失敗時は元行と監査行がともに残らず、同一 ACK の再記録、競合 ACK、他テナントの配送 ID では行が増えなかった。SQL 監査通知は別試験で、DB を止めた状態で同一試験の両組を検証し、片方のみ、別実行・別キュー、受領の入れ替え、判定前に失効した承認を拒否した。監査 112 件、PG17 転送台帳 30 チェック、復旧 verifier 22 件、リリース 32 件、証明書 30 件に合格。

**配送 ACK の独立照合付き転送（2026-12-03 JST、ローカル）**: [別の転送台帳](../labs/p3/audit/export/README.md#opt-in-delivery-ack-export-local-only)により、隔離 PostgreSQL 17.12 で確定した 2 テナントの ACK 4 件を 2 ファイルに転送し、全 10 項目を元の行に照合した。未確定・ロールバックは転送せず、転送済みバッチの確定を拒否した後の再試行でも内容と inode を維持した。台帳と別の読取ロールでチェックポイントを発行し、DB 停止中に全バイトを照合。偽造した台帳行、追加・改変したファイルを拒否した。従来の v1 は同じバイト列を維持。原文・秘密値・未取得の trace や承認／版を追加しない。ローカルの別 SQL ID とプロセスまでであり、実 WORM と独立した運用者は未検証。

**配送 ACK の固定 Blob 宛先と書込 intent（2026-12-03 JST、ローカル候補）**: [ACK 専用の転送台帳](../labs/p3/audit/export/README.md#offline-delivery-ack-blob-candidate)を初期作成時に別コンテナー、生成した prefix、3 個の異なる ID に固定する。条件付き PUT の前に宛先、バッチ ID、長さ、SHA-256 を PostgreSQL 17.12 へ同期コミットする。応答喪失または送信前のプロセス異常終了後は、同じキーの読取だけで照合し、対象なし・応答不明・内容差は保留のまま再 PUT しない。intent 改変、宛先変更、ファイル転送への迂回を拒否し、独立チェックポイントで件数・全バイトと ETag を照合する。固定 SDK の模擬通信と実 DB で exporter 47 件と checkpoint 8 件に合格（`files/p3-held-install-v2.Cy6YdSxP/ack-intent-*-tests.log`）。従来の v1 は不変。台帳を PITR で巻き戻した場合の防御、実機の Private Link・正確な `Locked` 保持・最小 RBAC は未検証。実 Azure 向けの実行コマンドはなく、Azure への接続は行っていない。

**配送 ACK の固定 Private IPv4／TLS 経路（2026-12-03 JST、ローカル候補）**: 宛先・台帳・3 ID と対応する経路 JSON を別の SHA-256 で固定し、Blob SDK はその IPv4 の 443/tcp にだけ接続する。正規ホストの SNI・証明書名・CA と接続相手を照合し、DNS、proxy、redirect、認証 challenge による送り先変更へフォールバックしない。ループバックの実 TLS で誤った接続相手・名前・CA に HTTP を送信しないことを確認し、PostgreSQL 17.12 と模擬 SDK で 3 ID の操作分離と書込 intent を再確認した。exporter 51 件、checkpoint 8 件、既存の結合 WORM 16 件に合格。証跡は `files/p3-held-install-v2.Cy6YdSxP/ack-private-tls-*.log`。接続先 IP の Azure Private Link 帰属、ID の実効 RBAC と実行プロセス分離、対象 `Locked` 保持はなお未検証。実 Azure 接続・CLI 有効化は行っていない。

**配送 ACK の保持ポリシーゲート（2026-12-03 JST、ローカル候補）**: [別採取の SHA-256 証跡](../labs/p3/audit/export/README.md#offline-delivery-ack-blob-candidate)で経路・台帳・3 ID、ARM policy ID、原本バイト、承認済み保持日数を照合する。`Locked`、引用符付きの ETag、追記設定 2 項目の明示的な無効、観測から最大 5 分の期限を要求し、SQL 取得前、intent 前後、および SDK の PUT 直前に確認する。PG17.12 と模擬 SDK でトークン取得中の期限切れに対して PUT を送らず、新証跡で再実行しても intent が読取のみに制限することを確認。exporter 54 件、checkpoint 9 件、結合 WORM 16 件はスキップなしで合格（`files/p3-ack-lock-admission.ssfVfiMf/*.log`）。従来の v1 と独立 ACK 読戻しの契約は不変。期限と原本の真正性は独立採取者の pin が前提で、実 Azure での対象 `Locked` 保持・Blob バージョン・実効権限の実証ではない。Azure 接続・資産変更・実 CLI 有効化は行っていない。

**リリース保護と証明書期限の事前照合（2026-12-03 JST、ローカル）**: [GitHub 保護環境の照合](../labs/p3/release/README.md#offline-github-environment-protection-readback)は、承認済みリポジトリ・環境、必須レビュアー、自己承認と管理者バイパスの禁止を取得結果と比較する。[証明書期限の照合](../labs/p3/secret-rotation/README.md#offline-certificate-expiry-check)は、固定指紋と取得時刻を検証し、期限接近と期限切れを区別する。いずれも合成証跡で確認し、GitHub 上での承認・OIDC、本番証明書の取得・切替・期限通知は未実施。

Azure 地域 DR は上記の P3 残条件ではなく、§2 の P6 完了後の任意項目。以下のローカル復元演習とリージョン提供状況の読み取り確認は証跡として保持するが、Azure 上の地域 DR の合格を示さない。

Azure MCP のデプロイ指針に従い、App CD の Azure 側更新も azd/Bicep 管理とする。[Container Apps の revision](https://learn.microsoft.com/azure/container-apps/revisions) は immutable でも複数で同時稼働でき、[traffic split](https://learn.microsoft.com/azure/container-apps/traffic-splitting) は入口への配分しか制御しない。実機では、対象リソースと直前の revision を再照合し、切替・切戻しごとに旧 worker が dequeue／egress できないことを独立に観測する。合成ゲートの入力ハッシュは承認対象の紐付けであり、承認者の認証や差分適用の排他制御ではない。

**Rust worker のローカル結合（2026-11-28 JST）**: 実際の `order-v1` worker で、監査キャプチャのコミット失敗を注入すると業務更新と当該監査行がともにロールバックした。再試行で注文・効果・outbox 各 1 件を確定し、再送・旧 claim では各件数が増えず、元の監査と collector の 2 行が一致した。この [試験](../labs/p3/audit/capture/#rust-worker-integration) は隔離 PostgreSQL 17 上であり、HorizonDB や WORM への結合は含まない。

**非 superuser の監査 DDL 演習（2026-11-28 JST）**: [別のローカル入口](../labs/p3/audit/capture/#non-superuser-installation-rehearsal)で、専用 role manager が非 superuser インストーラーに作業中だけ `SET` を委任。インストールと再適用の両方で `SET` と一時的なトリガー導入権限の解除後もキャプチャが継続し、テナント隔離と collector の投影限定を維持した。PostgreSQL 17.12 で演習 8 件、既存 Rust 監査結合 1 件。既存の Unix socket／superuser 用入口のガードは維持。manager の作成者 `ADMIN` は残るため、HorizonDB での運用経路を許可する証跡にはしない。

**非 superuser の転送台帳 DDL 演習（2026-11-28 JST）**: [別のローカル入口](../labs/p3/audit/export/db/)で同じ台帳／Blob binding／照合 SQL をインストール・再適用。作業用 `SET` の解除、manager は `ADMIN` のみ、executor／reconciler は別々の関数限定とし、監査元の権限は export owner のビュー参照に限定。キャプチャから claim・SHA-256 照合まで、および再適用前後で Blob binding、未確認バッチ、確認済みハッシュを保持することを隔離 PostgreSQL 17.12 で確認した（演習 7 件、既存 20 件、worker モード 22 件）。ゲスト結合用アーカイブにも SQL の相対 include を追加した。HorizonDB の Entra 権限付与・RBAC 解除およびロック済み Blob への結合は未検証。

**監査滞留のローカル検知（2026-11-28 JST）**: [集計の判定器](../labs/p3/audit/#offline-reconciliation-status)を追加。隔離 PostgreSQL 17 で専用読取ロールが取得した読み取り専用の観測を使い、閾値を超える未照合の滞留を `alert` と判定した。不整合・孤立は `alert`、古い／未来の観測や不正な集計形式は `invalid` とし、出力は状態と固定理由コードだけ。`p3-evidence` の既存テスト探索で判定器を対象とする。信頼済み定期収集、独立した外部照合、Azure Monitor から当番への通知は未実施。

**当番通知の前提**: [Azure Monitor Action Groups のリージョン一覧](https://learn.microsoft.com/azure/azure-monitor/alerts/action-groups#global-and-regional-action-group-processing)には Japan East がなく、Global は処理先を日本に固定できない。承認済みの国内処理経路と当番宛先が確定するまで通知を送らない。ローカル検知や合成宛先への送信を、当番の実受領とは扱わない。

**国内経路の代替候補（未配備）**: 監査滞留に限り、Japan East の独立収集器が集計専用ロールで照会し、固定理由コードと合成通知 ID だけを国内の承認済み宛先へ配送する。Global Action Group を経由させない。[Azure Monitor Private Link](https://learn.microsoft.com/azure/azure-monitor/fundamentals/private-link-security#shared-global-and-regional-endpoints) の Log Analytics クエリは共有エンドポイントを使うため、Private Link の有効化だけでは処理地域の証明にならない。収集失敗の検知、通知の重複抑止、実当番の受領時刻と同じ通知 ID の ACK を別々に確認する。Azure Service Health 通知の代替や完了証跡とはしない。

**組織ポリシーを変更しない監査通知候補（2026-12-01 JST、Mac Studio）**: 既存の Service Bus 実機試験で後から追加された組織指定の診断経路（§7）は変更せず、[別の追記専用フィード](../labs/p3/audit/README.md#brokerless-append-only-notice-feed-rehearsal)をローカルで試験した。監査滞留と集計権限喪失から発生した元の通知 ID を、ブローカーなしで別プロセスが読み戻した。発行後にチェックポイント書込みが失敗しても同じキーと内容を再照合し、既存レコードを置き換えない。異なる内容・未確認カーソルは拒否し、18 件は 16 件と 2 件に分けて取得できた。認証情報不要の既存 CI に含まれる監査 Python 45 件（固定版 Service Bus SDK 使用）、隔離 PostgreSQL 17 の 26 項目が通過。実機経路は未配備。

**代替経路の Blob 接続境界（2026-12-01 JST、Mac Studio）**: [固定版 Azure Blob SDK アダプター](../labs/p3/audit/blob_reconciliation_notices.py)は専用 `p3-audit-notices` コンテナー内の固定ストリームを使う。用途の異なる Entra ID で条件付き作成・読戻しを行い、応答喪失後は同じキーを読んでから進む。監視基盤は既知のキーへの読取だけで進み、`BlobNotFound` 以外のエラーを空ページとして扱わない。無通信の SDK 試験で `If-None-Match: *`、PUT 応答喪失後の上書きなし、別 ID での取得と再開、誤った保存先・認可エラーの拒否を確認した。既存の Blob CI に追加し、固定版 SDK の監査試験 49 件と既存 Blob 通信契約 5 件をローカルで確認。Azure、GitHub ホスト、実当番への接続は未実施。

**代替経路の受信確定（2026-12-01 JST、Mac Studio）**: 受信プロセスは通知 ID・理由・UTC を 1 ページ単位で確定し、最後に確定した 2 ID を使って次回の開始位置を再確認する。無通信の Blob SDK 試験で次ページの 2 件目の書込みを失敗させ、直前の受信位置が維持されて再実行で各 ID が 1 件だけ確定することを確認した。同じ受信箱で別の保存先・監視 ID を指定すると SDK 通信前に拒否する。隔離 PostgreSQL 17 で実際に発生させた監査滞留・収集権限喪失も、元と同じ ID のまま別プロセスで受信確定した。監査試験 50 件と PostgreSQL 演習 26 項目を確認したが、この受信記録は当番本人の ACK ではない。

**代替経路の独立死活判定（2026-12-01 JST、Mac Studio）**: [別プロセスの読取専用コマンド](../labs/p3/audit/README.md#brokerless-append-only-notice-feed-rehearsal)で、発行と直接受信それぞれの最終成功時刻を参照する。正常な空振りでは更新し、発行位置・受信ページの確定失敗や時計の逆行では更新しない。無記録と設定した猶予超過を検出し、60 秒ちょうどと 1 µs 超過を区別した。固定版 SDK を含む監査 51 件、隔離 PostgreSQL 17 の 26 項目で確認した。これは滞留の解消、Azure 上の監視スケジューラーや実当番 ACK の証明ではない。

**代替経路のストレージ事前確認（2026-12-01 JST、模擬 ARM）**: [専用の読取専用チェッカー](../labs/p3/audit-notification/check_blob_scope.py)を追加。承認した専用アカウントの ID、所有者、期限、Japan East／ZRS、公開・共有キー・ネットワーク例外なし、Blob 専用 Private Endpoint、非公開コンテナー、オブジェクトレプリケーションなしを照合する。アカウントと Blob サービスの完全な診断設定を別々に承認済み SHA-256 で固定し、送信先の変更・追加・一覧不備・読取失敗は拒否する。実機ではポリシー評価後とデータ送信前に確認し、診断先の地域や保持はガバナンス側の承認資料で裏付ける。ARM を模擬した試験 25 件が通過。実アカウントの参照・配備、DNS、権限の実効性および当番への配送は未実施。

**代替経路の独立 IaC 候補（2026-12-01 JST、Mac Studio）**: [専用 azd/Bicep プロファイル](../labs/p3/audit-notice-feed/)は Japan East の専用 RG、ZRS StorageV2、非公開コンテナー、Blob 用 Private Endpoint と専用 VNet／DNS のみを定義する。公開ネットワーク・共有キー・信頼済みサービス例外を無効にし、インフラストラクチャ暗号化を有効にする。既存環境や診断設定への変更、実行ホスト、ID、RBAC、WORM ポリシーは含めない。認証情報不要の CI 手順をローカルで実行し、Bicep 0.49.2 の出力が 2 回一致し、公開アクセス・DNS フォールバック・別スコープ・余分な診断リソース等の差分 8 件を構成検査が拒否することを確認した。GitHub ホストでの実行と Azure 配備は未実施。実機では承認した入力で Provider 検証と全件 what-if を行い、ポリシー評価後の診断設定が承認済み指紋と一致し、同じ入力で未説明の変更がない場合にのみ再適用へ進む。ローカルのテンプレート検査は実機の冪等性を証明しない。

**代替経路の Private Link 読戻し（2026-12-01 JST、模擬 ARM）**: 同じチェッカーを最大 12 GET に拡張。暗号化、専用 VNet と `10.76.16.0/27` の単一サブネット、Private Endpoint の NIC、専用ゾーンの唯一の VNet リンク、公開 DNS フォールバックなし、アカウントの A レコードと NIC の IPv4 一致を確認する。別 RG の NIC 参照は追跡せず、余分な DNS リンク、IP 不一致、読取失敗や期限切れも拒否した。Azure の参照・変更は行っておらず、実機からの DNS 解決、TLS および権限の照合は別途実施する。

**代替経路の権限読戻し（2026-12-01 JST、模擬 ARM）**: 別承認の `--access-pins` は発行・検証・監視の 3 ID とカスタムロール 2 個を独立した承認値に固定する。専用コンテナーに発行用の作成専用 `blobs/add/action` と、検証・監視用の個別読取 `blobs/read`（`Blob.List` を条件で除外）を照合する。上書き権限、一覧除外条件の欠落、余分な直接割当、対象 ID の上位割当、ページ欠落、後から加わった診断設定を拒否した。基盤 IaC に ID・ロール・割当は追加していない。`blobs/add/action` による上書き拒否は別の監査出力ラボで実証済み（§7）だが、この経路での実効権限や ACL の代用ではない。

**代替経路の閉域クライアント検査（2026-12-01 JST、ローカル）**: [DNS/TLS プローブ](../labs/p3/audit/README.md#private-client-dns-and-tls-probe)は、OS の名前解決が ARM で確認済みの NIC IPv4 だけを返す場合にのみ、その IP の TCP/443 に接続する。正規の Blob ホスト名で証明書を検証し、TLS 1.2 以上のみを許可する。DNS・TCP・TLS の合計予算は 10 秒か承認期限までの短い方。混在する公開／IPv6 応答、接続先相違、未信頼証明書、名前不一致と期限切れを拒否する。実行時に HTTP、資格情報、通知データは送らない。Azure での閉域疎通や公開経路拒否は未検証。

**代替経路の SDK 接続先固定（2026-12-01 JST、ローカル）**: 通知用 SDK は専用アカウント・ストリームに加えて ARM 確認済みの Private Endpoint IPv4 を必須とする。接続はその IP の TCP/443 に固定し、Blob 正規ホスト名で SNI・証明書検証・HTTP Host を維持する。公開 DNS への再解決、プロキシ、検証の無効化には切り替えない。発行・受信の確定位置も IP に結び付け、既存状態に別 IP を指定すると転送前に拒否する。固定版 Requests／urllib3 を使ったループバック TLS で接続先・SNI・HTTP Host と鍵ログを出さないことを確認した。監査 exporter と WORM の既存経路は変更しない。Azure 上の配信や実効権限の確認は未実施。

**代替経路の実効権限カナリア（2026-12-01 JST、ローカル）**: [権限確認ツール](../labs/p3/audit/README.md#synthetic-authorization-canary)は、通知キーと交差しない承認済み UUID のプレフィックスだけを使う。発行 ID の条件付き新規作成、検証・監視の 2 ID によるバイト／ETag 一致、10 操作の個別拒否、最終不変性を分けて確認する。上書き・削除は作成時 ETag を条件とし、一覧は各 ID につき合成プレフィックスの先頭 1 ページだけ。期限切れ、不明状態、エラーコード相違に合格を出さず、再送や自動削除をしない。固定版 SDK の HTTP フィクスチャで 15 リクエストのスコープ・ヘッダー・応答を照合し、異常系を資格情報不要の CI に追加。Azure 実行・権限付与・通知の配信は未実施。

**代替経路の ID／RBAC 用 IaC（2026-12-01 JST、ローカル）**: [別 azd プロファイル](../labs/p3/audit-notice-feed/README.md#separate-identity-and-grant-stages)を追加。`identities` は既存の専用 RG に未接続の 3 ID のみ、`grants` は事前承認した UUID でカスタムロール 2 個と専用コンテナーへの直接割当 3 個のみを定義する。基盤、診断設定、実行ホストを更新しない。azd フックは工程期限・同一アカウント・診断指紋・ID を照合し、初回は対象に既存付与がなく、再適用は付与済み状態が完全に一致することを要求する。未使用ロール UUID の確認、工程別承認、Provider 検証・全件 what-if、実効権限カナリアおよび別途の撤去承認は実機で必要。資格情報不要の CI に組み込み、ローカルで ARM・TLS 模擬試験 44 件、Bicep 0.49.2 の 2 回一致と構成差分 6 件の拒否を確認した。アクセス用 ARM SHA-256 は `dc92c072c3e8be7cf225e7a152e39e2244f1b3cbdb6e18a0cc083b72239dd711`、基盤 ARM の SHA-256 は変更なし。Azure 上の配備・付与は未実施。

**代替経路の Provider プレビュー判定（2026-12-02 JST、ローカル）**: [保存した what-if の検査](../labs/p3/audit-notice-feed/README.md#checking-a-saved-provider-preview)は `foundation`／`identities`／`grants` で必須の 8／3／5 リソースの正確な ARM ID と主要設定を照合する。初回は `Create` のみ、再適用は前後が同一の `NoChange` のみ。`Ignore` は独立照合した閉域 NIC 等の既存前提に限り、前後一致・差分なしを要求する。診断、判定不能、一覧欠落、範囲外の項目、DNS を含む `Modify` は拒否する。独立承認を受けた JSON の SHA-256 を再照合できる。資格情報不要の CI 対象に 13 項目を追加し、ARM／TLS を含む 57 件を Mac Studio で実行した。実際の Provider 検証・配備・再適用の証拠ではない。

**代替経路の継承ポリシー／Defender 確認（2026-12-02 JST、Azure 読取のみ）**: 対象 subscription に適用される割当 22 件を取得。`MCAPSGovDeployPolicies` v1.0.0 の `EnableServiceBusDiagnostics` は `Microsoft.ServiceBus/Namespaces` のみを対象とし、同 initiative で確認した Storage 用 3 ルールは公開 Blob・共有キー・公開ネットワークを無効化する `Modify` で、現行の Bicep 指定と一致する。これは Blob 側に別の転送や動的な変更が発生しない証明ではない。同 subscription の Defender for Storage v2 ではアップロード時スキャンと機密データ検出がともに有効。新規アカウントの[保護開始には最大 24 時間](https://learn.microsoft.com/azure/defender-for-cloud/defender-for-storage-infrastructure-as-code-enablement#enable-defender-for-storage-by-using-infrastructure-as-code)かかり得る。配備の前にスキャン結果・警報・自動応答の処理先と保持、追加される Event Grid／権限と撤去範囲を審査する。専用 RG が不在であることを確認し、配備・設定変更・データ送信は行っていない。

**代替経路の Defender 読戻しゲート（2026-12-02 JST、Mac Studio）**: [ストレージ事前確認](../labs/p3/audit/README.md#read-only-azure-storage-prerequisite)とアクセス用 azd フックで、診断 2 系統に加えて対象アカウントの Defender 設定を独立承認の SHA-256 と照合する。空の診断一覧でも設定の読取不能、継承／送信先の変更、構成の部分成功、`BlobSoftDelete` などの自動除去があれば停止する。既存のネットワーク例外禁止は維持。模擬 ARM を含む 60 件が合格。実アカウントの設定・保護開始・結果の転送経路は未確認で、Azure の配備可否は引き続き未承認。

**代替経路のスキャン結果経路（2026-12-02 JST、Azure 読取とローカル）**: 対象 subscription の `Microsoft.Security/automations` の完全一覧は、2 つの API 版でいずれも 0 件。[公式の ScanResults 設定](https://learn.microsoft.com/azure/defender-for-cloud/advanced-configurations-for-malware-scanning#set-up-logging-for-malware-scanning)は別の Defender 設定配下の診断であり、subscription の継続エクスポートや Storage／Blob の診断が空でも除外できない。この第 3 診断スコープを独立承認の SHA-256 で照合し、未取得・不完全・変更があれば停止する。スキャン結果用の公開 Event Grid カスタムトピックも拒否するが、スキャン起動用のサービス管理トピックは変更しない。模擬 ARM を含む 61 件が合格。専用 Blob は未配備のため、実アカウントの転送先、所在、保持、テナント側接続や Defender 警報自体の処理場所は未確認。Azure の診断・設定・データは変更していない。

**代替経路の基盤 azd 事前ゲート（2026-12-02 JST、Azure 読取とローカル）**: [基盤の `preprovision`](../labs/p3/audit-notice-feed/README.md)は承認済み subscription・環境・Japan East・期限を照合し、初回は専用 RG の不在を明示確認できない場合に停止する。再適用は保存済み azd 出力と承認済みアカウント ID の一致、RG の同一タグ、閉域構成と診断 3 系統／Defender 設定の独立承認済み指紋を要求する。azd 1.40.0 のフック単体実行で期限切れの拒否と現行 RG の不在を確認した。対象 subscription の [Storage SKU API](https://learn.microsoft.com/rest/api/storagerp/skus/list?view=rest-storagerp-2025-01-01) に Japan East の StorageV2 `Standard_ZRS` が制限なしで掲載されていた。SKU 一覧や事前ゲートは割当容量、Provider 検証、同一入力の全件 what-if、実機適用の証拠ではない。配備や設定の変更は行っていない。

**基盤単体の実機試験範囲（2026-12-02 JST）**: 対象は候補 subscription の Japan East `rg-edi-horizondb-p3-notice-feed` のみ。StorageV2 Hot ZRS と空コンテナー、専用 VNet／Blob Private Endpoint／Private DNS を 1 組、ならびに事前審査したサービス管理リソースに限定する。データ転送・Blob 操作、実行ホスト、試験用 ID／権限の追加、通知は含めない。開始から最大 **30 時間**。先頭 1 時間で作成状態を確定し、アカウント作成から最大 24 時間の Defender 保護開始を待つ。開始後 28 時間で試験を打ち切り、最後の 2 時間は承認範囲内の撤去と残存確認に確保する。不明状態・未審査の自動追加・期限超過では先に進めず、承認範囲外の撤去もしない。合格には初回 Provider 検証と全件 what-if、保護開始後の閉域 ARM 構成と承認済み診断／Defender 指紋、同一入力の全件 `NoChange` と azd 再適用後の一致、専用資産の残存 0 件が必要。クライアント DNS/TLS・実効権限・通知 ACK は別工程。

**基盤単体の費用と審査境界**: Japan East の公開 USD 単価で [Private Endpoint](https://azure.microsoft.com/en-us/pricing/details/private-link/) `0.01/h` と Defender for Storage `Standard Node` `0.0134/h` を各 31 時間、[Private DNS](https://azure.microsoft.com/en-us/pricing/details/dns/) を保守的に 1 か月 `0.50` とすると、**既知の固定相当分は約 USD 1.23**。空コンテナーのため試験の Blob 保管・PE データ転送・スキャン対象バイトは 0 を想定するが、サービス管理リソース、診断取り込み・保持、内部取引、税・契約額は別。この試算は参考値であり、期限タグや予算通知は強制停止ではない。[Defender の公式資料](https://learn.microsoft.com/azure/defender-for-cloud/introduction-malware-scanning#resources-deployed-by-malware-scanning)は `StorageDataScanner` の自動作成、ロール付与と制限付き公開ネットワークでの ACL 追加を記載する。`publicNetworkAccess=Disabled` だけでは[既存サービス例外を除外できない](https://learn.microsoft.com/azure/storage/common/storage-network-security-limitations#general-guidelines-and-limitations)。今回の Private Endpoint 専用構成での互換性を推定せず、診断・警報の処理先と保持に加え、スキャナー ID、ロール／スコープ、Event Grid、ACL の想定を事前に審査し、実際の追加を保護開始後に照合する。ネットワーク例外が追加された場合は不合格とし、Defender の無効化や例外の削除で通過させない。

**基盤試験の承認（2026-12-02 10:42 JST）**: 利用者は上記の空コンテナー・最大 30 時間の基盤試験を承認した。候補の試験 subscription は従来と同じ `67c417f3-5a13-446c-afb9-40cd87f2fdb7`、`japaneast`、`rg-edi-horizondb-p3-notice-feed` のみ。最初に独立した隔離 azd 環境で、試験配備とは別の期限付きプレビュー用入力による非変更の Provider 事前検証を行った。30 時間の稼働枠は未開始。実行条件は下記 11:43 JST の更新と残条件を用いる。

**基盤の管理操作ログ転送（2026-12-02 11:35 JST、Azure 読取のみ）**: [subscription 診断設定の ARM 一覧](https://learn.microsoft.com/rest/api/monitor/subscription-diagnostic-settings/list)（`2021-05-01-preview`、継続ページなし）と `az monitor diagnostic-settings subscription list` で `MCAPSGov-LogsToLAWS` 1 件を確認。`Administrative` と `Security` のみが有効で、`Policy` カテゴリは無効。送信先は別 subscription の Log Analytics `MCAPSGovAutomation-ActivityLogsWorkspace` のみで、Storage／Event Hubs／旧 Service Bus／パートナー宛は設定されていない。`global` は診断設定自身の値で、送信先の地域ではない。現行の Azure CLI 認証コンテキストでは宛先 subscription を解決できず、地域、`AzureActivity` の分析・総保持期間、二次転送は未確認。先行 Service Bus 試験の West US 2 のワークスペースとは別で、Azure 側の組み込み Activity Log の保持 90 日を転送先に適用することもできない。本文・キーは読んでいない。ARM 証跡 SHA-256 `6d00613a20a77a59acefaa327f0a7441721d635a3cd7ad11bd86ab8b9e1ba502`（原本、承認指紋ではない）。

**基盤の管理操作ログの承認ゲート（同日）**: 空コンテナー試験でも作成・変更・削除で管理イベントが発生する。組織のワークスペース管理者から、実ワークスペースの地域、`AzureActivity` の分析・総保持期間、二次転送先と保持、および管理メタデータの許可範囲の記録を取得する。初回・再適用とも、[azd の事前フック](../labs/p3/audit-notice-feed/README.md)に独立承認した subscription 診断一覧の指紋を渡し、不完全な一覧・読取不能・差異は停止とする。模擬 ARM を含む通知試験 66 件が合格。隔離環境の `azd hooks run preprovision` は指紋の未指定と実 ARM 設定との不一致をともに拒否し、専用 RG は不在のまま。指紋で保証するのは診断設定の同一性だけで、地域・保持や実際の流入は保証しない。根拠がそろうまで `Blocked` を維持し、30 時間の枠を開始しない。配備、タグ、ポリシー、診断・Defender 設定は変更していない。

**基盤試験の運用条件更新（2026-12-02 11:43 JST）**: 利用者は組織ポリシーを変更せず、その制約内で動作する設計を指定した。上記の空コンテナー基盤試験に限り、金額上限の設定・承認を開始ゲートから外す。試験規模・最大 30 時間・費用記録は維持する。撤去範囲は、今回の azd/Bicep が作成する Japan East の `rg-edi-horizondb-p3-notice-feed` に限定する。過去の試験 RG、保持中の WORM、業務 Service Bus、共有 Log Analytics と転送記録、組織ポリシー、RG 外のサービス管理 ID／割当／その他の資産は削除・変更しない。`CostControl=Ignore`／`SecurityControl=Ignore` は使わない。

**管理操作ログの受入条件（2026-12-02 11:49 JST）**: 転送先は Japan East、`AzureActivity` の分析・総保持期間はともに 30 日、二次転送は行わない。組み込み Activity Log の 90 日保持は別枠で、転送先の 30 日とは別。subscription の ARM 一覧を再取得したところ 11:35 の原本と同一で、既存の組織共用ワークスペースが引き続き唯一の送信先。現行の認証で宛先の ARM 読取は成功せず、条件を満たす証拠は未取得。宛先所有者が [読取専用コマンド](../labs/p3/audit-notice-feed/README.md)で正確な宛先 ID、地域、テーブルの実設定値と有効な `AzureActivity` エクスポートの不在を確認し、SIEM 等の別経路がないことを別途確認する。ワークスペースの既定値 30 日だけでは合格にしない。30 日は設定値であり、厳密な消去期限を意味する場合に必要となる[追加の消去条件](https://learn.microsoft.com/azure/azure-monitor/logs/data-retention-configure#configure-the-default-analytics-retention-period-of-analytics-tables)は別に確認する。既存の組織宛先を変更せず、新規設定の追加で既存転送を置き換えられるともみなさない。

**再開時の送信元・Defender 読戻し（2026-12-02 14:09 JST）**: `MCAPSGov-LogsToLAWS` 1 件の ARM 原本は 11:35 JST と同一の SHA-256。現行の Azure CLI プロファイルに宛先 subscription がなく、原本の正確な `workspaceId` に対する宛先検査は `notice_activity_workspace_read_failed`。地域・保持・二次転送は未確認。専用 RG の不在を確認。試験 subscription の Defender for Storage v2 はアップロード時スキャン（5,000 GB/アカウント/月）・機密データ検出が有効で、subscription スコープの automation は 0 件。その結果は `ScanResults`・警報・テナント連携の所在や転送を証明しない。原本と読戻しは [引継ぎの再開証跡](../HANDOFF.md#ローカル再現と証跡)に記録した。配備・設定変更は行わず、30 時間枠は未開始。

**旧方針（下記の別 subscription 選定は撤回済み）**。現行候補の Activity Log は送信元と別テナントのワークスペースを指すため、この構成は試験対象から外す。旧宛先の調査やアクセス許可を再開条件としない。組織の必須設定を維持し、[引継ぎの再開順](../HANDOFF.md#再開順)に従い、同一テナントで承認可能な subscription とログ経路を選定する。Defender の警報・ScanResults・SIEM 等の転送先も対象に含む。新候補の承認、設定証跡、Provider 検証と完全 what-if は取り直す。30時間枠は未開始。

**管理者への証跡受渡し（同日）**: [同一 ARM 原本のオフライン検査](../labs/p3/audit-notice-feed/README.md#activity-log-evidence-exchange)は診断設定 ID、宛先 `workspaceId`、有効カテゴリ、原本 SHA-256 と承認候補の正規化指紋を同時に出力する。別 subscription の原本、不完全・重複した一覧、複数ルール・追加宛先・未解決カテゴリは拒否する。実原本と照合し、通知のローカル試験 72 件が合格。候補の指紋は承認ではない。宛先所有者・SOC の確認と独立承認を待つため、計画を `Blocked`、`azure-validate` を `RecordProof` のままとする。

**Defender 専用 RG の選択肢（同日）**: 利用者は分離が必要なら専用 RG を許容した。プロジェクトで分離可能な候補は、Japan East の専用 RG に置く [ScanResults 用 Log Analytics](https://learn.microsoft.com/azure/defender-for-cloud/advanced-configurations-for-malware-scanning#set-up-logging-for-malware-scanning) 等の受け側。Microsoft 管理の[スキャン処理は Storage と同じリージョン](https://learn.microsoft.com/azure/defender-for-cloud/introduction-malware-scanning#data-privacy-and-regional-processing)であり、起動用 Event Grid システムトピックは Storage と同じ RG に自動作成される。`StorageDataScanner`、subscription の `DefenderForStorageSecurityOperator`、警報・テナント連携の所在や権限は結果の RG を分けても変更されない。専用 RG は現行の基盤試験に追加せず、必要性、結果の保持・送信先、権限、明示したプロジェクト RG と撤去条件が確定した場合のみ別の azd/Bicep 工程で扱う。

**基盤試験の残条件**: 現行の管理メタデータ転送と Defender 経路が許容されることを、ワークスペース管理者・セキュリティ運用者の設定証跡で確認する。求めるのは設定変更でなく、現状の宛先・保持・転送先、期待される自動資産／最小権限とネットワークの確認。RG 外に自動追加される資産がある場合は、事前に所有者とライフサイクルを確認し、プロジェクトによる範囲外の撤去が必要な構成は採用しない。撤去直前には正確な RG の ID・タグ、子・拡張リソース、自動追加資産、ロックと外部依存を照合し、未説明の資産があれば削除を送信しない。承認を得た対象の削除後に ARM と Azure Resource Graph で不在を確認する。ガバナンスの確認後に開始時刻・担当者・期限を確定し、その実入力で Provider 検証と全件 what-if を取り直す。既存の組織設定が必要なデータ所在・閉域要件に合わない場合、同条件での配備は行わず、適合する承認済み環境だけを候補とする。

- ワークスペース管理者: `MCAPSGovAutomation-ActivityLogsWorkspace` の **概要**で所在地、**テーブル**の `AzureActivity` で[分析・総保持期間](https://learn.microsoft.com/azure/azure-monitor/logs/data-retention-configure)、**データ エクスポート**で[有効なルール](https://learn.microsoft.com/azure/azure-monitor/logs/logs-data-export)と転送先を確認する。下流の保持と組織の SIEM 等への転送有無も確認する。
- Defender／SOC 管理者: 対象 subscription の Defender for Storage と連携先について、スキャン・結果・警報を分けて所在／保持を確認する。基盤へ追加されるサービス管理 ID、ロール・スコープ、Event Grid、ネットワーク例外の有無と RG 外の資産の扱いを記録する。提出するのは日時・担当者付きの設定証跡で、ログ本文・キーは不要。

**代替経路の一回実行コマンド（2026-12-02 JST、ローカル）**: [発行・監視の CLI](../labs/p3/audit/README.md#one-shot-blob-publisher-and-monitor)は用途別の承認済み設定をファイルの SHA-256 で固定し、専用 Blob・閉域 IP、実行 ID、保存先、期限を照合する。新規 Blob リクエスト前と確定前に時刻を点検し、認証接続先の上書きと既存ジャーナルの ID 差替えを拒否する。固定版 SDK の無通信試験で、作成直後に期限を超えた場合は未確定のまま残り、次の承認範囲で読戻しだけで確定できること、および受信ページの途中で期限を超えた場合に後続 GET・確定受信を止めることを確認した。既存の資格情報不要 CI の対象に追加し、監査試験 75 件と隔離 PostgreSQL 17 の 26 項目を Mac Studio で実行した。実機への ID 付与、スケジューラー、実配信および当番 ACK は未実施。

**代替経路の当番 ACK 照合（2026-12-02 JST、ローカル）**: [署名付き ACK の検証](../labs/p3/audit/README.md#separate-operator-ack-evidence)を追加。承認した試験・監視 ID・閉域ストリーム・署名者を SHA-256 に固定し、確定済み受信箱の通知 ID・理由・受信時刻と署名済みの ACK を読み取り専用で照合する。Mac Studio の実 OpenSSH と試験専用鍵を使い、監査滞留・収集障害の両理由に対応する正常署名を通し、別鍵、別用途、受信記録不一致、期限切れ、検証中の時計逆行を拒否した。検証による受信箱の変更は 0 件。監査試験 85 件が合格（スキップなし）。署名は承認済み秘密鍵の使用を証明するだけで、本人の立会い・署名時刻・実配信の証拠ではない。Azure への変更、実当番宛の送信、実署名鍵の登録は行っていない。

**代替経路の定期実行と独立死活判定（2026-12-02 JST、ローカル）**: [Linux の試験用 systemd 定義](../labs/p3/audit/README.md#separate-linux-poll-and-health-timers)は発行・受信を別ホストに分け、処理と死活判定を別タイマーで起動する。死活判定はネットワークなし・読み取り専用で、発行元のファイル同一性と、承認済みストリーム・実行 ID に一致する確定済み時刻だけを受け付ける。Mac Studio で片方だけ確定が止まる状況と再開を模擬し、60 秒ちょうどと 1 µs 超過、未コミットの更新を無視すること、別経路の状態と判定中の期限切れを拒否することを確認した。監査 90 件（スキップなし）、隔離 PostgreSQL 17 の既存演習 26 項目が合格。ホスト全体の停止を検知する外部監視、収集側の実機スケジューラー、実配信は未実施。

**同一コードの Linux タイマー演習（2026-12-02 JST、NIC なしの Debian 13 ARM64）**: systemd 257.13 で定義 4 件を検証し、実マネージャーで発行・受信の処理が各死活判定に先行し、処理が約 10.29 秒、死活判定が約 5.23 秒間隔で再実行されることを確認した。合成の空発行は成功。Azure SDK を入れない受信側は失敗し、独立の判定は受信記録なしを報告した。発行タイマー停止後も判定は動作し、最終確定から 60.789 秒で期限超過を報告した。発行の再起動と状態変更はなかった。タイマー停止とゲスト終了を確認。試験ログ SHA-256 `1fb0f786d91753e0a557679b3c2ac384490d48839c89a1d2e6a7cde5bf076e15`。Azure、実 Blob 受信、実当番 ACK の証跡ではない。

**代替経路の外部監視（2026-12-02 JST、ローカル）**: [別障害ドメイン用の確認コマンド](../labs/p3/audit/README.md#off-host-check-for-missing-health-results)を追加。承認した閉域 IP と個別 SSH ホスト鍵に固定し、発行・受信側の死活判定から時限内の結果コードだけを取得する。片方が無応答でも他方を照合し、タイマー停止・古い結果・役割不一致・応答欠落を正常扱いしない。隔離 Debian 13 の初回 SSH 演習で、`systemctl` がタイマー時刻を数値でなく表示用の経過時間に整形したため、到達できる両ホストの判定が不明になった。失敗ログ SHA-256 `4148ad9b1cedf2c43b7a6397961b228240bf3f2b5c3b40696fa9b17059640389`。表示を推測せず D-Bus の型付きマイクロ秒に切り替え、監査試験 99 件が合格（スキップなし）。Azure の管理ポート開放・構成変更、実当番への送信は行っていない。実機では閉域管理経路、別障害ドメイン、監視自体の無応答検出を別に承認・確認する。

**外部監視の実 SSH 再試験（2026-12-02 JST、NIC なしの Debian 13 ARM64）**: 修正版の同一コードで、合成の空発行は正常、SDK を入れない受信は警報として取得した。発行側の死活タイマー停止は `health_timer_inactive`、誤ったホスト鍵と SSH 停止はそれぞれ `probe_unavailable` となり、全ケースで受信側の照合も続行した。すべて隔離ゲスト内の 2 アドレスでの実 SSH 試験で、Azure の別障害ドメイン、受信成功、運用通知は未確認。ログ SHA-256 `8b8b58bb948d55ae0dc640ff600ebc159a86393c20a179f2e244c6e742cab8a7`。試験用 SSH を止め、ゲストと試験鍵を撤去した。

**監査通知の連結演習（2026-12-02 JST、Mac Studio）**: [既存 PostgreSQL 演習](../labs/p3/audit/export/db/README.md)から監査滞留・収集権限喪失で実際に発行した 2 ID を、固定版 Blob SDK の無通信 HTTP フィクスチャにそのまま通した。最初の作成応答を喪失させても条件付き新規作成は計 2 件で、再取得後の受信確定は同じ ID の各 1 件だけ。別の試験鍵で署名した ACK も両 ID の受信時刻と照合した。PostgreSQL 17 演習 27 項目と SDK 契約試験 39 件が合格。PR/main の既存ジョブにこの連結試験を追加したが、GitHub 上での実行、Azure への送信、実当番の ACK は未実施。

この経路を使う場合は、既存の WORM ラボではなく、診断先・保持と処理場所を審査済みの国内専用コンテナー／監視基盤を先に確定する。承認後の実機ゲートは、Private Link/DNS、別 Entra ID による追記・読取と逆操作の拒否、再試行時の重複 0、収集・発行・受信それぞれの停止の独立検知、同一 ID での当番 ACK。ローカルの読取結果を配送・ACK の証明としない。EDI 本処理の Service Bus は対象外。

**国内通知の候補を具体化（2026-12-01 JST、読取のみ）**: Azure MCP の指針と [Service Bus のセキュリティ推奨](https://learn.microsoft.com/azure/service-bus-messaging/secure-service-bus)を確認。試験 subscription の ARM で `Microsoft.ServiceBus` は `Registered`、`namespaces` の対応地域に `Japan East` がある。次の候補は、専用の Japan East Premium キューを Private Endpoint と Entra のみで使い、キュー単位で収集側に Data Sender、受信側に Data Receiver を割り当てる構成。公開アクセス・SAS・信頼済みサービス例外、Geo-Replication・Geo-DR ペアは使わない。キューに載せるのは安定した通知 ID と固定理由コードのみ。管理面のリージョン一覧は SKU 容量、診断・認証・受信端末を含むデータ所在、相手の受領の証明にはならない。

候補の実機判定は、承認済み受信先の所在・経路の確認、Private DNS/TLS と送受信権限の逆操作拒否、監査滞留と集計障害のそれぞれで同一 ID が受信箱に 1 件だけ確定すること、および別途認証した当番本人の同一 ID の ACK。受信箱のコミット前は Peek-Lock を完了せず、応答喪失後の再配信でも既存 ID を照合する。ブローカー受理・settlement と当番 ACK は別記録とし、どちらも相手の代わりに発行しない。対象宛先と実行承認が未確定のため、作成・送信は行っていない。

**監査通知の読取専用引き渡し（2026-12-01 JST、Mac Studio）**: 別プロセスが SQLite の確定済み通知を最大 16 件ずつ取得し、通知 ID と固定理由コードだけを渡す。短時間で解消した滞留と収集障害も同じ ID のまま残り、取得だけでは配信済み・ACK 済みにならない。隔離 PostgreSQL 17 で実際に発生させた監査滞留と集計権限喪失からそれぞれ通知を作り、収集復旧後も読み戻しとカーソル再開ができた。Azure の定期収集、国内処理経路、実当番宛の配送・ACK は未検証。

**監査通知のローカル受信（2026-12-01 JST、Mac Studio）**: [別プロセスの受信箱](../labs/p3/audit/README.md#local-recipient-inbox-rehearsal)に通知 ID・理由・受信時刻を確定し、最終確定行から次回を再開する。ページ途中の書込み失敗は全件を取り消し、再実行で各 ID が 1 件ずつ保存された。隔離 PostgreSQL 17 で発生した滞留と集計権限喪失の両通知でも、別 DB の受信レコードと元の ID が一致し、元台帳は変更しなかった。同じ OS ユーザーによるローカル受信であり、実当番の認証・受領 ACK や Azure 上の配送を証明しない。

**監査受信の CI 組込み（2026-12-01 JST、Mac Studio）**: `rust-evidence` は SHA-256 を固定した PostgreSQL 17.12 を 1 回だけ構築し、復元演習と監査の SQL 試験をそれぞれ起動する。監査の権限喪失、回復、通知 ID の別受信箱での読戻しを、CI と同じ手順で Mac Studio から確認した。GitHub ホストでの実行と Azure 配送は未実施。

**国内通知の再配送リハーサル（2026-12-01 JST、Mac Studio）**: [専用キュー向けの送信チェックポイントと受信確定処理](../labs/p3/audit/README.md#dedicated-queue-retry-rehearsal)を実装。ブローカー受理の応答喪失・送信位置の書込み失敗後は同じ ID を再送し、受信箱のコミット後にのみ完了操作を呼ぶ。隔離 PostgreSQL 17 の監査滞留・集計権限喪失から発生した実際の通知 ID をメモリ内ブローカーで再配送し、受信記録が各 1 件に留まることを確認した。不正な通知、同一 ID で異なる理由、受信箱の書込み失敗では完了しない。Azure クライアント接続、キュー配備、国内経路、期限切れ・DLQ の運用、当番本人の ACK は未検証。

**国内通知の SDK 接続境界（2026-12-01 JST、Mac Studio）**: [固定版の Python SDK](../labs/p3/audit/servicebus_notices.py) に専用キューの単発送信と Peek-Lock 受信を接続した。実行基盤が送信・受信で別々の Entra 資格情報を明示的に渡し、モジュールは認証情報の探索・生成を行わない。DNS・ソケット接続を禁止したローカル試験で、SDK のリンク設定と AMQP メッセージを使い、送信応答喪失・不正メッセージ・ロック喪失時の受信確定順序を検証した。既存の認証情報不要の CI ステップに組み込んだ。CLI・定期処理・実宛先は未追加。

**国内通知の独立 IaC 候補（2026-12-01 JST）**: [専用 azd/Bicep プロファイル](../labs/p3/audit-notification/)を `namespace`（非公開 Premium 名前空間）、`private-route`（専用キュー・隔離 VNet／Private Endpoint／DNS・未接続の用途別 UAMI）、`private-rbac`（実 principal ID に固定したキュー限定の直接割当）に分けた。後二者は直前段階の ARM 読戻しと別承認を要する。P2／本番／保持中 WORM の実リソースを参照せず、SAS、公開アクセス、信頼済みサービス例外、ペアリング、転送を設けない。期限切れは DLQ に送る。`PrivateLinkOnly` の `namespace` は実機で読戻し・同一入力の再適用に合格したが、新分割版はこの段階のプレビューまで（[証跡 §7](#7-validation-proof)）。閉域段階の実配備、DNS／TLS、DLQ 監視、国内経路および当番 ACK は未実施。

**国内通知の工程間読戻し（2026-12-01 JST、模擬応答）**: [`check_namespace.py`](../labs/p3/audit-notification/check_namespace.py) は、承認値の RG／namespace ID、所有者タグ・期限、非公開設定、SAS 無効、Private Link の対象と正規ホスト／DNS ゾーンを ARM の 4 つの GET で照合する。所有者不一致、別の DNS サフィックス、余分なゾーン、公開規則の差分、参照中の期限切れでは結果を返さない。資格情報不要の CI で模擬 ARM 応答を検証した。工程間の前提確認に限り、承認の代用や実機の疎通証跡とはしない。Azure CLI は試験で実行していない。

**国内通知の Private Link 読戻し（2026-12-01 JST、模擬応答）**: `--private` は配備後の管理面チェック。namespace と Private Endpoint 双方の承認済み接続、隔離サブネットと NIC の IPv4、DNS zone group／VNet link、唯一の A レコードを照合し、すべて一致した場合だけアドレスを返す。別 RG の NIC は読み取らず、接続先や DNS の差分、予約済み IP、最終 GET 後の期限切れを拒否することを CI と同じ模擬応答で確認した。Azure 側の読戻し、ホストからの DNS／TLS 疎通、キュー権限の実効性および当番への配送は未確認。

**国内通知のキュー・RBAC 読戻し（2026-12-01 JST、模擬応答）**: `--private` にアクティブな専用キューの TTL／期限切れ DLQ／転送なし／アイドル削除なし、別々のマネージド ID、キュー単位の Sender／Receiver の直接割当の照合を追加。役割の逆転、同一 ID、余分なキュー割当、ARM が返した上位スコープの直接割当、不完全なページを拒否する。Bicep でもアイドル削除を明示的に無効化した。実効権限（グループ等による付与を含む）と実行ホストへの ID 割当、逆操作の拒否、当番 ACK は別途実機試験が必要。

**国内通知の SDK 接続先照合（2026-12-01 JST、ローカル）**: 送受信の各呼び出しに `--private` 読戻しの IPv4 を渡す。DNS 応答が指定 IPv4 だけのとき、その IP の TCP 5671 に接続し、実ソケットの接続先を照合してから、正規の名前空間名で TLS 証明書を検証する。固定 SDK の模擬ソケット試験により、DNS の差異・複数アドレス・IPv6 混在を拒否し、接続先の IP またはポートが違えば TLS を開始しないことを確認した。Azure での名前解決・TLS・配送の実測は未実施。

**国内通知 `namespace` の非変更プレビュー（2026-12-01 JST）**: Azure 利用の承認を受け、既存の試験 subscription `67c417f3-5a13-446c-afb9-40cd87f2fdb7` の Japan East で、専用 `rg-edi-horizondb-p3-audit-notices` と、その配下の非公開 Service Bus Premium 1 MU／既定 network rule set だけを Provider validation と完全 what-if の対象とする。プレビュー用入力は `labOwner=p3-audit-notices-lab`、`expiresAt=2026-12-01T12:00:00Z`（21:00 JST）。これらは実配備の承認値ではない。キュー、RBAC、VM、Private Endpoint、診断送信先、既存環境の変更は対象外。

**非変更プレビューの実測**: Azure MCP の azd スキーマ検証、Bicep 0.49.2 の lint／build、隔離 azd 1.40.0 の `provision --preview --no-state --no-prompt` が成功。独立 ARM Provider validation は `Incremental`／`Succeeded`、template hash `8799070526290283770`、検証対象は配備モジュールを含め 4 件。完全 what-if は専用 RG、`sb-p3notice-ue27ilepy7yp2`、その `networkRuleSets/default` の `Create` 各 1 件だけ。未確定差分・診断・削除・範囲外差分は 0 件。全入力、タグ、Premium 1 MU、公開アクセス・SAS・trusted bypass 無効、TLS 1.2、`defaultAction=Deny` を照合した。Policy 3 件は `Default`、名前空間名は空き、前後とも RG は不在。容量確保や配備後の provider 正規化は未確認。ARM／パラメータ／完全 what-if の SHA-256 は順に `eef42cc206e9716f74e778a46029c563d15bd6b7fe16d6bcd77fa0825f37bdcf`、`98f29a53af3023336c2b1b22ab1f8ebae119b2483a25bb314623c015125792fc`、`375d75e998f216b47461e08c9076b78192363638f5b4c688f53bfae47ddaa95a`。

**配備時の費用・停止条件（承認候補）**: 最大 4 時間、Azure MCP の Japan East の従量単価 USD 0.9275/時から Service Bus の参考額は最大約 USD 3.71（税・契約額・追加 Policy リソースを除く）。USD 5 を運用上限候補とし、タグで課金は止まらない。実配備前に対象 ID、適用と別の削除承認、最新の期限・予算・完全 what-if を固定する。開始後 3 時間までに試験を打ち切り、期限までに専用 RG の不在を確認する。`--private` の前提読戻しが不一致なら次段階へ進めない。受信ホストや当番宛先の利用をこの承認候補に含めない。

**監査集計の収集と判定（2026-12-01 JST、Mac Studio）**: [単発のローカル収集器](../labs/p3/audit/README.md#one-shot-local-reconciliation-collector)を実装。隔離 PostgreSQL 17 の集計専用ログインから固定 SQL を読取専用で 1 回実行し、DB の文開始時刻とホストの判定時刻を照合する。滞留、解消後の正常、集計権限の喪失をそれぞれ `alert`、`healthy`、`invalid` と区別し、外部へ出すのは判定と固定理由コードのみに限定。Azure の定期収集、国内配送、重複抑止、実当番の受領・ACK は未検証。

**当番通知のローカル準備（2026-12-01 JST、Mac Studio）**: [通知のローカル記録](../labs/p3/audit/README.md#local-notice-staging)を追加。通知 ID・固定理由・UTC を専用 SQLite に保存し、同じ理由の異常が続く間は別プロセスでも同じ ID を維持する。収集失敗は別の通知とし、未確認の監査異常を解除しない。隔離 PostgreSQL 17 で滞留の反復、集計権限の喪失、回復後の解除を確認した。別プロセスの[死活判定](../labs/p3/audit/README.md#independent-local-heartbeat-check)は収集器を呼ばずに最終確定時刻を読み、未記録・期限超過を検出する。死活の正常は SQL 照会の成功を意味せず、異常の解除は通知の配信や ACK を意味しない。Azure の定期収集と別経路からの死活監視、国内経路、実当番の受領・ACK は未検証。

**監査 Blob の独立読み戻し（2026-11-28 JST、ローカル）**: [照合器](../labs/p3/audit/export/#independent-checkpoint-readback)は転送 worker と別の読取 ID で対象プレフィックスを列挙し、checkpoint の完全なバッチ集合・サイズ・SHA-256 と照合する。欠落・余分な Blob・内容／ETag の変化は `alert`、アクセス拒否や照合不能は `invalid`。固定 SDK の HTTP fixture で、GET のみを送信し DB 確定や修復を行わないことを確認した。[checkpoint 発行器](../labs/p3/audit/export/checkpoint/)は隔離 PostgreSQL 17 の読み取り専用スナップショットから、元の監査行と所属バッチを使ってハッシュを再計算し、writer が異なるハッシュを登録したケースを拒否した。閉じた範囲の承認、実機の独立 SQL 読取権限と発行経路、ロック済み Blob での照合、定期実行と当番通知は未検証。

**expand migration のローカル互換試験（2026-11-28 JST）**: [同じコンパイル済み Rust worker](../labs/p3/release/#offline-migration-compatibility)で合成 migration の前後に合計 2 注文を処理。既存行の backfill、新規行の既定値、再適用時の上書きなし、テナント RLS と ACL の不変、および再送時に効果が増えないことを PostgreSQL 17.12 で確認（最終: 注文・効果・outbox 各 2、native audit 4）。保護された GitHub 環境、署名済み OCI image の同一 digest 昇格、外部 egress の切戻しとは別の証跡。

**GitHub 署名証跡のオフライン受入（2026-11-29 JST）**: [受入ツール](../labs/p3/release/#offline-github-image-attestation-intake)は OCI manifest または index の同じバイト列に対し、SLSA provenance と SPDX SBOM をそれぞれ検証する。別途固定した trust root、リポジトリの数値 ID、直接署名する workflow、ref と commit を照合する。ネットワークを遮断したローカル環境で、実 `gh` 2.106.0 が不正な bundle を拒否することを確認した。受入対象の実 bundle、承認済みリポジトリでの環境保護／OIDC、同一 digest の昇格・切戻しは未実施。

**リリース要求と署名証跡の結合（2026-12-01 JST、ローカル）**: [結合プレビュー](../labs/p3/release/#combined-attested-release-preview)は別経路で固定した plan・request と署名者情報を照合し、昇格・切戻しが選んだイメージの provenance と SPDX SBOM の両方を同じ処理で検証する。切戻しは候補ではなく既知良好イメージの署名を要求する。リビジョン、pin、manifest の差替えや検証失敗では結果を公開しない。合成証跡によるローカル検証のみで、承認の真正性、保護環境／OIDC、実イメージの昇格・切戻しは未検証。

**実署名のオフライン互換性（2026-12-01 JST、Mac Studio）**: `gh` 2.106.0 の[固定した公開テストデータ](https://github.com/cli/cli/tree/529111a21612ff1e29dc45e567a157df24e0e243/pkg/cmd/attestation/test/data)と公式 TUF 由来の trust root を使い、ネットワークを遮断した別プロセスで公開 wheel の SLSA v1 provenance と証明書／subject の照合に成功した。署名側の `buildSignerURI` も承認済みの workflow URI に固定し、不一致、欠落、コミット不一致を拒否する。公開 wheel は確認にのみ用い、EDI の OCI イメージまたは SPDX SBOM の実署名・配備試験ではない。GitHub や Azure に書き込んでいない。

**公開 OCI の 2 署名を検証（2026-12-01 JST、Mac Studio）**: [公開試料](../labs/p3/release/README.md#offline-github-image-attestation-intake)の同一 OCI index に対して、スタンドアロンの受入器がネットワーク遮断下で SLSA v1 provenance と SPDX 2.3 SBOM の両方を検証した。SBOM を provenance で代用すると失敗し、成功結果を出さなかった。署名済みの本文でも SLSA の build type／builder ID と SPDX の版・文書識別子・ライセンス・文書名・名前空間を検査し、強化後に同じ 2 署名で合格を再確認した。完全なスキーマ検証や SBOM の網羅性の確認ではない。EDI の ACR イメージや本番の署名者を置き換える試験ではなく、結合プレビューの ACR 制約も維持。GitHub／Azure への書き込みやイメージ実行は行っていない。

**HorizonDB 用監査 DDL の前提検証（2026-11-28 JST）**: 隔離 PostgreSQL 17.12 では、非 superuser の DB 所有者兼 `CREATEROLE` で P2 を適用できた。一方、現行の監査 SQL `001`–`004` はローカル Unix socket／superuser 専用で、変更前にすべて停止した。作成者に暗黙付与される ADMIN は SET/INHERIT を伴わず、本人は取り消せない。別管理者から作業中だけ SET を委任して解除できること、トリガー導入には別途 schema `USAGE`／関数 `EXECUTE` が必要であることをローカルで確認した。HorizonDB では、ローカルガードを緩めずに別の管理経路を用意し、Entra ID ごとのロール所有・委任・解除後の権限を実機で確認する。監査のクラウド移行や WORM 結合が完了したわけではない。

**HorizonDB の監査 DDL 実機ゲート（合格）**: §7 の閉域試験で、初回と再適用、作業用権限の解除、別 runtime／転送／照合機能の許可・拒否、監査キャプチャから claim・確認の維持を確認した。Blob binding を設定しない試験であり、保管側のロック、転送、独立 checkpoint の実機使用は別の合格条件とする。

監査の実機試験では、マネージド ID による転送と独立した読取照合を分離する。DB の採番順を commit 順と見なさず、コミット済みの未照合レコードを再列挙できる転送台帳を使う。合成バッチを固定キーの block blob として条件付きで新規作成し、再試行で既存の内容が同じ場合だけ成功扱いとする。WORM による上書き・削除の拒否は、同じ試験 ID で操作に成功する別の可変コンテナを対照にして、単なる RBAC 拒否と区別する。[Azure Blob の時間ベース保持](https://learn.microsoft.com/azure/storage/blobs/immutable-storage-overview#time-based-retention-policies) は最短 1 日で、ロック後は短縮・解除できない。未ロックの試験をロック済みの受入証跡とはせず、ロックする場合は専用の合成データ用コンテナ、期限、費用、期限後の削除を別途承認する。

復旧設計は HorizonDB 固有の [信頼性](https://learn.microsoft.com/azure/reliability/reliability-horizondb)、[PITR](https://learn.microsoft.com/azure/horizondb/backup-restore/how-to-restore-custom-restore-point)、[バックアップ](https://learn.microsoft.com/azure/horizondb/backup-restore/concepts-backup-restore) で確認した。ゾーン冗長な計算層には writer 以外に reader が必要で、計画 failover はリージョン障害の代用ではない。PITR は同一リージョンの新規クラスタへの復元で、指定時刻は現在から 5 分以上前。geo backup は作成時の設定で CMK と併用できず、ペア地域への初回複製を少なくとも 1 時間待つ。geo-restore は最新の複製から新規クラスタを作成し、時刻は選べず、複製が最大 1 時間遅れ得る。したがって、本番の地域 RPO 15 分を geo-restore 単独では保証できない。地域間ジャーナルによる照合・補完を検証するか、異なる RPO を承認するまで地域 DR の完了とはしない。

**復元後の再送抑止照合（2026-12-01 JST、Mac Studio）**: [復旧ゲート](../labs/p3/recovery/)は取引先側で確定した全配送と、新系の永続的な再送抑止台帳の独立読み戻しとの完全一致を要求する。隔離 PostgreSQL 17 の論理バックアップ／復元で、バックアップ後の確定配送が復元側から欠落している場合、再開プローブに二重送信がなくても拒否することを確認した。合成台帳に確定情報を補完し、復元先から読み戻すと判定を通過した。実 Rust dispatcher のフェンスや再送抑止、Azure の地域復旧、RPO/RTO の実測ではない。

**EDI 台帳からの復旧証跡（2026-12-01 JST、Mac Studio）**: 読取専用 SQL 棚卸しの `delivery`・`delivery_attempt`・`ack` を [専用の変換器](../labs/p3/recovery/project_suppression.py) に通し、テナント・契約・メッセージキーを含む安定した配送ハッシュで `UNKNOWN` と確定済みを記録する。送信中、試行や transport ACK の矛盾、上限超過は拒否する。隔離 PostgreSQL 17 の別々のテナント observer で取得した実際の SQL 読戻しから両者を識別し、確定行に対応する transport ACK を除いた場合は出力を拒否した。マネージド observer、復旧先での強制、Azure の地域復旧は未検証。

**再開前の照合と Rust 台帳の復元（2026-12-01 JST、Mac Studio）**: `--pre-resume` は事前照合と RPO だけを判定し、再開後の ACK や送信時刻を入力に取らない。実 Rust 処理で生成した合成台帳を隔離 PostgreSQL 17 でバックアップ・新規 DB へ復元し、テナント別の独立 SQL 読み戻しで試行と ACK の一致を確認した。再接続後の Rust は、同じメッセージキーを持つ別テナントの確定済み・`UNKNOWN` の配送を broker 再配信でも再試行せず、正当に待機中の配送は試行を取得できた。別の配送はバックアップ後に確定したため復元先で `queued` に戻り、旧系の最終照合結果を用いた事前判定はこれを拒否した。取引先通信はなく、フェンス時刻と横断チェックポイントは合成値。Azure のフェンス・地域復旧や RPO/RTO の実測ではない。

**再開後の承認証跡照合（2026-12-01 JST、Mac Studio）**: 最終判定は独立経路の承認ファイル SHA-256 を要求し、旧系・再開前の照合ファイルの生バイト、照合結果と承認時刻を突き合わせる。単独では合格する別の復元位置、照合時刻や承認時刻への差替え、および承認後のファイル変更を拒否した。承認者の認証、承認経路の Azure 実装、地域切替の証跡ではない。

**復元先の確定配送補完（2026-12-01 JST、Mac Studio）**: 隔離 PostgreSQL 17 で `queued` に戻った合成配送 1 件に、旧台帳で確定した元の試行 UUID・時刻・transport ACK を同一 SQL 文で補完した。ペイロードハッシュ不一致と既存 UUID との衝突では補完されず、再適用でも変更は 0 件。テナント別の独立読戻しが旧台帳と一致すると再開前判定が通り、Rust の再接続・broker 再配信後も試行は増えず、元 UUID で後着の業務 ACK を記録できた。専用ローカル DB の試験 SQL に限定し、独立した取引先証跡、地域間ジャーナル、Azure の復旧先へ適用できる権限は未検証。

**復元演習の CI 組込み（2026-12-01 JST、Mac Studio）**: `infra-ci.yml` の `rust-evidence` が PR と `main` への push で復元・補完・再送抑止の同じ試験を実行する。上流 PostgreSQL 17.12 のソースを固定 SHA-256 で検証して runner の一時ディレクトリに構築し、同じ版のサーバー・クライアントを使う。権限は `contents: read` のままで、クラウド資格情報や TCP 待受は不要。Mac Studio で実際のソース取得、ビルドと演習に合格した。GitHub ホストでの実行と Azure DR は未実施。

**地域 DR の事前確認（2026-11-28 18:09 JST、読み取りのみ）**: ARM の Azure リージョン情報では `japaneast` と `japanwest` がペア。一方、この subscription の `Microsoft.HorizonDb` の `clusters`／`locations/capabilities` には日本では Japan East だけが掲載され、[Capabilities List](https://learn.microsoft.com/rest/api/horizondb/capabilities/list?view=rest-horizondb-2026-10-01-preview) で Japan East は 200（1 件）、Japan West は `400 NoRegisteredProviderFound`。Azure の一般的なペアから HorizonDB geo-restore の可用性を推定しない。Japan West への作成・復元は実施せず、サポートされる国内の復旧先と容量を確認できるまで、この構成での地域 DR は未達。リージョンの対応と RPO 15 分の達成は別の条件。

**地域 DR 再確認（2026-11-29 JST、読み取りのみ）**: 同じ subscription と API バージョンで Japan East は 1 件、Japan West は引き続き `400 NoRegisteredProviderFound`。復元は試行していない。

**地域 DR 再確認（2026-11-30 JST、読み取りのみ）**: 同じ API の Japan East は 1 件、Japan West は `400 NoRegisteredProviderFound`。応答の対応リージョン一覧にも Japan West はない。国内の HorizonDB 復旧先と 15 分以内の EDI RPO は引き続き未達。作成・復元は行っていない。

**地域 DR 再確認（2026-12-01 10:23 JST、読み取りのみ）**: Japan East は 1 件、Japan West は引き続き `400 NoRegisteredProviderFound`。同時に取得した `Microsoft.HorizonDB` の `clusters` 提供地域でも、国内は Japan East のみ。作成・復元は行っていない。

**地域 DR の公式資料確認（2026-12-01 JST）**: [HorizonDB の提供リージョン](https://learn.microsoft.com/azure/horizondb/overview/overview#azure-regions)で日本国内は Japan East のみ。[HorizonDB のリージョン障害対策](https://learn.microsoft.com/azure/reliability/reliability-horizondb#resilience-to-region-wide-failures)はリージョン間 reader を提供せず、[geo-restore の RPO](https://learn.microsoft.com/azure/horizondb/backup-restore/concepts-backup-restore#geo-redundant-backup-and-restore)は最大 1 時間。Japan West とのペア関係は復旧先の提供を示さない。別製品の [PostgreSQL Flexible Server のリージョン間レプリカ](https://learn.microsoft.com/azure/postgresql/read-replica/concepts-read-replicas#monitor-replication)も非同期で、典型的な遅延は RPO 15 分の上限を保証しない。国内復旧先と EDI RPO は引き続き未達。製品を変更する場合は別途設計・承認し、同じ受入条件で測定する。

**地域 DR の読戻し照合（2026-12-02 JST、ローカル）**: [4 系統の復元位置照合](../labs/p3/recovery/README.md#derive-checkpoints-from-independent-readbacks)を追加。旧系の証跡・新 epoch・DB／Blob／監査／取引先の各ファイルを独立承認の SHA-256 に束縛し、事前判定と再開後検証の両方で共通の連続部分を再計算する。途中欠落・内容不一致・別 epoch／役割を拒否する。事前判定では 900 秒は通過し、取引先の証跡だけがさらに 1 件遅れた 1,200 秒は不合格。最終判定では、復元位置が同じでも承認と異なる読戻しや、入力の省略を拒否した。復旧試験 22 件と Rust／隔離 PostgreSQL 17 の既存復元演習が合格。Microsoft Learn MCP で公開地域を再確認し、国内は引き続き Japan East のみ。信頼性資料の「対応リージョン」と手順書の「ペア地域」の表記の違いは、Japan West 利用可否の根拠にしない。今回、Azure での復元や実取引先との照合は行っていない。

**DB の実読戻しを復元演習に連結（2026-12-02 JST、Mac Studio）**: [既存の Rust／PostgreSQL 17 演習](../labs/p3/recovery/README.md#local-rust-restore-test)で、旧系・復元先のテナント別読取専用 SQL から、確定状態、試行 UUID、受理した transport ACK、公開済み outbox のペイロードハッシュを読み戻し、復元位置を比較した。論理バックアップ直後の復元先では共通位置は 1 件で、旧系の後着確定配送がないため再開判定は拒否。元の UUID と ACK を補完し、復元先から別に読み戻すと 2 件に進み、再送抑止との両方が一致した。Blob・監査・取引先と時刻は依然として合成入力で、地域 RPO/RTO の実測ではない。変更した演習は既存 CI と同じ入口で、Mac Studio で実行済み。

**原文オブジェクトの実読戻しを復元演習に連結（2026-12-02 JST、Mac Studio）**: 旧系 SQL のテナントと原文ハッシュで、元と復元先のローカル `RawStore` の実バイトを別々に読み戻した。DB 補完後も原文が別テナントにしかない場合、DB 2 件・原文 1 件となり、合成時刻の RPO 1,200 秒で再開判定は不合格。同じキー・同じ長さでも内容が異なる場合は読戻し自体を拒否し、正しいテナントに元の原文を戻して初めて共通位置が 2 件になった。Azure Blob の地域複製・権限・障害分離は未検証。監査・取引先・時刻は引き続き合成入力。監査の実証では、[既存の監査チェックポイント](../labs/p3/audit/export/checkpoint/)が台帳全体の連続部分を封印するため、共有台帳の全体ハッシュを配送単位の証跡に流用しない。対象イベントと出力済みバッチの対応を別途確認する。

**合成取引先の実受領を復元演習に連結（2026-12-02 JST、Mac Studio）**: [既存の合成 HTTPS 受信器](../labs/p2-delivery/partner.py)に実 Rust dispatcher から 2 件を送付し、同試行 ID の応答を得た。受信器が応答前に永続化した試行 ID・受信ペイロード SHA-256 を旧系の SQL 証跡と照合した。DB と原文が揃っていても、バックアップ時点の受信記録が 1 件しかない場合は合成 RPO 1,200 秒で不合格。最新受信記録を別途読み戻すと 2 件で一致し、復元先から同じ dispatcher を再実行しても送信拒否、受信記録の増加は 0 件。接続先は同一ホストの loopback のみ。監査と時刻は合成入力で、実取引先、Azure、地域 RPO/RTO は未検証。

**4 系統の実読戻しを復元演習に連結（2026-12-02 JST、Mac Studio）**: [監査の演習アダプター](../labs/p3/recovery/rehearse_audit_export.py)で、実 Rust 処理の `received`／`applied` を既存の監査キャプチャと転送台帳に通し、検証済み 2 バッチ（2 行と 6 行）を別の保管コピーから読み戻した。テナント・契約・メッセージキーで 2 取引を照合し、共有台帳の全体ハッシュを配送の証跡に流用しない。DB・原文・合成取引先が各 2 件のとき、監査の後続バッチだけ欠ければ共通位置は 1 件、合成 RPO 1,200 秒で再開不可。先頭欠落または後続オブジェクトに別バッチを入れた場合も拒否した。隔離 PostgreSQL 17・ローカル保管・loopback 受信で 4 系統すべての実読戻しが 2 件一致し、既存 CI と同じ `--p3-recovery` が通過した。時刻とフェンスは合成で、WORM、Azure の障害分離、実取引先、地域 RPO/RTO は未実証。

**再開後の最終判定を復元演習に連結（2026-12-02 JST、Mac Studio）**: 旧 PostgreSQL の接続を無効化し、既存セッションの切断と新規接続の拒否を確認してから復元した。4 系統が一致した照合の元ファイルとハッシュを固定し、演習用承認後だけ復元先で新規注文を受け付けた。送信直前と ACK の DB 確定直後を計測し、障害宣言から **1.197 秒**（このローカル実行 1 回）。合成取引先の永続受信記録が同一試行 UUID・ペイロードハッシュでちょうど 1 件増え、旧系の確定済み・`UNKNOWN` と新規注文の再送で増加は 0 件。最終判定は通過し、送信を許可前に置き換えた証跡は拒否した。RPO 用の間隔、承認、epoch と送信許可は演習用で、Azure の実フェンス、経路切替、国内リージョン復旧を実証したものではない。

**DB の論理複製候補（2026-12-02 JST、資料確認のみ）**: HorizonDB の構成テンプレートには [`wal_level`](https://learn.microsoft.com/azure/horizondb/parameters/parameters-write-ahead-log-settings#wal_level) の `logical` と [`pgoutput`](https://learn.microsoft.com/azure/horizondb/parameters/parameters-replication-sending-servers#output_plugin_libraries) が記載される。パラメーターの記載だけで、対象 pool の有効値、外部 subscriber への対応、閉域での接続、writer 切替後の slot 継続を判断しない。国内の別製品を復旧先とする案を採る場合は別途承認し、専用 ID と対象テーブルの範囲、障害中の遅延・欠落・再処理を実機で確認する。標準 PostgreSQL の [論理複製](https://www.postgresql.org/docs/17/logical-replication-restrictions.html) も DDL とシーケンス値を複製しない。DB の行だけでは Blob 原文・監査・取引先の配送結果を回復できないため、これらと照合した EDI 全体の RPO/RTO が必要。今回は構成変更・複製・復元を実施していない。

合成ファイルの合格は実機の監査・復旧や証跡の真正性を証明しない。合成 WORM ラボ以外の Azure 受入試験は、対象 API/SKU、必要な地域の容量とデータ所在、専用 azd/Bicep 環境、変更と片付けの承認を個別に確認する。P1/P2 用 IaC は変更しておらず、GitHub での実行は未実施。

### P3 監査保管ラボ

**作成・削除・WORM ロック承認済み（2026-11-28 15:34 JST）**: P2 と同じ非本番サブスクリプションの Japan East に新規専用 `rg-edi-horizondb-p3-audit-worm` のみを作成する。P2／共有リソースを変更せず、顧客データ・HorizonDB・Service Bus・公開入口・外部取引先は対象外。P2 の `Validated` は P3 の検証に流用しない。

| 作成候補 | 構成と制約 |
|---|---|
| StorageV2 `Standard_LRS` 1、container 2 | `audit-worm` は container-level の時間ベース保持 1 日、protected append 無効。`audit-control` は可変の対照。公開ネットワーク、匿名、共有キー、bypass は無効。まず未ロックで同一入力の再適用とデータプレーン検証を行う。対象・設定・合成データ・残置見積もりを確認後、`audit-worm` だけを一度ロックして拒否を再検証する。Private Link と Entra でアクセスし、合成データ 10 MiB 以下、操作 200 回以下を目安とする |
| 隔離ネットワークと実行 VM 各 1 | 新規 VNet／NSG、Blob Private Endpoint／DNS ゾーン各 1。Linux `Standard_D2as_v5` と 32 GiB Standard SSD。VM に公開 IP は付けず、全受信を拒否する。[Run Command の結果返却に必須の Azure 宛て TCP 443](https://learn.microsoft.com/azure/virtual-machines/linux/run-command#restrictions) に限り、runner subnet の NAT Gateway と外向き専用の Standard Public IPv4 各 1 を使用。Blob は Private Endpoint 宛てだけに接続し、ライブラリ取得や外部取引先に外向き例外を設けない |
| マネージド ID 2 | 合成試験専用 ID に 2 コンテナでのみ Blob Data Contributor、独立読取 ID には `audit-worm` だけ Blob Data Reader。前者の削除権限はサービス側の拒否を対照で帰属するための一時権限で、本番転送 ID へ流用しない。本番は新規 block blob の `blobs/add/action` と読取の分離を対象 API で検証する。[Put Blob の権限](https://learn.microsoft.com/rest/api/storageservices/put-blob#permissions) |

1. サブスクリプション・地域・構成、専用 RG の作成／片付けの承認後に、リージョン SKU、Policy、クォータ、管理者権限を確認。専用 azd/Bicep で provider validation／what-if を通し、同一入力での再適用後も構成、ID、権限が一致することを判定する。未説明差分・公開化・範囲外変更は停止。
2. 2 テナントの合成バッチを固定キーへ条件付きで作成。応答不明後の同一入力と異なる内容の衝突を区別し、読取 ID で件数と SHA-256 を独立照合。未転送欠落、余分な blob、原文・秘密値、他用途の権限は各 0 件。対照で成功した上書き・削除との比較では、HTTP と Azure のエラーコードを記録し、RBAC 拒否を保持の効果とは数えない。
3. [container-level WORM の制約](https://learn.microsoft.com/azure/storage/blobs/immutable-container-level-worm-policies#deletion)に従い、未ロックの試験結果をロック済み受入とはしない。ロックに進めない場合は未確定操作や未知のデータがない場合にだけ専用 RG を片付ける。ロック後は、実際の最終 blob 作成時刻から最短 1 日は削除せず、VM を割当解除して残置する。期限後に対象・状態を再照合して Private Link から合成オブジェクトだけを ETag 条件付きで削除する。空の WORM コンテナーを ARM で削除してから専用 RG を削除し、ARM／ARG 残存ゼロを確認する。未確定操作、未知のデータ、未満了の保持があれば削除を止める。

**費用・時限**: アクティブ試験は最大 4 時間（3 時間で打切り、残りを状態確定・片付けまたは割当解除に確保）。P2 の Japan East 観測単価ベースで VM `0.112/h × 4`、Private Endpoint `0.01/h`、NAT と外向き IP 計約 `0.05/h`、DNS 1 ゾーン USD 0.50、ディスクと少量の Blob 操作を見込む。ロック時は最短 1 日の保持と後処理中のネットワーク／ディスク／保管・片付け時の VM 再開分を含め概算 USD 4、運用目安 USD 10。税・契約額・追加 Policy リソースは未算入。タグや予算通知はハード上限ではない。Azure 側の状態と削除可能日時は実測で記録する。

**読み取り事前確認（15:38 JST）**: 承認対象のサブスクリプションは `Enabled`、専用 RG は不存在。Japan East の残 vCPU はリージョン 45／DASv5 101、SKU 制約の表示なし、指定 Ubuntu x64 Gen2 イメージあり。使用／上限は Storage 2／250、VNet 2／1,000、Private Endpoint 3／65,536、Public IPv4 3／1,000、NAT 2／500。必要 provider は登録済み。Policy の Azure MCP 照会は `403`、Mac の CLI は対象の Defender 系割当 3 件を読めた。操作 ID は ARM 管理権限を確認し、Policy 免除は作らない。実容量・Policy 適合は Provider validation と隔離環境の配備で改めて判定する。

**実装**: [P3 専用 azd/Bicep とゲスト検証](../labs/p3/audit-worm/)を作成済み。初回の Bicep lint とゲスト試験のローカル単体検証に合格。Bicep は未ロックのポリシーを作成し、ロックは実機試験通過後に Azure Storage の ETag 条件付き操作で行う。

**保持・片付け待ち（2026-11-28 15:59 JST）**: 1 日の WORM ポリシー設定と有効期間内の拒否試験は合格。runner は `PowerState/deallocated`、専用 RG は保持のため残置。サービス上の作成時刻は `2026-11-28T06:55:13Z`。満了見込みは `2026-11-29T06:55:13Z`、10 分の安全余裕を含む削除の最早時刻は **2026-11-29 16:05:13 JST**（`07:05:13Z`）。タグは自動削除を行わない。当該時刻以降に ARM のポリシー、Blob の同一性と全件数を再確認してから削除する。この実機試験は合成 Blob の保持を証明し、実監査 exporter・失敗通知・運用引継ぎは含まない。

**単独 WORM の満了後読戻し（2026-11-29 16:06:57 JST 開始）**: 承認済みサブスクリプションを固定した ARM 読取りで 1 日 `Locked` の元ポリシーと ETag の不変、および対象 runner の `PowerState/deallocated` を確認。ポリシー照合 SHA-256 は `482e893b93d9268c89104803009122456de88222a5052c68fc972908172acf1b`。これは管理面のみの確認で、専用プロファイルでの全体事前照合、変更凍結、Private Link からの Blob 全件・内容照合の代用ではない。VM 起動・削除は送信していない。

**満了後の ARM 構成差分（2026-11-29 JST、読取りのみ）**: 固定した棚卸し 14 件はすべて存在したが、現状は 16 件。追加は Blob 作成・改名イベントを受け取る `StorageAntimalwareSubscription` 付き Event Grid system topic と、元の基準では NSG がなかった Private Endpoint subnet に紐づく NSG。前者は [Defender for Storage のアップロード時スキャン用リソース](https://learn.microsoft.com/azure/defender-for-cloud/introduction-malware-scanning#resources-deployed-by-malware-scanning)と一致し、ARM でサブスクリプションから継承した有効なスキャン設定も確認した。Activity Log にそれぞれ `2026-11-28T07:31:51Z`、`08:14:20Z` の `write` 成功があり、後者の実行主体は Entra の `MCAPSGovernance-AutomationApp` と照合できた。依存関係と撤去時の扱いは未確定。棚卸し SHA-256 `4716e4ae06afd992874f81d4ea0a2dbe14b13092f3e93cbe83a8628e53ea327c`。採取済みの棚卸しを撤去ゲートへオフライン再生し、差分で停止することを確認した。基準を上書きせず、専用プロファイル、差分の正式照合・変更凍結、Private Link 上の Blob 全件照合を満たすまで削除を保留する。

**追加資産の依存先を再照合（2026-12-01 14:28 JST、読取りのみ）**: 16 件のまま、同じ `Locked` ポリシーと ETag、停止済み VM を確認。system topic のソースは専用ストレージアカウントで、唯一の購読は正常状態の `StorageAntimalwareSubscription`（Blob 作成・改名、WebHook、デッドレターなし）。追加 NSG は専用の Private Endpoint subnet 1 件だけに紐づき、NIC の関連付けとカスタムルールはない。VNet ピアリングは 0。管理プレーンで既知の関連付けを確認しただけで、ガバナンス変更の凍結・独立した閉域 Blob 読み戻し・削除承認は未成立。基準・設定・データは変更していない。

**満了後の撤去準備**: セッション証跡の `p3-audit-worm-20261128/TEARDOWN.md` と `teardown.py` に、読み取り事前確認・Blob／空コンテナー削除・RG 削除を分けた手順を用意した。期限前に Azure 操作を行わず停止することを確認済み。期限後の実状態と残存ゼロは未検証であり、自動実行は設定していない。

### P3 監査 exporter 結合ラボ

P3 の作成・削除承認内で、Japan East の同じ非本番サブスクリプションに `rg-edi-horizondb-p3-audit-export` を専用 azd/Bicep で作成する。既存のロック済みラボ、P2、共有系には触れない。Private Link 専用の合成 Blob 保管先には新たなロックを設定せず、最初の結合試験では私設 VM 上の一時 PostgreSQL 17 を使う。HorizonDB の実運用試験やロック済み保管の証明には流用しない。署名済み配布物の取得に外向き HTTPS が必要な場合は、合成データ投入前の準備だけに IaC で許可し、閉じた構成の再適用・実状態確認後にデータ試験を行う。

**受入予定**: 新規 Block Blob の条件付き作成だけを許可する writer と対象コンテナーだけを読める reader を検証。コミット済みの 2 テナントの監査レコードを固定キーへ送り、独立した読み戻し後にのみ台帳を確定する。応答喪失・台帳確定拒否後も欠落・二重公開は 0 件とし、別内容・過剰権限の対照は拒否する。元の WORM 合成証跡とは別の検証として、構成と撤去を個別に記録する。

**防護と撤去**: `Put Blob` の `blobs/add/action` だけのカスタムロールを専用 RG に限定し、割当は `audit-worm` コンテナーだけとする。公開ネットワーク、匿名、キー認証、公開 VM NIC は禁止。配備前・設定の切替前に対象と許容差分を確認し、固定入力の再適用と実状態の一致を測る。試験終了時は専用 RG と専用カスタムロール、割当が残存していないことを確認する。未確定の変更や未知のデータがあれば削除を止める。

**準備と閉域化（2026-11-28 JST）**: [別環境の IaC とゲスト fixture](../labs/p3/audit-blob-integration/) を実装。`allowInstallHttps` の既定値は `false`。初回の準備配備だけ `true` を明示し、依存導入後に `false` へ切り替えた。MCP の Policy/Compute Quota 閲覧は権限不足のため、承認済みの Mac CLI で割当 3 件、Japan East の DAsv5 2/101 vCPU、リージョン全体 58/101 vCPU、対象 SKU 制限なし、新専用 RG 不存在を確認。初回と閉域化の Provider validation／配備証跡は §7 に記載。

**片付け（2026-11-28 16:42:14 JST）**: 受入後に対象を限定した読取で既知の監査 Blob 4 件・対照 0 件を確認。後から追加された Defender の scanner ACL、ラボ内 Event Grid トピックと 1 購読は、[公開仕様](https://learn.microsoft.com/azure/defender-for-cloud/introduction-malware-scanning)と実 ID・scope を照合し、片付け対象の判定にのみ反映。公開アクセス無効と bypass なしを再確認し、サブスクリプション側の Defender 設定は変更していない。ARM で専用 RG と専用カスタムロール・割当の不在、Azure Resource Graph で RG・資源とともに残存 0 件を確認した。元の WORM ラボは未変更。

### P3 Key Vault ローテーション試験計画

承認済みの P3 非本番範囲で、別の Japan East 専用 RG `rg-edi-horizondb-p3-secret-rotation` を計画する。Private Endpoint/DNS、公開無効・RBAC・purge protection 有効の Key Vault、新規の非公開 Linux runner と試験用役割を専用 azd/Bicep に限定する。受信は全拒否、送信は対象 PE と Run Command の Azure 宛て HTTPS に限る。合成キーだけをゲスト内のメモリで生成し、IaC、CLI 引数、成果物、標準出力に値を残さない。データ操作前に Azure provider validation／what-if、初回配備、同一入力再適用と実状態照合を行う。

**P3 合成 X.509 更新の追加検証範囲（2026-11-28 JST）**: 既に削除済みの secret 試験 vault を復旧せず、Japan East の新規専用 `rg-edi-horizondb-p3-cert-rotation` に同じ閉域トポロジーを azd/Bicep で作成する。証明書 import／更新用 `Key Vault Certificates Officer` と、秘密部分の取得用 `Key Vault Secrets User` は別 ID、対象 vault のみ。合成 CA・サーバー・新旧クライアントをゲスト内で生成し、一時的な匿名メモリー以外へキーを置かない。外部通信は既存と同じ Azure Run Command／Key Vault のみ。ローカルの実 mTLS セッションで旧版 baseline、新版 canary、旧版切戻し、新版再切替、相手方の旧版拒否、新版継続を比較し、別途 vault での旧版無効化と秘密部分の読取結果を確認する。実取引先や通知先は使用しない。公開化・未知の差分・不確定な mutation では停止し、操作終端後に専用 RG のみを撤去。データ操作は 23:15 JST 前、RG 期限は翌日 00:05 JST（自動削除なし）。purge protection を維持する。

[Key Vault の二重資格情報ローテーション](https://learn.microsoft.com/azure/key-vault/secrets/tutorial-rotation-dual)を参照し、Entra 対応サービスの共有キーは有効化せず、Entra 非対応の相手先を模した合成 credential だけで試す。独立した更新 ID と読取 ID でバージョンを扱い、新旧両方を受け付ける間に新バージョンを先行確認し、旧版への切戻しを試験する。新バージョンへの復帰後は相手先の旧キー失効と Key Vault の旧版無効化を別々に観測し、新は継続成功・旧は拒否、reader の変更も拒否、秘密値の記録は 0 を合格条件とする。合成相手先は runner 内のみ。実取引先の証明書・自動化・通知はこの試験の対象外。

**片付け（2026-11-28 16:39:47 JST）**: ARM で専用 RG 不在、Azure Resource Graph で RG・資源とともに残存 0 件。Key Vault は 16:35:20 JST に soft-delete され、purge protection は有効のまま。予定 purge は **2026-12-05 16:35:20 JST**（7 日後）。復元も手動 purge も行っていない。

### P3 HorizonDB HA／PITR の実機試験計画

承認済み非本番 subscription の Japan East に、新規 `rg-edi-horizondb-p3-ha-pitr` のみを作成する。[HA の azd/Bicep 定義](../labs/p3/ha-pitr/infra/)は HorizonDB PostgreSQL 17 の `defaultpool` を writer＋reader の 2 ノード、`ZoneRedundant`、Private Link、Entra-only とする。[PITR 用の別定義](../labs/p3/pitr-restore/)で検証済みの時刻を指定し、同じラボに別名・別 PE のクラスタを作る。既存のクラスタや P2 ラボを再利用しない。runner の Internet TCP/443 は依存準備に限り、閉域化の確認前は合成イベントも投入しない。geo backup は無効とし、地域 DR とは分ける。

- **HA の受入**: ARM で異なるゾーンの writer／reader と正規 writer 名を照合。対象クラスタに対し公開仕様の [`Clusters - Failover`](https://learn.microsoft.com/rest/api/horizondb/clusters/failover?view=rest-horizondb-2026-10-01-preview) を 1 回だけ実行する。API では HorizonDB が適格な reader を選ぶ（今回候補は 1 台）。前後の node role の反転、同じ writer FQDN と TLS 検証での再接続、障害前コミットの欠落と不確定トランザクションの二重効果が各 0 件であることを確認。操作の開始／完了と SQL から見た成功間隔を区別し、計画試験をリージョン障害に外挿しない。
- **PITR の受入**: 最初の合成コミット後、追加マーカー前の UTC 復元点を選ぶ。最短復元時間や復元可否を provider が認めた時点で、同じリージョン内に新規クラスタとして隔離復元し、公開無効・Private Link・Entra／TLS を個別に再確認する。前のマーカーは存在し、後のマーカーは 0 件。復元点、入出力、復元所要時間とゲスト照合を記録する。DB の復元結果だけでは EDI の RPO/RTO、地域切替、外部送信フェンスの合格としない。

#### P3 同一リージョン PITR 追試（2026-12-03 JST）

**作成・終了時の削除を個別に承認済み（2026-12-03 12:58 JST）。** 現行 `MCAPS-Hybrid-REQ-51508-2023-rifujita` (`67c417f3-5a13-446c-afb9-40cd87f2fdb7`) の Japan East、事前に不在を確認した `rg-edi-horizondb-p3-ha-pitr` の新規資産のみ。既存の [source](../labs/p3/ha-pitr/infra/) と [restore](../labs/p3/pitr-restore/) プロファイルを使う。PostgreSQL 17 の 2 vCore × 2 ノードの source、2 vCore × 1 ノードの target、隔離 VM 1 台と専用 UAMI 1 個、両クラスタに別 PE、共通の検証専用 VNet／DNS と egress 専用 NAT。公開 SQL、geo backup、Azure RBAC 新設、HA 切替、既存 WORM・組織監査の変更、実取引先への送信は対象外。

- **試験**: `identities` → `sql`（依存準備時だけ Internet HTTPS）→ `closed` → 新規 restore。各段で実 ID・入力、Provider validation と完全 what-if を照合。閉域化後に [Rust の合成 EDI fixture](../labs/p3/pitr-restore/README.md#synthetic-rust-edi-boundary) で処理効果・配送試行・ACK を復元点の前後に確定した。DB の UTC 時刻で前後を挟み、復元点が保持範囲内かつ 5 分以上経過してから新規 target を一度だけ作成。target の Private Link／Entra／TLS 1.3 を確認し、読取専用で先行データの一致、後続データの不在、適用開始から照合結果受領までの時間を記録した（[証跡 §7](#7-validation-proof)）。
- **期限と撤去**: 初回作成から最大 4 時間、3 時間で試験を打ち切る。旧 Japan East 公開単価で最大 6 vCore・VM・NAT・IP・PE の時間課金は約 USD 5.68／4 時間。DNS、少量の DB／バックアップ・ディスク・通信を別に見込み、運用上限候補は USD 10（税・契約額を除き、Azure が強制する上限ではない）。個別に確認した専用 RG のみ、操作終端と資産一覧の照合後に削除し、ARM／Resource Graph で不在を確認。期限タグは自動削除ではない。
- **停止だけでは片付けにならない**: HorizonDB の [Stop API](https://learn.microsoft.com/rest/api/horizondb/pools/stop?view=rest-horizondb-2026-10-01-preview) はプール単位の compute 割当解除。[データ／ログのストレージ](https://azure.microsoft.com/pricing/details/horizondb/)、[NAT Gateway](https://azure.microsoft.com/pricing/details/azure-nat-gateway/)、[Private Endpoint](https://azure.microsoft.com/pricing/details/private-link/) 等を削除せず、課金は残る。

### P3 HorizonDB 監査 DDL ラボ

承認済みの P3 非本番範囲のうち、Japan East の新規 `rg-edi-horizondb-p3-audit-ddl` だけを使用する。既存の保管ラボ・P2・共有環境は変更しない。HorizonDB PostgreSQL 17、Entra 専用、公開アクセス無効、Private Endpoint/DNS、受信全拒否の使い捨て Linux VM。DB bootstrap、role manager、DDL installer、2 テナント、export executor、reconciler は別々の UAMI/DB ログインとして照合する。同じ隔離 runner に同居させるため、ID のホスト単位の分離や本番デプロイ権限の証明には使わない。Azure RBAC 新設・Blob/WORM・外部通知・実データは対象外。

1. 独立した Provider 検証と完全な what-if を行い、固定 Bicep 入力で ID、準備、閉域化を順に適用する。既存の署名付き OS 配布物と検証済み CA の導入に必要な Internet HTTPS は準備時だけ許可。独立した ARM 読み戻しで閉域化・別 ID の照合が済むまで SQL 操作や合成データ投入を行わない。
2. 既存の SQL は Unix socket 専用のまま。別ゲスト入口で Entra の object ID、非 superuser の管理・実行資格、TLS 1.3、対象 writer を確認する。対応外のサービス API/PG ロール意味論は中止として記録し、広い永続権限や公開化で回避しない。受入基準は上記の実機ゲートどおり。
3. 2026-11-28 23:40 JST までのゲスト実行、翌日 00:30 JST の期限タグ（自動削除なし）。終端確認後、対応する専用 RG のみを撤去して ARM／ARG 残存 0 を確認する。未知のリソースや未確定操作があれば削除を止める。

### P3 実 HorizonDB からロック済み監査 Blob への結合

承認済み非本番 subscription の Japan East に、新規専用ラボを用意する。前の DDL ラボは Blob に未紐付けのため転用せず、保持中の WORM や共有環境には触れない。Private Link と Entra 専用、公開・共有鍵・バイパスなし。DB 初期化と EDI、exporter、checkpoint 発行、Blob 照合を分離する。HorizonDB 用の実 Rust worker で使う論理テナントロールは `edi_tenant_a`／`edi_tenant_b` とし、新規 Entra object ID との 1:1 対応と RLS を登録・照合する。既存のローカル専用入口のガードは緩めない。

1. 専用 azd/Bicep、SQL 移行、依存導入と閉域化を個別に照合。別 checkpoint ID には固定の読み取り専用投影だけを許可し、元の Blob binding への直接 ACL、所有者への切替、claim／mark を拒否する。exporter は書込先の固定キーに対する条件付き新規作成だけ、独立 Blob 読取 ID は対象プレフィックスの一覧と内容検証だけ。監査の最初の claim 前に新規台帳と保管先を固定する。
2. ロック前に DB と対象コンテナーが空であることを確認し、監査バッチは投入しない。対象ポリシー・コンテナーと ETag を照合し専用 WORM を 1 回だけロック。実 HorizonDB に Rust の合成注文をテナント別に 1 件ずつ適用し、正常経路の `received`／`applied` 各 2 件、注文・一意な業務効果 各 2 件、重複 0 を照合する。条件付き PUT の成否が不明なら再送せず、同じキーの内容と ETag を独立確認してから台帳の扱いを決める。
3. EDI と export を停止して範囲を封印し、独立した SQL 観測で 4 元イベントすべてのバッチ所属とバイト長・SHA-256 を再計算。保管先の全件列挙・条件付き読み戻しで欠落、余分、ハッシュ差、未確認 0 を確認する。可変対照で成功する ID の上書き・削除がロック済み側では `409 BlobImmutableDueToPolicy` となり、最終 ETag・内容・件数が不変であれば合格。保持期間満了まで VM は割当解除し、満了後に専用 RG のみ撤去する。ACK／trace／承認の本番監査、定期照合・当番通知はこの合成 4 イベントだけで合格としない。

**結合ラボのローカル準備**: [監査保管用の専用 azd/Bicep](../labs/p3/audit-worm-horizondb/infra/) は `identities` と `full` を分離し、ロック操作を再適用テンプレートに含めない。実 Rust の `Session::receive`／`apply` を使う合成注文 fixture は隔離ゲスト内のファイルを原本保管に使用し、追加の raw Blob 権限や Broker／外部配送は付与しない。[固定ゲスト段階](../labs/p3/audit-worm-horizondb/export/) は各テナントの全件・4 個の元イベントを独立照合し、チェックポイントと WORM 全件の `If-Match` 読み戻しを書込経路から分離する。条件付き PUT 前に意図を永続化し、プロセス再開時も同じ意図の書込みは再送しない。これは実機のロック・結合試験の合格を意味しない。

**結合ラボの実機結果と保持（2026-11-28）**: §7 の試験に合格。同一 VM 上の別 ID による照合であり、ホスト境界の分離や本番の独立監査を証明しない。唯一の合成 Blob のサービス作成時刻は `2026-11-28T13:59:44Z`。1 日と 10 分の安全余裕を加えた削除の暫定下限は **2026-11-29 23:09:44 JST**（`14:09:44Z`）。これは削除許可ではない。満了とより遅いサービス時刻の有無、ポリシー・バージョンを含む全件、ETag と SHA-256、停止状態を別途確認する。単独 WORM ラボの満了とは別扱いとし、タグ期限では削除しない。

**結合ラボの片付け状態**: `14:02:34Z` に専用 VM 内で trial lock が空き、元の実機結果と同じ SHA-256 の証跡があり、対象のプロセスが残っていないことを確認。Run Command 23 件、ポリシー操作 2 件、親配備 4 件と子配備 27 件の終端を独立照合した。当初、専用 cleanup operator はプロファイル条件により割当解除を送信しなかった。2026-11-29 10:00 JST の読み戻しでは、別の Azure 操作が `2026-11-28T15:47:23.5370624Z` に終端成功し、VM は `PowerState/deallocated`。単独 WORM の VM も割当解除済み。両 RG は残存し、ARM 上の両ポリシーは 1 日 `Locked`、追記設定と ETag は不変。これはデータ面の全件・バイト再照合ではない。暫定下限（単独 **16:05:13 JST**、結合 **23:09:44 JST**）の前後を問わず、タグ期限だけでは削除しない。

**結合 WORM の保持期間後の照合（ローカルのみ）**: セッション証跡に読み取り専用の `post_retention_verify.py` を追加。元のポリシーと Blob、閉域の完全列挙（バージョン・スナップショット・削除済み・未コミットを含む）、終端操作、変更凍結と別の承認者による証跡 pin を照合する。終了コード 0 でも削除許可ではない。元の保存証跡は作成時刻のみで `Last-Modified` を確定できない。認証済みの当時の記録、保持終了後の独立した閉域読み戻しと対象を限定した承認が揃わない限り、ラボを保持する。既存の未ロック用撤去オペレーターは変更していない。

**結合 WORM の履歴確認（2026-11-29 JST、読み取りのみ）**: 保存時の HEAD の実装は `x-ms-creation-time` を記録したが、`Last-Modified` は保存しなかった。対象 Blob service の診断設定は現在 0 件。同 RG の対象ストレージ配下について、配備開始前からの Azure Activity Log で診断設定操作を確認できなかった。Azure MCP の Resource Health 読み取りは権限不足（403）だったが、ARM でアカウントのプロビジョニング成功と公開アクセス無効を確認した。アクセス範囲の拡大やリソース起動は行っていない。

**結合 WORM の原本ヘッダー保存（2026-12-01 JST、ローカル実装）**: [export の完了証跡](../labs/p3/audit-worm-horizondb/export/)に、独立 reader の条件付き `HEAD` から元の `Last-Modified`、作成時刻、サービスの `Date`、要求 ID、返却された場合の保持終了時刻を追加。ETag・型・バイト長と UTC の順序を照合し、不完全な応答は不合格とする。運用上の削除検討時刻は「変更時刻＋1 日」とサービス保持終了時刻の遅い方に 10 分を加えた下限であり、削除許可ではない。独立した 2 回のバンドル生成で同一 SHA-256 `fda5ba0a9a4c7d3224ae99ad5e043bcc2d1cc3a1779f9cf400c189a1f6dcb331` と更新した 2 モジュールの原本一致を確認。既存の結合ラボは `Locked` 1 日、Resource Graph 29 件を再確認したが、当時の欠損ヘッダーをこの変更で復元することはできない。再起動・再取得・削除は行っていない。

### P3 実 Rust EDI の HA ラボ

#### 次回の閉域ブート受入（継承ポリシーにより配備停止）

既存の Japan East 専用 `rg-edi-horizondb-p3-edi-ha` プロファイルを使う。`foundation` → `dependencies` → `full`（ID なしのインストール）→ `closed` の各段階で、新しい run・期限、正確な入力ハッシュ、対象資産と撤去範囲を固定し、別々に Provider validation／what-if を照合する。本書先頭の過去の `Validated` は適用しない。既存の監査設定・保持資産・共有環境に接続または変更しない。

- **今回の `foundation` 入力と非変更検証の承認**: [オフライン生成器](../labs/p3/edi-ha/README.md#fresh-held-foundation-evidence)で専用 RG のみの `p3-ediha-20261203t0900z`（2026-12-03 **18:00–22:00 JST**）を生成。Bicep 0.49.2 による独立 2 回のバイトが一致し、HA 回帰 499 件はスキップなしで合格。ARM SHA-256 `60874e8bcfe4769d3e9cf220e7ebc30aa1e6ffca3887d93a9d30a6ef47dfe0f8`、入力 SHA-256 `8550d50e012420b27bb873ae6412c2d8a6a757d5f2032375baabfe3c5526b442`。現セッション `files/p3-held-foundation-inputs.LFTHMcwC/` に原本と `review.json`、回帰ログを保全。この実行枠の独立 Provider validation／完全 what-if のみ承認済み。作成・変更・削除、VM 起動、データ面、後続段階は未承認。予定開始前または期限以後の証跡を実行根拠にしない。
- [x] 今回の Azure 検証（`foundation` 非変更のみ、[§7 証跡](#7-validation-proof)）
  - [x] 1–5. azd・公式スキーマ、固定した入力、Azure CLI 認証・subscription／ロケーション照合。
  - [x] 7–8. 承認範囲の独立 Provider validation／完全 what-if、Bicep build、静的 RBAC 照合。
  - [x] 11. 今回の Provider 結果でポリシー診断なし。独立したポリシー一覧取得・azd preview は承認範囲外。
  - 6、9、10、12 は対象外（IaC 専用で Aspire、Docker、パッケージ、アプリなし）。
  - プレビューのみの検証ワークフローは専用の状態ファイルに §7 の証跡までを記録し、`RecordProof` で終了した。
- **追加承認後の判定（20:49 JST）**: 上記と同じ run・固定入力の追加検証、配備、試験後の専用 RG 撤去を承認。隔離 azd preview は合格したが、継承する Service Bus 診断ポリシーが専用 RG 外の West US 2 に `allLogs` を送る構成を自動作成するため配備を停止した（[§7 証跡](#7-validation-proof)）。検証ワークフローは `RecordProof` のまま、専用 RG は不在で撤去不要。組織ポリシーを回避・変更せず、管理者が診断の宛先と適用範囲を確認し、国内要件と試験範囲を満たす対象が承認された後、新しい run で再検証する。今回の承認は後続段階や別環境には使わない。
- **`held foundation` の実行時刻ガード（ローカル）**: azd hook に run ID の開始時刻と期限の照合を追加。開始前・失効・開始から 8 時間超を ARM 呼び出し前に拒否し、成功を返す直前にも期限を再確認する。既存の `legacy`・後続段階・緊急停止手順と Bicep 入力ハッシュは変更していない。模擬 ARM の scope 回帰 16 件に合格。時刻の適合は個別の承認や実機検証に代わらない。
- **`foundation` 検証の準備（2026-12-03 JST、ローカル）**: §7 の保存済み完全 what-if は 17 件を列挙したが、同じ run の Provider validation `Succeeded` には `NestedDeploymentSkippedFromInternalExpansion` が 5 件あった。`held` の既存 UAMI 14 個を単一の RG スコープ module にまとめ、対象リソース ID・タグ・Service Bus と `legacy` の挙動を維持した。[照合器](../labs/p3/edi-ha/README.md#fresh-held-foundation-evidence)は承認済み ARM／入力と独立採取者の pin に束縛し、警告なしの Provider validation と所定の 17 件の `Create` の完全 what-if を別々に要求する。旧実機 what-if の 17 件を照合し、旧 validation は 5 警告のため拒否した。新 template hash `1961285019825589951` の生成結果は 2 回一致し、合成応答の照合、Bicep CI の構成検査、HA 回帰 487 件が合格。証跡は `files/p3-held-install-v2.Cy6YdSxP/foundation-*.log`。新 template の非変更実機検証結果は §7 を参照。配備は別判定。
- **`foundation` 配備後の依存入力照合（2026-12-03 JST、ローカル）**: [別のオフライン照合器](../labs/p3/edi-ha/README.md#post-foundation-dependency-pins)が、専用 scope／run／期限と独立採取者が固定した 11 個の ARM／CLI 原本を照合する。UAMI 14 個・相異なる UUID 28 個と `dependencies` 用の bootstrap および付与対象 principal ID 10 個、Service Bus の正確な `requiredZoneNames` を導出する。公開面・ローカル認証・trusted bypass が無効で、追加資産・子エンティティ・専用範囲の RBAC がなく、参照した継承 RBAC の 2 観測が一致することを要求する。合成応答を含む HA 回帰 496 件に合格。11 月 29 日の ARM 原本は履歴の SHA-256 と一致し、再生用の当時時刻と原本どおりの `Allow` を明示した場合のみ合格。通常実行は期限切れを拒否し、`Deny` に置き換えた再生も拒否した。証跡は `files/p3-held-foundation-readback.ZKzemtIV/`。新しい scope での Azure 取得・配備や実効権限の実証ではない。
- **`full` の旧検証省略の切り分け（2026-12-03 JST、オフライン）**: 段階分割前の `full` は完全 what-if に `Create` 55 件があっても Provider validation が `NestedDeploymentShortCircuited` を 10 件報告した。旧 template では PE が VNet／DNS の module 出力、閉域ネットワークが PE NIC の IP 出力、各 VM が NSG／サブネット出力、NAT の AVM 子 module が公開 IP 出力を入力にしていた。現 `held/full` は依存資産を再作成せず、確定した PE IPv4 と計算済み ARM ID を入力にする。現 Bicep のオフライン照合だけでは Provider 展開の成功としない。`dependencies` の実読戻しを取得後、警告なしの Provider validation と完全 what-if を別途取得する。
- **ローカル準備済み**: [オフライン生成器](../labs/p3/edi-ha/README.md#closed-boot-readbacks)は v2 scope に固定した 6 資材と 7 台の個別チャレンジを、VM UUID、ハッシュ、バイト長で照合できる個別スクリプトにする。NIC なしの Ubuntu 24.04 amd64 で、別ホスト向け入力の拒否、同じ入力で inode・バイトの維持、差分の未修復、配置中の両 unit 停止を確認。次のブートで v2 1 行を独立照合し、合成 IMDS は root 2 接続のみ／アプリケーション送信 0、終端で VM は正常停止した。固定 SDK による HA テスト 475 件に合格。`files/p3-held-install-v2.Cy6YdSxP/boot.serial.log` SHA-256 `3d381c883770822c6a288795dd99c84b0d1d6b94349dc751b971a1f50aefcbc9`。既存の起動規則・IaC・NSG は変更していない。
- **設置結果の独立照合（2026-12-03 JST、ローカル）**: [オフライン検証器](../labs/p3/edi-ha/verify_held_install.py)で承認済み scope・媒体と独立採取者が固定した 7 台分の Action Run Command 原本を照合する。`install` の RG、同じ実 VM UUID、実行前後の ID 不在／`Succeeded/running`、期限内の実行、正確な 1 行と空の stderr を必須とする。合成応答で正常な 2 形式、入れ替え、期限超過、欠落、CLI 失敗、実行状態の不整合を検証。既にゲストで検証した installer のバイトは不変。HA 回帰 480 件のログは `files/p3-held-install-v2.Cy6YdSxP/install-readback-regression.log`、SHA-256 `144b2b63ee1e698175a10fb7eabc7be37c42f2cd23eafc1bcd992f13f14e79df`。採取者の pin が前提であり、Azure が送信スクリプトのハッシュや VM UUID を証明するわけではない。
- **実機ゲート**: まず `foundation` の新規承認・検証を専用 RG、UAMI 14 個、非公開 Service Bus Premium と network rule set 各 1 個に限定する（VM・RBAC なし）。配備後の実読戻しを前述の照合器に通し、得られた入力で `dependencies` を別承認・別検証する。`full` の対象イメージで Python・nftables・対応カーネルを確認し、全 7 台の設置結果が合格した場合だけ閉域起動の受入採取に進む。全 VM の割り当て解除と `closed` 適用後、採取者が実効 NSG、同じ起動の v2 1 行、ID 不在、最後の割り当て解除を全 7 台で独立照合する。不合格でも承認済みの遮断・停止・撤去は妨げない。ID 付与、SQL 書込、EDI の解放、フェイルオーバーはこの受入の対象外。

#### P3 開発・テスト用の構成選定（2026-12-03 JST）

**決定**: 現行設計（HorizonDB の業務 outbox、Service Bus、Azure Blob）と本番相当の Bicep における閉域・Entra 専用の既定値は維持する。現在の開発・テスト用 subscription では組織ポリシーは強制され、変更できない。試験用の構成と証明範囲を分ける。

**起動時の全体設定**: `EDI_DEPLOYMENT_PROFILE` の既定値は `development-test`（開発・テスト）。統合 EDI の Azure 実行・配備には `production-like`（本番相当）を明示し、既存の承認・スコープ確認も行う。この設定は Bicep のネットワークや認証、Azure Policy、タグ、公開アクセスを変更しない。将来の Web UI の表示は[基本設計 §9.1](../docs/horizondb-edi-design.md#91-環境ネットワーク権限の境界)に従う。

**ローカル確認**: 未設定・明示的な `development-test`・不正値では、統合 Azure 経路を接続前に拒否する。P3 の `held closed` は設定に依存しない。未設定で模擬ブローカー、HTTPS 配送、PostgreSQL 17 PITR の既存回帰が合格し、P3 HA のオフライン回帰 504 件も合格した。P3 `held foundation` の ARM テンプレート SHA-256 は §7 の固定入力と一致した。実機受入の判定は変更しない。

| 対象 | 開発・試験で選ぶ構成 | 判定の範囲 |
|---|---|---|
| 日常の業務フロー・障害回帰 | 既存の隔離 PostgreSQL 17、ブローカー試験用ブリッジ、ループバック HTTPS 取引先、合成データを使う。`scripts/test-edi-local.sh --service-bus`、`--p2-delivery`、`--p3-recovery` を再利用する。Azure に資産を作らない。 | 未確定送信や再配信、配送 ACK、フェンスと復元を検証する。Azure Service Bus の実接続、Entra／Private Link、ゾーン HA の認定には使わない。 |
| 現行 subscription でのクラウド個別試験 | アプリの監査通知は HorizonDB キューのまま。HorizonDB の HA／PITR は隔離試験、業務経路の Blob と Service Bus は下記の構成で個別に試験する。新規の実機試験は専用 azd／Bicep 入力で個別に承認する。 | 個々の実機特性の証跡。別々に合格しても、EDI 全体の実機 HA／同一リージョン PITR に合格したことにはならない。 |
| Service Bus を含む P3 の実機受入 | 組織が試験用リソースに許容する適用条件、または国内の診断経路と合成データを使える承認済みの試験スコープを確認してから、新しい azd／Bicep 入力で検証する。 | 実際の Service Bus・Private Link・Entra・独立観測で判定。現在の `held foundation` の停止判定は維持する。 |

**現行ポリシーの読取り（2026-12-03 22:15 JST）**: 現行 subscription に有効な割当 22 件（うち継承 19 件）を再確認。照会範囲の免除一覧は 0 件。以下はいずれも `SecurityControl=Ignore` をリソースや RG に付けず、強制ポリシーを変更しない前提。タグはアクセス設定ではなく、複数の規則の適用条件に使われる。

| 対象 | Japan East の合成データ試験に使う設定と制約 |
|---|---|
| **Blob：推奨** | Azure 内の runner から **Blob Private Endpoint + Private DNS + Managed Identity**。`publicNetworkAccess=Disabled`、`networkAcls.defaultAction=Deny`、`bypass=None`、HTTPS、`allowBlobPublicAccess=false`、非公開コンテナー、`allowSharedKeyAccess=false` を明示する。読取・書込 ID を分け、必要なデータ権限だけを対象コンテナーに付与する。同じ閉域・Entra 経路は P2 messaging の実機試験で確認済み（[§7](#7-validation-proof)）。Defender が追加するスキャナー用の個別許可は `bypass` と別に照合する。 |
| **Blob：公開エンドポイントが必要な場合のみ** | 通常の `Enabled` は IP／VNet を限定しても `StorageAccount_PublicNetwork_Modify` が `Disabled` に変更する。さらに [Storage の通常の IP 規則](https://learn.microsoft.com/azure/storage/common/storage-network-security-limitations)は同一リージョンの Azure クライアントを送信元の公開 IP で制限できない。代替候補は合成データ専用の単独アカウントで `SecuredByPerimeter` + 専用の [Network Security Perimeter（NSP）](https://learn.microsoft.com/azure/storage/common/storage-network-security-perimeter) を `Enforced` で関連付け、公開到達性は承認済みの固定送信元 IPv4 のみに限定する。認証は同じ Managed Identity のまま、`Transition` や subscription 全体の許可は使わない。同一リージョンの runner は Private Endpoint を優先し、公開 IP 経路が使えるとは仮定しない。 |
| **Service Bus：診断先を承認できる場合のみ** | **Premium + Private Endpoint / Private DNS** を優先する。個別試験で公開経路が必要なら、[Standard の IP フィルター](https://learn.microsoft.com/azure/service-bus-messaging/service-bus-ip-filtering)も候補（Private Endpoint／VNet Service Endpoint は Premium のみ）。この場合は `publicNetworkAccess=Enabled`、`defaultAction=Deny`、承認済みの固定送信元 IPv4 ルールを少なくとも 1 件設定し、全公開の状態を経由しない。いずれも `disableLocalAuth=true`（SAS 不可）、Trusted Services バイパスなし、キュー単位で別の送信／受信 Managed Identity を使う。 |

**Blob の追加条件**: `SecuredByPerimeter` は現行の `StorageAccount_PublicNetwork_Modify` が変更しない正規値で、NSP は Provider 情報に Japan East が掲載されている。ただし `Microsoft.Network/AllowNetworkSecurityPerimeter` は `NotRegistered` と返り、この subscription で Blob の関連付けに追加登録が必要かは未確認。登録は行っていない。`Enforced` は Storage 側のファイアウォールと Trusted Services 例外に優先する。継承する Defender for Storage v2（アップロード時マルウェアスキャン／機密データ検出が有効）が機能すること、およびスキャナー・Event Grid・結果の送信先が承認範囲内であることを別途確認する。Defender の無効化や広域許可を前提としない。

**Blob の SAS**: [共有キーの無効化](https://learn.microsoft.com/azure/storage/common/shared-key-authorization-prevent#understand-how-disallowing-shared-key-affects-sas-tokens)はアカウント SAS とサービス SAS を拒否するが、Entra のユーザー委任 SAS はこの設定だけでは拒否しない。サンプルは SAS を作らず、Managed Identity の OAuth トークンで直接アクセスする。ワークロード ID にアカウント以上のスコープで `generateUserDelegationKey` を付与せず、継承権限も確認する。

**Service Bus の停止条件**: SKU や公開／閉域の選択とは別に、`ServiceBus_Diagnostics_Enable` が `setByPolicy-MCAPSGovernance` に `allLogs` を設定する。宛先は現存する **West US 2** の Log Analytics。国内の診断設定を追加しても置き換わらず、[遅延適用](https://learn.microsoft.com/azure/governance/policy/concepts/effect-deploy-if-not-exists)は通常の完全 what-if だけでは確認できない。合成データ試験でもこの診断先を許容する個別承認がなければ、現行 subscription に新規名前空間を作らない。既存の専用名前空間も、診断・権限・接続の実設定を確認し利用承認を得たものに限る（既知の EDI 試験 RG 3 件は不在、再利用候補は未確認）。メッセージ本文の転送を確認したという意味ではない。

**後続の個別試験**: 承認した専用スコープと固定入力で Provider validation・完全 what-if・継承ポリシーを照合する。配備後は遅延ポリシーの適用を待ち、ネットワークと匿名／共有キー・ローカル認証の実設定、RBAC、診断・Defender の実宛先を確認してから合成データを使う。許可経路＋許可 ID の成功、同じ経路＋権限なし／匿名の拒否、許可 ID＋未許可経路の拒否を別々に確認し、承認済みの専用資産だけを撤去する。今回行ったのは管理面の読取りと構成選定のみ。リソース・タグ・組織ポリシーは変更しておらず、候補の実機検証や P3 の実機受入は未実施。

**Blob 単体のゲスト試験準備（2026-12-04 JST、ローカル）**: [既存の合成業務データ用 SDK probe](../labs/p2-messaging/README.md#blob-only-developmenttest-probe)に `--blob-only` を追加。固定の Private Endpoint と Blob 用の 4 Managed Identity だけを受け付け、2 テナントの条件付き書込・原文照合と、越境・読取 ID での書込の拒否を判定する。結果は `P2_BLOB_ONLY_OK` で、従来の統合 probe の `P2_MESSAGING_OK` にはならない。固定 SDK と模擬通信の 15 件で Blob 単体 9 ステージと既存の統合 20 ステージを照合し、Service Bus SDK なしでも単体の実行前チェックまで進むことを確認した。試験用 IaC、対象スコープ、Azure 実行・撤去の承認は別途扱い、組織ポリシーや P3 の完了条件は変更しない。

**開発・テスト用 Service Bus の実構成（2026-12-04 08:45 JST 承認）**: 現行 subscription／Japan East の新規専用 `rg-edi-horizondb-devtest-bus` に限定する。合成データ用の名前空間に対して、既存組織ポリシーが指定する West US 2 の Log Analytics に `allLogs` を転送することと Service Bus の構成が承認された。監査通知の HorizonDB キュー、既存ラボ、共有 workspace と組織ポリシー、本番相当設計に変更を加えない。実データ、ホスト作成、他 VNet との接続、送受信、撤去はこの構成作業には含めない。

`Status: Validated`（[専用 azd/Bicep](../labs/p2-messaging/standalone-bus/)の `namespace`、`private-route`、`queue-rbac` の各工程のみ、[§7 証跡](#7-validation-proof)）。

Azure Validate（IaC 専用、`namespace` と `private-route` の判定）:
- [x] All validation checks pass
  - [x] 1–5. AZD、スキーマ、環境、認証、subscription／リージョン
  - [x] 7–8. azd preview、独立 Provider validation／完全 what-if、Bicep build
  - [x] 11. Azure Policy
  - [x] 静的 RBAC・作成資産の照合
  - 6、9、10、12 は対象外（Aspire、コンテナー、パッケージ、アプリなし）。

Azure Validate（IaC 専用、`queue-rbac` の判定）:
- [x] All validation checks pass
  - [x] 1–5. 同一の隔離 azd 環境、既存 RG／名前空間、4 principal ID の実読戻し
  - [x] 7–8. azd preview、独立 Provider validation／完全 what-if、Bicep build
  - [x] 11. `allLogs` の承認済み診断設定を維持
  - [x] 静的 RBAC：キューごとの Data Sender／Receiver だけ
  - 6、9、10、12 は対象外。

| 工程 | 専用 RG で許容する作成 | 工程の判定 |
|---|---|---|
| `namespace` | RG、Premium 1 MU 名前空間、既定のネットワーク規則 | 両方の公開アクセス、ローカル認証と trusted bypass を無効にする。継承する `setByPolicy-MCAPSGovernance` は承認済み West US 2 宛の `allLogs` 一件に限定し、遅延適用後に実設定を照合する。 |
| `private-route` | `outbox-a`／`outbox-b`、送信／受信の未接続 UAMI 各 2、隔離 VNet、Private Endpoint、専用 Private DNS zone／link／zone group | 名前空間の実 ID と単一の正規 DNS zone を固定する。Provider が作る PE NIC と DNS A レコードを照合。公開経路、VM、RBAC はこの工程に含まない。 |
| `queue-rbac` | 対象キューの Data Sender／Data Receiver 各 2 割当のみ | 前工程の 4 UAMI の相異なる実 principal ID を入力に固定し、継承付与に依存しない。完全 what-if は対象キューの 4 割当のみ。 |

既存の `azd`／Bicep パターンを使い、工程ごとに独立 Provider validation、完全 what-if、実効ポリシー、配備後の ARM 読戻しを照合する。Premium 1 MU は前回観測単価で約 USD 0.93/時（Private Endpoint／DNS／診断費用は別）、削除承認は今回に含めないため実構成は保持する。準備・検証状態と実行証跡は別に記録し、過去の PITR の `Validated` や P3 `held foundation` の承認は継承しない。

**実構成完了（2026-12-04 09:08 JST）**: [Service Bus 名前空間](https://sb-edidev-oe5czqyli4j22.servicebus.windows.net/) を専用隔離 VNet の Private Endpoint と DNS に接続し、`outbox-a`／`outbox-b` に送信・受信別の Managed Identity を割り当てた。承認済み West US 2 宛の `allLogs` は組織ポリシーが設定し、組織設定は変更していない。この配備ではクライアント接続・送受信は実施せず、後述の個別承認で試験した。ログの実取込・P3 統合受入は未実施。ホスト追加・他ネットワークへの接続・撤去は配備承認の対象外。

**Service Bus 単体のゲスト試験準備（2026-12-04 JST、ローカル）**: [P2 の SDK probe](../labs/p2-messaging/README.md#service-bus-only-developmenttest-probe)に `--service-bus-only` を追加。専用名前空間の HTTPS 接続名、`10.77.0.0/27` 内の Private Endpoint IPv4 と 4 個の Managed Identity の client ID を指定する。Blob を使わず、DNS／TLS、重複抑止、再配信・完了、テナント越境と送受信権限の拒否を `P2_SERVICE_BUS_ONLY_OK` で判定する。固定 SDK によるローカル回帰 18 件で単体 11 ステージ、Blob 単体 9 ステージと既存の統合 20 ステージを照合し、Blob SDK 未導入でも通信前の実行ゲートに進むことを確認した。Azure 資産は変更せず、実機では専用ゲストの接続と合成メッセージ送受信に別途承認が必要。

**Service Bus 単体の実機試験案（2026-12-04 09:16 JST、未承認）**: 既存の専用 RG に単発試験の VM、OS ディスク、NIC、NSG と、既存 VNet 内に追加する `snet-bus-probe`（`10.77.0.32/27`）を各 1 件に限定する。現存の `snet-endpoints`（`10.77.0.0/27`）だけが VNet にあり、PE は `10.77.0.4`、ピアリングは 0 件と ARM で確認済み。両キューの管理面の Active／DLQ カウンターは 0 だが、空キューの保証には使わない。組織ポリシー、既存キュー・PE・DNS・割当は変更しない。

| SKU（1 台、Linux 従量、32 GiB Standard SSD LRS） | 用途 | Japan East の VM 小売単価 | 照会時の空き vCPU |
|---|---|---|---|
| [Standard_D2as_v5](https://learn.microsoft.com/azure/virtual-machines/sizes/general-purpose/dasv5-series) | **推奨**。既存の隔離ラボと同じ 2 vCPU／8 GiB／x64。CPU クレジットによるスロットルを避ける。 | USD 0.112/時 | リージョン 61／ファミリー 101 |
| [Standard_B2as_v2](https://learn.microsoft.com/azure/virtual-machines/sizes/general-purpose/basv2-series) | 2 vCPU／8 GiB／x64 の低価格候補。CPU クレジットの影響で時間制限の比較には不向き。 | USD 0.098/時 | リージョン 61／ファミリー 100 |

両 SKU は制約表示なし、Gen2 対応。基材候補の `Canonical:ubuntu-24_04-lts:server:24.04.202611170` は x64／Gen2／Trusted Launch 対応で掲載。これは SKU・基材の掲載と割当枠の読取りであり、実容量や試験用イメージの準備を証明しない。OS ディスク、診断、既存 Service Bus の料金は VM 単価に含まない。

- **閉域での依存配布を先に確定する**: 公開 IP・受信 SSH・NAT・ピアリング・既定の外向きアクセスはなし。既存の Private DNS と PE `/32:443`、必要な Azure プラットフォーム通信だけを許可する。[Action Run Command](https://learn.microsoft.com/azure/virtual-machines/linux/run-command#restrictions) は結果返送に Azure 公開 IP 宛の 443 が必要なため、閉域ゲストの導入／採取経路としては使わない。固定 SDK を含む承認済み専用イメージの不変バージョンと署名・ハッシュを確定し、シリアルに出す結果の宛先（[マネージド Boot diagnostics](https://learn.microsoft.com/azure/virtual-machines/boot-diagnostics) 候補）も先に承認する。基材の掲載だけでこのゲートを通さない。
- **作成・実行の判定**: 別承認後に、VM の実効組織ポリシー／自動追加診断、Provider validation・完全 what-if の追加資産、停止・撤去対象を照合する。まず ID なしで導入し、実効 NSG と固定イメージを確認する。承認した場合のみ既存の 4 UAMI をその VM に割り当て、他のプロデューサー／コンシューマーを接続せず、合成 `order-v1` の新規 run を 1 回実行する。Run ID と既知のゲストに結び付いた全 11 ステージおよび `P2_SERVICE_BUS_ONLY_OK` を必須とし、権限不整合・想定外のメッセージ・証跡欠落で停止する。
- **終了**: 試験枠は作成開始から最大 60 分。ログには合成結果のみ残し、専用 VM を停止・割当解除して ID を外す。別途撤去まで承認された場合に限り、今回追加した 5 資産だけを照合して撤去し、既存の 10 資産と診断設定を独立読戻しする。キューは purge せず、失敗時の残留を記録する。この試験はログの実取込や P3 の統合受入ではない。

**実機試験の承認（2026-12-04 09:18 JST）**: 上記の専用ゲストの導入、4 ID の付与、合成メッセージだけの送受信、結果採取、および試験用に追加する資産だけの撤去を承認。ゲストの閉域、既存 Service Bus／キュー／配備済み RBAC／診断設定の保全、別環境へのアクセス禁止は維持する。配備の前に、未確定の SDK 配布経路と採取先を照合する。承認は P3 `held foundation` の再開には使わない。

**実機試験は未開始（2026-12-04 09:31 JST）**: Linux x64／Python 3.12 向け SDK の wheel 24 点を PyPI の公開 SHA-256 に照合し、オフライン媒体をローカル作成した。Japan East では固定 SDK 入りの利用可能な専用イメージが見つからず、SDK は [Azure VM の 64 KB の入力上限](https://learn.microsoft.com/azure/virtual-machines/user-data)を超える。全依存を圧縮しても 6,865,284 バイトあり、IMDS `userData` で 48,000 バイトずつ搬入する場合は 144 回の更新が必要。[VM 更新のスロットル](https://learn.microsoft.com/azure/virtual-machines/compute-throttling-limits)だけで少なくとも 33 分を要し、配備・読戻し・送受信・撤去を含めて60分に収まる根拠がないため採用しない。

[Managed Disk の直接アップロード](https://learn.microsoft.com/azure/virtual-machines/linux/disks-upload-vhd-to-managed-disk-cli)は Entra 認証を必須にしても書き込み用 SAS が必要。試算した案は公開アップロード経路を許可するディスクと一時 RBAC を追加するため採用せず、Azure での作成・変更、SAS 発行、送受信は行っていない。追加資産がなく撤去も不要。[§7 の読戻し](#7-validation-proof)のとおりブローカーは保持。再開には承認済みの固定 SDK 入りイメージまたは同等の閉域配布経路と、VM の診断先確認が必要。P3 の完了条件は変更しない。

**同じ5資産内での IMDS 配布候補（2026-12-04 09:44 JST）**: SDK の固定バージョンを維持し、対応する純 Python 実装と、Ubuntu 自体が提供する `python3-cryptography` `41.0.7-4ubuntu0.4` を使用。公開 wheel から再構成した 1,172,200 バイト／664 ファイルの固定資材を、VM の `userData` 25 フレームから IMDS で受け取る。SAS・公開経路・追加資産・RBAC なし。署名済み Ubuntu amd64 を外部接続のない QEMU ハブで起動し、全フレームの再構成、ゲスト内の SDK インポート、順序違反・短いフレーム・SHA-256 違いの拒否を確認。試験用ゲストは ID なしで導入し、フレームごとの実受領と SDK の合格を確認する。採取先は VM の Azure マネージド Boot diagnostics のみ。開始から最大60分、転送は最大15分とし、どの不一致でも単体ゲストだけを撤去する。

**初回の実機ゲートは不合格・撤去済み**: [§7](#7-validation-proof) のとおり、閉域起動と部分転送は確認したが、第2フレームの受領は上限超過。SDK 全体の搬入と送受信には進まず、試験用5資産のみ撤去し、既存10資産と診断設定は保全した。

**閉域ゲストの再試験（2026-12-04 10:01 JST 承認）**: 既存の Japan East の開発・テスト用ブローカー、診断先、4 UAMI は変更しない。追加は試験用 VM・OS ディスク・NIC・NSG・子サブネットの5資産、最大60分とする。固定 SDK は ARM／IMDS 経路で、49,000 バイト以下の24フレームを順番に転送する。各受領の確認を最大90秒、転送全体を最大36分とし、解放・実行・撤去に18分以上を残す。フレームごとの実受領、全体のハッシュ、SDK インポートが必須。公開経路、SAS、追加 RBAC は使わない。`held` と `release` の独立事前検証、閉域と診断の読戻し、単発の合成送受信、5資産の撤去と既存構成の再照合を工程ごとに行う。期限内に証跡が揃わなければ送受信へ進まず撤去する。

**再試験の `held`／`release`（10:07–10:41 JST）**: [§7](#7-validation-proof) のとおり、全24フレームとゲストでの固定 SDK のインポートを確認。第12フレームは診断読取りの中断後に照合し、同じ run の第13フレームから再送なしで継続した。別検証した `release` は既存4 UAMI と実行マーカーに限定した。作業期限は 11:02:39 JST。

**再試験は終了・単体受入未達（10:53 JST）**: 閉域での SDK 搬入、Private Endpoint 経由の接続、`outbox-a` の実送受信と settlement を確認。全11ステージと `P2_SERVICE_BUS_ONLY_OK` は揃わず、原因は未特定。[§7](#7-validation-proof) のとおり試験用5資産は撤去済み。既存ブローカーと、組織が追設した PE 側 NSG は保持した。次の Azure 試験には、送信・受信・settlement・最終空受信・リンク終了の各操作を識別できる証跡、SDK の待機と独立した打切り、および新たな承認が必要。この承認は終了済みで、P3 `held foundation` には流用しない。EDI 全体のゾーン HA・同一リージョン PITR は引き続き別の受入条件。

**次の単体試験のローカル準備（Azure 未適用）**: [単体ランチャー](../labs/p2-messaging/README.md#service-bus-only-developmenttest-probe)は SDK を子プロセスで 1 回実行し、独立した 420 秒の期限までに終了しなければ強制終了する。操作の開始／成功だけを記録し、最終空受信と受信リンク終了を区別できる。従来の11ステージ・最終成功マーカーとゼロ終了の受入条件は維持。固定の Bus／Identity／aiohttp SDK とローカル CLI 同梱の Blob SDK を用いた Python 3.14 の回帰21件が合格。Python 3.12 でも合成の停止プロセスを、短縮した1秒の期限で再試行なしに打ち切った。閉域ゲストで使用する場合は、新しい承認の対象としてランチャーとプローブを固定し、実行と撤去の予算、操作ログと受入判定を分離する採取処理を確認する。旧試験の原本・承認は再利用しない。

**SR 用証跡を採取する単体再試験（2026-12-04 11:12 JST 承認、終了）**: Japan East の同じ専用ブローカーと4 UAMI、合成試行1回、同じ5つの一時資産、作成開始から最大60分に限定。閉域の Azure マネージドシリアル、ARM、VM メトリクスと Service Bus の承認済み West US 2 診断ログを同じ窓で採取した。[§7](#7-validation-proof) のとおり、接続と送信リンク開始までは確認したが終端を取得できず、単体受入に未達。前回と同じ停止原因は確認できていない。12:01 JST に試験資産のみ撤去し、ローカルに SR 提出前確認用 ZIP を保存した。今回の承認は終了済み。SR 起票・添付や P3 `held foundation` の配備は行っておらず、EDI 全体のゾーン HA／同一リージョン PITR の判定は変更しない。

**公式 SDK の最小対照試験（2026-12-04 13:38 JST 承認、配備前に中止）**: 同じ Japan East の専用ブローカー、Private Endpoint の TCP 443、既存 `outbox-a` 送信 ID で短い TTL の合成メッセージ1件を送る計画だった。事前確認で TTL 満了時の DLQ 移送が有効と判明し、既存設定の変更や受信権限の追加なしには試験メッセージの残置を防げないため、承認範囲のまま中止した。[§7 の読取証跡](#7-validation-proof)を参照。送信まで検証する次の候補は、別途承認の上で同じ名前空間・閉域経路に、期限切れの DLQ 移送を無効にした一時キューと当該キュー限定の送信権限を設ける方式。ただし `outbox-a` 固有の挙動は証明しない。既存キュー・RBAC・診断先・SR・P3 の状態は変更していない。

**一時キューを用いる公式 SDK の対照試験（2026-12-04 13:53 JST 承認、完了・撤去済み）**: 同じ名前空間・Private Endpoint TCP 443・既存の送信 ID 1 個で、TTL 満了時の DLQ 移送を無効にした一時キューへ合成メッセージ1件を送信した。[§7 の証跡](#7-validation-proof)で送信成功・独立した終端の一致・一時資産7件の不在を確認。既存キュー・既存権限・ポリシー・診断先は変更せず、SR の操作や P3 統合配備は未実施。対照は成功したが、前回の `outbox-a` 停止原因は未特定。

**送信リンクのみの A/B 対照（2026-12-04 14:50 JST 実施指示、完了・撤去済み）**: 同じ閉域 VM・SDK・既存送信 ID と一致するキュー設定で、`outbox-a` と一時キューの各6回すべてで送信リンク開閉に成功した。[§7 の証跡](#7-validation-proof)のとおり、メッセージ操作は行わず、試験用7資産は撤去済み。既存設定・権限・診断先・組織ポリシーは変更していない。元の停止原因、SR および P3 統合受入の判定は変更しない。この実施枠は終了済み。

**旧プローブの要因分離（2026-12-04 15:41 JST 開始、ローカル合格・実機は未承認）**: `outbox-a` と送信 ID を固定し、標準・旧 DNS ループのみ・旧認証 HTTP 設定のみ・両方を比較するローカルワーカーを資格確認した（[§7](#7-validation-proof)）。次の実機範囲案は既存 Japan East 専用ブローカーと送信 ID 1 個、試験 VM・OS ディスク・NIC・NSG・子サブネットのみ。アプリ側のトークン先取り、メッセージ操作、キュー・RBAC・診断先の追加は禁止。新規の作成・接続・撤去の承認後、`held` と `release` を別々に検証し、4条件を順序を変えて各3回、別プロセスと期限付きの独立ウォッチドッグで実行する。認証・リンクの段階を保存し、シリアルとは別の完了記録、診断反映の待ち時間と撤去余裕を確保する。時間・構成のゲートを満たさない場合は開始しない。終了済みの実施枠は再利用しない。

**旧プローブの閉域比較（2026-12-04 16:03 JST 承認）**: 上記の試験範囲を同じサブスクリプションと Japan East に限定し、新規の実施枠で開始する。独立証跡が一致した12試行すべてで送信リンクが正常に開閉した場合に限り、未特定の旧事象を記録して Service Bus の追加検証を終了し、通常開発に戻る。停止・失敗・証跡欠落の場合は非再現とせず、今回の結果だけを保存する。統合 P3、既存設定の変更、SR 起票は含めない。

**閉域比較は完了・再発なし**: [§7](#7-validation-proof) のとおり、4条件×3回で全試行のリンクが正常に開閉し、独立終端が一致。試験用5資産は撤去済み。Service Bus の追加不具合検証は終了し、通常の `development-test` サイクルに戻す。既存ブローカーと HorizonDB の業務 outbox／監査通知設計は維持し、P3 統合受入の残条件は変更しない。

**開発・テスト用 Service Bus RG（`rg-edi-horizondb-devtest-bus`）の撤去完了（2026-12-06 JST）**: 利用者からの不要リソースグループ撤去指示に基づき、削除前に RG メタデータ（`files/devtest-bus-teardown-20261206/pre-group.json` SHA-256 `2a824a2c03b09eb77f3afce45de61f74c833b566a00414e786086e8dc954187b`）と全 11 資産一覧（`pre-resources.json` SHA-256 `a68db81c64d35a989eaf6cfd049cad800873c418d4aefe831a5e33755481135c`）を保全したうえで、`rg-edi-horizondb-devtest-bus` および関連サブスクリプション deployment（`edi-horizondb-devtest-bus*`）を削除。ARM `az group exists == false` および Azure Resource Graph `Resources: 0, ResourceContainers: 0` で完全不在を確認し、Premium 名前空間の継続課金を停止した。

#### Azure Ubuntu イメージ互換性の独立ゲート

- **先行のローカル接続試験**: 固定 Debian 13 ARM64（`6.12.118+deb13-cloud-arm64`）の非 root systemd ユニットで、解放後に実 Rust ゲートウェイの `LOCAL` モードを起動。元の ACL 付き `0440` は起動時に拒否され、同一バイトの一時 `0400` で証明書検証付き TLS 1.3 を確立。取込・ACK の認証を分離し、誤トークンを `401` で拒否。DB・原本格納には接続せず、子の回収と一時ファイル・資格情報マウントの消失を確認。試験証跡 SHA-256 `0a5486e920a3a096cd9b499eb6f625b784757e77deb5338febb54194f1adfb41`。Azure 資格情報や実 EDI の受付・書込はこの試験の対象外。
- **配置候補**: 承認済みサブスクリプションの Japan East。`rg-edi-horizondb-p3-edi-runtime` に `Standard_D2as_v5` × 1、`Canonical:ubuntu-24_04-lts:server:24.04.202611170`（x64／Gen2）、Trusted Launch、32 GiB Standard SSD LRS、VNet／サブネット／NIC／NSG 各 1。既存の EDI・監査ラボに接続しない。読み取り確認では RG 不在、リージョン vCPU 残 85／DASv5 残 93、SKU 制約なし、固定イメージ掲載あり。これは実容量や OS 機能の保証ではない。
- **データ・通信の境界**: マネージド ID、RBAC 追加、公開 IP、NAT、ピアリング、既定の外向きアクセス、SSH 受信、Run Command、拡張機能、パッケージ更新、実データを使わない。NSG は経路付き通信の双方向と Azure 提供 DNS を拒否する。DHCP やイメージのプロビジョニングに使う [Azure ファブリックの特別通信](https://learn.microsoft.com/azure/virtual-network/what-is-ip-address-168-63-129-16) はインターネット経路とは別である。初回起動の [cloud-init](https://learn.microsoft.com/azure/virtual-machines/linux/tutorial-automate-vm-deployment) で秘密を持たない自己完結のプローブだけを動かし、[マネージド Boot diagnostics](https://learn.microsoft.com/azure/virtual-machines/boot-diagnostics) のシリアルログから固定書式の結果だけを取得する。
- **開始／完了条件**: azd/Bicep の独立 Provider validation／what-if は専用 RG と上記リソースの `Create` のみ。同一入力の再適用で置換・設定変更がなく、初回プローブを再実行しない。`SO_PEERPIDFD`、pidfd の回収通知、cgroup v2、systemd の専用資格情報マウントを個別に判定し、非対応や証跡欠落は不合格。最大 60 分の専用ラボとし、対象 ID を照合して削除・不在を検証する。この試験は実書き込み停止やフェイルオーバーを許可しない。
- **実機結果・不合格**: [専用 azd/Bicep](../labs/p3/edi-ha/runtime/) の初回配備は成功し、独立 ARM で固定イメージを確認。run `p3-runtime-20261129t0452z`、作業期限 `2026-11-29T05:47:20Z`。ゲストは `7.0.0-1020-azure` x86_64 と systemd `255.4-1ubuntu8.18`。`SO_PEERPIDFD`、pidfd ゾンビ／回収区別、cgroup v2 ハンドル、読み取り専用の非スワップ資格情報、非公開 `tmpfs,noswap` を確認。tracefs のページ／エントリー確認後、イベント書式の厳密照合が `tracefs-event` で不合格。欠けたイベントまたは書式差分の詳細は未特定であり、証跡のない ABI を許可しない。結果 SHA-256 `645d3eafe3cadf79d07bb2c7a26b7d8ad8aa4024e5829ec26594d0168c648153`。実 EDI の解放・切替は行っていない。
- **初回ラボ撤去**: `2026-11-29T05:00:45Z` の削除要求後、`05:04:03Z` に専用 RG 不在（ARM `false`）、Resource Graph の同 RG 配下 0 件を確認。
- **追試・不一致の特定**: 同じ固定イメージを閉域で再作成した run `p3-runtime-20261129t0504z`（作業期限 `2026-11-29T05:59:00Z`、取得 `05:08:43Z`）で 5/6 の結果を再現。稼働カーネルのリリース `7.0.0-1020-azure` に対応するインストール済みパッケージ版は `7.0.0-1020.21~24.04.2`。不一致は `sched_process_fork` で、`parent_comm`／`child_comm` が固定 `char[16]` でなく 4 バイトの `__data_loc char[]`。`parent_pid`／`child_pid` は従来の 24／44 バイトから 12／20 バイトへ移動し、[Linux 7.0 の変更](https://github.com/torvalds/linux/commit/155fd6c3e2f02efdc71a9b62888942efc217aff0)と一致した。ゲストの実 `format` SHA-256 `247ec4234b739c3577c15be6d4cefcf3d43470ee0c5343ae955f8caf54c3bee2`、run に紐付けた結果 `050f8fced93283aff9733a169d7e0db895f22983b913532a1830586e7f98c55c`。実タスク名、リングバッファ、トレース制御、資格情報は対象外。
- **新 ABI の合成バイナリ検証（合格）**: 同じ固定 Azure イメージの専用 tracefs インスタンスで、初期 PID 名前空間の合成親 PID のみにフィルター。`cgroup_mkdir`／`sched_process_fork` 2 件／`cgroup_rmdir` の 4 件を採取し、`fork`／`waitpid`、cgroup の完全ハンドル ID と一致することを別の読み取り器で照合（取得 `05:18:31Z`、CPU 0: 4 件、CPU 1: 0 件、欠落・オーバーラン 0）。2 組の名前は NUL を含め各 6／15 バイト。シリアルへは検証済みの対象レコードだけを渡し、アラインメント領域をゼロ化、未コミット領域を除去。実データ・資格情報・対象外タスクを送信しない。採取結果 SHA-256 `e71ca862a61d7282e924807c9890e8ff788179472edcc55124f08e8069e05498`、デコード結果 `4fafa14c5111ad724d53090d431c8bcf65e321c808ab21facf30a9576e53d0c2`。
- **許可範囲**: 明示指定の `azure-linux-7.0-fork` が新書式と動的領域を検査する。監督プロセス用ヘルパーにも明示的な合成試験分岐を追加し、固定カーネル／アーキテクチャと起動・停止両端の静的書式を確認する。この分岐はローカル試験のみで、フィルター付き Azure ブート試験とは別。Linux 6.12 の既定プロファイルおよび Azure の既存互換性ゲートは変更せず、新形式を自動では許可しない。連続記録、全 writer の子の回収、停止フェンス、EDI writer の起動は認定しない。

合成バイナリ採取 run `p3-runtime-20261129t0514z`（期限 `2026-11-29T06:09:04Z`）の Azure Validate:
- [x] All validation checks pass
  - [x] 1–5. azd、スキーマ、環境、認証、サブスクリプション／リージョン
  - [x] 7–8. azd preview、独立 Provider validation／what-if、Bicep build と CI 構成検査
  - [x] 11. Azure Policy
  - [x] 静的 RBAC 照合（割当・マネージド ID なし）
  - 6、9、10、12 は対象外（実行アプリ、Aspire、コンテナー、パッケージなし）

独立ゲートの Azure Validate（azd/Bicep、初回および静的書式の追試）:
- [x] All validation checks pass
  - [x] 1. AZD Installation
  - [x] 2. Schema Validation
  - [x] 3. Environment Setup
  - [x] 4. Authentication Check
  - [x] 5. Subscription/Location Check
  - [x] 6. Aspire Pre-Provisioning Checks（対象外: Azure VM IaC のみ）
  - [x] 7. Provision Preview（独立 Provider validation／what-if を含む）
  - [x] 8. Build Verification（Bicep と CI の構成検査）
  - [x] 9. Docker Build Context Validation（対象外: コンテナーなし）
  - [x] 10. Package Validation（対象外: azd サービス・配布パッケージなし）
  - [x] 11. Azure Policy Validation
  - [x] 12. Aspire Post-Provisioning Checks（対象外: Azure VM IaC のみ）
  - [x] 静的 RBAC 照合（割当・マネージド ID なし）

承認済み非本番 subscription の Japan East、別の `rg-edi-horizondb-p3-edi-ha` を使用する。P2・監査 DDL・WORM ラボを再利用しない。HorizonDB は Private Link、Entra 専用、別ゾーンの 2 ノード。合成テナント別に Blob と Service Bus を分離し、DB 初期化とテナント実行も別の非公開 VM／UAMI に分ける。Blob と Service Bus は key／公開アクセス無効。マーカー観測の専用経路以外は受信拒否。パッケージ取得時のみ一時 HTTPS を許可し、閉域化を独立 ARM 読み戻しで確認してから合成データを投入する。送信相手はゲスト内の合成 HTTPS 相手先に限定する。

1. `foundation`（RG、専用 ID、非公開 Service Bus）、`full` の一時準備、同じ `full` の閉域化を順に独立して Provider 検証・azd 適用する。Service Bus の private DNS zone は foundation の ARM `requiredZoneNames` に照合。想定外のリソース・権限・差分は中止し、実データ・実取引先・外部通知は使用しない。
2. [EDI 専用 watcher](../labs/p3/edi-ha/) が直前の認証済み機能 ACK を確認してから、独立した観測者が計画 failover を 1 回だけ実行する。試験枠は最大 300 秒。切替と重なる操作、同じ writer／PE でのゾーン役割反転後の新規注文の認証済み ACK、SQL／Blob／Broker／送信先の全件照合（欠落、二重効果、二重配送、未解消状態はいずれも 0）を受入条件とする。不確定な送信／ACK は再試行せず停止する。
3. ローカルで Rust の型付き失敗マーカー、合成 EDI の 1 試行、独立した ARM・全件インベントリの照合器を用意した。閉域ゲストの読み取り専用 preflight は CA／バイナリ、各 ID、Private Link、SQL・Blob・Broker の無書込基線を照合する。Broker の peek と独立 ARM のキュー件数は別の証跡とする。切替なしのリハーサルでは、3 件以上の新規認証済み ACK、ARM の同じノード／役割、ACK 後の書込停止と独立全件照合を求める。これは切替成功とは別のゲート。
4. Managed Run Command の instance view は観測遅延の条件を満たさなかった（§7）。次の候補は、監視専用の閉域ホストへテナント実行側から私設経路で送る、認証付きの固定形式マーカー。テナント側に ARM 操作権限を与えず、観測と切替承認を分離する。公開通信を追加せず、発行時刻と到着時刻、全 writer の停止、受領した進行中操作を切替なしで先に確認する。SQL HA 単体を EDI の復旧結果に流用せず、試験の ACK 観測間隔を本番 RTO としない。終端と証跡を照合し専用 RG のみを撤去する。

SQL の棚卸しをローカルで修正し、同じ `psql` 呼出しの `\conninfo` でクライアント TLS 1.3 と正規名／専用 IP を確認できた場合だけ証跡を生成する。バックエンドの `pg_stat_ssl` はクライアント経路の判定に使わない。[writer 停止証跡検証器](../labs/p3/edi-ha/PROCESS-FENCE.md)は、別々に固定した writer の全経路、Linux supervisor の起動閉鎖と子プロセスの終了、最後の ACK から独立棚卸し終了までの対応をローカルで照合する。実際に停止を強制する supervisor と独立収集器、修正後の実機 preflight、リハーサル、EDI 切替は未検証。

**独立した私設観測経路の校正計画**: 承認済み非本番 subscription の Japan East の `rg-edi-horizondb-p3-edi-calibration` に限り、[専用 azd/Bicep](../labs/p3/edi-ha/calibration/) で送信・受信 VM を各 1 台作る。資格情報やサービス用 ID はテンプレートに含めない。両 NIC は静的な非公開 IPv4。`10.66.0.4` から `10.66.0.5:8443` への TCP と VM エージェントの Azure 宛て HTTPS だけを許可し、公開入口、VNet 接続、HorizonDB、取引データ、failover 権限は作らない。費用は `Standard_D2as_v5` 2 台・32 GiB ディスク 2 本・外向き NAT/IP の試験時間分。各ゲスト段階の期限を検証し、両プロセスと Azure 操作を終端確認して専用 RG のみを撤去する。

送信と観測の経路は相互 TLS 1.3 と相互の証明書ピンで固定し、固定 nonce の 3 点をそれぞれ発行後 4 秒以内に、送信側の終了前に受領する。校正専用ラボで合格した（§7）。実 EDI の構成で同じ時間条件を別途確認する。この結果は全 writer の停止、受け入れ ACK、実 EDI の no-failover リハーサルと writer 切替のいずれも代替しない。

**次の EDI ラボでの観測経路**: EDI の `full` 段階に観測専用 VM を追加し、テナント A と観測 VM の非公開 IP を `10.66.0.4` と `10.66.0.5` に固定する。既存のランナーも競合しない固定 IP とする。受信許可は A から観測 VM の TCP 8443 のみ。観測 VM は managed identity、追加 RBAC、DB／Blob／Broker への直接経路、外部通知、ARM 操作権限を持たない。閉域化後に、再構築したトポロジーで発生中の実マーカーを観測し、観測 VM から独立した承認者への引渡しも同じ期限で実証する。非公開観測経路の確立だけで自動切替を有効にしない。

**`held` writer の観測経路接続（2026-12-03 JST、ローカル）**: [固定 mTLS 経路](../labs/p3/edi-ha/README.md#private-progress-observation)をオプトインにした。認証済み解放と独立したゼロ基線の後、計画開始から 1 秒未満かつ事前期限内に TLS 1.3・相互リーフ pin・計画指紋を照合し、成立した場合だけ永続 `open`、`READY` と書込みに進む。不成立時に stdout へは戻さず、開始後の送信失敗は既存の停止経路で処理する。マーカー受領の 4 秒上限は不変。合成の解放・基線を使った実ループバック TLS を含む関連 65 件に合格し、2 回のゲストバンドル生成が一致（SHA-256 `ea86b352cdae0ea1d4a2189f7b0d2d774bec1e2e23f4f91bda8e5671025e347e`）。実機の閉域、ID 分離、管理 SQL、資格情報、時刻同期、同期限内の実行と独立引渡しは未検証。無切替リハーサル・切替の承認には使わない。

**ローカル実装**: [マーカーアダプター](../labs/p3/edi-ha/private_progress.py) は計画、ACK・begin の各ハッシュ、受領時刻と期限を結び付け、ゲスト終端を待たずに観測証跡を返す。独立した停止証跡の照合には、リハーサルが検証済み ACK・handoff・棚卸しの時刻／ハッシュを投影する。標準の systemd は停止時に cgroup を取り除き得るため、cgroup の不在を停止とみなさない。同じ起動・cgroup を同定した独立の終了証跡と、後続起動の拒否を強制する仕組みが必要。EDI テストは 103 件中 102 件合格（任意 SDK の 1 件は対象外）。Bicep lint/build と CI の構成検査をローカルで再生し、観測 VM への ID 付与と受信範囲の拡大を拒否した。観測専用 VM を含む新構成・アダプターは実 EDI ラボに未配備であり、以前の provider 検証はこの差分の証明ではない。

**リハーサルの証跡強化（2026-11-29、ローカル）**: [リハーサルゲート](../labs/p3/edi-ha/#local-no-failover-rehearsal-evidence)は独立して固定した mTLS 観測証跡を必須とし、実際の ACK／次の `begin` のハッシュと一致し、4 秒以内に受領、マーカー失効と対象試行の ACK の前に TLS 検証を完了した場合のみ合格する。[Linux 停止証跡 v2](../labs/p3/edi-ha/PROCESS-FENCE.md#version-2-positive-removal-of-the-bound-cgroup)は、同じ boot・systemd 起動に結び付けた cgroup の削除成功、全子プロセスの終了、未解消書き込みの不存在、再起動を拒む閉鎖の維持を要求する。cgroup の不在だけでは不合格。ローカル EDI テスト 108 件中 107 件合格（任意 SDK 1 件は対象外）。実機の証跡収集器、独立した承認者への期限内引渡し、リハーサル、EDI 切替は未実施。

リハーサルの合格出力には、同じ実行の最終 ACK、停止引渡し、棚卸しに対応する独立した Linux 停止証跡が必須。証跡作成者向けの `--project-fence-gate` は照合境界を出力するだけで、合格とは区別する。別実行の証跡や、元の実行計画と時刻の範囲が異なる停止証跡は、各ファイルのハッシュが正しくても拒否する。

ゲストは `begin` を永続化してから各書き込みを許可し、実行スレッドで単調時計の期限と受付状態を確認する。進捗マーカーも書き込みの受付前には出さないが、DB への到着や取得時の進行を証明するものではない。取り消し後は新規受付を先に閉じ、既に許可した処理が残っても、検証・永続化済みの ACK／前進条件なしでは棚卸しの引渡しを出さない。別プロセスや他 VM での起動は制御しない。[cgroup アダプター](../labs/p3/edi-ha/PROCESS-FENCE.md#read-only-adapter-for-a-sealed-trace-export)は、完全性を別途証明したカーネル記録を停止証跡 v2 に変換するだけで、実機の記録収集、全 writer の起動閉鎖、子プロセス回収、外部書き込みの解決は別途必要。追加後の EDI テストは 117 件中 116 件合格（任意 SDK の 1 件は対象外）。

更新後のゲストバンドルはローカルで再生成し、2 回の出力が同一だった（archive SHA-256 `809cdaa4418f4b07686d0925d5fe0de30af3d45e305e16a0f2d49dce2cb5f97c`）。実機配備や実行の承認・証跡ではない。

**ホスト側の起動制御（未配備）**: [独立 supervisor 用のラッチと cgroup 同定](../labs/p3/edi-ha/PROCESS-FENCE.md#host-admission-and-live-object-binding)を追加。承認した scope、boot、実行 ID に対して起動の意図を永続化してから入口を一度だけ呼び、停止受付後は別の入口を許可しない。プロセス異常終了後は同じ run ID を開き直さない。Linux では inode 番号を代用せず、実際に開いた cgroup の kernel handle から削除イベントと比較可能な完全 ID を取得する。起動停止は子の回収や外部書き込みの完了と別であり、この部品だけでは Azure でのフェンス成立を判定しない。

**Mac Studio の隔離 Linux 実機試験**: Debian 12 ARM64（`6.1.0-56-cloud-arm64`）の一時 QEMU ゲストで、合成 systemd unit 1 件について、停止受付後の別 unit の起動を拒否した。稼働中に handle で取得した ID は、実際の `cgroup_mkdir`／`cgroup_rmdir` の ID と一致した。別 boot の指定と削除後の読み取りを拒否した。当時のコードを含む試験証跡の SHA-256 は `0621a76d0523596b3ff0bf3039f511e9ab187180e5bcb6e3c019fb16703c6fe1`。

**待機中の systemd writer の同定（2026-11-29 JST）**: 別の Debian 13 ARM64 ゲスト（Linux `6.12.118+deb13-cloud-arm64`、systemd 257.13）で、`SO_PEERPIDFD` により対象の非 root プロセスを起動と cgroup の完全 ID に結び付け、起動ラッチへの永続化を確認した。同じ UID の別プロセス、実際の lifecycle hook、終了済みの peer を拒否した。証跡 SHA-256 は `4d0a436864d42be5823a6c19c6c76ccc2a128e88e26be26bba68cf0a30ae0fde`。書き込みを許可する処理はこの試験に含まない。Azure ゲストでの API の対応、IMDS を含む資格情報の隔離、全入口の強制、連続トレース、子の回収、外部書き込みの収束は別ゲートであり、EDI 切替は未実施。

**待機中 worker の一度限りの起動許可（2026-11-29 JST）**: [同じソケットでの再照合と起動通知](../labs/p3/edi-ha/PROCESS-FENCE.md#host-admission-and-live-object-binding)を追加した。台帳を永続化してから、同じ接続・systemd 起動に対し、実行 ID、計画ハッシュ、期限を結び付けた通知を一度だけ送る。隔離 Debian 13 の非 root worker は正しい通知後にのみ合成マーカーを書き、同じプロセスの別接続とラッチ閉鎖後の通知を拒否した。証跡 SHA-256 は `b57ee27a750c8c58dd045780220bd0b3bb2b3808b88a08a23c81f3a26bc5ab17`。通知には資格情報を含まず、閉鎖も既に開始した処理の停止とは区別する。実 EDI worker への接続と Azure 上での受入は未実施。

**停止証跡のバイナリ読み取り（2026-11-29 JST）**: [tracefs デコーダー](../labs/p3/edi-ha/PROCESS-FENCE.md#read-only-adapter-for-a-sealed-trace-export)で、隔離 Debian 13 の別々の CPU から得た実バイナリ 2 ページを統合した。合成 cgroup の作成・削除の完全 ID は、生存中のカーネル handle と一致し、boot 時刻は計測区間内だった。証跡 SHA-256 は `897a7a5ab2e3b5f88c398d4d1c7b39ccf1f78862ac05206056009dbddd6b555d`。これは停止済みバッファの形式検証であり、実行全体を欠落なく観測した証明、Azure 上の収集器、または EDI 切替の合格ではない。

**停止証跡の原本採取（2026-11-29 JST）**: [専用 tracefs 採取器](../labs/p3/edi-ha/tracefs_capture.py)を追加した。独立 supervisor が固定済み scope・boot で専用バッファを開始し、停止後は各 CPU の統計を読むまでバッファを消費せず、元のページ・制御情報・時刻境界・正規化結果を保存する。隔離 Debian 13 で 2 CPU の原本から完全 ID を照合し、採取中に変更したフィルターを拒否した。両ケースで専用インスタンスだけを削除した。証跡 SHA-256 は `c5919ec6f4f4a419653c46d0fd8691f6d87d34417e7e046176cec0a8b1b22b9a`。途中の時刻変更、途切れ、第三者の読取りがなかったことは端点だけでは証明できず、Azure 上での独立した観測・フェンス成立は未検証。

**待機 worker の起動と停止引渡し（2026-11-29 JST、ローカル）**: [待機 worker 入口](../labs/p3/edi-ha/guest_driver.py)は独立して固定した実行 ID・計画ハッシュ、元の接続の通知と期限、新鮮な空の棚卸しを確認してから、同じ計画・構成バイト列でアダプターを初期化する。最終 ACK の後は停止要求だけを送り、自分の cgroup の削除を待ったり `handoff` を書いたりしない。[外部 collector](../labs/p3/edi-ha/rehearsal.py)が独立 supervisor の停止確認後に、保護された ACK までの記録・期限・フェンス証跡を照合し、従来と同じ v1 `handoff` を組み立てる。これはローカルの合成試験であり、実際の停止通信、監督側の期限強制、Azure での停止・棚卸しの確認は未実施。再現可能なゲストアーカイブの SHA-256 は `660eee73a264f6a5a9b1c40b7f619a9188ae55d260ad52805cc70065770549b3`（2 回同一、collector・採取器・supervisor は対象外）。

**資格情報の境界（Azure MCP で公式仕様を確認）**: 既存 SQL 読取り・ingress アダプターは root 専用。[IMDS](https://learn.microsoft.com/azure/virtual-machines/instance-metadata-service#security-and-authentication) は既定で VM 内の全プロセスに開かれ、[Metadata Security Protocol](https://learn.microsoft.com/azure/virtual-machines/metadata-security-protocol/advanced-configuration) のユーザー／プロセス制限は多層防御であり、特定の systemd 起動への資格情報の束縛や発行済みトークンの失効を証明しない。root 制限は緩和せず、実行経路外での取得・保持、VM 管理権限からの迂回、停止後の残存資格情報を排除・確認できるまで非 root の実 EDI 起動と Azure リハーサルは行わない。

**明示的な資格情報プロバイダーと取得期限（2026-11-29 JST、ローカル）**: HorizonDB／Blob の Rust アダプターは指定された `TokenCredential` のみ、Service Bus ブリッジは送信／受信セッション別に指定されたプロバイダーのみを使用できる。明示経路の失敗を IMDS にフォールバックさせず、既存 P2 の既定経路は変更しない。固定 SDK と合成資格情報で検証し、Service Bus の試験を CI に追加。待機 worker は元のソケットで認証した起動 ID と、通知・計画・初期棚卸しのうち最も早い期限を初期化へ渡す。通知期限前に受信しても、棚卸し後に期限を超えれば初期化せず、初期化結果が遅ければ EDI を起動しない。ゲストアーカイブを 2 回作成し、内容と SHA-256 `2caa75cbe8c851d0ba7220092edd61d60ab5b9063e3aadc4be77742edd9ec62d` の一致を確認。これは発行済み資格情報の失効ではない。[Azure のトークンキャッシュ](https://learn.microsoft.com/entra/identity/managed-identities-azure-resources/managed-identities-faq#are-managed-identities-tokens-cached) があるため、ロール変更を即時遮断とみなさない。実発行、全経路の隔離・回収、外部書き込みの収束は未確認。Azure の書き込みや切替は行っていない。

**初期化資産の解放（2026-11-29 JST、ローカル）**: 待機 worker は準備処理の非同期コンテキストを所有する。準備完了前の失敗・取消しは準備側で部分取得を解放し、取得完了後は期限超過・構成不一致・取消し・正常終了のいずれでも worker 側で解放を呼び出す。EDI 開始後は、異常時も独立 supervisor への停止要求が先で、解放処理の成功を停止の証拠とみなさない。合成試験で期限・取消し・実行順序と、解放処理が拒否を握りつぶさないことを確認。同じ入力で 2 回生成したゲストアーカイブの SHA-256 は `10fb13f5546dc39c710835309a97554b226b47c8f15c9806e5d8b99ec8aecab0`。Azure 資格情報の実発行・失効や、別プロセスが保持した資格情報の解放は対象外。

**独立 SQL 観測者の実機ゲート（未配備）**: 現行の `SqlReads` はテナント writer の接続を `READ ONLY` で使うため、DB 権限の分離にはならない。[HorizonDB の公式 UAMI 指針](https://learn.microsoft.com/azure/horizondb/security/security-user-assigned-managed-identities#identity-used-by-an-application-to-connect-to-horizondb) に従い、書込 ID と異なる非管理者のアプリ ID を観測専用 DB principal に紐づけ、クラスタ自体の ID や Azure 管理 RBAC は付与しない。マーカー受信専用 VM に ID やデータ経路を追加しない。適用前に P2 既存権限の不変を確認し、実機で principal 名と Entra オブジェクト ID の双方向一意性、同じ接続の private IP・証明書検証付き TLS 1.3、対象テナントの全件棚卸し、他テナント不可視、実効 SQL 書込・writer への `SET ROLE` 拒否を別々に確認する。観測結果にも接続 principal と対象テナントを分けて記録し、writer の結果を代用しない。

**独立 SQL 観測ロールのローカル検証（2026-11-29 JST）**: [Unix ソケット専用の PostgreSQL 17.12 試験](../labs/p3/edi-ha/sql-observer/README.md)で、別ログイン `edi_observer_a`／`edi_observer_b` が棚卸し対象の 10 テーブルから自テナント行だけを取得した。outbox の観測者には生成済み SHA-256 列のみを許可し、原文列の SELECT、DML、writer への `SET ROLE` は書き込み可能なトランザクションでも拒否した。テナント指定なし・不一致では不可視。既存行・新規行のハッシュ、writer の更新、同一入力の再適用でテーブルの再書換えがないこと、定義・権限のドリフト拒否と、既存 P2 の回帰を確認した。SQL SHA-256 `0df90c20d89b50aad166dcd5b6b2a73675fe8b5e3e5a06ebc539f435501e8149`。原文 SELECT が必要だった旧ローカル試験（`458fc4f84fcdaf8949fb44d2011a292b6de9e67e30320fc56cc55cfa66a47fb4`）とは区別する。初回の格納生成列追加は排他ロック下で outbox を書き換える。この SQL は管理サービスへの接続を拒否し、共有・本番での適用は別途設計する。

**独立 SQL 観測証跡 v2（2026-11-29 JST、ローカル）**: 計画で観測者の client ID と object ID を固定し、棚卸しの `user` と `session_user` に対象テナントから導いた観測専用ログイン、行スコープには従来のテナント名を要求する。開始前・停止後の [棚卸し](../labs/p3/edi-ha/#independent-inventory-producer)とリハーサル・切替証跡のオフライン再生は同じ計画ハッシュを照合し、writer セッション、別 ID、旧形式への降格を拒否する。旧証跡は引き続き再生できるが、旧 writer アダプターは v2 の接続を行わない。2 回生成したゲストアーカイブの SHA-256 は `69a444fdf52bab74fe03c239954c3266de8813de261e804d9faa5406f66396a2`。この照合は Entra の発行や SQL principal の登録を証明しない。管理サービスでの独立発行、セッションへの束縛、実効権限と TLS／経路の確認は未実施。

**独立 SQL 観測の接続実装（2026-11-29 JST、ローカル）**: [別サービス用の v2 アダプター](../labs/p3/edi-ha/sql_observer_reads.py)は、計画・元のサービス起動・有効期限を照合し、観測名／Entra ID／HorizonDB audience を明示して発行元へ要求する。資格情報を Rust ヘルパーに stdin で渡し、引数・環境変数・ファイルや writer へ渡さない。ヘルパーは固定の名前・プライベート IP・CA に対し TLS 1.3 でのみ接続し、read-only の全件棚卸しをロールバックしてから結果を返す。合成 TLS 相手で誤った CA／名前、TLS 1.2、平文へのフォールバックを拒否。Mac Studio の [隔離 PostgreSQL 17.12](../labs/p3/edi-ha/sql-observer/README.md)では同じ Rust 接続処理と SQL が TLS 1.3／SCRAM で両テナントの正しい行とダイジェストを読み、相手テナントの資格情報では接続できないことを確認した。新アーカイブ SHA-256 `c3236030aa2119a556cc97647ecba871218429499366e053100eb25c83a09144`（2 回同一、パッケージされたヘルパーをビルド検証）。実 Entra 発行、管理 DB principal の対応、独立した結果受渡し、Linux 上の資格情報隔離は残りのゲートであり、Azure 配備や書き込みはしていない。

**SQL 観測結果の独立受渡し（2026-11-29 JST、ローカル）**: [結果専用チャネル](../labs/p3/edi-ha/sql_observer_results.py)は相互 TLS 1.3、ピン留めした証明書・計画・双方の起動 ID、要求ごとの nonce と期限に束縛する。writer に DB 資格情報や outbox 原文を渡さず、双方で棚卸しを再検証してから結果を受理する。実 loopback TLS と合成 SQL 結果で未着・処理待ち・適用済み・完了 32 件を確認し、誤った証明書ピン、起動 ID 不一致、再送、期限超過、過大・不正応答と TLS の異常終了を拒否した。2 回生成したゲストアーカイブ SHA-256 は `982bb083cc407b26a346f85ffe0033f8f6e3ebdd7036d3afe03c667fc99ee117`。`.4`→`.8:8444` は未配備の候補で、マーカー専用 `.5` に ID・SQL 経路は追加しない。

**管理 DB principal の照合ゲート（2026-11-29 JST、ローカル）**: [読取専用ゲート](../labs/p3/edi-ha/sql-observer/managed/)は承認済み UAMI の ARM client／object／tenant ID と、既登録 SQL principal の双方向一意性、非管理者属性、ロール所属なしを別々に照合する。P2 で観測した `pgaadauth` のシグネチャ・所有者・拡張所属を検査した後にのみ、単一の読取専用スナップショットで列挙する。模擬 ARM と隔離 PostgreSQL 17.12 の模擬カタログで正逆の別名・別テナント・権限ドリフトを拒否した。実 UAMI と管理サービスの principal、実行時 bearer ログイン、Linux 上での資格情報隔離、権限と経路の実機受入は未実施。

**非 root SQL 観測プロセス（2026-11-29 JST、隔離 Debian 13 ARM64）**: Mac Studio の NIC なし使い捨て VM で、上記同一ゲストアーカイブからビルドした Rust ヘルパーと Python reader を実行。専用のログイン不可アカウントを割り当て、サービスの起動 ID を systemd の読戻しと照合した。資格情報は匿名 stdin パイプに限定し、同一 UID による対照パイプの参照を確認した上で、実ヘルパーのパイプ参照が拒否されることを確認。合成 PostgreSQL 相手で固定 SQL・TLS 1.3・ロールバック、root 起動、不正 CA、トークンを含む応答の拒否を確認し、棚卸し 1 件を受理した。Rust バイナリ SHA-256 `d5ad862aeada87740b4dc8f486a566ec69efcece68f9dfc33e38b4b038fb313d`、証跡 SHA-256 `eadb0dec30154017f661fa0b07d8665a91970b24664d5a6054e1644a65e5ee3d`。信頼する CA ピンは試験用に差し替え、実 Azure トークン、Azure Ubuntu、停止後と有効期限までの資格情報隔離を合格扱いしない。

**SQL 観測資格情報のローカル受渡し（2026-11-29 JST）**: [クライアント](../labs/p3/edi-ha/observer_credential_channel.py)と[監督側](../labs/p3/edi-ha/host_observer_credentials.py)を分離した。専用 Unix ソケットを起動許可前の元の systemd 起動に束縛し、各要求は実送信 PID／UID と計画・実行・観測ロール・期限に照合する。監督側は取得前と送信前に実プロセスと入場許可を再確認。ソケットへ再送、同 UID の別 PID、期限超過、取得中の許可閉鎖、期限不足のトークンを拒否する合成試験を追加した。ゲストアーカイブ SHA-256 `f0db0009065100c7dcc63f23ffe5a4e865b2f400a3bb4f3a1391c9f4da516803`（2 回同一、監督側コードは同梱しない）。実発行、監督サービスへの接続、子孫への資格情報非継承、発行済み bearer の期限までの隔離は別ゲート。Azure の書き込みや切替は行っていない。

**SQL 観測資格情報の systemd 実機検証（2026-11-29 JST、隔離 Debian 13 ARM64）**: NIC なしの使い捨て VM で実 systemd の起動を束縛し、元の非 root `MainPID` が自身の要求への合成トークンを受信したことを確認。同 UID で接続を継承した子からの要求は発行元を呼ばずに拒否し、取得中の許可閉鎖と期限後の戻り値にも応答しなかった。証跡 SHA-256 `9727dd059cb45c037c4b47ef72ef94ca796fa115867410cfb26b6b5c99c9a8e9`。元ソース・証跡・ISO・ログのハッシュを照合し、ログに合成トークンはない。子が既送信の応答を読めないこと、実監督サービス、Azure 発行・失効はこの試験では証明しない。

**SQL 観測プロセスの実行条件（2026-11-29 JST、ローカル）**: [Linux 実行時ゲート](../labs/p3/edi-ha/observer_runtime.py)は起動時にコアダンプを無効化し、専用 UID、独立して固定した cgroup v2、読取り専用マウント、`NoNewPrivileges`、空の capability 集合、スワップ上限・使用量とも 0 を要求する。reader は資格情報取得前と SQL ヘルパー起動前に再確認し、条件が崩れた場合は先へ進まない。通常試験に加え、取得前と取得中の不一致で後続処理を抑止することを合成試験で確認した。アーカイブ SHA-256 `c0e950f9ae3ff2cc1df6a733a0497da620cd06871f44bb26a7fe7ddf95f10a85`（2 回同一）。この確認は監督・発行元・全子孫の継続的な隔離や、発行済み bearer の消去・失効を証明しない。

**SQL 観測プロセスの実行条件の実機検証（2026-11-29 JST、隔離 Debian 13 ARM64）**: NIC なしスナップショット VM の実 systemd で、専用 UID と cgroup の読戻しを照合し、コア上限・dumpable が 0 になり再確認も通ることを確認した。別 cgroup、無制限のスワップ、書込み可能な cgroup マウント、非空の capability 上限をそれぞれ拒否した。元ソース・ISO・ログと照合した証跡 SHA-256 は `0a8c3e636065b8ed7730d1f32e4cb405fe33fcd61dcf97671a0e7ceee128d973`。資格情報を使わない単体ゲートの検証であり、Azure Ubuntu、全子孫の隔離、実トークンの発行や停止後の失効は未検証。

**SQL 観測の資格情報受渡し・読取り結合試験（2026-11-29 JST、隔離 Debian 13 ARM64）**: NIC なし VM の実 systemd で、実行条件を満たす元の非 root `MainPID` が認証済み Unix ソケットで合成トークンを 1 回取得し、既存 Rust ヘルパーが TLS 1.3 で模擬 PostgreSQL に固定クエリを実行・ロールバックして、保留注文 1 件を返した。exec 後のヘルパーを 1 回観測した際、カーネルの FD 一覧に資格情報ソケットはなかった。無制限スワップの場合は発行元呼出し・SQL 接続とも 0 件。証跡・両 ISO・アーカイブ全メンバー・現行ソース・Rust バイナリ・マスク済みログを照合した。証跡 SHA-256 `05e84b394a9e69db96ef5124d7b8b95a76e142db401939fe47c5672ef3236a8a`。待機サービス入口、結果の mTLS 経路、実 Entra／HorizonDB、発行済みトークンの期限までの隔離は対象外。

**待機 SQL 観測サービスの入口（2026-11-29 JST、ローカル）**: [待機観測サービス](../labs/p3/edi-ha/held_sql_observer.py)は計画・観測ロールと両サービスの起動 ID を事前照合し、同じ監督 PID に束縛された別々の起動許可／資格情報ソケットを所有する。起動許可後に短い方の期限で reader と結果専用 listener を初期化する。許可・実行条件の異常、接続の使い回しでは結果受付前に停止し、初期化だけでは資格情報を要求しない。ゲストアーカイブ SHA-256 `3c2c45c6f67322d665fd905a9bd0f06ed59bd8a89d8250168363c8c83abac103`（2 回同一、発行元の監督コードは同梱しない）。実監督サービスと Azure 経路は未配備。

**待機 SQL 観測の起動許可から結果返却まで（2026-11-29 JST、隔離 Debian 13 ARM64）**: NIC なし VM の実 systemd で、異なる非 root UID の元の観測・書き込み側プロセスを束縛した。待機中は接続を拒否し、発行元呼出し・SQL 接続とも 0 件。認証済み起動許可後は、既存 Rust ヘルパーが TLS 1.3 で模擬 PostgreSQL の固定クエリを実行・ロールバックし、書き込み側は TLS 1.3 mTLS で保留注文 1 件だけを取得した。試験用監督下で短い起動許可期限後の接続拒否を確認した。未許可のままの期限切れと、同じ CA・SAN だが pin と異なる書き込み側証明書も拒否し、発行・SQL 接続は各 0 件だった。2 実行の証跡・計 4 ISO・全アーカイブメンバー・現行ソース・マスク済みログを照合。証跡マニフェスト SHA-256 `603dc58cb8f65b798b7710eda52bd7aec226e1cb712cb3ef1da23995d4eb4527`。試験用の監督・合成資格情報・模擬 DB に限定し、配備用の入場制御、実 Entra／HorizonDB、発行済みトークンの期限までの隔離、実 EDI の停止・切替は対象外。

**非 root writer の資格情報引渡し制御（2026-11-29 JST、ローカル）**: [監督側の発行制御](../labs/p3/edi-ha/host_writer_credentials.py)は、Tenant A の v2 計画と別途固定したマニフェストを照合し、DB、Blob 書込み、Service Bus 送信／受信の各 ID・audience を固定する。[ラッチ](../labs/p3/edi-ha/host_latch.py)は停止監視付きの起動許可を永続化した元の起動にのみ、許可パケットの期限を超えない引渡しを認める。発行はラッチの外で行い、応答直前に同じ起動への入場許可と接続元を再確認する。別テナント、校正用起動、別ロール、期限不足、発行中の閉鎖、送信直前の接続元不一致は引渡しに進まなかった。Azure MCP で確認したとおり、MSP は多層防御であり、管理 ID のキャッシュや既発行トークンを即時無効化しない。この実装はローカル制御のみ。実 IPC、Azure 発行元、非 root Rust／SDK アダプターへの配線、既発行資格情報の隔離は未完了。

**非 root writer の資格情報 IPC（2026-11-29 JST、ローカル）**: [writer クライアント](../labs/p3/edi-ha/writer_credential_channel.py)と[監督側 IPC](../labs/p3/edi-ha/host_writer_credentials.py)を追加した。起動許可・停止と異なる 1 本のソケットを許可前の元の起動に束縛し、各要求を実送信 PID／UID、期限、nonce、ロールに照合する。クライアントも cgroup 等の実行条件、起動許可、監督 PID、応答と資格情報のクレームを確認する。送信は閉鎖と直列化し、許可前、同 UID の別 PID、停止ソケットの流用、同じ nonce の再送を合成試験で拒否した。ゲストアーカイブ SHA-256 `6c4dcd64f7b7895e5f2cf9f6d73199d416926c081470b5e4c9ba25953493b4ae`（2 回同一、監督側コードは同梱しない）。実 systemd、Azure 発行元、SDK への配線、発行済みトークンの期限までの隔離は別ゲート。適用ワーカーの Blob 読取りに、書込み用 ID は使わない。

**非 root writer の資格情報 IPC の実機検証（2026-11-29 JST、隔離 Debian 13 ARM64）**: NIC なし VM の実 systemd と現行の監督・クライアントで、元の Tenant A `MainPID`（UID 61736）への合成 Service Bus 送信用資格情報の引渡しを確認した。待機中の発行元呼出しは 0 件。停止監視付き起動許可を永続化した後だけ 1 件を引き渡し、取得中の許可閉鎖と期限切れトークンでは引き渡さなかった。実 systemd ウォッチドッグの構成を照合し、正常ケースではワーカーの停止要求を受理した。2 枚の ISO・全ソース・マスク済み証跡を照合し、証跡 SHA-256 は `cf7dc2dafb8ee043e9039ab8491dede6f3851086a8062035bd99fc458dc65413`。この試験ではウォッチドッグ満了、継承 FD の否定試験、実 Azure 発行、既発行トークンの失効、EDI の停止・収束を証明しない。

**非 root writer の適用ワーカー（2026-11-29 JST、ローカル）**: [明示資格情報アダプター](../labs/p3/edi-ha/held_apply.py)は Tenant A の v2 起動許可・元プロセス・バイナリ・CA を照合する。DB 用と独立した Blob 読取り用の資格情報を区別し、子の保護準備を確認してから 1 件の期限付きフレームを匿名 stdin で渡す。資格情報取得中や準備中に壁時計が進んでも元の期限を延長しない。既存の P2 経路は変更しない。P2/P3 共通の配布リストに Rust モジュールを追加し、展開した P2 アーカイブからゲスト用バイナリをビルドした。P3 アーカイブは 2 回同一で SHA-256 `486d523d763dc7ed6c1a3c1ccaafd78db2e5f414407814eaf0baccd56b46e084`。監督コードは同梱しない。この経路は待機 EDI の `Attempt` へ未接続で、独立 Blob 読取り発行元、実 Azure ログイン・書き込みの収束は未確認。切替の許可条件は解除していない。

**非 root 適用ワーカーの資格情報引渡しの実機検証（2026-11-29 JST、隔離 Debian 13 ARM64）**: 実 systemd の専用 UID 61737 で、上記アーカイブの `HeldApply` と同一 Rust ソースからビルドした子を起動。準備応答の後だけ独立した合成 DB／Blob 読取り資格情報を匿名パイプで渡した。子はフレームを受理し、接続前に非プライベートの DB アドレスを拒否した。誤った Blob ID、期限切れ、取得中の壁時計ステップでは子を起動せず、子では匿名パイプ以外と 2 種の時計の期限超過をそれぞれ拒否した。起動した子 4 件を回収し、NIC なし・IP ソケット／接続禁止下で行った。Rust ELF SHA-256 `809c5d28180e4feb963e7df1e11a79fc11ca8cf54a4ee01ea8dd7e758071b443`、証跡 SHA-256 `ef7b0d8efa27c6299cef0c2c132348d513e516acb05f3a8d50cfba12b1f81a03`。合成の起動許可・発行元を使った別試験で、writer IPC との結合、実 Azure 認証・読み書き、停止監視による子の強制終了は未検証。

**適用ワーカーの独立 Blob 読取り IPC（2026-11-29 JST、ローカル）**: [監督側 IPC](../labs/p3/edi-ha/host_writer_credentials.py)は書込み用に加え、`raw_reader_client_id` 専用の接続を起動許可前に登録する。読取り用 ID のマニフェストを独立に固定し、同じ計画・Entra テナント・元の起動に束縛する。書込み、起動許可、停止の接続とのソケット共有を拒否する。[適用アダプター](../labs/p3/edi-ha/held_apply.py)は同じ `HeldPreflight` で DB と読取りの各クライアントを呼ぶ。ロール交換、同 UID の別 PID、再送、発行中の閉鎖と期限超過を合成試験で拒否した。Azure の発行元・権限の実証と待機 EDI 全体への接続は別ゲート。

**非 root の配送バイナリ（2026-11-29 JST、ローカル）**: [Rust dispatch](../src/bin/edi-p2-dispatch.rs)に Linux 限定・明示指定の Tenant A 経路を追加した。準備応答後に DB 専用の期限付きフレームを匿名パイプで受け、既存の検証付きループバック HTTPS に 1 回だけ送る。通常の資格情報取得や停止後状態の修復には戻らない。既存 P2 の入口を保持し、P2 アーカイブを展開したソースから同機能をビルドした。P3 アーカイブ 2 回の SHA-256 は `5bc25d8ed7e35eddb3b70144767c1ca4e2c99e259a13aa858a830080a9e6273e` で一致した。待機 EDI の配送ランチャーへの接続・実配送は別ゲート。

**起動許可から適用・配送バイナリへの結合検証（2026-11-29 JST、隔離 Debian 13 ARM64）**: NIC なし VM の実 systemd で、元の非 root `MainPID` に起動許可、停止、書込み用、Blob 読取り用の 4 接続を束縛した。待機中の発行元呼出しは 0 件。許可の永続化後、`HeldApply` が DB と Blob 読取りの合成資格情報を受け取り、配送バイナリには試験ランチャーが DB 用のみを渡した。両子は保護の準備応答後に匿名パイプを読み、隔離下の DB 接続拒否で終了して回収された。Blob 読取り発行中に許可を閉鎖したケースでは読取り資格情報を渡さず、子の起動は 0 件。2 枚の ISO・現行 Python ソース・配布アーカイブからビルドした両 ELF と証跡を照合した。証跡 SHA-256 `aabef708952fbc0aa2d12f0ee74c899b2bab85ca169b36f728afc02876304eb2`。実 Azure 認証、外部書込みの収束、停止監視による子の強制終了、待機 EDI 全体は未検証。

**待機 EDI の明示資格情報ランチャー（2026-11-29 JST、ローカル）**: [待機用の構成](../labs/p3/edi-ha/held_egress.py)は既存の root 専用 P2 経路を変更せず、受付・適用・送信／受信確定・配送・機能 ACK を `Attempt` から呼び出せる形にした。受付には DB と Blob 書込み、機能 ACK には配送証跡に結び付いた DB のみ、Service Bus 処理には DB と該当する送信または受信の資格情報のみを渡す。Bus 側の子には別の匿名パイプで Bus 資格情報だけを引き渡す。未確定の送信・配送は再実行せず、独立した読戻しを要求する。P3 アーカイブ 2 回がバイト単位で一致し、SHA-256 `83c3f7ad1aa221a3ad4877ea86b798bd23f83e9139aa9da90e2ed1d99ef90470`。全 61 メンバーを照合し、展開したソースから Linux ARM64 用ゲストバイナリをビルドした。この構成の配備用ファクトリ、実 Azure の読み書き、全子孫の強制停止と外部効果の確定は未検証。切替の許可条件は解除していない。

**Service Bus の匿名パイプと期限（2026-11-29 JST、隔離 Debian 13 ARM64）**: 同じ P3 アーカイブからビルドした Rust の試験バイナリを NIC なし VM で実行し、Bus 用だけの引渡し、早すぎる準備応答の拒否、二つの時計の期限、待機中の直接子プロセスの終了・回収を含む 5 ケースが通った。証跡 SHA-256 `0d43c75175e6f0ccc39ac5e2f6addbd3bf52be504244b45a43cecae96604168b`。子は試験用で、実 Python サイドカーとの結合、Azure Service Bus の決済、systemd によるプロセスツリー全体の停止は対象外。

**実 Rust broker と Python サイドカーの結合（2026-11-29 JST、隔離 Debian 13 ARM64）**: NIC なし VM の実 systemd で、元の非 root `MainPID` から固定済み Rust broker と実 Python サイドカーを起動した。起動許可前は子の起動・通信ともに 0 件。合成 DB トークンは試験 PostgreSQL ピアにだけ提示し、別の匿名パイプでサイドカーに Bus 資格情報だけを引き渡した。正しい付与で SDK はローカルの TLS 1.3 WebSocket 拒否まで到達し、異なるオブジェクト ID と各パイプの EOF では Bus に接続しなかった。第 2 パイプの EOF は Python エントリを直接起動して検証した。起動した子の回収と cgroup の消失を確認し、2 枚の ISO・全 560 入力・ログを再照合した。証跡 SHA-256 `9360536a96ee496cd8d139b42e2f5b302bae1a672619deab208e38b5a9154939`。AMQP セッション・送受信確定・実 Azure 認証・外部効果の収束は対象外。

**稼働中 broker／サイドカーの外部停止（2026-11-29 JST、隔離 Debian 13 ARM64）**: 実 Rust broker と Python サイドカーが存命で、試験ピアの TLS 1.3 WebSocket アップグレードで 144 ms 待機したことを確認してから、認証済み中止でラッチを `closed-aborted` に閉鎖した。実 systemd は 2 秒の試験上限に対し 11.851 ms で強制停止と cgroup 消失を確認した。元のワーカー・broker・サイドカーの 3 pidfd は終了だけでなく回収を確認した。WebSocket 確立、AMQP 操作、ジャーナル書込み、再試行は 0 件。2 枚の ISO と全 561 入力を独立に再照合し、証跡 SHA-256 は `41bf67ff2bddf6c8a80be050f1c4f836140e6d2a1b78a41c33ea204491eaa054`。Azure への送信・受信確定後の効果収束や EDI 全体の停止は別ゲート。

**受付・機能 ACK の systemd 結合（2026-11-29 JST、隔離 Debian 13 ARM64）**: NIC なし VM で実 systemd の非 root `MainPID` が、現行の `HeldGateway` と Rust バイナリを用いて証明書検証付き TLS 1.3 で受付・機能 ACK を実行した。両経路で認証違反 `401`、要求不一致 `400`、適合する要求のバックエンド未到達 `500`、同一要求の再送拒否 `409` を確認。機能 ACK への余分な Blob 資格情報も拒否した。壁時計・単調時計それぞれの期限で応答しない TLS 接続を終了し、子 6 件の回収と一時資格情報の消失を確認した。2 枚の ISO、全 28 入力、マスク済みログと現行ソースを照合し、証跡 SHA-256 は `8ac227034251e680095813772feca4e18f284523748536bf4bc66f79ad50658b`。試験用の付与と配送証跡に限り、実配送・実 Azure 認証・EDI 完遂は未検証。

**配送ランチャー・模擬取引先の systemd 結合（2026-11-29 JST、隔離 Debian 13 ARM64）**: NIC なし VM で元の非 root `MainPID` が `HeldDispatch` と実 Rust バイナリを起動した。受信確定のシーケンス不一致では子を起動せず、正常な試験シーケンスでは先に証明書検証付き TLS 1.3 で模擬取引先の準備を確認し、DB 用の合成資格情報だけを引き渡した。DB 接続拒否後、配送意図と受領記録は 0 件、子 2 件を回収し、確保済み配送の再試行を拒否した。2 枚の ISO と全 32 入力を再照合した。証跡 SHA-256 `93e0be286d002a3e7041031e6176c41c20a35d499160287231f722c2319c4429`（DB 接続固定化前の ELF）。実 DB ログイン、外部配送および Azure 環境は未検証。

**待機ワーカーの DB 接続固定化（2026-11-29 JST）**: 受付、適用、Service Bus 処理、配送、機能 ACK は、計画で固定した構成の数値 Private Endpoint IPv4 にだけ接続する。[HorizonDB クライアント](../src/horizondb.rs)は正規 FQDN を TLS 1.3 の証明書検証に使い、DNS や既定資格情報へのフォールバックはしない。通常の P2 経路は変更していない。ローカル試験で TLS 1.3 を受け入れ、TLS 1.2 とホスト名不一致を拒否した。P3 配布 SHA-256 `a635796b743da68ab911a67d6d8faa44f30ebc5c553a88f4000d1b2f517b605b` は 2 回一致し、全 61 メンバーを照合、展開したソースから ARM64 の待機用 4 バイナリをビルドした。NIC なしの systemd 再試験では、名前解決が別アドレスを返しても模擬 DB の指定 IPv4 に SSLRequest が到達し、TLS 拒否後に PostgreSQL の開始メッセージは送られなかった。配送記録 0 件、子 2 件の回収と再試行拒否も確認し、証跡 SHA-256 `f842b4ad03604f5cc2b65b6e1c666e315001f633e9edc0a08b68c52694be7af8` を再照合した。Azure の PE 経路と認証・認可は別ゲート。

**独立 Blob 読戻しの収集側（2026-11-29 JST、ローカル）**: [Blob 観測者](../labs/p3/edi-ha/blob_observer_reads.py)用の ID を、原文の書込み・適用読取り ID と分けた。固定マニフェスト・起動 ID・期限と明示資格情報のクレームを検査したうえで、固定 Private Endpoint 宛ての TLS 1.3 SDK 経路で、対象コンテナーの全件一覧→ETag 条件付き範囲読取り→全件一覧を行う。異なる宛先、プロキシ、変更操作、既定資格情報へのフォールバックは許さない。SDK のローカル試験では、TLS 1.3 でのみ合成認証ヘッダーを受け取り、TLS 1.2 の試験ピアには送られなかった。P3 配布 SHA-256 `3b65043b445a3f93baf760df3097e02e2657a499f92168177dee895f7892d19d` は 2 回一致し、62 メンバーを照合した。観測サービスの配備・発行 IPC・結果専用経路および Azure RBAC は未検証。

**独立 Blob 読戻しの結果専用経路（2026-11-29 JST、ローカル）**: [観測者から writer への経路](../labs/p3/edi-ha/blob_observer_results.py)は、計画・観測者 ID マニフェスト・両方の systemd 起動 ID を固定し、相互 TLS 1.3 と両ピア証明書の pin で認証する。観測側で完全な原文を照合し、応答には合成注文のダイジェスト・ETag・観測時刻だけを載せる。ループバックで 0 件と上限 32 件、pin 不一致、原文不一致、リプレイ、取消後の再要求拒否を確認した。2 回の配布結果は SHA-256 `76c1de834b11a376f7d7a5e1cbac3f92aac8beaa2c13c3567c7c07610d55a2a7` で一致し、マニフェストを含む全 64 メンバーを照合した。候補の `.4`→`.9:8445` は未配備。観測者専用の発行 IPC、原文コンテナーに限定した Azure RBAC、実ワーカーへの結合、停止と最終照合は未検証。

**Service Bus の読み取り境界（2026-11-29 JST、ローカル）**: 公式の [Peek 仕様](https://learn.microsoft.com/azure/service-bus-messaging/message-browsing)上、返却数は要求数を下回り得るため、1 件返ったことだけで他のメッセージがないとは判断しない。固定 SDK 7.15.0 の非同期 `peek_messages()` は `prefetch_count=0` でも通常の `PEEK_LOCK` 受信リンクの作成時に初期クレジット 1 を指定することを、ソケット作成前の試験で確認した。実キューでのロックは未測定。観測者向けにはこの経路を流用せず、通常の受信リンクを開かないこと、固定 PE への接続と正規 FQDN の検証、主キューと DLQ の独立観測を確認してから待機構成へ結合する。

**独立 Blob／Bus 観測と待機 EDI の結合（2026-11-29 JST、ローカル）**: [Bus 観測](../labs/p3/edi-ha/bus_peek.py)は TLS 1.3 で固定 PE に接続し、`$cbs` と主キュー／DLQ の `$management` だけを開く。固定 SDK とローカル AMQP ピアで、合成メッセージの `200`、続く明示 `204`、主キュー・DLQ それぞれの空結果を確認した。観測用 Data Receiver 自体には受信権限が残るため、別プロセスと専用経路で制限する。[観測ランチャー](../labs/p3/edi-ha/held_data_observer.py)は起動許可後だけ結果リスナーを開き、独立 pin と用途を束縛した資格情報 IPC を使う。SQL IPC の既存形式は維持した。[待機構成](../labs/p3/edi-ha/held_attempt.py)は SQL・Blob・Bus の結果を別々の起動 ID と証明書に束縛し、Blob の書込み・適用読取りや Bus の送受信と観測用 ID の共用を拒否する。結果チャネルにはプロバイダー資格情報とメッセージ本文を載せない。v2 計画の拡張フィールドで開始前・終了後の独立証跡を照合し、既存 v2 証跡も読み取れる。P3 配布の SHA-256 `15f7e896d26a586f0b5e72b578eb2913138aa6be58d15e3c0c099f25a2721641` は 2 回一致し、全 71 メンバーを照合した。実 Azure 発行元・RBAC・専用観測ホストと最終収集は未配備。実 EDI の無切替リハーサル、フェイルオーバーは未実施。

**非 root のローカル資格情報（2026-11-29 JST、隔離 Debian 13）**: [検証ヘルパー](../labs/p3/edi-ha/held_credentials.py)で独立 pin と systemd 起動を照合し、専用 UID のみに ACL で読取りを許す `0440` の合成資格情報から、Rust gateway の既存検査に適合する `0400` の一時ファイルを `tmpfs,noswap` に作成した。TLS 1.3 が成立し、誤った pin・起動 ID と元ファイルへの書き込みは拒否された。通常終了と、一時ファイルが存在する最中の `SIGKILL` の双方で、対象ユニットの資格情報パスの消失を確認した。証跡 SHA-256 `085e0218d7bb1ee2eea492ef1d55324701690e765d315bb69a7fdf01a488e9a9`。既存アダプターの root 制限は変更しておらず、実 Rust gateway との接続、Azure IMDS／発行済みトークンの隔離、実ワーカーの停止は未確認。

**停止要求の認証と受信期限（2026-11-29 JST、隔離 Debian 13）**: [監督側の停止監視](../labs/p3/edi-ha/PROCESS-FENCE.md#host-admission-and-live-object-binding)は、起動許可前に別ソケットを同じ systemd 起動に束縛し、停止要求ごとのカーネル資格情報と元の pidfd・cgroup を照合する。正常要求はラッチ閉鎖後に停止を依頼し、偽の送信元・通知欠落・起動許可なしでは異常閉鎖して停止を依頼する。隔離 Debian 13 ARM64 の実 systemd で 4 ケースを実行し、受信期限 2.5 秒、停止観測期限 5.5 秒に対し、通知なしは 2.539 秒、起動許可なしは 2.522 秒で停止を観測した（単調時計で起動開始から、cgroup の不在と該当する main PID の消失まで）。証跡 SHA-256 `a51f983cee8d24005ea888dc2450628d90bf08a0702f0c73c1649dbdcf8bc764`、ゲストアーカイブ SHA-256 `6857cb82d01af96b18b3320596a9188220ca1700453b4ed204e5fec0e96e25fe`（監督側コードは同梱しない）。この確認は全子プロセスの回収、独立したカーネル削除証跡、監督側の異常終了時の外部ウォッチドッグ、Azure の資格情報隔離・実 EDI 停止を証明しない。

**監督側が停止した場合の systemd フォールバック（2026-11-29 JST、隔離 Debian 13）**: [起動前の照合](../labs/p3/edi-ha/systemd_watchdog.py)で、専用ワーカーが現監督の起動と別の期限ユニットの双方に束縛され、期限は通知で延長できず、停止観測期限までに余裕を持つことを確認する。隔離 Debian 13 ARM64 では、監督を `SIGKILL` した場合に約 10 ms、監督を `SIGSTOP` して期限ユニットを満了させた場合に約 4 秒で、ワーカー cgroup と main PID の不在を観測した。両ケースで正常閉鎖の記録は作らず、依存関係欠落時は書き込み許可を拒否した。正常停止経路は監督を終了させずに動作した。証跡 SHA-256 `a4e9776f889510622a6521370a44a809df4ef0e37fd18a5ae4637bf8660102a4`。systemd・カーネル自体の停止、全子プロセスの回収、外部書き込みの収束、Azure 上の実 EDI 停止は対象外。

**子プロセスの回収判定（2026-11-29 JST、隔離 Debian 13）**: [ホスト側 observer](../labs/p3/edi-ha/child_reap.py)は稼働中に PID・開始 tick・cgroup を pidfd に固定し、終了通知を回収とはみなさない。実 systemd の合成子プロセスで、生存、終了済みだが親が未回収、`waitpid` 後の 3 状態を区別した。誤った開始 tick を拒否し、初回の pidfd と独立したカーネル観測がそろった場合だけ回収の観測時刻を返した。証跡 SHA-256 `bee0ef498f1a0eb96d7493a52803afbf24a8186856f0beab24229000350d8fdc`。対象は事前に列挙した子 1 件だけで、すべての実 EDI 子プロセスの列挙・回収、外部書き込みの収束、Azure 上のフェンス成立は未確認。

**短命な子孫タスクの照合（2026-11-29 JST、隔離 Debian 13）**: [合成試験専用の捕捉](../labs/p3/edi-ha/tracefs_capture.py)で cgroup の作成・削除と `sched_process_fork` を同じバイナリ記録に採取した。実 systemd の main PID を pidfd で稼働中に確認し、短命な孫を含む子・孫・スレッドの 3 件を [タスク一覧と照合](../labs/p3/edi-ha/fork_inventory.py)した。孫を 1 件だけ除いた一覧は拒否し、cgroup ID は生存中のハンドルと一致した。証跡 SHA-256 `f9469595265fc9dfbb1bf56fe5bf337374b90e5da063a51be906b9251e3da741`。カーネル TID の生成観測は回収証跡ではない。全区間の連続性、外部からの cgroup 参加の排除、TID と回収記録の結合、Azure 上の実ワーカー停止は未確認であり、フェイルオーバーの許可条件は解除していない。

**EDI HA foundation の読み取り専用事前検証（2026-11-28 21:00 JST）**: 上記専用 RG は不在。Bicep lint/build と独立 ARM Provider validation が成功し、完全 what-if は専用 RG、UAMI 11 個、Service Bus Premium と network rule set 各 1 個の `Create` のみ（Azure RBAC・追加 scope・診断 0）。template hash `8584829463655911354`、what-if SHA-256 `39c598706a242c82009e38e975a876babd66d6aeb6f68431d402dc575a260322`。今回はリソースを作成していない。[Azure WAF の復旧試験指針](https://learn.microsoft.com/azure/well-architected/reliability/reliability-test#validate-your-fault-tolerance-and-recovery-mechanisms)に沿って、DB 役割変更とアプリケーションの再開・整合性を別の証跡で評価する。

### P3 待機 EDI 観測ホストの準備

**状態: 前回の `held` 基盤は撤去済み。** 非本番 subscription の Japan East 専用 `rg-edi-horizondb-p3-edi-ha` で `foundation` を実配備し、独立 ARM 照合を完了した。`dependencies` は非変更検証のみ、`full` は未検証。前回の撤去後に ARM と Resource Graph で不在を確認しており、新規実行に前回の承認やプレビューは使わない。再試験では `held` を明示し、同じ RG で従来プロファイルへの切替・混在を許可しない。既存運用リソースや共有リソースは変更しない。

| 項目 | 方針・判定条件 |
|---|---|
| VM／権限 | 既存 4 台に専用 VM 3 台・UAMI 3 個を追加。既存の固定 AVM VM と NSG モジュールを再利用し、公開 IP・対話 SSH を許可しない。SQL は DB ロール、Blob は `raw-a` の Data Reader、Bus は `outbox-a` の Data Receiver のみに限定。`.5` はマーカー専用で UAMI なし。Bus のロールは受信確定権限も持つので、観測コードの管理用 Peek 制約とプロセス分離は別に確認する。 |
| 通信 | `.4`→`.8:8444`、`.9:8445`、`.10:8446` に限って観測結果を受信し、各観測 NIC が到達できるデータプレーンは対応する PE の実測 IPv4 とポートのみ。`.4`→`.5:8443` は維持。インストール時のみ明示的な AzureCloud／Internet HTTPS 例外を許可し、VM には ID を付与しない。全 VM の割り当て解除後に閉域化し、再開放を scope hook で拒否する。NSG は IMDS をプロセス単位では隔離しないため、専用監督の発行経路とゲスト内の拒否を別途確認する。 |
| 検証 | Azure MCP の最小権限・[NSG の評価順序](https://learn.microsoft.com/azure/virtual-network/network-security-group-how-it-works)を適用。Bicep 0.49.2 と CI 構成検査で `legacy`／`held` のパラメーターと範囲を確認。`full` の Azure what-if、実効 NSG・ID・既存接続の終了、同一入力再適用、発行境界と監督の実機検証は別ゲート。 |
| 上限・片付け | 試験時のみ計 7 台の D2as_v5（14 vCPU）と 32 GiB OS ディスク各 1 本、単一 HorizonDB HA・Service Bus Premium・Blob・NAT を使用。Japan East の照会時点で総枠 37 vCPU、DASv5 系列 93 vCPU が空いていた。SKU・実容量・期限・タグと資産一覧は配備前に再照合。片付けは専用範囲の停止と証跡保全後に別の実行ゲートで行う。 |

**独立したデータ観測（ローカル）**: [Blob と Bus の読取り原本採取](../labs/p3/edi-ha/data_inventory_capture.py)を待機観測サービスに接続した。Bus は writer へダイジェストを返す前に合成メッセージの原本を上書き不可で保存する。Blob の範囲読取り、2 回の独立 ARM GET と main／DLQ の空 Peek は既存の照合形式へ投影する。ARM 観測はデータ観測付きの計画と `held` タグを相互照合する。固定 SDK による P3 テスト 313 件が合格。ゲストアーカイブ 72 メンバーと 25 スクリプトを 2 回同一生成（アーカイブ SHA-256 `3f6d9af5b5ad274d3543d5fad63b38c8d1d82b3f37dcc2b8ca2d6ddd8a7b60c9`、計画 `704c15f49e0dd03d8e0c838ced7ced05aabbdeb79d55b9967ff6afca2884e26a`）。閉域のまま ARM とゲストの原本を別々に取得・保全する経路、各観測サービスの先行解放、writer 停止証明と最終棚卸しの Azure 上での結合は別途必要。

**独立棚卸しの受け渡し（2026-11-30 JST、オフライン合格）**: Blob／Bus の観測アダプターが原本と出所を計画・観測種別・`ready`／`final`・フェンス epoch に束縛して出力する。[保全側の取り込み](../labs/p3/edi-ha/inventory_custody.py)は、独立して固定した全 6 ソースの SHA-256 と保全指示を照合し、既存の正本照合が成功した場合だけ完成バンドルを公開する。合成の観測者で両フェーズを再現し、封入原本の変更、旧フェンスの混入、観測者 ID の共用と完成済み成果物の上書きを拒否した。固定 SDK テスト 388 件成功。ゲストアーカイブ 78 メンバーは同一入力で 2 回一致（SHA-256 `126d47f6b83232f20540422b766f405e9bfd00cb014ccb2ff87a0d6486c93825`）。保全側ツールはゲストに含めない。この形式は発信元を認証しないため、実機からの原本・pin の認証済み採取経路と、独立フェンスによる運用は別途検証する。

**SQL 棚卸しの受け渡し（2026-11-30 JST、オフライン合格）**: [待機 SQL 観測者](../labs/p3/edi-ha/held_sql_observer.py)が認証済み起動許可後に、writer 向け結果受付とは別のローカル棚卸し入口を提供する。SQL 原本は独立フェンス内の実読取り結果から作り、時刻・観測サービス起動 ID・DB スコープとともに封入する。合成結果で開始前 0 件と停止後 3 件、古いフェンスでの接続前拒否、期限に到達した応答の破棄を確認した。固定 SDK テスト 391 件成功。更新後の 78 メンバーのゲストアーカイブは 2 回一致し、隔離した展開先でも SQL／Blob／Bus の入口をロードできた（SHA-256 `2e98ecfb4d55fcd23e17b821718ae92b216617d1277e129fbc1cb2d869bac717`）。管理 HorizonDB への観測者登録、dispatch／partner ジャーナルの独立採取、認証済みの搬送、実機の停止・棚卸し結合は未検証。

**棚卸し原本の発信元認証（2026-11-30 JST、ローカル合格）**: [保全側の署名検証](../labs/p3/edi-ha/inventory_custody.py)は計画・観測種別・起動 ID ごとに独立して登録された 6 個の Ed25519 鍵を使い、封入原本全体の分離署名を検証する。署名を要求する保全指示は、ポリシーや署名を省いても未署名方式へ降格しない。Mac Studio の実 OpenSSH で 6 鍵による CLI 取り込みと、異なる署名者・用途・改変原本・鍵の共用・ポリシー差替え・署名済みだが照合に失敗した証跡の拒否を確認した。固定 SDK テスト 395 件成功。署名は登録鍵の所持と内容の完全性を示す。Azure 側の個別鍵の隔離、搬送の機密性、発信前の正しい採取と実機のフェンスは未検証。

**held dispatch の送信前原本（2026-11-30 JST、ローカル合格）**: [Rust leaf](../src/bin/edi-p2-dispatch.rs)は HTTPS 送信前に本文を含まない意図記録を `0400` の原本として上書き不可で公開し、ファイルとディレクトリの同期が失敗すれば送信しない。予約ディレクトリの同期で期限を超えた場合も両プロセスを起動しない。確認済み応答には同じ起動の stderr と原本の一致を要求し、送信結果が不明でも原本は残す。固定 SDK テスト 397 件、関連 Rust 16 件、旧機能構成の Rust 3 件が成功。78 メンバーのゲストアーカイブを同一入力で 2 回一致させた（SHA-256 `75e385395254bbcfe4f7c0f4ec0945f50cf2d43374dd36826b90d621cadd28fc`）。これは送信意図の保全であり、実際の送信・受信や writer UID からの分離を証明しない。

**dispatch／partner 原本の棚卸し取り込み（2026-11-30 JST、ローカル合格）**: [原本変換ツール](../labs/p3/edi-ha/delivery_inventory.py)で、個別に固定した採取指示・フェンスと、注文順の送信意図／受信原本をそれぞれ別のソースに変換する。合成の `ready`／`final` を変換 CLI から既存の保全・照合へ通し、欠落、追加、差し替え、別注文、途中行、配送 ID の重複、入出力ディレクトリの共用を拒否した。実ループバック TLS 1.3 の合成 partner 発行原本 3 件は 1 バイトも変更せず封入した（原本連結 SHA-256 `1fe14aa4d7e3350278f0c65c2fc1424cb977182fb6847b5b5e44ee4ceae72c8a`）。固定 SDK テスト 400 件成功。ゲストアーカイブには保全ツールを含めず、78 メンバーの再生成が一致した（SHA-256 `87245811a69e3ff886a4f185e1aef314245ea115111a1a5aee53f12021b03a58`）。これは凍結済み採取物の検証であり、実機での独立採取や partner UID 分離は未検証。

**別プロセス向け partner 受信（2026-11-30 JST、ローカル合格）**: [受信コンポーネント](../labs/p3/edi-ha/held_partner.py)は TLS 1.3 クライアント認証と writer leaf の digest に加え、注文順の本文 SHA-256 を照合する。`0400` の原本を新規作成・同期してから配送 ID を 204 で返す。応答が届いたか不明でも原本は消さず、再送や従来経路への切替はしない。writer の `partner-result.jsonl` は ACK 判定用であり保全対象ではない。Mac Studio で実 Rust 送信処理と接続し、合成 3 件を受信・確認し、棚卸しに原本をバイト一致で封入した（連結 SHA-256 `4c07ff7f93b1b54554e717eb933be3b7a940a27577c9e4f5b94731c62fcddb76`）。固定 SDK 411 件（スキップなし）、新旧 Rust 構成 12 件／3 件が成功。ゲストアーカイブ 79 メンバーを 2 回同一生成し、別の展開先で入口をロードした（SHA-256 `ff6b3a4d001fa995e3f0a0adcd57093252c5c5f73e5eee2ba31e2389737c17e5`）。試験では Linux の実行境界を代替しており、systemd 起動承認、別 UID での鍵・原本の隔離、Azure 上の独立フェンスと EDI rehearsal は未検証。

**partner の systemd 起動と監督側登録（2026-11-30 JST、オフライン合格）**: [起動入口](../labs/p3/edi-ha/held_partner_service.py)を専用 UID／cgroup に束縛し、計画と起動 ID に対する監督側の許可を受信した後で、systemd の読み取り専用・非スワップ領域にある 3 ファイルを個別に照合する。[登録処理](../labs/p3/edi-ha/host_partner_enrollment.py)は元のソケットで main PID を pidfd に固定し、同じプロセスからの loopback URL だけを受理する。Canonical 署名を照合した NIC なし Ubuntu 24.04 amd64 で、解放前の TCP listener・原本各 0、同じ起動の `active/running`、別 UID からの TLS 1.3 送信 3 件と `0400` の原本のバイト一致を確認した。writer による受信鍵・原本の読取りと、受信 UID による writer 鍵の読取りは `EACCES`。別の起動で誤った writer 証明書 pin を渡すと応答・原本はともに 0。両起動で pidfd による終了と cgroup・資格情報の消失を確認した。固定 SDK テスト 419 件成功。ゲストアーカイブ 80 メンバーは同一入力で 2 回一致（SHA-256 `8823b6a8c84921eab9f52fb32fcecadb081bb50bb11bd09a66d08b5dc50cf5b1`）、照合証跡 SHA-256 `482d6fe3752cfc9d572816e7eb1ee906517c532caa6098bf0302e94079509819`。この試験の送信側は合成クライアントであり、実 Rust writer の systemd 結合、Azure 上の独立停止と棚卸し、EDI リハーサルは未検証。

**writer の partner 資格情報引渡し（2026-11-30 JST、オフライン合格）**: 独立 partner を選んだ場合のみ、当該 writer 起動の `LoadCredential` に `partner-ca.pem` と `partner-client.pem` を追加する。[起動時の照合](../labs/p3/edi-ha/held_attempt.py)は、正確なパス・ファイル集合・両 SHA-256・空の専用作業マウントを資格情報チャネルの確立前に確認する。[dispatch](../labs/p3/edi-ha/held_dispatch.py)は両 pin を再照合し、専用の非スワップ `tmpfs`（上限 1 MiB、writer 所有の `0700`）にクライアント PEM のみ `0400` で作成する。検証・作成に失敗すれば配送予約・DB grant・送信は行わず、旧経路へ切り替えない。Canonical 署名を照合した NIC なし Ubuntu 24.04 amd64 では、root 所有 `0440` と専用 UID の ACL から作成した PEM を用い、Python/OpenSSL から実受信側へ TLS 1.3 で 1 件送信し、原本を照合した。正常時と制御された異常時に PEM を削除し、誤 pin・余分な資格情報・残留ファイル・スワップ可能な作業マウントを拒否した。元の `LoadCredential` ファイルは名前空間外でも同じ UID なら読めるため、writer の UID を他プロセスと共用しない。固定 SDK テスト 422 件、新旧 Rust 構成 12 件／3 件が成功。80 メンバーのゲストアーカイブは 2 回一致（SHA-256 `443cabb7f86998606d397aade43d875033d931fec98b9bac290f54570eada3bf`）、独立照合証跡 SHA-256 `656e737b0f08756d75d13886d208a4f2600b3621c3057c78050bc85a3e88c95f`。この試験では実 Rust writer・DB grant を起動しておらず、Azure 上での引渡しと EDI リハーサルも未検証。

**dispatch／partner 原本の独立採取（2026-11-30 JST、ローカル実装）**: [ホスト側の採取処理](../labs/p3/edi-ha/host_delivery_capture.py)は起動前に 2 つの非 root 専用 UID のディレクトリを開いて空を確認し、`ready` 原本として保全する。最終採取では独立監督の ACK・計画・epoch に合うフェンスを要求し、解放前の元ソケットから保持した両 main PID の pidfd で回収済み、同じ boot 上で cgroup が不在であることを読取りの前後に確認する。writer の ACK 投影は採取せず、送信意図と受信原本を `0400` のバイト一致コピーおよび別々の棚卸しソースとして公開する。原本ディレクトリの差替え、未回収プロセス、誤ったフェンス、ハードリンク、期限超過を拒否する。固定 SDK テスト 429 件・スキップなし。ホスト側の変更のため、80 メンバーのゲストアーカイブ SHA-256 は `443cabb7f86998606d397aade43d875033d931fec98b9bac290f54570eada3bf` のまま再生成で一致した。Azure 上の全ホスト連続観測、外部書込みの収束、原本の認証済み搬送、棚卸し結合は別ゲート。

**独立採取のカーネル要件（2026-11-30 JST）**: Canonical 署名を照合した NIC なし Ubuntu 24.04 amd64 の `6.8.0-151-generic` では、元の両 main pidfd の `Pid`／`NSpid` が `-1` で cgroup が消失した後も、`poll`／`epoll` は読み取り可能のみで `POLLHUP` 相当を返さなかった。空の `ready` は保全したが、この環境では `final` を公開せず、回収判定は緩和しない。独立照合証跡 SHA-256 `15062ac1c784de9d7208c2fbc79e13969b719d1c5452ce5c041d5648f8cbafa2`。汎用カーネルの結果を Azure 用イメージへ一般化しない。固定 Azure カーネル `7.0.0-1020-azure` では別試験で pidfd の終了と回収を区別できたが、今回の採取経路は実機で未検証。

**独立採取の対応カーネル実証（2026-11-30 JST、オフライン合格）**: 保存済み媒体の SHA-512 を照合した NIC なし Debian 13 ARM64（`6.12.118+deb13-cloud-arm64`、systemd `257.13`）で同一ソースと同一試験器を使用。writer または receiver の一方が稼働中なら `final` を拒否した。元の両 main pidfd の `POLLIN|POLLHUP` と `Pid: -1`、同一 boot 上の両 cgroup の消失を確認した後にだけ、異なる専用 UID の送信意図 3 件・受信原本 3 件を root 所有の `0400` にバイト一致で採取した。照合証跡 SHA-256 `f493fc0131b42cc646a26e720f19f9265c1b2b0fc8b85ca7ece6483416345c03`。媒体の署名は今回再検証していない。合成原本と試験器のフェンス入力を使っており、実 EDI、DB、署名済み搬送、外部書込みの収束、Azure 上の全ホストフェンスは未検証。

**観測者側の署名ゲート（ローカル合格）**: [署名 CLI](../labs/p3/edi-ha/inventory_sign.py) は、独立して固定した保全指示・署名者ポリシー・原本の SHA-256 と、観測者の起動 ID、計画、対象範囲、フェンス、採取時刻を照合する。割当て済みの公開鍵で自己検証した後にだけ、上書き不可の `0400` 分離署名を公開する。実 OpenSSH で 6 種別すべての署名から保全側の完全照合まで確認し、保存済み Debian 採取証跡の `ready` / `final` の送信意図・受信原本もそれぞれ変更せず試験鍵で署名・検証した。固定 SDK テスト 432 件成功（スキップなし）。署名 CLI と鍵は writer ゲストに含めない。実環境における個別鍵の配備・隔離、機密搬送、全ホストフェンスは未検証。

**署名済み原本の暗号化引き渡し（ローカル合格）**: [搬送形式](../labs/p3/edi-ha/inventory_transport.py) は、保全指示に固定した保全担当者の age X25519 鍵 1 個にだけ、原本と署名を保全指示の SHA-256 と一緒に暗号化する。暗号化が指定された場合は平文への降格を禁止する。保全側で宛先、保全指示、署名、原本を検証し、6 ソースの正本照合が成立して初めて公開する。実 age 1.3.2 と OpenSSH で 6 ソースの取り込み、誤鍵・複数宛先・切断暗号文・別承認の再送・別署名者・上書きの拒否を確認した。保存済み Debian 採取証跡の `ready` / `final` 各 2 封入も復号後にバイト一致。固定 SDK テスト 435 件成功（スキップなし）。CI は age 配布物の SHA-256 を固定し、80 メンバーの writer アーカイブは変更しない。Azure での暗号文配送、鍵の配備・隔離、全ホストフェンスは未検証。

**暗号化引き渡しの Linux UID 分離（2026-11-30 JST、オフライン合格）**: 保存済み媒体の SHA-512 を照合した NIC なし Debian 13 ARM64 上で、6 個の署名専用 UID から第 7 の保全 UID へ、合成 `final` の暗号文のみを引き渡した。age 1.3.2 と OpenSSH を使用し、分離署名 6 件の独立再検証と 350–4,374 バイトの原本 6 件のバイト一致を確認。UID をまたぐ読取り 36 件は `EACCES`。別宛先、別 UID の秘密鍵、切断された暗号文、別の承認で作られた暗号文は公開前に拒否した。45 件の証跡と試験対象ソースを照合したマニフェスト SHA-256 `6d414b3e2890d8951f22415b2d5f8460a9a67033f5375a323b6ecca5cc3189c9`。単一ゲストでの試験であり、複数ホスト間の経路、最大サイズ、Azure 上の鍵配備はこの試験の対象外。

**writer のタスク照合と回収（2026-11-30 JST、オフライン合格）**: [ホスト側の採取](../labs/p3/edi-ha/host_task_inventory.py)が元の main pidfd と同じ cgroup の `cgroup.threads` を読み、作業中のプロセスとスレッドを別々の pidfd に固定する。独立した fork トレースと起動集合が一致し、main と全子タスクの回収を確認した場合だけ候補台帳を返す。NIC なしの Debian 13 ARM64（`6.12.118+deb13-cloud-arm64`、保存済み媒体の SHA-512 照合）で、非 root の systemd サービスによる子・孫・スレッド各 1 件の照合を実証。別起動で採取間に終了した孫は fork トレースに残り、台帳公開を拒否した。両ケースの CPU 別バイナリ原本をホストで再デコードした照合証跡 SHA-256 `86a73603dfb7730197ab3e899a2e6a22cb9e0db638e0d87230a385f83a5ed335`。固定 SDK テスト 440 件成功（スキップなし）。実 writer の全タスク捕捉、全ホスト連続観測および外部書込みの収束は未検証で、この候補台帳だけではフェイルオーバーを許可しない。

**直接の Rust 子プロセスへの引渡しゲート（2026-11-30 JST、オフライン合格）**: `task_gate: true` では stdin の準備通知後、元の writer が [ホスト監督](../labs/p3/edi-ha/host_task_gate.py)の `tasks` ソケットに直接子の確認を求める。監督は起動 ID・送信元・cgroup を照合し、子を pidfd に固定する。確認応答は保護された解放と元の期限を要求し、永続的な受付閉鎖と直列化する。すでに送信した応答や、その後の writer の stdin 書込みは取り消せない。

NIC なしの Debian 13 ARM64（保存済み媒体の SHA-512 照合）で、専用の非 root systemd fixture・実監督ラッチ・実 `edi-p2-apply` を結合した。確認後に渡したのは資格情報を含まない意図的に不正なフレームのみで、Rust はプロバイダー接続前に拒否した。独立した 2 CPU の fork 原本を再デコードし、apply 本体と Tokio スレッド 2 本の回収、監督側の中断と cgroup 消失を照合した。94 資材と 15 証跡を照合したマニフェスト SHA-256 `fcb2970b3f3c75ad213be27abdf2e628a2f67495421ac4181a146c200915b69c`。固定 SDK テスト 448 件（スキップなし）、81 メンバーの配布物は 2 回一致（SHA-256 `c73cea61bb96abc98f68ff3a01bb4a2498acdb8a9cc64c3ebc56667a9d83bb3b`）。親への実資格情報発行、引渡し後に生成される子孫、実 EDI の全ホスト捕捉と 4 秒観測基準は未検証。

**writer の Service Bus 接続・資格情報の準備（ローカル）**: 固定した Private Endpoint IPv4:443、canonical SNI／Host、SHA-256 を固定した CA と TLS 1.3 を使う。`outbox-a` の publish と consume は別のセッションで、DNS、プロキシ、ambient credential、接続再試行へのフォールバックなし。固定 SDK の合成端点で送信・受信確定と、誤った宛先・証明書・TLS の拒否を確認。root IMDS provider は専用 unit の cgroup と swap／dump 制御、VM ID、承認済み ID／audience／期限を照合する。Azure 上での発行と期限までの資格情報隔離は未検証。P3 テスト 327 件が合格し、更新後のソースアーカイブ 72 メンバーと 26 スクリプトを 2 回同一生成した（アーカイブ SHA-256 `4a37176cad5586d9ad8e300edeefaee11b61614f1e6787bcbc8d9c56f7873f7b`、計画 `945af5745b468ef8c3b956b12d959ae6b0c67f174cfb69b7cfdaa98faa7a5b36`）。この時点では PyPI 公開ハッシュのみを取得し、wheel 本体は未取得だった。

**`held` SDK オフライン準備（2026-11-29 20:57 JST、Mac Studio）**: 25 wheel（計 10,445,004 バイト）の実データを PyPI 公開 SHA-256 と個別に照合。Canonical 署名を検証した Ubuntu 24.04.5 amd64 イメージと署名付きパッケージ索引の `python3.12-venv` 一式を用い、NIC なしのゲストで [固定ロック](../labs/p3/edi-ha/requirements-noble-amd64.lock)から実際にインストールした。`pip check`、25 パッケージの完全一致（venv が導入する pip を除く）、SDK／ネイティブ拡張の import が成功。wheel の改変・欠落とロック中の未許可 pip 指示をそれぞれ拒否し、各負例で成功マーカーが出ないことを確認して終了した。ソースアーカイブは 2 回の生成で同一（SHA-256 `53d616459b4023084960e975993b9281de3afc3de0da5ff069293cbaf21a792a`）。媒体と端末出力を含む照合マニフェスト SHA-256 `f8c2bb040fcfb57b38e6ad880a5b96eb23c9baf9e7acbf20561019eed0ee7d5b`。Infrastructure CI は同じロックを使用し、SDK 依存の試験をスキップすると失敗する。CI と同じテスト実行部を Mac で検証し、331 件合格・スキップなし。GitHub hosted の実行、Azure 用イメージへの導入、ワークロードへの配布・解放は未実施。

**`held` SDK の読み取り専用引渡し（2026-11-29 21:13 JST、Mac Studio）**: [seal／publish](../labs/p3/edi-ha/sdk_runtime.py) を追加。最終パスで作成した venv を移動せず、準備済みロック・全ツリーの内容とモード・専用 GID を固定し、別に指示したマニフェストハッシュの再照合まで root 限定。NIC なしの Ubuntu 24.04.5 amd64 で、公開前の非 root 直接実行を拒否し、公開後に専用 GID だけが同じパスから実行・SDK import できることを確認した。別 GID、SDK の書込み、準備メタデータの読取り、準備未完了、書込み可能な親、誤ピン、ファイル追加、想定外リンク／ACL は拒否。同じピンで再実行して公開ディレクトリの inode・変更時刻は不変。ソースアーカイブ SHA-256 `137a8a989e7402daa8b7df4810bd2b39fa5e1e6f0e5571321db83ad16ec22fa7`、照合マニフェスト SHA-256 `4e566c3631e6cb02b7d09eae100a9fc518e0d8da1176d7fb6087a87aea28a42f`。対象は SDK のローカルなファイル引渡しのみ。Azure イメージ、Rust バイナリ・CA、systemd 起動承認と IMDS 隔離は未検証。

**`held` writer の SDK 照合（2026-11-29 21:19 JST、Mac Studio）**: [試行ファクトリー](../labs/p3/edi-ha/held_attempt.py) は、資格情報チャネルの確立前に、別に承認した SDK マニフェストのハッシュ、実・実効・保存 UID/GID と補助グループ、公開済みツリーを検証する。任意の Python パスは受け付けず、SDK 照合後にリース期限を再確認する。Canonical 署名を検証済みの NIC なし Ubuntu 24.04.5 amd64 上で、専用の非 root UID/GID による照合を **2.878 秒**で完了。誤ピン・別 UID・公開後のツリー変更を拒否し、終端 `status=0` を確認。P3 テストは 334 件合格・スキップなし。アーカイブ SHA-256 `e5bc3efe402f18436af8640097657c107a015c06910cb978de32457a57d376bc`、端末出力と媒体の照合マニフェスト SHA-256 `3907d65959c17528461935609e982ca87f2efa11380690ad54451ad7735ba4ea`。計測対象は SDK の検証のみで、Azure 上の systemd 起動承認、IMDS 発行、writer 全体の 4 秒 readiness ではない。

**`held` systemd SDK 引渡し（2026-11-30 JST、Mac Studio）**: SDK マニフェストを `LoadCredential` で当該起動の読み取り専用・非スワップ領域に渡すよう変更。アダプターはリリースと独立ベースラインの後、指定 UID・起動 ID とファイル集合を照合し、別経路の digest でツリーを検証してから資格情報チャネルを確立する。署名を照合した同じ Ubuntu 24.04.5 amd64 の NIC なし VM で、専用 systemd ユーザーによる読取りと実 SDK ツリー照合が **3.844 秒**。誤 pin・マニフェスト欠落の拒否と終了後の資格情報ファイル消失を確認した。固定 SDK テスト 337 件・スキップなし。ゲストソースアーカイブ SHA-256 `3b7e15e7b05b82653fe204cc38335d546c433f7b2f3de03b328d664ce004dcfe`、照合マニフェスト SHA-256 `dc28bf8ac383dfe1d19d4bcc6fc5f66ce4674c6807144be71c8dacfe7198715b`。ローカルの引渡し試験であり、実 EDI の `ExecStart`、Azure での IMDS 隔離・起動承認・4 秒基準は未検証。

**`held` writer 起動の独立オフライン試験（2026-11-30 JST）**: 署名済み Ubuntu amd64 の NIC なし VM で固定 SDK を再構築したが、タイムスタンプ付き Python バイトコードの差で、SDK ツリーが既存の承認 digest に一致しなかった。公開ゲートは拒否し、`ExecStart`、writer 試行、Rust 子プロセスは実行されなかった。検証済み SDK 資材の正確な配布と、本番候補の `ExecStart` における worker／factory の接続が残る。検証証跡 SHA-256 `0a0f350b3f1b4f154ef701f77eaebbab7375778186899aeb18965bb00c706efb`。

**`held` SDK 再構築の再現性（2026-11-30 JST、オフライン合格）**: [`prepare-sdk.sh`](../labs/p3/edi-ha/prepare-sdk.sh) は venv 作成時だけ `SOURCE_DATE_EPOCH=0` を指定し、`ensurepip` のバイトコードを時刻ベースからハッシュ照合に変更した。署名済み Ubuntu amd64 の NIC なし VM で、約 49 秒異なるソース更新時刻から同じ絶対パスに二度再構築し、各 495 個の `.pyc`、全 SDK ツリー、seal マニフェストが一致した。別に固定した試験用 digest でのみ公開し、誤ピンと変更済みファイルは拒否。照合証跡 SHA-256 `a420d8c3c8857850b1d61d8c1cca12899bc7db7481b33b08ca41735bd067e93f`。本番候補の `ExecStart` と Azure 上の起動は未検証。

**`held` writer の `ExecStart` 接続（2026-11-30 JST、ローカル）**: [writer 入口](../labs/p3/edi-ha/held_writer.py)をゲストアーカイブに同梱。固定起動入力・同一 root supervisor の 4 接続から、`run_held_guest` と実試行ファクトリー、`StopSender` を結び付けた。起動許可・独立した空の棚卸し・ファクトリー初期化・永続 `open` 受領が揃ってからだけ main PID が `READY=1` を送り、通知失敗時は取引試行前に中断を通知する。停止要求後も manager による停止を待つ。固定 Blob／Bus SDK で P3 EDI テスト 338 件が合格、スキップなし。ゲストアーカイブは 2 回一致した（77 メンバー、SHA-256 `7ccda1f7a2c02902d8198c8ab5ff3354ca565fdb291fd2b9ae8b383f99b36c09`）。Azure の起動、4 秒 readiness、実 ACK、フェイルオーバーは未検証。

**`held` writer の `ExecStart` 実行・中断（2026-11-30 12:32 JST、オフライン合格）**: Canonical 署名済み Ubuntu amd64（NIC なし、systemd 255）で、公開 SDK の別途固定した digest と実 Rust gateway を使用。解放前の readiness・子プロセス・資格情報要求・受領記録なしを確認。解放後、manager は `open` の後・`begin` の前に `active` になった（解放送信から **4.030 秒**）。合成の観測者・資格情報・DB 端点で実 gateway を起動し、意図した中断が `begin` の正確なハッシュを監督側へ送った。独立停止までは同じ PID が存続し、`03:32:39.399301Z` に pidfd の終了、cgroup と資格情報の消失を確認。最後の試験ハーネスは `status=0`。証跡 SHA-256 `6497e69bab9eb38c9e8ae70a1e1c0971b31fd71025b394256b0433794ee9888d`。4.030 秒は解放からローカルの systemd 遷移までであり、発行済み EDI マーカーの独立受領に対する 4 秒基準とは別の測定。Azure の IMDS 隔離・実 ACK・切替は対象外。

**`held` IMDS のホスト内送信制限（2026-11-30 JST、ローカル）**: [Azure IMDS のガイダンス](https://learn.microsoft.com/azure/virtual-machines/instance-metadata-service#security-and-authentication)に沿い、[専用 nftables チェック](../labs/p3/edi-ha/host_imds_firewall.py)を追加。ホスト名前空間で UID 0 所有のソケット以外から `169.254.169.254` への送信を拒否する。専用テーブルの全規則を読み戻し、不一致の修復や既存ルールの削除は行わない。分離前の `full` は閉域化と ID 付与が同時だったため、実機試験には使わない。ID なしで閉域起動して検証し、付与・解放より前に照合すること、実行中から資格情報の失効まで規則を維持すること、発行者と全サービスの実効結果を独立採取することが残る。root 基盤の信頼、起動単位ごとの認可、停止フェンスは別条件。

**`held` IMDS 制限のパケット試験（2026-11-30 JST、オフライン合格）**: Canonical 署名済み Ubuntu amd64 最小イメージで、初回の Netlink エラーを実行カーネル `6.8.0-151-generic` の不足モジュールに切り分けた。同一版の署名付きパッケージから必要な 3 ファイルだけを NIC なしの試験ゲストに補い、nftables 1.0.9 で再試験。合成 IMDS への TCP は root が接続でき、非 root は IPv4 と IPv4-mapped IPv6 とも遮断。非 root でも別の loopback 接続は維持した。同一入力の再実行は規則と handle が不変で、テーブルの欠落・差分は書込みなしで拒否。正確なソース、18 件の接続結果と終端 `status=0` を照合した（証跡 SHA-256 `249ec2b7b6e2df146153444381c47f538df74c1afe3d273119ea4866faa7d9ec`）。Azure カーネルでの前提条件、ブート順序、実 IMDS／資格情報の分離は未検証。

**`held` の ID なし閉域ステージ（2026-11-30 JST、ローカル実装・検証済み、Azure 未適用）**: `foundation` → `dependencies` → `full`（インストール期間のみ HTTPS、VM に ID なし）→ `closed`（両 NSG のインストール例外を除去、引き続き VM に ID なし）に分離。`closed` の適用・再適用は、7 台がすべて配備成功・割り当て解除済み、ID 未付与、既存 SSH 公開鍵と PE の pin が一致する場合のみ。`full` への逆遷移は禁止。既存の UAMI と独立観測 RBAC は将来の試験用で、VM に付与しない。`legacy` の挙動は変更していない。Bicep 0.49.2 と CI 構成検査で、古いインストールフラグによる閉域再開放、`ready` 入力、VM ID 付与が許可されないことを確認。同一入力の `closed` 生成物は 2 回一致し、固定 SDK の P3 回帰試験 347 件と scope hook の最終 14 件が成功。これは Azure 上の同一構成再適用の証跡ではない。Bicep/azd に `held` の ID 付与ステージは設けず、実効 NSG・全ゲストの起動順序と遮断・再割り当て解除を独立照合できるまでは別の付与工程を実装・実行しない。新たな Azure 配備や起動は別枠の承認が必要。

**閉域ゲストのブート順序（2026-11-30 JST、オフライン合格・Azure 未適用）**: [ガード unit](../labs/p3/edi-ha/systemd/edi-held-imds.service) と [networkd drop-in](../labs/p3/edi-ha/systemd/systemd-networkd.service.d/10-edi-held-imds.conf) を追加。`Requires` と `After` で nftables の作成・照合を `systemd-networkd` の開始条件とした。署名済み Ubuntu 24.04 amd64 の NIC なし VM で `systemd-analyze verify` が成功し、資材を設置した次のブートでガードの `active` が標準 networkd の起動より **2.471097 秒**先行した。規則差分・スクリプト欠落の各試験では依存関係エラー、networkd の `MainPID=0`、規則のバイト一致を確認。試験終端 `status=0`、証跡 SHA-256 `8342a144c15f1c7b1331b93b9a1e068901ba36a14679648176c89cfc2bf3e9b2`。固定 SDK の P3 回帰試験 347 件も成功。資材は ID なしのインストール中のみ設置する。Azure 上の早期・別経路の通信、実効 NSG、実 IMDS と資格情報の分離は未検証。

**閉域ブート証跡の取り込み（2026-11-30 JST、ローカル実装・Azure 未適用）**: `held` VM だけに[管理ブート診断](https://learn.microsoft.com/azure/virtual-machines/boot-diagnostics)を設定し、`closed` の scope hook は 7 台とも既に管理ブート診断が有効でなければ拒否する。ゲストの [root 専用 receipt unit](../labs/p3/edi-ha/systemd/edi-held-boot-receipt.service) は nftables を読み取り専用で再照合し、同一ブートの起動順序をシリアルへ出力する。閉域化後の採取経路に SSH／Run Command を使わない。[オフライン検証器](../labs/p3/edi-ha/held_closed_readback.py)は、独立採取者の VM ID・個別チャレンジ・時間枠・PE の固定入力に対して、全 7 台の起動順序、サブネット／NIC 両方の実効規則、ID の不在、再割り当て解除の読戻しを照合する。固定 SDK テスト 372 件と Bicep CI が合格し、`closed` の同一入力ビルドは 2 回一致した。合成証跡の検証であり、実 Azure 応答、ネットワークの別経路、実 IMDS の分離、ID 付与の可否は未検証。

**閉域ブートのシリアル出力（2026-11-30 JST、オフライン合格）**: 上記 unit とスクリプトを、既に検証した guard とともに署名済み Ubuntu 24.04 amd64 の NIC なし VM に設置。次のブートで `ttyS0` から正確に 1 行を採取し、固定チャレンジ・同一ブート ID・起動時刻を独立照合した。guard は networkd より **2.572682 秒**早く有効化され、実採取ログはオフライン検証器の receipt パーサーでも受理された。両ブートの終端 `status=0`、ソース 5 点と証跡を照合済み（マニフェスト SHA-256 `ae93f51f5bab86acd38ab7ac8517c41318104ab8d27d7c3d3f34d4eaa7f842ac`）。Azure の管理ブート診断経由での採取や、全 7 台の実機照合は未実施。

**閉域ブート v2 の非 root TCP 拒否（2026-12-03 16:32 JST、オフライン合格）**: [任意の v2 レシート](../labs/p3/edi-ha/README.md#closed-boot-readbacks)では、試験接続を正確な nftables 規則で前後から照合し、同じブート ID・ユニット起動・個別チャレンジに束縛する。Ubuntu 24.04 amd64（`6.8.0-151-generic`、systemd `255.4-1ubuntu8.19`）の NIC なしゲストでは、明示した `User=root` と seccomp の組合せで `CAP_SETUID` が失われた。v2 drop-in をシステムサービスの既定 UID 0 に変更し、既存の capability 上限、`NoNewPrivileges` とアドレス族制限を維持した。新規ブートで合成 IMDS は root 接続 2 回のみ、アプリケーション送信 0 バイト。UID/GID 65534 の 900 ms の接続タイムアウトを挟み、guard が networkd より **2.929019 秒**先に有効化されたレシート 1 行を独立パーサーで照合した。規則に差分を加えた再実行は接続前に拒否。試験側のみ合成 listener 依存を追加してシリアルログインとの競合を除いた。固定 SDK による HA テスト 470 件成功、終了後の元イメージ SHA-256 不変。`files/p3-held-imds-probe.Md90juaO/boot.serial.log` SHA-256 `356eb7ce8914c8ece81dec7063f03c8a1b302ec5b2f56fcfec1c38d00fc9cc98`。v2 scope は全 7 台の v2 を要求し、旧 v1 は過去証跡読取り用。Azure の実効 NSG、Boot Diagnostics、IMDS、全 7 台の確認と ID 付与は未実施。

**閉域ブートの証跡採取（2026-11-30 JST、ローカル実装・Azure 未実行）**: [読み取り専用の採取器](../labs/p3/edi-ha/held_closed_collect.py)を追加。全 7 台の固定 VM ID と lab scope を各段階で照合し、起動前のシリアルに事前の receipt がないことを確認する。running 状態で実効 NSG とシリアルを読み、その前後に同じ VM が ID なしで running であることを照合する。終了時に全台の割り当て解除を確認し、オフライン検証に通った一式だけを `verified` に公開する。起動・割り当て解除・ID 付与の操作は採取器に持たせない。合成 Azure CLI 応答で一連の採取、期限超過、過去の receipt、未解除を検証した。全 7 台の実機応答・実 IMDS 隔離・EDI 受け入れは未確認。

**`held` 7 台の起動状態の再照会（ローカル）**: §7 の SQL 専用 VM で起動受理直後に `PowerState` が欠けたため、7 台の採取器にも期限内の読み取り再照会を追加した。[Azure の VM 状態の説明](https://learn.microsoft.com/azure/virtual-machines/states-billing)どおり、プロビジョニング中の `Updating` を起動待機に限って扱い、VM ID・NIC・管理ブート診断・ID 不在を再照合する。`Succeeded` と明示的な `running` が揃うまで実効 NSG を読まず、読取り後の `running` と最後の `deallocated` は欠落を許さない。Azure への起動や割り当て解除は送信しない。実機の 7 台閉域確認および ID 付与は未実施。

**`held` 7 台の実効 NSG 応答形式（ローカル）**: §7 の SQL 診断で取得した応答形式に[閉域検証器](../labs/p3/edi-ha/held_effective_nsg.py)を対応させた。固定サブネットと各ロールの NIC の両 NSG・個別 PE とポートの照合は継続する。既知の `resourceGroup` 補足情報、IPv4／IPv6 のワイルドカード対と、同一 RG 内で IPv6 ホスト宛ての `DefaultIPv6OutboundDeny` だけを持つ管理グループ 1 件を許容する。追加・範囲外の管理グループや `AlwaysAllow` 等を拒否する。保存済み SQL 応答の既定ルール・タグマップ・IPv6 拒否を全 7 ロールの合成証跡に組み合わせて照合し、固定 SDK の P3 回帰試験 457 件がスキップなしで成功した。実機閉域確認、ID 付与、無切替リハーサルの開始条件は満たしていない。

**`held` 閉域採取の失敗証跡（ローカル）**: [採取器](../labs/p3/edi-ha/held_closed_collect.py)は応答を受け取ったホストから `pending` に上書き不可の `0400` で保存する。異常な実効 NSG や不一致のシリアル応答、レシートがない最初のシリアル応答も調査用に残す。1 台でも不合格なら `running.complete.json` または `verified` を発行せず、試行の再送や次段の承認には使わない。Azure リソースの変更は行っていない。

**`held` Linux amd64 Rust ビルド入力**: Rust 1.100.0 の `rustc`／`rust-std`／`cargo` アーカイブを公式 SHA-256 と [既存の準備スクリプト](../labs/p2-e2e/scripts/prepare-guest.sh)の固定値の両方と照合した。`Cargo.lock` が固定する 291 crate の原本と 14,905 ファイルを検証し、空の `CARGO_HOME` で `--frozen` の対象機能を解決した（243 パッケージ）。vendor 照合マニフェスト SHA-256 `8a0d2ade9aef2a880af238d48b0db5caeb15ea4d6dd4bcb255da0e38d07534a6`、Rust／SQL ソースアーカイブ `0e6ad8a3fa7cae11dea7ec4c9a403a8ef90c385d2146e845adab1deb991a1ef7`。HorizonDB ラボの公開ルート証明書 2 本を既存の証明書指紋と照合した（連結 PEM SHA-256 `33b4db8964a79c60a2fcedd9a8c86179c2be615482ce48028027312c6748ec27`）。ここまでの証跡は入力資材に限り、Ubuntu 上のビルド・実行や Blob／Service Bus の信頼ストアを証明しない。

**`held` Blob／Service Bus 信頼ストア候補（2026-11-29 21:43 JST）**: 署名済み Ubuntu 24.04.5 amd64 を NIC なしで起動し、追加のローカル CA がない状態のプラットフォーム信頼ストアを採取した。120 本すべてを署名付き索引の `ca-certificates=20260816ubuntu0.24.04.2` パッケージと DER の集合で照合。PEM SHA-256 `64e7c24b0536b525fb19b145768bd5e6e12ced0df3db837c34553ea789acd143`、停止後の照合マニフェスト `97eb4f1e2feb2fe2e79f3e5651d6832e3331ec88c78835a45a067ddfbf70f8de`。これは閉域ラボ向けの版付き配布物の照合で、公開 CA の固定や実エンドポイントの TLS 接続成功ではない。Azure 側でも正規 FQDN とチェーン検証を維持し、CA 更新時は新しい版を別に検証する。

**`held` Service Bus 信頼ストアの入力制限（2026-11-30 JST）**: 上記の 180,744 バイトの PEM が旧上限 64 KiB を超えるため、broker と sidecar の入力上限を共通の 256 KiB に変更。実 PEM で 120 本を読めることと不一致の pin・上限超過の拒否を確認。CA の用途分離、SHA-256、正規 FQDN、TLS 1.3 を維持した。固定 SDK によるローカル試験は 335 件成功・スキップなし。実際の Azure 端点への接続は未試験。

**`held` Rust オフラインビルド・起動確認（2026-11-29 21:45 JST）**: Canonical 署名検証済みの Ubuntu 24.04.5 amd64 を NIC なしで起動。署名付き索引と照合した 66 deb をオフラインで導入し、非 root で固定ソースと vendor だけから `cargo build --frozen` の対象 5 本（gateway、apply、broker、dispatch、SQL observer）を 5 分 29 秒でビルドした。別の非 root UID/GID が公開先から各実行ファイルを動的ロードし、引数なしの起動が所定のエラーで終了すること、実行者に書込み権限がなく別 GID からは実行できないことを確認。独立照合で 5 本の ELF amd64、各 SHA-256 と HorizonDB CA が一致した。アーカイブ SHA-256 `3ab511d808f260f244dbb608f29f8f7de3054145ba6a23c3fbd94cf004f09cca`、停止後の照合マニフェスト `e14657147c53acc13763a2a1149df73c9373f5c9a345b99522b7cdd8ddc1a99b`。ローカルの dev ビルドと起動確認であり、Azure イメージへの導入、systemd 解放、機能 ACK、SQL observer の権限適合は未確認。

**`held` ネイティブ成果物の配布（2026-11-30 JST、ローカル合格）**: [オフラインインストーラー](../labs/p3/edi-ha/native_runtime.py)で writer と SQL observer を異なる GID に分け、承認済みマニフェストの SHA-256 をディレクトリ名にして一式を公開。新しい Canonical 署名検証済み Ubuntu 24.04.5 amd64 を NIC なしで起動し、上記の実 ELF 5 本と CA を投入した。別プロファイルからの読取り、利用者の書込み、不正な pin・資材の改変・シンボリックリンク・権限ドリフトを拒否。同一入力の再適用で inode・ファイルモード・所有者・サイズ・更新時刻が不変だった。停止後の照合マニフェスト SHA-256 `f5c42ceba63965060893b55dd07d86c0c8d8cf9bb6ab5aba11bd7fe47c90aefe`。更新したゲストソースアーカイブは 2 回の生成結果が一致（SHA-256 `3e2c7d29c16c6303b4c17787dc72b0ac16027ea971aa3b4f5e72ea60d013ad2d`、27 スクリプト）。Azure VM への導入、systemd 解放、実取引、稼働時の資格情報の分離は未検証。

**更新した writer の停止試験（隔離 Debian 13）**: 同一 Rust broker と更新済み Python sidecar を NIC なしのゲストで稼働。合成 PE の固定 IPv4:443 と canonical Host／SNI、TLS 1.3 を確認し、DNS 問い合わせなしで WebSocket upgrade 応答を 146 ms 保留した。認証した停止要求から manager 終端と cgroup 消滅まで **16.282 ms**（上限 2 秒）。元の 3 プロセスはすべて pidfd で回収済み、AMQP 操作・ジャーナル書込み・再試行なし。独立照合で実行メディア 562 メンバーと更新済みソースハッシュが一致。証跡 SHA-256 `66c9b25e04c7d521ccacb11e97da68017fb213c0575b769534c40feb2a98f549`。合成端点の停止試験であり、Azure Service Bus の接続・実処理、Linux 全ホストの連続監査、または EDI RTO の証明ではない。

**管理 SQL observer 登録の残条件**: [既知の登録経路と現行の read-only 契約の差](../labs/p3/edi-ha/sql-observer/managed/README.md#managed-registration-is-blocked)を記録した。既存の Entra 登録例は `INHERIT`。PG17 のローカル試験では、bootstrap が付与元を変更せずに creator の admin membership と、`PUBLIC` の `lo_create` 実行権を取り除けない。HorizonDB の公開資料は、Flexible Server にある既存ロールへの Entra オブジェクト ID の設定を HorizonDB がサポートするとは記載していない。管理サービスの実挙動・最小権限での制御は未確認。権限の拡張、隔離条件の緩和、socket 専用マイグレーションの転用は行っていない。

Azure MCP で確認した[公式のアクセス管理](https://learn.microsoft.com/azure/horizondb/security/security-access-control)は、`azure_pg_admin` の拡張制御を非制限ロールに限って記載している。次の切り分けは隔離済み primary のカタログ読み取りのみとし、対象 DB の `lo_create(oid)` の所有者・`PUBLIC EXECUTE` と `pg_catalog` の `PUBLIC USAGE` を確認する。関数の実行や権限変更は不要。本番候補の SQL observer 採用には、これとは別に実 Entra ログインと全権限の確認、書込フェンス中の正本 10 テーブルとの照合が必要。

[固定 SQL 診断](../labs/p3/edi-ha/sql-observer/managed/capability.sql)を実装。対象 DB と直接 bootstrap ログイン、PG17 primary、作成済み一時スキーマの不存在を確認し、読み取り専用トランザクションで所有者の分類と `PUBLIC` 権限だけを返す。既定 ACL と DB ごとの明示 ACL、不一致 DB、別ロール、同名別シグネチャを専用ソケットのみの PostgreSQL 17.12 で確認した（既存 binding と合わせて 13 件）。さらに **2026-12-05 の実機診断 run `p3-sqldiag-20261205t0920z`**（[§7 の実機結果](#7-validation-proof)）により、`identity` → `private` → `install` → `closed` → `ready`＋`ready-reapply` と `closed_boot.py --runtime` が完走し、実機 HorizonDB PG17（`azhdp3sqldiagwsu2annwbj26g`）で `observer-capability-observed owner-bootstrap=0 owner-catalog=1 owner-superuser=1 public-execute=1 public-usage=1` を観測・撤去確認まで完了した。これにより、HorizonDB PG17 実機でも `lo_create(oid)` が superuser 所有かつ `PUBLIC EXECUTE` 有効であることが確定し、管理 SQL observer 登録はプロバイダーによる非 superuser でのシステムルーチン ACL 制御およびロール非継承 Entra principal 登録のサポート待ちであることが実証された。


**管理 SQL 診断の配備境界**: 2026-11-30 JST、Azure MCP と独立した ARM／Resource Graph で当作業の残存 RG を照合した。HorizonDB のある結合 WORM ラボの VM は割当解除済み、校正ラボは HorizonDB を持たない。いずれもこの試験用に起動・変更しない。Japan East の短時間専用ラボを個別承認の上で配備し、クライアント依存関係ゲートで中止した。[§7 の実機結果](#7-validation-proof)参照。Service Bus、Blob、テナント writer、公開入口、フェイルオーバーは対象外。固定クエリの診断は開通と結果の照合だけを出口条件とし、既定 DB の観測から `edi_p2` の権限を推定しない。

専用候補は [診断ラボ](../labs/p3/edi-ha/sql-observer/diagnostic/README.md)の `rg-edi-horizondb-p3-sql-diagnostic`／Japan East、有効期間は最長 3 時間。`identity` → `private`（DB とネットワーク、VM なし）→ `install`（ID なしの VM、資材投入専用の Azure HTTPS）→ `closed`（割当解除済み、Azure HTTPS を除去）→ `ready`（閉域を独立照合後、bootstrap ID のみ付与）とする。VM の管理ブート診断で固定の結果だけを回収し、診断時に外向き HTTPS や SSH を開けない。初回対象は既定 DB `postgres`。新規 DB・ロール・権限は作らない。azd/Bicep、段階ガード、ゲスト実行・CI を専用プロジェクトに分離。段階別の終了条件と後片付けを同プロジェクトに記載した。

ARM 側で `Standard_D2as_v5` に SKU 制限なし、固定 Ubuntu イメージは x64 Gen2。Azure MCP の Japan East 小売価格は VM の Linux 通常従量 USD 0.112/時、HorizonDB の 2 vCore USD 0.412812/時。NAT／外向き IP、Private Link、ディスクと小容量の保管・通信を含め **約 USD 3／3 時間、運用上限 USD 10**。課金の強制上限ではない。配備・実機確認と撤去はそれぞれ個別承認し、いずれもこの短時間ラボに限った。WORM、校正および共有環境は対象外。

**診断ラボのローカル検証**: Azure MCP の stable `azure.yaml` スキーマ、Bicep 5 段階の解決済み構成、ARM 模擬データによる PE・閉域・割当解除・ID のガード、固定 SQL とゲストの出力契約を確認。Azure の VM、HorizonDB、管理ブート診断は未実行。CI の定義を更新したが、保護された GitHub 上の運用試験ではない。

**診断 `identity` の ARM 非変更プレビュー（2026-11-30 JST）**: 未使用の段階別環境変数を設定しない状態で Bicep のパラメーターを生成できるよう修正。Japan East の Provider 検証は `Succeeded`、3 件、診断 0 件（テンプレートハッシュ `5296318619724187476`）。独立 what-if は専用 RG と bootstrap UAMI 各 1 件の `Create` のみ。照合後も ARM で RG は不在。証跡マニフェスト SHA-256 `6fa70461bbc0c15b2d71b9756ae6ebf1d25bf4c85548e8aaa3251b825000ed0e`。これは read-only の初段チェックであり、azd の配備承認、次段の Provider 検証や実機結果ではない。

**診断の一回実行と証跡回収（2026-11-30 JST）**: Canonical 署名済み Ubuntu 24.04 amd64 を NIC なしで 2 回起動。準備時に unit を有効化しても診断は開始せず、次の起動で一度だけ実行。2 度目の開始要求は永続マーカーの条件で拒否され、独立した回収スクリプトが今回の challenge に一致した結果 1 行だけを受理した。固定 SQL／実 CA 資材と実 unit を使用し、IMDS と SQL サーバーの応答は合成。別途、固定 SQL は PG17.12、旧ログ・重複・途中行の拒否はローカルで確認済み。証跡マニフェスト SHA-256 `e5b2b2b4abe5c0875fdfb23c82b0dea767242f4438a112bba35162ebc37d1221`。Azure 上の閉域、IMDS、TLS、HorizonDB、管理ブート診断は未検証。

**診断資材投入と閉域照合**: `install` の ID 未付与 VM だけに、サイズ上限とハッシュを照合した資格情報なしの Action Run Command 資材を投入する。Ubuntu 署名済み `noble-updates` インデックス由来の 2 パッケージに固定。公式ミラーの IPv4 は投入直前に `AzureCloud` 所属を確認し、HTTPS のホストを固定。パッケージのサイズ・SHA-256・ヘッダーを確認し、`psql` と `libpq.so.5` だけをアプリ専用ディレクトリに置く。apt／dpkg によるシステムへのインストールや Perl は不要。固定 Azure イメージ上でシステムローダーによる依存解決とバージョンを確認できなければ中止する。Azure の実効 NSG は稼働時にのみ取得できるため、`closed` では実行窓の前に ID なしの同じ VM を短時間だけ起動し、実効規則と今回の早期起動レシートを取得する。ゲストの `ExecCondition` により試行マーカー生成・IMDS・SQL より前に停止する。再度割当解除し、`ready` で同じ NIC・サブネットと閉域 NSG を照合するまで bootstrap ID は付与しない。

**旧システムパッケージ方式のオフライン確認（2026-11-30 JST）**: 署名済み Ubuntu 24.04 amd64 では Perl が不足し、導入前に拒否された。試験環境に限って依存を補い、旧資材での導入・再適用と通信の正負対照を確認した（証跡 SHA-256 `37be28cb60a3c2124d167dab6ec8c6543cbfd41ba6282daa161b5b65c9f3422c`）。実 Azure の旧方式で不足した依存は未特定。現在の方式とそのオフライン適格性は [§7](#7-validation-proof) を参照。

**`identity` の azd 非変更プレビューと実機証跡ゲート（2026-11-30 JST）**: 隔離した azd 1.40.0 で `azd provision --preview --no-state` が成功。run `p3-sqldiag-20261130t0105z`（UTC `03:05:50Z` まで）の独立 ARM Provider 検証は `Succeeded`、3 件、診断なし、template hash `5296318619724187476`。同じ入力の完全 what-if は専用 RG と専用 UAMI の `Create` 各 1 件だけで、実リソースは依然不在。証跡マニフェスト SHA-256 `272c5cca2e5bf25c8b273ea76f980f9a78994385cecc46982b97828fb2897ef0`。Azure MCP と独立 CLI `az policy assignment list --filter 'atScope()'` の適用 Policy ID は 22 件で全件一致。`ready` の azd hook は同一 challenge の導入レシート、厳密な実効 NSG、閉域早期起動レシートを要求する。導入失敗時も ID なしのまま閉域化できる。不在・旧レシート・追加 HTTPS・範囲の拡大をローカルで拒否。これらの証跡だけでは個別配備承認や後続段階の検証を代替しない。

**`held` foundation: All validation checks pass（非変更プレビューのみ）**

- [x] 1–5. azd、スキーマ、隔離された env、認証、明示 subscription／Japan East を照合。
- [x] 7–8. azd preview、独立 ARM 全差分と Bicep build を照合。専用 RG、UAMI 14 個、非公開 Service Bus Premium と network rule set 各 1 個の `Create` のみ。
- [x] 11. Azure Policy と ARM Provider validation を照合。RBAC、VM、HorizonDB、Storage の変更は対象外。
- 対象外: 6・9・10・12。azd プロジェクトは IaC 専用（Aspire、Docker、azd アプリなし）。

**`held` foundation の実配備境界**: `p3-ediha-20261129t1108z` の有効期限 `2026-11-29T13:08:07Z` を確認して 1 回だけ適用し、[独立 ARM 照合](#7-validation-proof)を完了した。期限タグでは自動削除されない。次段には独立した完全 what-if と、期限内にゲスト準備・閉域化・撤収できる実行計画が必要。無切替リハーサルと外部効果の独立照合を完了するまでフェイルオーバーを送らない。

**`held` 基盤の再照合（2026-11-29 21:19 JST）**: Azure MCP は UAMI 14 個と Service Bus 名前空間 1 個を返した。Azure CLI の独立照会で同じ run と期限、次段タグなし、Service Bus の公開アクセスとローカル認証の無効、PE 接続なし、RG 内の全 deployment の終端を確認。実行と撤収に必要な時間と管理 SQL observer の条件を満たしていないため、この照合では次段を適用していない。

**期限切れ `held` 基盤の撤去（2026-11-30 08:58 JST）**: 個別承認の `rg-edi-horizondb-p3-edi-ha`（`p3-ediha-20261129t1108z`）のみを対象に、直前の ARM・Resource Graph で 14 UAMI と空の非公開 Service Bus 1 件、ロック・直接 RBAC・未終端配備なしを照合。`2026-11-29T23:55:59Z` に削除要求を一度だけ送信し、`23:58:14Z` に ARM の RG 不在、Resource Graph の資源・RG 残存 0 件を確認した。撤去証跡マニフェスト SHA-256 `3d1bd47e33cd3e9e6560eb74fbd4d7308a3f39591a9742af010706961570999e`。校正・WORM・共有リソースは削除対象外。旧 run の `dependencies` プレビューは履歴であり、新しい run の検証や配備許可には使わない。

**`held` の段階分割**: `foundation` → `dependencies` → `full` (`install`) → `closed`。`dependencies` は配備済みの基盤から照合した bootstrap、対象 UAMI の object ID 10 個、必須 DNS ゾーンを入力とし、VNet／NAT、Private Link、HorizonDB・Blob、Bus キューとテナント別ロールを作る。SSH 公開鍵、VM、インストール用開放は含めない。`full` (`install`) は配備済みの専用 VNet、接続承認済みの PE／NIC／DNS ゾーングループから独立取得した IPv4 3 個を使う。基盤を作り直さず、VM 7 台に ID を付与せずにインストールする。全 VM の割り当て解除後、同じ IP を固定して `closed` の両 NSG 層を更新するが、VM に ID は付与しない。`ediHaStage` タグと事前照合で段階の飛ばし・再開放を拒否する。タグだけを実効規則やゲストの実行証跡とは見なさない。

**`held` dependencies: All validation checks pass（非変更検証のみ）**

- [x] 1–2. azd 1.40.0 と Azure MCP の stable `azure.yaml` スキーマ照合。
- [x] 3–5. 隔離 env、認証、subscription／Japan East、現存する同一 run の `foundation` を照合。
- [x] 7–8. azd preview、独立 ARM what-if、Bicep lint/build。VM と VM 用 NIC の作成は 0 件。
- [x] 11. ARM Provider 検証の省略・警告は 0 件。Azure MCP と ARM 一覧で Policy を確認。継承の禁止種別と計画の交差なし。NAT の公開 IP に tenant 制限の対象となる `FirstPartyUsage` の指定なし。
- 対象外: 6・9・10・12。azd プロジェクトは IaC 専用（Aspire、Docker、azd アプリなし）。
- **静的 RBAC 照合**: `raw-a`／`raw-b` の Data Contributor／Data Reader、`outbox-a`／`outbox-b` の Data Sender／Data Receiver 各 1 個。ARM what-if の 8 件は既存基盤の実 object ID と一致。観測者の Blob／Bus ロールは `closed` のみ、SQL ロールのマッピングは対象外。

**未合格（旧単一 `full` 時点の履歴）**: この変更前の単一 `full` は [Provider が 10 モジュールを省略](#7-validation-proof)。その後、4 段階分割（`foundation` → `dependencies` → `full` (`install`) → `closed`）および下記の `p3-ediha-20261206t0107z` 実機完走により解消済み。

**`held` 4 段階閉域構成・7 台閉域起動検証の実機完走と完全撤去（2026-12-06 JST、`p3-ediha-20261206t0107z`）**:
- **組織ポリシー設定の受理と Bicep 修正**: 利用者からの「優先度3の実機再開に必要な項目は、組織ポリシーに沿って自動的に設定されます。こちらは従うしかないので、そのポリシー下で確定する設定を受け入れます。」との指示に基づき、`labs/p3/edi-ha/verify_held_foundation_readback.py` および `labs/p3/edi-ha/infra/check-scope.sh` で組織ポリシー由来の Service Bus 診断設定 `setByPolicy-MCAPSGovernance` と PE サブネット NSG `vnet-edi-horizondb-p3-edi-ha-snet-private-endpoint-nsg-japaneast` を受理するよう整合。また、`labs/p3/edi-ha/infra/main.bicep` の `runners` モジュールで ID 未付与時（`held || empty(profile.roles)`）に `managedIdentities: null` を渡すよう修正し、AVM `0.22.4` が `identity: { type: null }` を生成する不具合を解消した（`labs/p3/edi-ha` 単体試験 504 件合格）。
- **Stage 1 (`foundation`)**: 非変更検証（`foundation-preview-verified.json`、`capture_sha256: 7fd9926c3706523f65e800da33cc3192b0d1d976928bdd8d88142673386b7e50`）通過後、`p3-ediha-20261206t0107z-foundation` を配備し、`verify_held_foundation_readback.py` で `status: "held-foundation-readbacks-verified"`（`capture_sha256: fd58b899923a0c3dd77fa169b41a2029332710c805abae32b3d38cccedbc848f`）を確認。
- **Stage 2 (`dependencies`)**: `p3-ediha-20261206t0107z-dependencies` を配備し、HorizonDB 2 ノード HA（`azhdp3edihadgekhhryqiet2`）、Storage（`stp3edihadgekhhryqiet2`）、Service Bus（`sb-edi-horizondb-p3-edi-ha-67c417f3`）および 3 つの Private Endpoint 固定 IPv4（`{"blob":"10.66.0.69","bus":"10.66.0.68","db":"10.66.0.70"}`）を確定。
- **Stage 3 (`full` ＋ 7 台並列導入検証)**: `p3-ediha-20261206t0107z-full`（`template_sha256: fee8e09d6a17cb16f44761b6ac90f0e474987f0ae6cde6271234d1d048f2f5d2`、`deploy_sha256: 477d71c30eb53a7325f79a7e1d022646700786883d16a9bbc45b37f52d128e32`）で ID 未付与の VM 7 台を配備。`prepare_held_boot.py`（`manifest_sha256: 550909ddbb67f6796f5a149c6e5536c5f32cd573aefd926dbb65a4214862c543`、`install_sha256: e6ec7e78f8fbdea19906664d95f20b6afb92f2f2e26de90627d7ce159199488d`）で 7 台すべてに閉域ブートガード v2 を導入し、`verify_held_install.py` で `status: "held-install-readbacks-verified"`（`install-verified.json` SHA-256 `b7e1fb6ced5222a08a15ce77e7363cf77d75b68e12098c9ec95435f443d0ed6b`）を確認後、全 7 台を割当解除。
- **Stage 4 (`closed` ＋ 7 台閉域起動検証)**: `p3-ediha-20261206t0107z-closed`（`deploy_sha256: 2df5d163167e51a2b2c5f81e85a853ffeb3e10de078600b73fb1eaaf5b4c9906`）で NIC／サブネット両層の閉域 NSG と NAT 解除を適用。`held_closed_collect.py` と `held_closed_readback.py` により、全 7 台（`bootstrap`, `a`, `b`, `observer`, `sql-observer`, `blob-observer`, `bus-observer`）で `status: "closed-boot-readbacks-verified"`（`closed-readback-verified.json` SHA-256 `eb2daf2f21243d8826d71c83ed8f2db3cd11c7bb79ccf21998377fcea6338ef2`）および単調増加の起動時刻順序（`0 < guard_active_us < networkd_start_us < imds_probe_completed_us`）を確認。
- **Stage 5（専用 RG `rg-edi-horizondb-p3-edi-ha` の完全撤去）**: 全 41 資産の棚卸し（`teardown/pre-group.json` SHA-256 `ee6f78509baaec84d1350d7b47542ca9295062a082324ecd05700ba5fddd990b`、`teardown/pre-resources.json` SHA-256 `7f43324f0b034b63779c877e8feef918920ba278be49509a81a7fd13c1482124`）を保存後、専用 RG と関連サブスクリプション deployment（`p3-ediha-20261206t0107z*`）を削除し、ARM `az group exists == false` および Azure Resource Graph `Resources: 0, ResourceContainers: 0` で完全不在を確認した。

## 11. Database-per-Tenant Stamp（サンプル）

**状態: 東日本で HorizonDB 単体の 2 vCore 実割り当てと試験用 RG の撤去を確認。Stamp の非変更検証に合格し、空 Stamp の作成・撤去は承認済み。実配備の状態は §11.2 を参照。** `Validated` はここで固定した候補だけの非変更検証結果であり、作成後に反映される組織設定を証明しない。P3 の検証状態は別。

- **構成**: [方式の選択と起動設定](../docs/edi-horizondb-database-per-tenant.md#54-サンプルでの方式選択)に従い、ルートの `shared_rls` は変更しない。`database_per_tenant` は別の azd プロジェクトで、独立 RG、VNet、HorizonDB、Storage、Service Bus とテナント別 ID を 1 Stamp として用意する。2 テナントの専用 DB を作成し、既存 EDI スキーマと RLS を共用する。
- **ローカル証跡**: Bicep lint と 2 Stamp のオフライン評価でリソース ID、CIDR、Blob/Queue の割当が分離し、階層化ルールに削除とオフライン Archive がないことを確認。PostgreSQL 17 で両方向の越境接続を拒否し、既存 RLS 構成と EDI の回帰を確認した。
- **共通 EDI 契約（COMP-02、ローカル）**: `--tenancy-contract` を CI に追加。方式ごとに独立した PostgreSQL 17.12 を使い、A/B が同じキーを使用しても各テナントの業務効果と配送試行が 1 件にとどまること、他テナントのイベント・ACK の拒否、再配信・ACK の冪等性、配送結果不明時の非再送を確認した。Unix ソケットと合成データによる比較であり、Azure の受け入れ試験とは分ける。
- **Entra 登録・DB 作成・スキーマ適用（ローカル）**: `register-principals.py` は承認対象の Stamp の ARM 読み戻しで writer と A/B の DB 用 UAMI を固定する。既定は登録のみ。`--create-databases` は同じ SQL 接続で既存の両登録を照合してから DB を作成する。`--install-schema a|b` は既存登録を照合し、対象 DB とロールの OID を再確認したうえで、スキーマ・RLS・対応テナントの `CONNECT` を同じトランザクションで適用する。CI では模擬 ARM と使い捨て PostgreSQL で不一致による停止、排他ロックの継続、登録やスキーマ適用のロールバックを検証する。Azure 実機では未確認。
- **実機の進め方**: 配備前に配備先・予算・期限、閲覧可能な継承 Policy と診断先、割当残、Provider what-if、作成・撤去の承認を確認する。Slot の台帳管理は、§11.2 の今回の隔離試験を除き、通常の準備手順に従う。組織が強制する既知の診断転送は利用者の個別承認事項ではない。新規 Storage にだけ現れる構成は §11.2 の空 Stamp で確認する。閉域ランタイムと ID 割当は別承認の合成データ試験までに確認し、Entra と SQL のロール照合、Blob/Queue の越境拒否、EDI の受領から ACK までを試験する。実データはこの試験の対象外。WORM、Legal Hold、保持と復旧、組織管理のデータ経路は実データ利用の判断で別途扱う。Parquet 出力、配置移行、規模検証は別フェーズ。

### 11.1 初回 Stamp の非変更検証

2026-12-04 20:49 JST に非変更検証の進行を承認（同日 22:15 JST で終了）。配備・データ面アクセス・撤去は含まれず、以後のプレビューにこの時間枠を流用しない。

- **診断転送の扱い（2026-12-04 21:44 JST）**: 既知の Service Bus `allLogs` の West US 2 向け転送は、組織の継承 Policy が強制する設定であり、利用者の承認で有効になるものではない。利用者から、この組織条件を前提として進めてよいとの指示を受けたため、転送自体を個別の承認待ちにはしない。Policy・免除・宛先は変更しない。今回の非変更照会の期限は 22:15 JST とする。候補 Slot 240 は非変更検証にのみ使用し、ネットワーク台帳との重複確認・予約は実配備前に別途行う。
- **初回候補（2026-12-04 20:52 JST）**: Mac の Azure CLI 既定であるサブスクリプション `67c417f3-5a13-446c-afb9-40cd87f2fdb7`／Entra テナント `16b3c013-d300-468d-ac64-7eda0820b6d3`、東日本（`japaneast`）。自動生成した Stamp は `dbt-20261204t1152z-bc6c`、RG は `rg-edi-horizondb-database-per-tenant-dbt-20261204t1152z-bc6c`。候補 Slot は `240`（`10.241.240.0/24`、ネットワーク台帳との重複確認・予約は未実施）。Storage の Standard は性能階層のため、冗長性を含む候補 SKU を `Standard_ZRS` とする。これらの入力はローカルで評価済みで、Azure 上の利用可否を確認したものではない。
- **管理 ID（2026-12-04 20:55 JST）**: 現在 Mac の既定 Azure CLI コンテキストでサインイン中の既存 Entra ユーザーを、初回 Stamp の HorizonDB 管理者（`User`）に選定。本人の UPN とオブジェクト ID を非変更で照合した。利用時に同じテナント・ユーザーであることを再確認し、`User` として配備入力を固定する。管理専用 ID は新設せず、MFA・条件付きアクセスも変更しない。A/B の実行用 UAMI 10 個は構成上引き続き必要で、作成可否は別途確認する。
- **Slot の確認（2026-12-04 JST）**: 既定コンテキストを照合し、対象サブスクリプションに限定した ARM の VNet 一覧を取得した。閲覧可能な 2 VNet のアドレス範囲に候補 `10.241.240.0/24` と重なるものはなかった。別サブスクリプション・オンプレミス・ネットワーク台帳との重複確認や Slot の予約は行っていない。
- **診断 Policy の予備照会（2026-12-04 JST）**: 対象サブスクリプションで 22 割当を取得。管理グループ由来の `MCAPSGovDeployPolicies` は `Default` で、版指定は `1.*.*`、パラメーター／上書き／スコープ除外なし。個別割当の親スコープ GET は権限不足だったため、対象サブスクリプションの継承一覧と取得可能な initiative・定義を照合した。閲覧可能な免除 1 件は該当せず、候補 RG は不在。`ServiceBus_Diagnostics_Enable` の条件・パラメーター・処理モードは §7 の P3 証跡と同一で、予定 RG と名前空間のタグは除外条件に該当しない。配備すると `DeployIfNotExists` が `setByPolicy-MCAPSGovernance` で `allLogs` を、過去に **West US 2** と確認した同じ専用 RG 外ワークスペース向けに設定する見込み。今回、転送先ワークスペース自体やログは照会していない。
- **実配備前の残条件**: ネットワーク台帳の照合・Slot の予約、実配備の対象・期限・予算。閉域ランタイムはデータ面試験の前に確認する。仮の管理 ID はローカル評価だけに使い、Azure のプレビューには使わない。

**非変更検証の範囲**: 合成データ用の新規 Stamp 1 個に限る。固定したサブスクリプション／テナント、東日本、上記 Stamp 名／専用 RG、候補 Slot、Blob SKU、HorizonDB の Entra 管理者、既知の組織診断経路を使う。次回のプレビューには有効な対象・時間枠を確定する。照会とプレビューのみで、Provider 登録、クォータ変更、Policy 変更・免除、リソースや権限の作成・変更・削除、データ面アクセスは含めない。

**照合基準**: Bicep 0.49.2 のオフライン評価では、異なる合成 Stamp 2 個のリソース ID に重複がなく、各 Stamp のテンプレート宣言リソースは **49 件**。専用 RG 1、HorizonDB 5（クラスター、プール、認証 2、管理者）、Storage 6（アカウント、コンテナー 4、階層化ポリシー）、Service Bus 4（名前空間、ルールセット、キュー 2）、ネットワーク 15（VNet 1、Private Endpoint 3、DNS zone group 3、Private DNS ゾーンと VNet リンク各 4）、UAMI 10、データ面の RBAC 8。VM や診断設定は含まない。モジュールのデプロイ記録、VNet 内のサブネット、Provider が生成する NIC・SQL endpoint などはこの件数に含まないため、実機では件数だけでなく型・ID・範囲・設定を照合する。

1. **閲覧できる継承 Policy と組織管理設定を確認する。** 管理グループからの割当、initiative、パラメーター／上書き、除外・免除を適用スコープまで照合する。Service Bus、Storage、HorizonDB の `DeployIfNotExists`／`Modify` を確認し、診断カテゴリ、宛先、リージョンは見える範囲を記録する。確認できない組織設定は未確認のまま非変更プレビューに進めるが、既知の必須設定との衝突や計画にない公開経路・転送を確認した場合は停止する。[遅延適用される Policy](https://learn.microsoft.com/azure/governance/policy/concepts/effect-deploy-if-not-exists) や組織自動化の実効結果は what-if から判定せず、§11.2 に分ける。
2. **容量と対象を別々に確認する。** 専用 RG の不在、名前の利用可否、Provider 登録状況、東日本の HorizonDB PG17／Intel 2 vCore、Service Bus Premium 1 MU、指定 Storage SKU と、Private Endpoint・DNS・UAMI・RBAC の必要枠を照合する。SKU の提供とサブスクリプションの割当残は別の証跡とする。API で見えない割当は未確認として Provider 検証で明示的な拒否の有無を調べられるが、成功しても割当残は確定しない。実配備の判断までに必要枠を、データ面試験までに閉域接続手段を確認する。SKU やリージョンは自動で変更しない。
3. **同じ入力で 3 つの非変更検証を行う。** Stamp プロジェクトだけで `azd provision --environment "$STAMP_NAME" --preview --no-state --no-prompt` を使い、固定した ARM と同じ解決済み入力で subscription スコープの `az deployment sub validate --validation-level Provider` と `az deployment sub what-if --validation-level Provider --result-format FullResourcePayloads` を別々に実行する。期待する差分は新規 Stamp 内の上記リソースの `Create` のみ。削除、共有 RLS 側の差分、想定外の権限・公開経路・診断転送、[短絡や未評価のリソース](https://learn.microsoft.com/azure/azure-resource-manager/bicep/deploy-what-if)、確認できない差分があれば合格にしない。時刻・入力とテンプレートのハッシュ・結果を記録し、専用 RG が検証後も不在であることを確認する。トークンや資格情報は保存しない。

#### 非変更検証の結果（2026-12-04 21:48–21:53 JST）

- **Policy**: 固定した CLI コンテキストを照合し、有効スコープの割当一覧 22 件と閲覧可能な免除 1 件（対象外）を再確認。ガバナンス・Defender 系・セキュリティベースライン等の選定した割当について、参照先の定義 285 件を取得した。Service Bus `allLogs` のルール・パラメーター・モードは §7 の証跡と一致。個別承認は待たない。抽出した Storage の 3 つの `Modify`（Blob の匿名アクセス、共有キー、公開ネットワーク）と Service Bus のローカル認証無効化はテンプレートの意図と一致。この確認は Policy 全体の実効評価や組織自動化の確認を完了したものではない。
- **確認が必要な組織設定**: サブスクリプションの `DefenderForStorageV2` はアップロード時のスキャン（5,000 GB/アカウント/月）と機密データ検出が有効。閲覧できる subscription スコープの `Microsoft.Security/automations` は 0 件だが、Private Endpoint 専用の新規アカウントに追加される Event Grid・スキャナーの権限／ネットワーク例外、スキャン結果と警報の処理先・保持は未確認。公式資料では[スキャン処理は Storage と同じリージョン](https://learn.microsoft.com/azure/defender-for-cloud/introduction-malware-scanning#data-privacy-and-regional-processing)だが、結果や警報の送付先は別であり、Service Bus の West US 2 宛と同一とは判断しない。既存ラボで観測した組織の PE サブネット NSG 自動追加についても、この Stamp の適用範囲は未確認。組織管理設定は変更せず、§10 と同様に担当側の構成証跡で確認する。
- **候補と容量**: 専用 RG は不在。Blob／Service Bus の候補名は利用可。HorizonDB の候補名は対象 subscription の一覧に一致なし（全域の予約ではない）。構成に必要な provider は登録済み。東日本のリージョン API は `StorageV2`／`Standard_ZRS`（制限なし）、HorizonDB PG17／Intel Gen 1／2 vCore と `default_pg17`、Service Bus Premium を掲載。東日本で Premium 1 MU の既存名前空間 1 件を確認した。Quota CLI の使用／上限は Storage `2/250`、VNet `2/1000`、Private Endpoint `5/65536`。閲覧可能な Private DNS ゾーン 3、UAMI 7、ロール割当 64 は棚卸し値であり、権限・割当の保証ではない。[Service Bus の名前空間上限](https://learn.microsoft.com/azure/service-bus-messaging/service-bus-quotas)はリージョン／subscription 当たり 1,000 だが、`az quota list` は Service Bus と HorizonDB の双方で `BadRequest`。追加の実容量は確認できず、HorizonDB は東日本で 2 クラスターが見えているだけで割当残は不明。Slot 240 は未予約。
- **判定**: 組織管理による追加構成と HorizonDB の割当残が未確認のため、azd preview、独立 Provider validate／what-if は未実施。Bicep 0.49.2 の候補名のローカル評価は 49 宣言、生成 ARM SHA-256 は `bc2efcacbb34b7b27f77b016d7d85127bd0e67132c4ad2c82caef430475c8114`。実管理者の UPN 取得、配備、Azure 設定変更、データ面アクセスは行っていない。§7 の既存 `Validated` は変更しない。

#### 利用者提示のポータル証跡（2026-12-05 JST）

- **サブスクリプション IAM**: `storageDataScanner` に `Defender for Storage Data Scanner`、`Defender Sensitive Data Discovery`、`Storage Blob Data Reader`、`Storage File Data Privileged Reader` の 4 件。`DefenderForStorageSecurityOperator` に `Defender for Storage Scanner Operator`、`EventGrid Contributor`、`Role Based Access Control Administrator`、`Security Admin`、`Storage Account Contributor` の 5 件。いずれも当該サブスクリプションを示す `This resource`、`Active Permanent` と表示。追加画像では同 Operator の `Role Based Access Control Administrator` の `Condition` 列は [`Add`（条件なし）](https://learn.microsoft.com/azure/role-based-access-control/conditions-role-assignments-portal#existing-role-assignment) と確認。別 ID の `DefenderCSPMSecurityOperator` の同ロールも同じ表示だが、上記 5 件には数えない。この確認は割当自体の条件に限り、別の拒否割当等の有無、Stamp 固有の追加割当、実際の Blob アクセスやデータ経路は証明しない。
- **ネットワーク比較**: 提示された既存アカウントは `Enabled from all networks`、NSP 未関連付けで、画面上は個別ネットワーク規則が無効。登録済みの例外の有無も、公開アクセス無効の Stamp での実効動作も、この画面では確認できない。比較するなら、同一サブスクリプション・東日本で Defender の継承設定が同じ、公開アクセス無効かつ Blob Private Endpoint を備えた既存アカウントを読み取り、`resourceAccessRules`、`bypass`、`defaultAction` と PE の状態を照合する。該当する比較先がなければ未確認のままとし、既存アカウントは変更しない。
- **確認権限の境界**: 利用者は IAM と Storage のネットワーク設定を確認できるが、Defender／SOC 管理者ではなく、テナント側の処理は閲覧できない。結果・警報の経路とテナント側の処理／保持は未確認。画像確認時点ではプレビュー前で停止していた。この画像確認のための Azure 照会・変更は実施していない。

#### 非変更検証の再開条件と割当照会（2026-12-05 JST）

- **組織設定**: 新規 Storage の自動設定には作成後にしか現れないものがあり、組織内部の資料・管理コンソールは利用できない。この点を非変更プレビューの停止条件から外す。利用者に追加権限や、組織強制の West US 2 向け Service Bus 診断転送の再承認は求めない。組織管理の設定・宛先・例外は変更せず、確認不能な結果／警報経路や保持を確認済みとは扱わない。
- **東日本の HorizonDB 割当**: 固定した CLI 既定コンテキストを照合。`Microsoft.HorizonDB`／`japaneast` の `az quota list`／`az quota usage list` は `BadRequest`。`Microsoft.Quota` の `quotas`／`usages` GET（`2025-09-01`、10:37 JST）も双方 HTTP 400 `BadRequest`、詳細なし。HorizonDB の公開 Provider 操作・型には割当を返す項目が見つからず、リージョンの capabilities は PG17／Intel Gen 1／2 vCore の提供を示すだけ。当日のクラスター一覧は閲覧可能 0 件だが、割当の使用量を表さない。**上限・使用量・残数はいずれも未確認であり、枯渇の証拠ではない。**
- **判定経路**: HorizonDB の割当を汎用 Quota API で読めないこと自体は停止条件としない。基盤 VM の枠を照合し、必要な 2 vCore が確保できるかは下記の単体試験で判定する。実作成で割当の拒否を受けた場合は示された Provider・系列・スコープを確認する。[HorizonDB のクォータ窓口](https://learn.microsoft.com/azure/horizondb/configure-maintain/how-to-request-quota-increase)が案内する制限と Compute の枠の関係は未確認。サポート起票・増枠は行っていない。

#### HorizonDB 単体の作成候補（2026-12-05 10:40–10:41 JST）

- **基盤 VM の照会**: [HorizonDB の公式 SKU 表](https://learn.microsoft.com/azure/horizondb/overview/limits-in-azure-horizondb#compute-sku-families)の Intel 2 vCore は `Standard_E2ds_v6`。同じサブスクリプション／東日本の `az vm list-skus` は `StandardEdsv6Family`、2 vCPU、SKU 制限なし。`Microsoft.Compute` の `az quota list`／`az quota usage list` では地域全体の使用量／上限が **8/101**、Edsv6 系列は **0/100** で、系列値は個別 GET と一致。基盤 VM の割当残はあるが、HorizonDB がその枠だけを使うことや、実容量は保証しない。
- **最小構成**: 別の専用 `rg-hdq-20261205t0141z-e82a` に限り、現在の Stamp と同じ PG17・Intel Gen 1・2 vCore の writer 1 ノード、公開アクセス・HA・AI・geo バックアップ無効、既存 Entra ユーザーによる認証のみ。単体用ラッパー `files/horizondb-capacity-probe.bicep` はセッション証跡に保存し、既存 HorizonDB Bicep モジュールを再利用する。VNet・Slot 予約、Private Endpoint、Blob、Service Bus、新規 ID、SQL 接続やデータ投入は含めない。
- **非変更検証**: 10:41 JST に Bicep 0.49.2 lint/build、ARM `Provider` validate と `FullResourcePayloads` what-if が成功。差分は専用 RG とそのクラスター・プール・認証子 3 件の `Create` のみ（計 6 件）。警告・短絡・範囲外差分なし。生成 ARM SHA-256 `bc5fbf3a7d757803b20e50462cab359061d35443def07354d03af32f675a83d6`。候補 RG は検証前後とも不在。この結果は空の単体構成に限り、実割当や Stamp 全体の検証結果ではない。
- **単体検証ワークフロー完了（10:52 JST）**: 隔離した `files/hdq-20261205t0141z-e82a/.azure/deployment-plan.md` のみを非変更の `Validated` とした。標準 Bicep チェック、既存 Entra ユーザーのスコープと Azure RBAC 追加なし、ARM の 6 件の型・ID・設定を再照合。表示上の `Create` 7 行には凡例 1 行を含む。対象スコープの Policy 割当 22 件（うち直接 3 件）、表示された免除 1 件は期限切れ。検証前後で専用 RG 不在。凍結した `files/horizondb-capacity-probe.json` を次回の入力照合に使う。Stamp 全体の検証状態と既存の §7 は変更しない。
- **実作成と終了条件（10:55 JST 承認）**: 上記専用 RG だけを一度作成し、ARM 上で単一プールの 2 vCore と `Succeeded` を確認する。作成から撤去確認まで 1 時間、40 分で試験を打ち切り、ID・run タグ・資産を照合した専用 RG の撤去を開始する。運用上限 USD 5 は Azure の課金上限ではない。`expiresAt` は自動削除ではない。SKU とリージョンは変更せず、データ面アクセスや Stamp 全体の配備は承認対象外。

#### HorizonDB 単体の実機結果（2026-12-05 10:57–11:19 JST）

- **割り当て成功**: 直前の Provider 検証と完全 what-if は 6 件の `Create` のみ。10:57:45 JST に配備要求を 1 回送信し、サブスクリプション配備は 11:17:47 JST に `Succeeded`（約 20 分）。11:17:55 JST の ARM 読み戻しで `azhdq3gaa6g3auikbs` の PostgreSQL 17 クラスターとプールがともに `Succeeded`、東日本の Intel Gen 1／2 vCore の writer 1 ノード、公開アクセス無効・Entra 専用を確認した。これは当時の単体構成で確保できた証跡であり、将来の容量、組織設定、Stamp 全体の配備を保証しない。
- **撤去完了**: 専用 RG の ID・run タグ、上位資産が HorizonDB クラスター 1 件のみでロックなしと照合し、11:17:59 JST に削除。11:19:02 JST に RG とクラスターの不在を ARM で確認し、別照会でも RG 不在を確認した。補助の実稼働 RBAC 一覧は CLI 引数の誤りで取得できなかった。修正した照会では撤去後の残存割当 0 件、閲覧可能な専用 RG の Activity Log に成功した割当書き込みは 0 件で、実稼働中の一覧とは区別する。実データ・SQL 接続・Stamp 本体や既存資産は対象外。実行証跡 `files/hdq-20261205t0141z-e82a/live-run.jsonl` の SHA-256 は `229ad45d509ff6b600366472cf1d73e6806054268a54c828113d0d538655f1d1`。

#### Stamp 全体の非変更検証（2026-12-05 12:00–12:06 JST）

- **対象と差分**: 固定した CLI 既定、候補 `dbt-20261204t1152z-bc6c`、東日本、Slot 240、`Standard_ZRS`、既存 Entra ユーザーを使用。Blob／Service Bus の名前利用可、候補 RG 不在、必要 Provider 登録済み、閲覧可能な VNet 2 件に Slot 240 との重複なし。ネットワーク全体の照合・予約ではない。
- **修正と検証結果**: 当初の Provider validate ではモジュール出力の `reference()` が解決できず、ネットワークの検証が省略された。Private Endpoint の 3 接続先 ID を作成前に確定できる形に変更し、依存順を明示した。2 Stamp のオフライン評価では各 49 件と自身の 3 接続先を確認。修正後は `azd provision --preview --no-state --no-prompt`、独立の ARM Provider validate、完全 Provider what-if のすべてに合格し、省略・警告なし。期待した型と ID の **49 件がすべて `Create`**、範囲外の差分なし。確認できる設定と 8 件のテナント別ロール束縛を照合した。
- **作成後に残る点**: what-if は 8 RBAC の `principalType`、Premium の `sku.tier` と Service Bus の空ネットワーク規則を省略して返す。テンプレートの指定は確認済みで、実効設定は空 Stamp で読み戻す。閲覧可能な Policy 22 件と、組織強制の West US 2 向け Service Bus `allLogs` 定義・既定値が既存証跡と一致。Defender の追加設定、Policy の遅延適用、テナント側の処理は what-if から判定しない。
- **証跡**: ARM SHA-256 `e7578afe5e36774dab6e8046309144adca3a20a302ea9a9ab20d074d19fadce7`。`files/stamp-preflight-20261205/.azure/deployment-plan.md` のみを非変更の `Validated` とした。検証後も候補 RG は不在で、作成・変更・削除やデータ面アクセスは行っていない。§7 と単体試験の配備範囲は変更しない。

### 11.2 実機試験の合格条件（別承認）

**Slot 240 は未予約（2026-12-05 13:13–13:14 JST）**: 固定した CLI コンテキストで ARM のサブスクリプション `Microsoft.Network/networkManagers` GET（`2025-05-01`）は 0 件、次ページなし。Azure Resource Graph でも当該サブスクリプションで Network Manager／IPAM プールは 0 件。候補 RG は不在で、閲覧できる 2 VNet は `10.241.240.0/24` と重複しなかった。リポジトリには台帳での予約要件があるが、台帳の場所・管理者の記載は見つからなかった。これは他スコープや組織台帳の重複なしを意味しない。ネットワーク管理者による照合と、この Stamp への `/24` の予約記録が実配備前に必要。依頼には対象サブスクリプション、東日本、Stamp 名、Slot 240／`10.241.240.0/24`、専用 VNet（ピアリングなし）、試験期限を添える。Slot の変更・予約や Azure の変更はしていない。

**承認受領・開始保留（2026-12-05 14:27 JST）**: 利用者は、固定候補への Slot 240 の予約と、この節の空 Stamp の作成・撤去を承認した。承認は予約の完了を示すものではない。その後の非変更照会では、対象サブスクリプションのタグ 2 件と閲覧可能な継承を含む Policy 割当 22 件のメタデータ／パラメーターに台帳への手掛かりはなく、閲覧できる VNet 2 件のアドレス空間にも IPAM プールの割当参照はなかった。[サブスクリプションの Network Manager 接続](https://learn.microsoft.com/en-us/rest/api/networkmanager/subscription-network-manager-connections/list?view=rest-networkmanager-2025-03-01)は 0 件（全 1 ページ）、候補 RG は不在。正式な台帳へのアクセス経路が未特定のため、予約・配備とも開始していない。`dbt-20261204t1152z-bc6c` 向けに `10.241.240.0/24` を試験と撤去確認の終了まで確保したことを示す、台帳の予約記録またはネットワーク管理者の確認が必要。

#### 空 Stamp の実行計画（承認済み）

**空 Stamp のアドレス管理条件の更新（2026-12-05 14:38 JST）**: 利用者はこの試験の台帳管理・予約を不要とした。台帳は作らず、予約済みとも扱わない。Slot 240 は変更せず、ピアリングや外部ネットワークとの接続がない専用 VNet に限定する。対象サブスクリプションの ARM 一覧で閲覧可能な VNet 2 件に `10.241.240.0/24` との重複はなく、候補 RG は不在。この判断は組織の他のネットワークや後続試験には適用せず、Azure Policy 等の制御は変更しない。

**直前確認（14:40–14:43 JST）**: 3 種の非変更検証に再合格。封印した ARM と解決済み入力は §11.1 の候補と一致し、Provider what-if は専用 RG 内の 49 件の `Create` のみ。Storage／Service Bus の名前は利用可。東日本の Compute 使用／上限は全体 24/101 vCPU、Edsv6 系列 0/100 vCPU。観測・撤去はこの Mac の専用監視プロセスが担当する。作成要求前に終了の UTC 時刻を記録し、絶対期限を延長しない。Mac の停止や Azure 認証の失効は自動撤去を妨げ得るため、撤去完了は ARM の不在確認まで確定しない。

**配備・初回読み戻し停止・撤去完了（2026-12-05 14:44–15:08:43 JST）**: 14:43:59 JST（`2026-12-05T05:43:59Z`）に `dbt-20261204t1152z-bc6c-empty-20261205` の作成要求を 1 回送信し、ARM 配備は `Succeeded` となった。HorizonDB（構成・Entra 専用）と VNet／2 サブネットの読み戻しに通過した後、Private Endpoint／Private DNS の初回照合 `first_readback()` が `Private DNS link or records mismatched` で停止した。当時の実装は 4 ゾーンと個別条件（VNet リンク先、リンク完了状態、自動登録無効、A レコード有無、PE NIC IP 一致）を単一例外にまとめていたため、`files/stamp-empty-live-20261205/live-run.jsonl`（SHA-256 `aff85157d69090901f774e80e48b377af0b53a2f22b1ebb879fe75727b554458`）には停止したゾーン・個別条件の内訳が残っていない。`initial-controls.json` は未作成で、中間・24 時間後の Defender／Policy 観測、UAMI／RBAC 照合、データ面試験には進んでいない。停止後ただちに自動撤去へ移行し、15:05:31 JST に専用 RG `rg-edi-horizondb-database-per-tenant-dbt-20261204t1152z-bc6c` の棚卸し 28 件・ロック 0 件・説明不能リソース 0 件を確認、15:05:35 JST に RG 削除を送信、15:08:43 JST に RG と主要 4 リソース（Storage、Service Bus、HorizonDB、VNet）の不在および残存リソース 0 件・直接 RBAC 0 件を ARM で確認して終了した。12/06 までの観測予定は取り消し済みで、同じ配備は再送しない。

**4 ゾーン期待値の整理と読み戻し改善（2026-12-05 JST）**:
- **4 ゾーンの期待値**: 単一ステージの `deployments/database-per-tenant/infra/network.bicep` は 4 つの Private DNS ゾーン（`privatelink.horizondb.azure.com`、`privatelink.blob.core.windows.net`、`privatelink.servicebus.windows.net`、`privatelink.servicebus.azure.net`）すべてについて専用 RG 内の作成、`vnet-{suffix}` への `virtualNetworkLinks/link-{suffix}`（`registrationEnabled: false`、`provisioningState: Succeeded`、`virtualNetworkLinkState: Completed`）、および 3 つの Private Endpoint の `privateDnsZoneGroups/default` への登録を宣言する。一方、Azure Private Endpoint の DNS ゾーン統合が `A` レコードを自動作成するのは対象サブリソースの `privateLinkResources.requiredZoneNames` に含まれるゾーンのみである。東日本の単一パーティション Premium Service Bus（`premiumMessagingPartitions: 1`）では `GET {bus}/privateLinkResources?api-version=2024-01-01`（`groupId == "namespace"`）の `requiredZoneNames` が `["privatelink.servicebus.windows.net"]` のみを返すため、`privatelink.servicebus.azure.net` は VNet リンクと `privateDnsZoneGroups` 構成を持ちつつ `A` レコードが 0 件となる。旧 `first_readback()` は `privateLinkResources` を参照せず 4 ゾーンすべてに非空の `A` レコードを要求していた（ただし 15:05 JST の実機停止ログ自体はゾーン別の内訳を記録していないため、当時の実機状態とコード上の設計不整合は区別して扱う）。
- **読み戻し・診断ログの改善**: [`snapshot-storage-controls.py`](../deployments/database-per-tenant/scripts/snapshot-storage-controls.py) に `service_bus_required_zones()`、`private_dns_readback()`、`PrivateDnsMismatchError`、および任意の `--stamp-slot` 指定を追加し、[`test_snapshot_storage_controls.py`](../deployments/database-per-tenant/tests/test_snapshot_storage_controls.py) の単体テスト（15 件）で検証した。Service Bus の `privateLinkResources.requiredZoneNames`（先頭 `/` を欠く ARM 応答 ID の正規化を含む）を先に読み、`sql`・`blob`・`requiredZoneNames` 内の Service Bus ゾーンでは非空の IPv4 `A` レコードと PE NIC IP（`/28` 内）の一致を必須とし、`requiredZoneNames` 外の静的リンク済み Service Bus ゾーン（`privatelink.servicebus.azure.net`）では PE ゾーングループ登録・VNet リンク先・`Succeeded`/`Completed`・`registrationEnabled: false` に加えて `A` レコード 0 件（`aRecordsExpected: false`）を確認する。全 4 ゾーンについて個別条件（`vnet_link_target_mismatch`、`vnet_link_not_completed`、`auto_registration_enabled`、`a_records_paginated`、`invalid_a_record_entry`、`missing_expected_a_records`、`unexpected_a_records_for_unrequired_zone`、`a_record_ip_mismatch`）を判定し、`run-empty-stamp.py` の `first_readback()` から成否とも `private_dns_readback` イベントに全 4 ゾーンの診断内訳を記録する。

**再試験 `r2`（`dbt-20261204t1152z-bc6c-empty-20261205-r2`、2026-12-05 16:07–16:30 JST）**:
- **4 ゾーン読み戻しと初期トポロジー検証に実機合格**: 直前の 3 種の非変更検証（49 件の `Create` のみ、前後とも RG 不在、`preview-result-e7578afe5e36.json` SHA-256 `da1299476f6a3c74919e967079092488e30d5852f0047a74d33ff76c3f63d86b`）に合格後、16:07:20 JST（`07:07:20Z`）に配備を開始し 16:26:57 JST（`07:26:57Z`）に `private_dns_readback` が `ok: true`（`serviceBusRequiredZones: ["privatelink.servicebus.windows.net"]`、4 ゾーンすべて `failedConditions: []`、3 PE の IP `10.241.240.4`/`5`/`6` と A レコード完全一致）で通過。続く `initial_topology_verified`（`07:27:03Z`、`private_endpoints: 3, dns_zones: 4, identities: 10, roles: 8`）と `snapshot-storage-controls.py` の `initial-controls.json` 採取（SHA-256 `c1ee7b770ed479f01743004183a43dec8eefcdeae9d8ef90b780835b6a5f0b0b`）も実機で成功した。
- **実機応答に合わせた観測条件の整合と自動撤去**: `r2` のランナー側 `observation("initial")` は、(1) Service Bus `networkRuleSets/default` で `publicNetworkAccess: "Disabled"` 時に Provider が `defaultAction` を `"Allow"` に正規化する既知挙動（§7 の P2 messaging 証跡と同一）および組織 Policy `setByPolicy-MCAPSGovernance` の `audit` カテゴリが `False` で返る点、(2) Defender `datascanners/storageDataScanner` が作成直後から `200 OK`（`status: "observed"`、`scanner.properties: {}`）を返す点の 2 箇所で停止し、16:30:23 JST（`07:30:23Z`）に自動撤去（`teardown_verified`、`live-run.jsonl` SHA-256 `6e35129ae3857a4b397c1b41944d4d3f044d75e41999079192e4575193393d4a`）を完了した。

**再試験 `r3`（`dbt-20261204t1152z-bc6c-empty-20261205-r3`、2026-12-05 16:48 JST 開始〜2026-12-06 16:55 JST 24 時間最終観測合格・自動撤去完了）**:
- **初回・中間・24 時間最終統制観測のすべてに実機合格**: 実機応答に合わせて `run-empty-stamp.py` の `observation()` を整合（Service Bus は `publicNetworkAccess == "Disabled"` かつ `trustedServiceAccessEnabled is False`・IP/VNet ルール空を必須とし `defaultAction in ("Deny", "Allow")` を許容、`setByPolicy-MCAPSGovernance` は `allLogs` 相当の有効ログまたは `audit` を確認、Defender は `"not_found_at_snapshot"` と `"observed"` をともに許容）し、`test_snapshot_storage_controls.py`（15/15 合格）で回帰テストを追加。直前の 3 種の非変更検証（`preview-result-e7578afe5e36.json` SHA-256 `71a04760e19354663b7518658cebb3719bd0a4e11cde7f50ddae19e0313dc618`）に合格後、16:48:59 JST（`07:48:59Z`）に配備を開始し、17:08:37 JST（`08:08:37Z`、`PT19M38.7S`）に ARM `Succeeded`。17:08:47 JST（`08:08:47Z`）に `private_dns_readback`（`ok: true`、全 4 ゾーン `failedConditions: []`）、17:08:55 JST（`08:08:55Z`）に `initial_topology_verified`（`private_endpoints: 3, dns_zones: 4, identities: 10, roles: 8`）、17:09:02 JST（`08:09:02Z`）に `controls_observed`（`phase: "initial"`, `defender: "observed"`, `bus_diagnostics: 1`）、22:48:42 JST（`13:48:42Z`）に `controls_observed`（`phase: "interim"`, `defender: "observed"`, `bus_diagnostics: 1`）、および翌日 16:51:34 JST（`2026-12-06T07:51:34Z`、Storage 作成時刻 `2026-12-05T07:50:26.6821704Z` から 24 時間＋60 秒後）に `controls_observed`（`phase: "final"`, `defender: "observed"`, `bus_diagnostics: 1`）と `observation_finished`（`management_plane_only: true`）がすべて合格した。
- **封印証跡と自動撤去完了**: `files/stamp-empty-live-20261205-r3/` に `initial-controls.json`（SHA-256 `43fcec017a85428d28414e8f8ad6b8a801d91dd989ee2276ac2f1678f1b1c8f5`）、独立 CLI 検証 `cli-snapshot-verify.json`（SHA-256 `bb5e66e2a8cea447411ca99b8a7376f78433abeaf4b11055eedaf0aa5733d831`）、`interim-controls.json`（SHA-256 `93b890352650fb90156ba20e2eea56dec57cea03e9594822d2154cb93668d05a`）、`final-controls.json`（SHA-256 `552a4963cc95af43e9d1cfb6fc88506fbb756332c8046d356977e5240e25a1d0`）を保存。2026-12-06 16:51:38 JST（`07:51:38Z`）に `cleanup_inventory`（`known_resources: 31, locks: 0`）を照合して RG 削除を送信し、16:55:49 JST（`07:55:49Z`）に `teardown_verified`（`group_absent: true, deleted: true, residual_resources: 0, residual_roles: 0`、`live-run.jsonl` SHA-256 `477edebc320aeccebc09580489be215a2ba04f9fb71593098ad8ad63057615c5`）およびサブスクリプション deployment `dbt-20261204t1152z-bc6c-empty-20261205-r3` の削除まで完了した。

- **対象と開始条件**: 東日本の `dbt-20261204t1152z-bc6c`、Slot 240、`Standard_ZRS`、既存 Entra 管理者、専用 RG の 49 宣言リソースに限定する。絶対期限と観測・撤去の担当を固定してから開始する。直前に既定サブスクリプション／テナント／管理者、RG 不在、閲覧可能な VNet とのアドレス重複なし、名前・割当・操作権限、封印した ARM と入力を再照合し、Provider validate と完全 what-if が警告・省略・範囲外差分なしの 49 件の `Create` のときだけ 1 回適用する。既存の組織ポリシーは維持する。SQL 接続・DB ブートストラップ・Blob 操作・メッセージ操作、合成データを含む一切の投入、実行ホスト、公開経路、例外措置、再適用は承認対象外。
- **最大 30 時間**: 配備要求を `T0` とし、`T0+1h` までに ARM の `Succeeded` と初回読戻しを確定する。HorizonDB の構成・Entra 専用、Storage と Service Bus の認証・公開無効、3 PE の対象と `Approved`、4 DNS ゾーンと VNet リンク／`privateLinkResources.requiredZoneNames` に整合した A レコード、A/B の UAMI 10 個とスコープ付き RBAC 8 件を照合する。初回、`T0+6h` 前後、Storage の ARM 作成時刻から **24 時間以降**かつ `T0+28h` までに設定を比較する。[Defender の保護開始には新規アカウント作成から最大 24 時間](https://learn.microsoft.com/azure/defender-for-cloud/defender-for-storage-rest-api-enablement)を見込む。`T0+28h` で観測を打ち切り、最後の 2 時間は撤去と確認に確保する。
- **空のまま確認する項目**: Storage の公開アクセス・共有キー・匿名アクセス無効、`resourceAccessRules`／`bypass`／`defaultAction`／IP・VNet ルール、Defender の継承／追加 RBAC の主体・範囲・条件、アップロード検知用 Event Grid システムトピック、PE／DNS／サブネット NSG の追加差分を管理プレーンで照合する。スキャン結果向け Event Grid や診断設定はアップロード検知と分け、閲覧できるカテゴリ・宛先を記録する。Service Bus の `allLogs` は組織強制の既知の West US 2 宛と照合し、転送の再承認は求めない。組織側だけで見える結果・警報の処理／保持と、データ面の到達性・実効権限は未確認とし、スキャンを発火させない。
- **打切りと撤去**: 配備失敗・初回読戻しの時間切れ・想定外の公開経路・説明できない権限／ネットワーク例外／転送・必須項目の読取不能・費用超過見込みで打ち切る。期限内に期待する遅延設定を確認できなければ未合格とし、延長しない。成否を問わず、進行中の当該配備があれば承認範囲で停止して終端を確認し、正確な RG ID・Stamp タグ・資産一覧を照合して撤去する。削除対象は専用 RG とそこで当該 Stamp に紐づくと確認できる資産だけ。帰属不明・ロック・削除不能は記録し、範囲を広げない。ARM で RG と主要 ID、別照会で残存資産・閲覧可能な直接 RBAC を確認し、読取不能と不在は区別する。共有 RLS、既設ブローカー、共有監査先、組織の設定、RG 外のサービス管理 ID／割当は変更しない。
- **費用候補（USD、30 時間）**: 2026-12-05 の [Azure Retail Prices API](https://learn.microsoft.com/rest/api/cost-management/retail-prices/azure-retail-prices) で、東日本の HorizonDB `0.206406 × 2/h`、Service Bus Premium 1 MU `0.9275/h`、公開 Global の Standard Private Endpoint `0.01 × 3/h`。この 3 項目は 30 時間で `41.11`。Private DNS 4 ゾーンは保守的に 1 か月分 `2.00`、DB データ／ログと無料枠超過バックアップを各 100 GB と仮置きし `1.73`（東日本 `0.301724`／`0.12`/GB/月、730 時間換算）、Defender Standard Node は参考 `0.40`（東日本 `0.0134/h`）。主要項目は **約 USD 45–46**。空の Blob には保管・スキャン対象データを置かず、少量の操作費、課金の丸め、Policy／Defender の追加課金と診断取り込みには余裕をみて **USD 60 を運用上限候補**とする。税・契約差・外部宛先の実課金は未確認。この額や時刻の記録は Azure の強制上限・自動停止ではない。

**Storage／Service Bus の読み戻し**: [管理プレーン採取ツール](../deployments/database-per-tenant/scripts/snapshot-storage-controls.py)で初回・中間・最終に同じ対象を採取する。以下は配備後の手順。`SUBSCRIPTION_ID` と `TENANT_ID` は §11.1 の固定値、`RECEIPT_DIR` はリポジトリ外の非公開ディレクトリとする。

```bash
umask 077
python3 deployments/database-per-tenant/scripts/snapshot-storage-controls.py \
  --subscription "$SUBSCRIPTION_ID" --tenant-id "$TENANT_ID" \
  --stamp dbt-20261204t1152z-bc6c --suffix atvlnzzmmtuhk --location japaneast \
  --blob-sku Standard_ZRS --stamp-slot 240 > "$RECEIPT_DIR/storage-initial.json"
```

`--stamp-slot` を指定すると 3 つの Private Endpoint と 4 つの Private DNS ゾーン（Service Bus `privateLinkResources.requiredZoneNames` とゾーン別リンク／A レコード診断を含む）も同時に照合・記録する。最終は `--final` を追加し、別ファイルへ記録する。この指定は Storage の ARM 作成時刻から 24 時間未満、または Defender 設定が読み取れない場合に非ゼロで終了する（初回・中間の Defender `404` は `not_found_at_snapshot` として記録し、無効の証明にしない）。権限エラー・範囲の不一致・ページ未完了を空の結果として扱わない。Storage の ACL、継承を含む account／Blob service／4 コンテナーの RBAC 条件、Event Grid システムトピックのソース、Defender のスキャン結果設定、Storage／Blob 診断と Service Bus 診断を並べて照合する。出力は観測証跡であり、組織による例外・診断先の妥当性、Event Grid の下流経路や実効権限、HorizonDB／サブネット NSG の照合、期限の管理は別。読み戻しに成功してもデータ投入の許可にはならない。

#### 合成データによる受け入れ（別承認）

空 Stamp の観測と撤去を完了しても、合成データ試験は開始しない。別途、配備とデータ面の対象・期限・閉域の管理／実行ホスト・必要な ID 割当を確定する。A/B の ID や管理 ID を実行ホストに混在させない。実データは対象外。

- **分離**: 両テナントでまず各自の Entra DB ログイン、Blob の書込／読取、Queue の送信／受信が成功することを確認する。同じ閉域経路で資格情報を固定したまま相手側へ向け、A→B と B→A の DB `CONNECT`、Blob 列挙／取得／書込、Queue 送信／受信を拒否することを確認する。DNS・通信・認証取得の失敗だけでは越境拒否の証跡にしない。
- **EDI と保存**: 同一の合成業務キーを両テナントで使い、受領、原本保管、適用、Outbox、ACK をそれぞれ完走させ、再配信でも業務効果が重複せず他方へ副作用がないことを確認する。Blob の確認は対象プレフィックス、Cool／Cold ルール、削除なしの構成照合まで。実データ保持、WORM、アーカイブ復元、30／120 日の実移行は合格扱いにしない。
- **終了**: 試験 ID、結果、明示的な拒否応答、診断先の照合結果を記録する。期限または停止条件に達した場合は試験を止め、承認済みの一時資産だけを撤去し、対象 ID の不在を確認する。共有 RLS 環境、既設ブローカー、共有監査先は変更しない。

## 実行チェック

- [x] ワークスペースの調査、公式ガイダンス参照、設計と候補構成を記録。
- [x] 対象と予算を確認し、Policy・クォータ情報の取得範囲と残存リスクを記録。
- [x] 実装と非変更の Azure 検証について承認取得。
- [x] P1 の Azure 検証対象である `azure.yaml` と `infra/` を実装し、この計画を `Ready for Validation` に更新。
- [x] azure-validate: 対象の検証チェック完了と証跡記録、`Validated` への更新。
  - [x] 1. AZD Installation
  - [x] 2. Schema Validation
  - [x] 3. Environment Setup
  - [x] 4. Authentication Check
  - [x] 5. Subscription/Location Check
  - 対象外: 6. Aspire Pre-Provisioning Checks（Aspire なし）
  - [x] 7. Provision Preview（azd および完全な ARM 差分）
  - [x] 8. Build Verification（Bicep）
  - 対象外: 9. Docker Build Context Validation、10. Package Validation（アプリなし）
  - [x] 11. Azure Policy Validation（CLI で照会、ARM Provider validation 通過）
  - 対象外: 12. Aspire Post-Provisioning Checks（Aspire なし）
- [x] azure-deploy から実配備・再適用を実行し、判定、片付け結果、未完の項目を記録。
