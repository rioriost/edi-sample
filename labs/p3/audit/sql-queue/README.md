# HorizonDB を使った監査通知サンプル

対象は Japan East のサンプル DB と、その閉域接続が利用できるワーカー。組織の Activity Log は従来どおり専用監査テナントへ送られる。アプリはその宛先を参照しない。EDI 監査の集計から生成する通知について、Service Bus、通知用 Blob、Functions の追加配備は不要。

| 処理 | 保存先と再試行時の動き |
|---|---|
| collect | 既存の `edi_p3_audit_export.reconciliation_health()` を読み、DB の同じスナップショット時刻を基準に滞留を判定する。応答がない場合は `psql` のタイムアウトで失敗させる。同じ障害が続く間はホスト上の SQLite に同じ通知 ID を保持し、DB が読めないときも `collector_unavailable` を記録する。 |
| publish | 通知 UUID と固定理由を `edi_notice.enqueue` に渡す。DB のコミット応答後にローカルのカーソルを進める。再送された ID と理由が一致すれば成功し、同じ ID に異なる理由があれば失敗する。送る通知がない場合も、同じキュー、書込可能な接続、`enqueue` の実効実行権限を確認してから成功時刻を更新する。 |
| receive | 別の DB ロールで未受領行を `FOR UPDATE SKIP LOCKED` で1件取り、同じトランザクションで受領時刻を記録する。ロールバックすれば再取得できる。ここでの受領は DB 内の処理結果で、人への通知や外部 API 呼出しは行わない。 |

## 実行

リポジトリのルートで実行する。Python 3 と PATH 上の psql を使う。既存の監査 DDL と集計関数があるサンプル DB に、キュー用スキーマを一度インストールする。下記の `PGSERVICE` 名は例。各サービスは同じ DB と writer の FQDN を指定し、Azure では同一テナントの Entra ID、Private Endpoint、信頼する CA を使う。接続資格情報は既存の認証手順で供給する。publisher と receiver は事前に用意した別々の非管理者ロール。collector は既存の集計専用権限を使う。

```sh
PGSERVICE=edi-notice-owner psql -X -w -qAt \
  -v publisher="$PUBLISHER_ROLE" -v receiver="$RECEIVER_ROLE" \
  -f labs/p3/audit/sql-queue/install.sql
```

出力された UUID を `QUEUE_ID` として保持する。専用の永続ディスク上で、非 root のワーカーユーザーが所有するステージ用とカーソル用のディレクトリを用意する。同じ DB・収集条件で同じディレクトリを使い続ける。

```sh
mkdir -m 700 "$NOTICE_DIR" "$JOURNAL_DIR"
entry=labs/p3/audit/sql_queue_notices.py
PGSERVICE=edi-reconciler python3 -EsB "$entry" collect "$NOTICE_DIR" 60
PGSERVICE=edi-notice-publisher python3 -EsB "$entry" publish "$NOTICE_DIR" "$JOURNAL_DIR" "$QUEUE_ID"
PGSERVICE=edi-notice-receiver python3 -EsB "$entry" receive "$QUEUE_ID"
```

3コマンドは独立して繰り返し実行する。collect の終了値は正常 0、滞留等の検知 1、収集・記録異常 2。シェルの `&&` で後段を止めない。publish は1件ずつ処理し、`hasMore` で残件を返す。receive の `receipt: null` はその時点で受領可能な行がなかったことを示す。DB 停止中は発行と受領が止まり、ワーカーの永続ディスクが残っていれば復旧後に再送できる。ホスト自体の停止には別の監視が必要。DB コミット後に受信プロセスが停止した場合も受領行は DB に残る。外部配信を追加する場合はその副作用にも通知 ID による重複排除が必要。

空振りの発行で DB 応答がない、キュー ID が違う、接続が読取専用、または `enqueue` の実行権限がない場合は終了値 2 とし、カーソルと最終成功時刻を更新しない。確認のための通知は書き込まない。`check_queue` のない旧スキーマでは空振りが失敗する。このサンプルは新規の隔離 DB に導入する前提で、既存 DB に `install.sql` を再適用しない。

### 発行のローカル死活確認

発行と同じユーザーで、別プロセス・別スケジュールから実行する。旧版から切り替える場合は、現行の発行 CLI で一度成功してから監視を開始する。

```sh
python3 -EsB "$entry" publisher-health "$NOTICE_DIR" "$JOURNAL_DIR" "$QUEUE_ID" 60
```

DB 接続・資格情報は不要。確定済みの成功時刻と、指定したキュー ID・通知元ファイルのパスと同一性を読み取り専用で照合する。60 秒以内は終了値 0、未記録か 60 秒超過は 1、キューや通知元の不一致・未来の成功時刻等は 2。成功時刻の新しさを示すだけで、DB の現在の死活、当番の受領、ホスト全体の停止は別途監視する。

### 別ホストからの発行監視（任意）

既に承認済みの閉域管理経路と、発行ホストとは別の障害ドメインにある監視側を使う。この手順は監視だけを追加し、発行や受領を起動せず、SSH ポートや Azure の設定も変更しない。

発行ホストでは、アプリを `/opt/edi-audit-notices` に root 所有かつ発行ユーザーから変更不可で配置する。発行と同じ非 root の `edi-notice-publish` ユーザー、同じ絶対パスの `0700` 状態ディレクトリ（`/var/lib` などホーム外）、同じキュー ID を使う。root のみが変更できる `/etc/edi-audit-notices/sql-publish.env`（`0600`）に `EDI_NOTICE_SOURCE_DIR`、`EDI_NOTICE_JOURNAL_DIR`、`EDI_NOTICE_QUEUE_ID` を設定する。DB の資格情報は入れない。[SQL 専用のユニット](systemd/)をファイル名のまま `/etc/systemd/system/` に配置し、再読込後に `edi-notice-sql-health.timer` だけを開始する。自動起動には登録しない。チェックは約 5 秒間隔で、ネットワーク接続・状態更新を行わない。

SSH の制限、鍵の管理、固定監視元 IP は[既存の外部監視手順](../README.md#off-host-check-for-missing-health-results)と同じ。発行ホストの専用 `edi-notice-probe` アカウントには発行状態・DB 資格情報へのアクセスを与えず、強制コマンドを SQL 専用の `sql-publish` にする。

```text
/usr/bin/python3 -EsB /opt/edi-audit-notices/labs/p3/audit/notice_host_probe.py sql-publish
```

監視側で `0600` の承認 JSON を用意し、正確なバイト列を独立した SHA-256 で固定する。`version: 1`、`expiresAt`（UTC 秒）、`identityFile`（監視ユーザー所有の `0700` ディレクトリ内の `0600` の鍵の絶対パス）、`sql-publish`（`address` は承認済みのプライベート IPv4、`hostKey` は固定 Ed25519 公開鍵）のみを指定する。Blob 用の `publish`・`receive` は含めない。

```sh
python3 -EsB labs/p3/audit/notice_external_watchdog.py --sql-publish \
  "$WATCHDOG_APPROVAL_JSON" "$APPROVED_WATCHDOG_PROFILE_SHA256"
```

15 秒以内に発火した SQL 専用タイマーに対応する成功結果だけを正常とする。SSH 応答なしはホスト停止と経路障害を区別しない。これは発行だけの確認で、収集・受領・当番 ACK の監視ではない。

監視ホストで systemd を使う場合は、既存スケジューラーの代わりに [監視側のユニット](systemd/) `edi-notice-sql-watchdog.service` と `.timer` を配置できる。アプリは発行ホストと同じ `/opt/edi-audit-notices` に root 所有で配置する。非 root の `edi-notice-observer` が所有する `/var/lib/edi-notice-observer`（`0700`）に `approved.json` と監視鍵を置く。root のみが変更できる `/etc/edi-audit-notices/sql-watchdog.env`（`0600`）には承認済みの `EDI_NOTICE_WATCHDOG_SHA256` だけを置く。ユニットの再読込後に `edi-notice-sql-watchdog.timer` を開始し、自動起動には登録しない。初回は約 5 秒後、以降は各実行の終了から約 10 秒後。実行が 10 秒を超えると終了処理を開始し、失敗後も次回を予定する。

承認済みの外部収集先で、監視ホストの `edi-notice-sql-watchdog.service` が出す JSON を監視する。異常・不明の判定に加え、**新しい判定が届かない場合も警報**にする。信頼できるホスト・ユニット・実行 ID で照合し、同じ実行の再送や期限切れの記録は新着と数えない。欠落期限は実行間隔・タイムアウト・転送遅延を踏まえて決める。監視ホスト上の journal だけではホスト自身の停止やログ転送障害を検出できない。試験終了時は監視側と発行側のタイマーを停止してから各サービスを止め、一時的な監視鍵の許可を取り消す。

外部経路のない別々のローカル VM で発行 VM の強制停止を検出した。別の隔離試験では、systemd が SSH 切断中も監視を再実行し、復旧を報告した。タイマー停止後に外から結果の欠落を検出する試験も実施した。実環境の経路・ログ転送・欠落警報は別途確認する。

### 独立した収集先での結果欠落判定

承認済みの収集先で、転送元を認証し、監視ホストの機器 ID と元の journal 時刻を保持する。以下は転送済み journal を読み取り専用で照合する例。`OBSERVER_MACHINE_ID` は収集結果から自動採用せず、承認済みの監視ホストに紐付ける。`RESULTS_JSONL` は収集側だけが書ける場所に新規作成する。

```sh
journalctl --directory "$FORWARDED_JOURNAL_DIR" --quiet --no-pager --lines=64 \
  --output=json --output-fields=_MACHINE_ID,_SYSTEMD_UNIT,_SYSTEMD_INVOCATION_ID,_TRANSPORT,MESSAGE \
  "_MACHINE_ID=$OBSERVER_MACHINE_ID" "_SYSTEMD_UNIT=edi-notice-sql-watchdog.service" \
  "_TRANSPORT=stdout" > "$RESULTS_JSONL"
```

取得が成功した場合だけ、収集側の現在時刻（UTC、小数点以下最大 6 桁）を `AS_OF_UTC` として次を実行する。30 秒はローカル演習の例であり、実運用では転送遅延を含めて承認する。取得失敗も警報とし、古いファイルで代用しない。

```sh
python3 -EsB labs/p3/audit/check_sql_watchdog_results.py \
  "$RESULTS_JSONL" "$OBSERVER_MACHINE_ID" "$AS_OF_UTC" 30
```

正しい監視ホスト・ユニットの最新結果だけを元の記録時刻で判定する。期限内の正常は `0`、空・期限超過・直近実行の異常は `1`、出所不一致、未来時刻、同一実行の内容や時刻の不一致、不正な JSON は `2`。同じ実行の再送は有効期限を延長しない。結果が届かない間も独立したスケジューラーから判定を続け、`1` と `2` の両方を警報にする。収集・転送の認証や警報配信はこのコマンドの範囲外。

#### 認証付き転送のローカル演習

リポジトリのルートで、Python 3 と `openssl` を使う。演習は `127.0.0.1` の一時ポートだけで相互 TLS 接続を行い、送信側と収集側は互いの試験用証明書だけを信頼する。鍵とスナップショットは作業ディレクトリ内の専用ディレクトリに置き、終了時に削除する。共有設定・資格情報は使わない。

```sh
python3 -EsB -m unittest discover -s labs/p3/audit -p 'test_check_sql_watchdog_results.py' -v
```

`edi-notice-sql-watchdog.service` の stdout に対応する journal JSONL 1 件を合成する。認証した監視側から受け取ったバイト列を既存の判定 CLI に渡すと `0` / `watchdog_result_current`。同じ機器 ID を名乗る別鍵の監視側と、別鍵の収集先はどちらも TLS 認証で拒否され、保存結果は変わらない。転送を止めたまま元の記録時刻から実時間で 3 秒を超えると、収集側は `1` / `watchdog_result_overdue` を返す。試験のスキップは確認済みとは扱わない。

通信と判定は実行するが、journal レコードは合成であり、同一ホスト上での演習に限る。systemd・journald の実転送設定、別ホストの障害分離、承認済み経路の認証、外部警報配信は実証していない。クラウドや実際の通知先には接続せず、常設サービスも追加しない。

## 当番 ACK の分離検証

DB の受領記録は当番の確認とは別。承認済みの試験では、受領者とは別の担当者が、正しい DB・キューで対象通知の確定済み受領を読み戻す。新規の隔離 DB で、接続を承認した専用ロール（所有者・発行・受領ロールの権限を継承しない）に、キュー所有者が次の権限だけを付与する。インストーラーはこの付与を自動では行わない。既存の DB に `install.sql` を再適用しない。

```sh
PGSERVICE=edi-notice-owner psql -X -w -v ON_ERROR_STOP=1 -v receipt_reader="$RECEIPT_READER_ROLE" <<'SQL'
BEGIN;
GRANT USAGE ON SCHEMA edi_notice TO :"receipt_reader";
GRANT EXECUTE ON FUNCTION edi_notice.read_receipt(uuid, uuid) TO :"receipt_reader";
COMMIT;
SQL
```

読取ロールの接続で次を実行する。`RECEIPT_JSON` は、実行する非 root ユーザーが所有する `0700` のディレクトリ（シンボリックリンク不可）内の未使用の絶対パスにする。指定した通知 ID 1 件の確定済み受領だけを新規の `0600` ファイルに保存する。既存のパスは上書きせず、未受領・ロールバック・別キューなどで照会が失敗した場合はファイルを作らない。テーブルの直接参照、通知の追加や受領更新の権限は与えない。

```sh
PGSERVICE=edi-notice-receipt-reader python3 -EsB "$entry" read-receipt \
  "$QUEUE_ID" "$NOTICE_ID" --output "$RECEIPT_JSON"
```

成功時（終了値 `0`）は標準出力に何も出さない。失敗時は JSON のエラーを出力するので、標準出力のリダイレクトで受領ファイルを作らない。独立した承認者は、取得元の DB とキュー、通知 ID・理由・受領時刻、当番の本人性と公開鍵を照合する。そのうえで、保存ファイルを加工せずバイト列の SHA-256 を `receiptSha256` とし、承認 JSON 自体の SHA-256 を検証者へ別経路で渡す。

| ファイル | 必須フィールド |
|---|---|
| 承認 | `version: 1`、`runId`・`queueId`・`notificationId`（UUIDv4）、`reason`、`receiptSha256`、`signerId`（非ゼロ UUID）、`signerPublicKey`（`ssh-ed25519 BASE64`、コメントなし）、`notBefore`・`expiresAt`（UTC、秒精度） |
| ACK | `version: 1`、`approvalSha256`、`notificationId`、`reason`、`receivedAtUtc`・`acknowledgedAtUtc`（UTC、小数点以下 6 桁） |

当番は受領を実際に確認してから、ASCII JSON（キー順に整列、区切りに空白なし、末尾に改行 1 個）で ACK を作成し、自身が管理する鍵で署名する。検証側は承認期限内に、各証跡の読み取り専用コピー（絶対パスの `0600` 通常ファイル）を使う。

```sh
ssh-keygen -Y sign -n edi-p3-audit-oncall-ack-sql -f "$OPERATOR_KEY" "$ACK_JSON"
python3 -EsB labs/p3/audit/oncall_ack.py --sql-receipt \
  "$APPROVAL_JSON" "$APPROVED_ACK_SCOPE_SHA256" "$ACK_JSON" "$ACK_SIGNATURE" "$RECEIPT_JSON"
```

オフライン検証では、受領ファイルのハッシュ、キュー・通知 ID、理由、受領時刻、承認期間と署名がすべて一致した場合だけ `verified` を返す。DB や通知先への接続は行わない。受領ファイルの出所は独立承認を信頼し、署名は承認鍵の使用を証明するが、本人性や署名時刻を単独では証明しない。隔離 PostgreSQL と試験鍵で検証済み。実当番の受領や ACK を実証するものではない。

2 件を同じ試験の証跡として判定する場合、独立した承認者は `version: 1`、`runId`、`queueId`、`notices` の 4 フィールドを持つ試験承認 JSON を用意する。`notices` のキーは `backlog_age_exceeded` と `collector_unavailable` のみ。各値は、元の `notificationId`（互いに異なる UUIDv4）と個別承認の `approvalSha256` を含む。試験承認自体の SHA-256 を別経路で取得し、承認・ACK・署名・受領の順で両組を渡す。すべて実行者所有の `0600` 通常ファイルの絶対パスにする。

```sh
python3 -EsB labs/p3/audit/oncall_ack.py --sql-run "$RUN_APPROVAL_JSON" "$APPROVED_RUN_SHA256" \
  "$BACKLOG_APPROVAL" "$BACKLOG_ACK" "$BACKLOG_SIGNATURE" "$BACKLOG_RECEIPT" \
  "$COLLECTOR_APPROVAL" "$COLLECTOR_ACK" "$COLLECTOR_SIGNATURE" "$COLLECTOR_RECEIPT"
```

両方の承認が判定時に有効で、各組の実行・キュー・通知 ID と理由が承認済みの試験範囲に一致するときだけ、両方を含む `verified` を返す。片方だけ、別試験の組み合わせ、受領の入れ替えに成功判定は出さない。個別署名と同じく、実際の配信や独立した監視ログ収集は別途実証する。

## 再現試験

`bash labs/p3/audit/export/db/test-export-ledger.sh` は、使い捨ての PostgreSQL 17 上で実際に発生させた監査滞留・集計権限喪失の通知を使用する。セットアップは [監査台帳の手順](../export/db/README.md)を参照。別セッションから未確定・ロールバック済みの受領が見えず、照会失敗時にファイルが残らないことを検証する。確定後は従来の標準出力とバイト単位で一致するファイルを上書きせずに保存し、DB 停止中に元の 2 通知の ACK を個別と一括の両方で検証する。不正な試験範囲・通知の欠落・受領ファイルの入れ替えは拒否し、再起動後の読戻しは停止前と一致する。発行監視も DB 停止と `enqueue` の権限喪失を検査する。

## Azure 上の隔離サンプル

[監査 DDL ラボ](../../audit-ddl/README.md)の azd/Bicep を、承認された
`edi-horizondb-p3-notice-sql` 環境で使う。`identities` は専用 RG と別 ID
9 個だけを作成する。各工程を独立に Provider 検証し、`sql` で署名済み
クライアントと検証済み CA を準備したあと一時 HTTPS を閉じる。SQL を始める
前に、同じ RG の writer、Private Endpoint/DNS、実効 NSG、VM に公開 IP
がないこと、Entra 専用の認証と ID の対応を ARM で確認する。既存 WORM
や通知用 Blob／Service Bus は対象に含めない。

承認済みの構成 JSON（`writer`、`private_endpoint_ipv4`、`tenant_id`、
9 ID の `identities`）から
[`notice_bundle.py`](../../audit-ddl/scripts/notice_bundle.py) で閉域 VM 用の
Run Command スクリプトを生成する。最初の `phase` は `preflight`（読取のみ）。
新規 DB であることと、接続の TLS 1.3 を確認した場合に限り、別実行の
`phase: apply` で合成試験を一度実施する。配布元は Run Command の管理経路
のみ。トークンを引数や証跡に残さず、受領を DB 所有者とは別の receiver
で実行し、DDL の所有者で受領行を独立照合する。試験用に同じ VM へ ID を
付けるためホスト間の ID 隔離や本番当番 ACK の証跡にはしない。
