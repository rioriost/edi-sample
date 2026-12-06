# P3 synthetic audit verification

For the current sample subscription, use the [HorizonDB audit notice queue](sql-queue/README.md) for application notifications. The Blob and Service Bus sections describe alternative transports.

This offline check covers the EDI business-audit metadata in
[design §9.3](../../../docs/horizondb-edi-design.md#93-監査監視インシデント対応).
The sample has five interleaved records from two synthetic tenants, including
transport ACKs and a manual reconciliation of an `UNKNOWN` outcome.

Run from the workspace root with Python 3 (standard library only):

```sh
python3 -B labs/p3/audit/verify_audit.py labs/p3/audit/fixtures/manifest.json labs/p3/audit/fixtures/evidence.json
python3 -B -m unittest discover -s labs/p3/audit
```

Both inputs are UTF-8 JSON arrays, at most 4 MiB each, with 1–4096 records in
order. `sequence` is a JSON integer, starting at 1 and increasing by one across
the entire export, not per tenant. Extra or missing fields and duplicate JSON
keys are rejected.

| Input | Exact fields and value forms |
|---|---|
| Manifest | `sequence`, `record_sha256` (64 lowercase hex characters) |
| Evidence | `sequence`; `actor_id`, `tenant_id`, `trace_id`, `message_id`, `mapping_version_id`, `certificate_version_id` (canonical lowercase version-4 UUIDs); `ack_id`, `approval_id` (same UUID format or `null`); `message_sha256` (64 lowercase hex characters); `old_state`, `new_state` (`LEASED`, `APPLIED`, `SENDING`, `TRANSPORT_CONFIRMED`, or `UNKNOWN`) |

`record_sha256` is the SHA-256 of the entire evidence record, including its
sequence, serialized as ASCII JSON with sorted keys, compact `,`/`:` separators,
and no trailing newline. File whitespace and object-key order do not affect
the digest. A successful comparison returns 0. Gaps, duplicates, reordering,
extra or missing records, invalid metadata, and digest mismatches fail with a
nonzero status. Diagnostics do not print input paths, values, fields or digests.

Use an independently trusted manifest; do not generate it from the evidence
being checked. This proves correspondence to that manifest, not where the
metadata came from, whether transitions were authorized, or whether the
manifest was altered. Only synthetic identifiers and hashes belong in these
files; never insert real payloads or secrets. No production exporter, Azure
Monitor integration, or immutable storage/WORM is implemented or verified.

## Offline reconciliation status

`evaluate_reconciliation.py` uses only the v1 aggregate from
[`004_reconciliation.sql`](export/db/004_reconciliation.sql). A trusted
collector, separate from the exporter and tenants, supplies the observation
envelope; the aggregate function alone does not include observation time.
Using the [restricted reconciler login](export/db/README.md#local-reconciliation-health-p3-plan-10)
in a fresh read-only transaction, obtain the two fields in **one** SQL
request and save the single JSON result as UTF-8 (no column headings or row
wrapper). Use the database statement start, not a time attached to a cached
result, so collection delay counts toward freshness:

```sql
SELECT jsonb_build_object(
    'observedAtUtc', to_char(statement_timestamp() AT TIME ZONE 'UTC',
                             'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
    'aggregate', edi_p3_audit_export.reconciliation_health()
);
```

```sh
python3 -B labs/p3/audit/evaluate_reconciliation.py observation.json 2026-11-28T08:00:00Z 60
python3 -B -m unittest discover -s labs/p3/audit
```

Arguments are `OBSERVATION.json AS_OF_UTC MAX_BACKLOG_AGE_SECONDS`. Supply
`AS_OF_UTC` from a trusted evaluation clock independently of the snapshot;
the example time is for a synthetic observation. Both observation and as-of
times use `YYYY-MM-DDTHH:MM:SS[.ffffff]Z` (optional one to six fractional
digits); the aggregate's non-null `oldestUnverifiedEventAtUtc` must use
exactly six fractional digits, as returned by SQL. The age limit is `0`
or a decimal integer of up to 12 digits without leading zeros. The file
limit is 4 KiB. Only the exact envelope and aggregate fields are accepted;
counts are nonnegative PostgreSQL `bigint` values.

The observation cannot come from the future or be more than five minutes
old at `AS_OF_UTC`, including when there is no backlog. The four event
states must sum to `sourceEvents`; a backlog timestamp is required exactly
when there are unassigned, pending, or inconsistent events, and it cannot
be later than the observation. Invalid inputs take precedence over alerts.
On a valid observation, any inconsistent event, inconsistent batch, or
orphaned assignment alerts first; otherwise the oldest observed backlog
event alerts only when its age at `AS_OF_UTC` is **strictly greater** than the
limit. This age is a hint from a snapshot, not commit lag or live backlog.

The only output is one stdout JSON line with the two string fields
`status` and `reason`; there is no input data or diagnostic output on stderr.

| Exit | `status` | Allowed `reason` codes |
|---|---|---|
| 0 | `healthy` | `within_limits` |
| 1 | `alert` | `reconciliation_anomaly`, `backlog_age_exceeded` |
| 2 | `invalid` (undetermined) | `invalid_arguments`, `invalid_as_of_time`, `invalid_backlog_limit`, `unreadable_observation`, `oversized_observation`, `invalid_json`, `duplicate_json_key`, `invalid_envelope`, `invalid_observation_time`, `invalid_aggregate`, `invalid_schema_version`, `invalid_counts`, `mismatched_totals`, `invalid_backlog_time`, `future_observation`, `stale_observation`, `future_backlog_time` |

The evaluator does not query the database, make network calls, collect or
authenticate evidence, or check independent source integrity or Blob/WORM
contents. It neither schedules monitoring nor sends or verifies on-call
notifications.

## One-shot local reconciliation collector

`collect_local_reconciliation.py` runs the aggregate read and evaluation
together against the disposable PostgreSQL 17 lab. Use the existing
`edi_p3_reconcile_runner` login and its aggregate-only grant, an absolute
path to a trusted `psql`, and the lab's private, same-owner Unix socket
directory (port 5432). Run the collector as the non-root lab owner:

```sh
python3 -EsB labs/p3/audit/collect_local_reconciliation.py \
  /absolute/path/to/psql "$SOCKET_DIR" 60
```

The collector does one bounded read-only transaction in `edi_p2`, ignores
ambient libpq settings, and neither loads a password nor prompts for one.
It evaluates the database statement timestamp against the host UTC clock
after collection. The output and exit codes match the offline evaluator.
Missing or unsafe socket paths, connection or SQL failures, a timeout, or
an unexpected capture report `invalid` (exit 2), never `healthy` or a
ledger `alert`. No aggregate, SQL stderr, or credential is printed or
written to an observation file.

This is a local rehearsal, not an authenticated Azure capture or a
production scheduler. It does not configure a regional route, send an
alert, or record an on-call ACK.

## Local notice staging

For a disposable fixture, use a separate, dedicated mode-0700 directory
owned by the lab user on the local filesystem. Keep one directory per
fixture and backlog threshold:

```sh
python3 -EsB labs/p3/audit/stage_local_reconciliation.py \
  "$NOTICE_DIR" /absolute/path/to/psql "$SOCKET_DIR" 60
sqlite3 -readonly "$NOTICE_DIR/reconciliation-notices.sqlite3" \
  'SELECT notification_id, reason, opened_utc, closed_utc FROM notices ORDER BY opened_utc;'
```

Each invocation runs the same one-shot collector and records its result in
a local mode-0600 SQLite file before emitting the same verdict. Repeated
signals reuse the open notice for that reason across processes. An
`invalid` collection stages `collector_unavailable` separately and leaves
existing audit notices open. The next valid collection closes the collector
notice. Only a valid `healthy` observation closes open audit notices; a
later recurrence gets a new synthetic notification ID. `closed_utc` is
the resolving sample's start time, not a delivery or ACK. Closed notices
are retained.

Staging records only synthetic IDs, fixed reason codes, and UTC times.
`last_sample.started_utc` is the latest committed sample start in the
local clock and can be inspected separately; out-of-order samples cannot
close or reopen notices. An unsafe state path, a failed transaction, or
an out-of-order sample returns `invalid` and does not report a healthy
verdict.
Nothing is sent to Azure or to a recipient, and no receipt is accepted or
fabricated. This is not a production outbox or proof of regional delivery.

### Read-only local notice handoff

```sh
python3 -EsB labs/p3/audit/read_local_reconciliation_notices.py "$NOTICE_DIR"
python3 -EsB labs/p3/audit/read_local_reconciliation_notices.py "$NOTICE_DIR" --after "$CURSOR"
```

Each read returns at most 16 `notices` in opening order. Each item contains
only `notificationId` and a fixed `reason` code. Closed episodes are included
so a short-lived alert is not lost between reads. `after` is the last returned
ID (unchanged for an empty page); `hasMore` describes that read snapshot.
Use `after` to continue only once the previous page has been durably handled
by the consumer. Repeating an earlier cursor can repeat IDs; reading does
not mark any notice delivered or acknowledged.

The reader opens an existing local state file read-only. Missing or unusable
state and invalid or unknown cursors return `invalid` (exit 2), not an empty
successful page. Run the staging command once with the current version to
add the ordering index to an existing lab state file. Run the heartbeat
check separately; an empty page does not mean audit or collection health.

### Local recipient inbox rehearsal

Give the recipient its own mode-0700 directory on the same local machine:

```sh
python3 -EsB labs/p3/audit/receive_local_reconciliation_notices.py "$NOTICE_DIR" "$RECIPIENT_DIR"
```

The recipient pulls one bounded page from the read-only source and commits
the notice IDs, reasons, and local receipt times in
`reconciliation-inbox.sqlite3` (mode 0600). Its last committed row is the
cursor: a failed page advances nothing, and restarting after a successful
commit does not add another receipt for those IDs. A bound inbox refuses a
different source or a replaced source file. Use `hasMore` to determine
whether there was another page at read time.

A row proves only receipt by the separate local process. Both stores
are accessed as the same OS user; this is not authenticated delivery,
a human ACK, a notification scheduler, or evidence of Azure residency.
The [Infrastructure CI](../../../.github/workflows/infra-ci.yml)
`rust-evidence` job runs the disposable SQL harness, including the
revoked collector read and separate inbox, using the same pinned
PostgreSQL 17 tools as the recovery rehearsal.

### Brokerless append-only notice feed rehearsal

Use separate, absolute, mode-0700 directories owned by the lab user for the
staged notices, publisher journal, feed, and recipient inbox. From separate processes:

```sh
python3 -EsB labs/p3/audit/pull_reconciliation_notices.py publish "$NOTICE_DIR" "$FEED_JOURNAL" "$FEED_DIR"
python3 -EsB labs/p3/audit/pull_reconciliation_notices.py read "$FEED_DIR"
python3 -EsB labs/p3/audit/pull_reconciliation_notices.py read "$FEED_DIR" --after "$CURSOR_JSON"
python3 -EsB labs/p3/audit/pull_reconciliation_notices.py receive "$FEED_DIR" "$RECIPIENT_DIR"
```

The publisher confirms at most one record per invocation. Each record contains
only `notificationId` and `reason`. It links from `start.json` or
`after-<previous-notification-id>.json`, so the reader can follow exact names
without listing or ordering file timestamps. The publication is create-only;
a retry verifies the same bytes at the same name before advancing the local
journal. Conflicting bytes stop publication. Keep the source, journal, and
feed together for the lifetime of the stream and do not mix publisher routes in
one journal.

The monitor reads up to 16 records without source or journal access. `read`
does not record a receipt; pass its JSON `after` value back as `CURSOR_JSON`
only after handling the full page. `receive` instead writes notification IDs,
reasons, and UTC receipt times to a separate private SQLite inbox and resumes
from the last two committed IDs. A failed page advances nothing. Keep a
separate recipient directory per feed. Missing the next link means only that
no next record was observed; monitor collection and publication liveness
separately.

Check the publisher and direct-pull recipient independently of the collector:

```sh
python3 -EsB labs/p3/audit/check_local_reconciliation_heartbeat.py --publisher "$FEED_JOURNAL" 60
python3 -EsB labs/p3/audit/check_local_reconciliation_heartbeat.py --recipient "$RECIPIENT_DIR" 60
```

Each check reads the start time of the last successfully committed poll from
the existing journal or inbox. A successful empty poll refreshes it; a failed
write, failed read, or regressed clock does not. Use separate limits for the
two schedules. A current heartbeat does not prove that the backlog is clear,
the other process is working, or a person received the notice. An empty
publisher poll does not contact the Blob service. This is a local read-only
check, not a scheduler or remote alert service.

This is a credential-free filesystem rehearsal in the existing P3 unit and
PostgreSQL CI jobs. It is not locked WORM, authenticated monitor delivery, or
an on-call ACK. A live candidate needs a separately reviewed domestic,
private storage container, storage policies and log destinations, distinct
Entra identities for publication and monitoring, a retention window that
keeps links through monitor recovery, and a real authenticated same-ID ACK.
Do not use the already retained WORM labs for this feed. This alternative
does not change mandatory Service Bus diagnostics or the EDI business queue.

[`blob_reconciliation_notices.py`](blob_reconciliation_notices.py) implements
the same feed contract for the pinned Azure Blob SDK. The caller must pass the
approved dedicated account, stream ID, and the checked Private Endpoint IPv4
(`account`, `ledgerId`, `privateIp`), plus explicit managed identity client IDs.
The dedicated container is always `p3-audit-notices`. SDK requests use a
direct HTTPS pool at that IP with the canonical Blob name for `Host`, SNI and
certificate verification. There is no unpinned route or proxy fallback.
Publication uses separate create and readback identities, `If-None-Match: *`,
and exact content verification before advancing the journal. Polling uses only
bounded GETs by exact name and treats only `BlobNotFound` as absence.
Both durable cursors bind the private IP in addition to the account and stream.
The publisher journal also binds the two publisher-side client IDs, and the
inbox binds the monitor client ID. A changed binding is refused before any
SDK request. A route or identity change, including an older journal without
the identity binding, needs an independently reviewed cursor handoff rather
than automatic adoption or deletion. Azure SDK requests and failed-page
retry are covered by the existing Blob contract CI step without Azure.

#### One-shot Blob publisher and monitor

Only after separate runtime approval, ARM and private-client checks, and
the live authorization canary, launch each process once with its own
approved profile and independently supplied SHA-256 of the exact profile
bytes. Use a single-link, owner-only `0600` regular file at an absolute path,
and absolute `0700` state directories owned by each runtime user. Do not
give the monitor the publisher identities or access to its source or journal.

```sh
python3 -EsB labs/p3/audit/blob_notice_runtime.py publish \
  "$PUBLISH_PROFILE_PATH" "$APPROVED_PUBLISH_PROFILE_SHA256"
python3 -EsB labs/p3/audit/blob_notice_runtime.py receive \
  "$MONITOR_PROFILE_PATH" "$APPROVED_MONITOR_PROFILE_SHA256"
```

| Profile | Fields |
|---|---|
| Both | `version: 1`, `mode`, `expiresAt` (approved UTC seconds), `target` with exact `account`, `ledgerId`, `privateIp` |
| `publish` | `publisherClientId`, `readbackClientId`, `sourceDir`, `journalDir` |
| `receive` | `monitorClientId`, `inboxDir` |

Supply no credential values. The trial assumes VM IMDS, not an overridden
managed-identity endpoint, federated credential, or local developer login.
The commands check the expiry and clock before each new Blob request and
before recording successful progress. They cannot recall an in-flight
request. If a conditional create succeeded before expiry but was not yet
verified, the next independently authorized run reads that same object
before advancing; it does not overwrite or create a second object.

Each result contains only a count and `hasMore` (at most one published
notice or 16 committed receipts). Nonzero exit means no successful poll
was reported. Continue with the same bound state only under an active
approval. These commands do not configure or attest residency, attach
identities, schedule polling, or record human ACK.

#### Separate Linux poll and health timers

The [systemd units](systemd/) are opt-in for the approved trial, not part of
Blob foundation or role assignment. Install the same approved app and pinned
SDK environment at `/opt/edi-audit-notices`, owned by root and not writable
by the service user. Install the four exact unit files in the system unit
directory. Activate `publish` on the publisher host only and `receive` on a
separate monitor host only; putting both identities on one VM does not
isolate VM IMDS.

On each host create only its unprivileged `edi-notice-<role>` user and
private `/var/lib/edi-notice-<role>` directory. Place that role's approved
`0600` `profile.json` there. The publisher's `journalDir` and the monitor's
`inboxDir` must be below their respective writable directory. The publisher
reads the collector's existing local state; the monitor never sees it.
Root places only `EDI_NOTICE_PROFILE_SHA256=<independently approved digest>`
in `/etc/edi-audit-notices/<role>.env` (`0600`, not writable by the worker).
No secret values or overrides belong there. VM egress and IMDS isolation
remain separate prerequisites; these units do not apply network policy.

After live scope, private transport and authorization checks pass, reload
systemd and start `edi-notice-poll@<role>.timer` and
`edi-notice-health@<role>.timer` for this window. Do not enable them at boot.
Use separate timers, not `Requires=` or `PartOf=` between them: stopping
the poll must leave the health check running. A oneshot poll may run for up
to 30 seconds before systemd starts termination, then repeats 10 seconds
after it becomes inactive. The no-network health service repeats every
5 seconds after it becomes inactive and cannot write app state. Both timers
have 1-second accuracy. Neither retries concurrently with itself.

The read-only health command can also run directly as the corresponding
service user:

```sh
python3 -EsB labs/p3/audit/blob_notice_runtime.py health \
  "$ROLE" "$PROFILE_PATH" "$APPROVED_PROFILE_SHA256"
```

It verifies the same profile, source (publisher only), Blob stream and
identity binding before accepting a heartbeat. Exit `1` means missing or
more than 60 seconds old; exit `2` means invalid state or approval. A current
heartbeat says the local poll committed; it does not prove that the audit
backlog cleared or any recipient received it. Treat startup with no
committed poll as missing, not healthy. The original collector needs its
own independent check. An external approved observer must detect an absent
host or missing checker output; the host's timer and journal alone cannot
detect their own host outage. Stop both timers before stopping their services
at the end of the approved window. Do not restart or extend an expired trial
by changing the host clock or profile.

#### Off-host check for missing health results

The [external watchdog](notice_external_watchdog.py) is an opt-in one-shot
from a **separate failure domain**. It uses only an already approved private
management route. It does not open SSH ports, change egress policy, install a
server, or require access to Blob, the notice inbox, or system logs. Each host
must expose a separate pinned Ed25519 host key and private IPv4 address.

On each approved host, configure a dedicated `edi-notice-probe` account
with no app group membership, sudo, journal access or managed identity use.
Allow only the watchdog's reviewed public key from its fixed observer IP.
Restrict the key and server to public-key authentication, no forwarding,
no TTY or user startup hooks, and this one forced command with the role
fixed by the administrator (`publish` on the publisher host only):

```text
/usr/bin/python3 -EsB /opt/edi-audit-notices/labs/p3/audit/notice_host_probe.py publish
```

The forced command rejects other SSH requests. It uses read-only systemd
properties; it never invokes a worker or reads the health service's
output or state. It accepts a checker exit result only if the expected
timer is running and its most recent trigger is at most 15 seconds old
and has a corresponding completed checker. An expired sample, an inactive
timer and an unhealthy checker are not healthy; a missing or ambiguous
readback is not treated as an empty successful result. The host reply
contains only version, role and a fixed reason code.

The approval is a `0600` exact JSON file independently pinned by SHA-256:
`version: 1`, `expiresAt` (UTC seconds), `identityFile` (an absolute `0600`
SSH key path in a private `0700` directory), and `publish` and `receive`
objects with `address` and `hostKey` (`ssh-ed25519 BASE64` without comment).
The key belongs to the observer, never to the worker or on-call operator.
No key material or host-specific profile is checked into source control.

```sh
python3 -EsB labs/p3/audit/notice_external_watchdog.py \
  "$WATCHDOG_APPROVAL_JSON" "$APPROVED_WATCHDOG_PROFILE_SHA256"
```

Use the approved independent scheduler to run this command and alert on
nonzero exit **or missing watcher output**. Each host has a separate
7-second SSH deadline, strict host-key checking, no SSH agent and no
fallback endpoint. Failure of one target doesn't skip the other during
the approved window. `probe_unavailable` means that no authenticated
result arrived; SSH configuration, connectivity and host failure are not
distinguished. This does not check the collector's application health or
prove that a notice reached the operator. SSH authenticates the approved
host, not the integrity of a compromised host. End the schedule and revoke
the temporary probe authorization after the window. Live management-route
approval and end-to-end testing are separate.

For the [HorizonDB SQL publisher](sql-queue/README.md#別ホストからの発行監視任意),
use the separate `sql-publish` approval and health timer, not the Blob
publisher or receiver probe.

#### Separate operator ACK evidence

The [offline verifier](oncall_ack.py) checks one separately signed ACK
against the committed monitor inbox, without changing the inbox or starting
delivery. For an authorized trial, an independent custodian pins the
approval file's exact SHA-256 after reviewing the run, notice and signer.
The approved key must belong to the authenticated on-call person, not a
publisher, monitor or CI service. The monitor never holds the signing key.

| File | Exact fields |
|---|---|
| Approval | `version: 1`, `runId` (UUIDv4), `target` (`account`, `ledgerId`, `privateIp`), `monitorClientId`, `inboxDir` (absolute private path), `notificationId`, `reason`, `signerId` (nonzero UUID), `signerPublicKey` (`ssh-ed25519 BASE64` without comment), `notBefore`, `expiresAt` (UTC seconds) |
| ACK | `version: 1`, `approvalSha256`, `notificationId`, `reason`, `receivedAtUtc`, `acknowledgedAtUtc` (both UTC with exactly six fractional digits) |

Use the notice ID, reason and receive timestamp from the committed inbox,
not the publisher status. The operator confirms the notice and signs the
ACK bytes independently: ASCII JSON with sorted keys, compact separators
and one trailing newline, using OpenSSH namespace `edi-p3-audit-oncall-ack`.
The verifier requires absolute paths to private, owner-only `0600` copies
of the approval, ACK and signature and uses `/usr/bin/ssh-keygen` locally.

```sh
# On the approved operator's machine, using their own protected signing key:
ssh-keygen -Y sign -n edi-p3-audit-oncall-ack -f "$OPERATOR_KEY" "$ACK_JSON"

# On the approved verification machine, with separately supplied approval digest:
python3 -EsB labs/p3/audit/oncall_ack.py \
  "$APPROVAL_JSON" "$APPROVED_ACK_SCOPE_SHA256" "$ACK_JSON" "$ACK_SIGNATURE"
```

The receive and ACK timestamps must be ordered within the approved window
and not later than the verifier's time. The verifier binds the signature to
that exact approval and receipt, on the pinned Blob stream and monitor ID.
Run verification before the window expires; retain the result and signed
evidence separately from the stream. Verification does not issue another
ACK. The verifier trusts the approved monitor's private inbox and local
clock. The signature proves possession of the approved key, not who
physically used it or when; the signed time is the operator's assertion.
Custody, authenticated operator presence, timing and actual live receipt must
be established separately. Synthetic signatures are not delivery evidence.
The [PostgreSQL and Blob rehearsal](export/db/README.md) connects both
original notice IDs to this verifier through a network-free SDK fixture.
For the [HorizonDB SQL queue](sql-queue/README.md#当番-ack-の分離検証), use
a separately approved SQL receipt and the SQL signature namespace.

#### Read-only Azure storage prerequisite

The [isolated azd/Bicep foundation](../audit-notice-feed/) defines the
dedicated storage and Private Link resources, with no grants or runtime.
For a separately approved Japan East trial, use the exact dedicated
`rg-edi-horizondb-p3-notice-feed` account ID (`stp3notice` plus its 13-character
suffix), owner tag, UTC expiry, and independently reviewed digests for
the three diagnostic inventories and the account's Defender settings:

```sh
python3 -EsB labs/p3/audit-notification/check_blob_scope.py \
  "$APPROVED_ACCOUNT_ID" "$APPROVED_OWNER" "$APPROVED_EXPIRY" \
  "$APPROVED_ACCOUNT_DIAGNOSTICS_SHA256" "$APPROVED_BLOB_DIAGNOSTICS_SHA256" \
  "$APPROVED_DEFENDER_SHA256" "$APPROVED_SCAN_DIAGNOSTICS_SHA256"
```

The foundation check uses up to 14 ARM GETs only. It requires a Japan East `Standard_ZRS`
account with infrastructure encryption, no public or Shared Key access, and no
network bypass. It verifies the approved `blob` Private Endpoint, its single
NIC in `snet-endpoints` (`10.76.16.0/27`), and the dedicated DNS zone with one
VNet link, no public DNS fallback on that link, and one account A record
matching the NIC's IPv4 address. It also checks the non-public
`p3-audit-notices` container, absence of object replication, and the diagnostic
settings at the storage account, `blobServices/default`, and
`Microsoft.Security/defenderForStorageSettings/current` scopes. The last is a
[separate diagnostic setting for scan results](https://learn.microsoft.com/azure/defender-for-cloud/advanced-configurations-for-malware-scanning#set-up-logging-for-malware-scanning);
a `ScanResults` export can exist even if the first two inventories are empty.
Missing, unreadable, paginated, duplicated, or changed inventories fail closed.
It returns the checked NIC address as `privateIp` and does not retrieve the
destination workspace.

Each diagnostic pin is the SHA-256 of the separately reviewed complete `value` array,
sorted by lowercased ARM `id` and encoded as compact ASCII JSON with sorted
object keys (`sort_keys=True`, `separators=(",", ":")`, `ensure_ascii=True`, no
trailing newline). Pin `[]` only when governance approved an empty inventory;
do not use current readback as its own approval.

The Defender pin uses the same canonical encoding for an object with
exactly `id`, `name`, `type`, and the complete `properties` from the exact
account's `Microsoft.Security/defenderForStorageSettings/current` ARM GET
(`2026-09-01`). An unreadable or changed response and incomplete enablement
block the prerequisite. Automated removal, including `BlobSoftDelete`,
is incompatible with this append-only feed. The separate custom Event Grid
topic for scan results [requires public access](https://learn.microsoft.com/azure/defender-for-cloud/advanced-configurations-for-malware-scanning#set-up-event-grid-for-malware-scanning)
and is not part of this private profile. It is not the service-managed
Event Grid system topic that triggers scans. This check neither changes
Defender settings nor proves that the scanner has finished onboarding,
where sensitive data or results are processed, or what automation can
consume them.

Confirm each destination's region, retention, and access and review security
alerts, scan-result routes, and automatic responses with the governance
owner. In the subscription's Defender for Cloud environment settings, check
**Continuous export** separately; an empty subscription automation list
does not establish the absence of the account's `ScanResults` setting,
tenant-level connectors, or first-party alert processing. Repeat the
account checks after policy evaluation and Defender onboarding,
then again before data-plane use; Azure documents [up to 24 hours for
subscription-level Defender to protect new accounts](https://learn.microsoft.com/azure/defender-for-cloud/defender-for-storage-infrastructure-as-code-enablement#enable-defender-for-storage-by-using-infrastructure-as-code).
An empty diagnostic list does not rule out a later policy deployment or
Defender traffic. ARM confirms the configured route, not actual DNS
resolution or TLS from a private client, effective roles, retention, or
human receipt. It is not deployment approval.
The existing credential-free ARM CI fixtures include this prerequisite.

#### Private-client DNS and TLS probe

After a fresh ARM check, run this from the separately approved private client,
using the checked `privateIp` and the same approved account ID and expiry:

```sh
python3 -EsB labs/p3/audit-notification/check_blob_transport.py \
  "$APPROVED_ACCOUNT_ID" "$CHECKED_PRIVATE_IP" "$APPROVED_EXPIRY"
```

The OS resolver must return only the checked IPv4 address. The probe connects
directly to that address with the canonical Blob hostname as TLS SNI and
verifies the certificate name and installed trust chain. It rejects mixed
answers, custom `SSL_CERT_FILE`/`SSL_CERT_DIR` overrides, and TLS below 1.2.
DNS, TCP and TLS share a 10-second budget, shortened by approval expiry.
This sends no HTTP request, credential, or notification. Repeat on each
approved runtime network; success does not prove public access denial,
data-plane authorization, or subsequent SDK request success. Pass the same
checked IP into the SDK target; the SDK does not re-resolve the Blob hostname.

#### Read-only Azure role prerequisite

For a **separately approved** identity and grant stage, append
`--access-pins "$APPROVED_ACCESS_PINS_JSON"` to the `check_blob_scope.py`
command. The pin object contains `createRoleId` and `readRoleId` (custom role definition GUIDs),
plus `publisher`, `readback` and `monitor` objects, each with its own `clientId`
and `principalId`. Use independently approved pins, not IDs copied from the
configuration being checked. The foundation does not create these roles or
identities; use the [separate access stages](../audit-notice-feed/README.md#separate-identity-and-grant-stages).

The checker verifies the exact three direct grants on `p3-audit-notices`.
The publisher has only [`blobs/add/action`](https://learn.microsoft.com/rest/api/storageservices/put-blob#permissions);
the two readers have only [`blobs/read`](https://learn.microsoft.com/azure/role-based-access-control/conditions-authorization-actions-attributes#azure-blob-storage-actions-and-suboperations),
with a `2.0` condition that excludes `Blob.List`:

```text
!(ActionMatches{'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read'} AND SubOperationMatches{'Blob.List'})
```

The custom roles are assignable only in the dedicated resource group. The
checker rejects unapproved direct container grants and any higher-scope grant
for one of the pinned principals returned by ARM. `roleBindings: verified`
attests the ARM configuration, not effective permissions or an exact-name ACL:
the readers can read known names in this container, so do not mix streams
requiring different authorization. Verify that inheritance and group membership
do not grant broader rights. On the approved private route, prove new-object
creation and reads separately from denials of publisher read/overwrite/delete,
reader create/delete, and listing, using synthetic data only.

#### Synthetic authorization canary

Only after separate live authorization, successful `roleBindings` readback,
and the private-client probe, run this once on the approved private client:

```sh
python3 -EsB labs/p3/audit/blob_notice_canary.py \
  "$APPROVED_ACCOUNT_NAME" "$CHECKED_PRIVATE_IP" "$APPROVED_FRESH_RUN_UUID" \
  "$APPROVED_EXPIRY" "$PUBLISHER_CLIENT_ID" "$READBACK_CLIENT_ID" "$MONITOR_CLIENT_ID"
```

The approved run ID is a fresh UUIDv4. The canary creates one synthetic record
under `_p3-authz-canary/<run-id>/`, outside the notice key space. The readback
and monitor identities must read the exact payload and ETag. Ten negative
controls must return `403 AuthorizationPermissionMismatch` except publisher
overwrite, which must return `403 UnauthorizedBlobOverwrite`. A timeout, lease,
missing object, or `If-Match` failure is not a permission denial. For each
identity the canary requests at most one list page of one object in the approved
scratch prefix. Each overwrite/delete control uses the created object's ETag.

The tool stops on the first unexpected result and leaves artifacts for
inspection. Do not retry an uncertain create or reuse the run ID. There is no
automatic cleanup. A separately authorized custodian can inventory and remove
only `canary.json`, `forbidden-readback.json`, and `forbidden-monitor.json` in
that run's prefix. An unexpectedly successful write can leave one of the
`forbidden-*` objects behind.
Each operation and the final receipt are checked against the approved expiry
and a 60-second run budget; an in-flight request cannot be recalled. Success
is limited to these identities, operations and container; it does not prove
on-call delivery or ACK.

### Dedicated queue retry rehearsal

[`transfer_reconciliation_notices.py`](transfer_reconciliation_notices.py)
defines the publisher and Peek-Lock settlement boundaries for the candidate
`p3-audit-notices` queue. The transport must map the stable notification UUID
to `MessageId` and the fixed reason to the entire ASCII body. The module
does not construct a client, obtain a token, or connect to Azure.

The publisher reads staged notices without modifying them. It sends at most
one per call and advances its private SQLite checkpoint only after the send
operation reports broker acceptance. If the broker accepts but the response
or checkpoint write fails, retry sends the same ID and body. The journal
refuses a different namespace or source file. On receipt, the inbox commits
the ID, reason and UTC receipt time before running the completion operation.
An identical redelivery completes without another receipt or a changed
timestamp; a failed write, malformed notice, or conflicting reason for a
stored ID does not complete the message.

The existing unit and PostgreSQL CI commands exercise these boundaries with
an in-memory broker, independent of any broker deduplication window. Broker
acceptance, an inbox receipt, and a human ACK are distinct. A live test still
needs a verified private route and separate Entra identities, an approved
recipient, and monitoring for messages lost to expiry or dead-lettering.

[`servicebus_notices.py`](servicebus_notices.py) connects those boundaries to
the [pinned Python Service Bus SDK](../../../adapters/servicebus/requirements.txt).
Its one-shot `publish_to_service_bus` and `receive_from_service_bus` functions
take a namespace, a caller-owned token credential and `private_endpoint_ipv4`.
The authorized runner must take the address from the current `--private`
ARM readback for that namespace and supply separate queue-scoped Entra
identities. The adapter rejects DNS results other than that one IPv4
address, dials that address on TCP 5671, and checks the connected peer before
TLS while retaining the canonical namespace for SNI and certificate
verification. An empty publisher does not resolve or dial. The adapter
does not discover credentials, use SAS, provision a queue, select a
recipient, or send a human ACK. It receives one message at a time in
Peek-Lock mode without prefetch. After an unknown send or settlement
outcome, retry with the same state directories.

The existing Infrastructure CI Service Bus SDK step includes
`python -B -m unittest discover -s labs/p3/audit -p test_servicebus_notices.py`.
It creates real SDK links and AMQP message objects, replaces broker
operations and DNS with fixtures, and denies socket connections. The
fixtures check the SDK's numeric dial target and canonical TLS server name
without a live handshake. They do not verify Private Link, Entra
assignments or service-side behavior. See
[Service Bus Private Link connectivity](https://learn.microsoft.com/azure/service-bus-messaging/private-link-service)
and
[Service Bus transfer and settlement semantics](https://learn.microsoft.com/azure/service-bus-messaging/message-transfers-locks-settlement).
The separate [azd/Bicep candidate](../audit-notification/) defines the
queue, private networking, and role scopes without a worker or recipient.

### Independent local heartbeat check

After the first scheduled sample is expected to have committed, run this
from a separate process as the same lab user:

```sh
python3 -EsB labs/p3/audit/check_local_reconciliation_heartbeat.py "$NOTICE_DIR" 60
```

Set the heartbeat limit independently of the backlog threshold; it must
cover the collection cadence and completion budget. The checker reads only
the committed sample start from the existing local database and compares it
with current UTC. It returns `heartbeat_missing` or `heartbeat_overdue`
(exit 1) if no sample has been staged or its age strictly exceeds the
limit. Invalid state, a future timestamp, or an inaccessible database
returns exit 2. A `heartbeat_current` result (exit 0) means the staging
loop is active within its budget, **not** that the SQL read or audit ledger
is healthy. An invalid SQL read can still commit an active
`collector_unavailable` notice and a fresh heartbeat. The checker invokes
no SQL client or delivery service and does not create the SQLite database,
advance the heartbeat, or record any notice. It does not install a
production scheduler.
