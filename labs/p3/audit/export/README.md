# P3 audit batch transfer lab

The worker consumes the narrow native P3 audit capture, not the separate
synthetic UUID manifest format. A disposable PostgreSQL 17 migration assigns
committed rows to a durable, exclusive batch identity. The same pending batch
is reissued until acknowledged. The worker writes a fixed key without
overwrite, reads the bytes back, and acknowledges their SHA-256 only after a
match. A crash or uncertain acknowledgement can be retried; a different
object at the key stops processing without acknowledgement.

Run one transfer with Python 3.11+ and `psql` on `PATH`:

```sh
python3 -I -B labs/p3/audit/export/export_batch.py --socket PRIVATE_SOCKET_DIR --sink PRIVATE_SINK_DIR
python3 -B -m unittest discover -s labs/p3/audit/export
```

For the complete disposable PostgreSQL-to-sink proof, use
[`db/test-export-ledger.sh --worker`](db/README.md). It exercises a late
commit and a denied database acknowledgement after the file is written.

The socket must be the private PostgreSQL 17 `edi_p2` lab with the stock
v1 capture and ledger migrations installed. The CLI uses the fixed
`edi_p3_export_runner` login; it never reads password files or enables remote
access. The sink is a private, pre-created directory used by **one**
database ledger for its entire life.
Never reuse it when a ledger is recreated. The batch filename is
`batch-<19-digit batch ID>.json`. Content is ASCII JSON with sorted keys,
compact `,`/`:` and exactly one trailing newline. An empty queue is a
successful no-op; on failure the worker prints only fixed diagnostics and
returns nonzero. An interrupted worker can leave an unused `.batch-tmp-*`
file; it is not counted as a batch.

The directory owner can still modify or remove files. File publication
does not establish Blob immutability or independent audit provenance.

## Opt-in delivery ACK export (local only)

This is a **separate ACK-only ledger** for the real
[`edi_p3_audit.delivery_acks`](../capture/README.md#opt-in-delivery-ack-capture)
view. It does not read or change v1 event claims, Blob bindings, reconciler
inputs, PITR readers, or retained data. This filesystem mode needs no SDK,
network, or cloud credentials. Use a disposable PostgreSQL 17 `edi_p2` cluster with TCP
disabled and an owner-only (`0700`) Unix socket on port 5432. After P2,
`001_capture.sql` and `002_delivery_ack_capture.sql`, set `SOCKET` to its
private directory and run once as the direct disposable database owner:

```sh
dir=labs/p3/audit/export
env -i "PATH=$PATH" LC_ALL=C psql -X -w -qAt -h "$SOCKET" -p 5432 \
  -U edi_bootstrap -d edi_p2 -v ON_ERROR_STOP=1 \
  -c 'CREATE ROLE edi_p3_ack_export_runner LOGIN; CREATE ROLE edi_p3_ack_checkpoint_reader LOGIN;' \
  -f "$dir/db/005_delivery_ack_export.sql" \
  -c "SELECT replace(ledger_id::text, '-', '') FROM edi_p3_audit_ack_export.destination"
```

Keep the adjacent checkpoint SQL includes with the migration. The two
logins are otherwise unprivileged and have no owner, collector, tenant or
v1 role memberships. The migration grants function-only access in
separate writer and reader schemas; the new `NOLOGIN` owner reads the
ACK view, not its base table or the native payload tables. Reapplying
the migration to an existing ACK ledger is refused.

Use the returned ledger ID as the basename of a **new**, private `0700`
sink directory under a trusted parent; set `SINK` to that directory. Do not
reuse a prefix for a different or restored ledger. The writer checks the
directory's ID against the database for both claim and acknowledgement:

```sh
python3 -EsB "$dir/delivery_acks.py" export --socket "$SOCKET" --sink "$SINK"
```

Each `batch-<19-digit ID>.json` contains `projection: "delivery_acks"`,
`ledgerId`, `batchId`, and `records`. Records contain exactly `tenant_id`,
`agreement_id`, `message_key`, `delivery_id`, `ack_id`, `kind`, `accepted`
(a JSON Boolean), `actor_role`, `message_sha256`, and `received_at` (UTC
with six fractional digits). `delivery_id` is the original attempt UUID;
`ack_id` is the persisted audit UUID. The actor is the database login, not
an end-user identity; the digest is the already stored inbox SHA-256.
No payload, trace, approval or version reference is added. `received_at` is
the original transaction timestamp, **not** a cursor. Committed rows are assigned by tenant,
agreement, message key and ACK kind, ordered by that key. The writer
persists one pending batch (up to 100 rows), publishes compact ASCII JSON
with sorted keys and one LF without overwrite, and acknowledges only after
matching the existing or newly created bytes. An uncertain acknowledgement
is retried at the same key; another invocation after the ledger drains is a
successful no-op.

### Seal and read back a closed ACK prefix

Freeze source writes, let transactions finish, drain the ledger, and stop
writers/retries. Maintain closure through readback. Independently account
for the ledger ID, every committed ACK in the source, and the complete
batch ID set; do not derive expected scope from export receipts or the
sink listing. Prepare a local seal with exactly `projection` (the string
`delivery_acks`), `ledgerId`, increasing `batchIds` (gaps allowed), and
integer `sourceAcks`. The limits are 32 batches and 3,200 ACKs. Provide
the exact seal's SHA-256 separately from the input file. The issuer
reconstructs all batch bytes from the bounded native-view observation
and checks membership, stored records and verified digests.

```sh
set -o pipefail
set -o noclobber
umask 077
env -i "PATH=$PATH" LC_ALL=C psql -X -w -qAt -h "$SOCKET" -p 5432 \
  -U edi_p3_ack_checkpoint_reader -d edi_p2 -f "$dir/checkpoint/observe-delivery-acks.sql" |
  python3 -EsB "$dir/delivery_acks.py" issue --seal "$SEAL" --seal-sha256 "$SEAL_PIN" \
    > "$CHECKPOINT"
```

Do not accept output from a failed pipeline. Keep the native observation
in the private pipe, not in logs. Provide the digest emitted on successful
issuance to a separate readback process independently of the checkpoint
file. Readback uses neither the database nor any writer receipt:

```sh
python3 -EsB "$dir/delivery_acks.py" readback --sink "$SINK" \
  --checkpoint "$CHECKPOINT" --checkpoint-sha256 "$CHECKPOINT_PIN"
```

It requires the exact inventory, opens only regular files without
following symlinks, verifies sizes and byte digests, and rechecks the
inventory. Missing, extra (including abandoned scratch entries), or
changed files fail; the reader never repairs them. A digest is not
authentication, and neither the SQL snapshot nor the file inventory
attests to closure. This fixture uses separate SQL logins and processes
on one trusted OS account with private-socket authentication; it does not
authenticate separate operators or resist a privileged administrator.
It provides no immutable retention, WORM, managed-service or
production-schema proof.

Run the end-to-end fixture from the workspace root with existing PG17
server tools and a compatible client:

```sh
PG_BIN=/path/to/pg17/bin PG_PSQL=/path/to/psql \
  python3 -B -m unittest discover -s labs/p3/audit/export/checkpoint -p test_delivery_acks_sql.py -v
```

The fixture checks the real EDI ACK trigger and exact native metadata for
four committed ACKs across two tenants and two batches. It checks that an
open ACK and its rollback are invisible, loss of a ledger acknowledgement
reuses the same bytes and inode, and native ACK replay writes no duplicate.
It also verifies the unchanged v1 event export and refuses a pending or
incomplete ledger, a forged writer digest, extra files, or changed bytes.
The separate filesystem readback runs with PostgreSQL stopped.

## Offline delivery ACK Blob candidate

The same socket-only migration can opt a **fresh** ACK ledger into a
separate Blob scope at install time. In the disposable fixture, pass
`-v ack_blob_binding=...` to `005_delivery_ack_export.sql` with a single
JSON object containing exactly:

| Field | Fixture meaning |
|---|---|
| `account` | Storage account label, 3–24 lowercase ASCII letters or digits |
| `container` | Fixed `audit-ack-worm`, not the v1 `audit-worm` |
| `writerClientId` | Create-only identity selector |
| `verifyClientId` | Read-after-create and pending retry identity selector |
| `reconcileClientId` | Independent closed-prefix list/read identity selector |

All three client IDs must be distinct, nonzero canonical lowercase UUIDs.
The database generates the prefix (`<ledgerId>/`); the SQL binding has no
prefix, endpoint, or alternate sink override. A missing install variable selects
filesystem mode; an invalid value aborts instead of selecting that mode.
Neither mode can be rebound, even on an empty ledger. A Blob claim and
acknowledgement both require the exact original scope, so a wrong account,
ledger ID, identity roster, or local fallback is refused. No SQL login can
change the binding through the export/checkpoint interfaces.

The offline fixture calls `delivery_acks.export_blob(socket, scope,
route=..., route_sha256=..., retention=..., retention_sha256=..., policy=...)`
with `scope` containing `projection: "delivery_acks"`, `ledgerId`, and
`blob` (the binding above). The route is a separate JSON file containing
exactly that scope plus `version: 1` and `privateIp` (a canonical RFC 1918
IPv4 address). Both exporter and observer require an independently supplied
lowercase SHA-256 of the route file's exact bytes. They reject further keys,
duplicate fields, an invalid address or pin, and any mismatch in account,
container, ledger, or identity roster before touching SQL or opening the SDK.
The pin must not be computed from an untrusted file at the point of use; it
does not attest who owns the IP or authorize a changed route.

The existing SDK container factories receive an explicit transport for every
ACK Blob client. It makes a direct IPv4 socket connection to the pinned
address on port 443 and checks the peer. The exact
`<account>.blob.core.windows.net` is used as the HTTPS authority, HTTP
`Host`, and TLS server name. The handshake requires TLS 1.2 or newer and
verifies both hostname and chain using the Requests CA bundle. Blob requests
have no DNS lookup, alternate route, proxy, redirect or audience-changing
challenge fallback. The SDK's existing managed-identity token transport is
separate; the offline fixture intercepts it.

Before claiming a batch, the worker requires an independently pinned
retention manifest. It contains exactly the same `projection`, `ledgerId`
and `blob` scope plus integer `version: 1`, `routeSha256`, `policyResourceId`,
`policySha256`, integer `retentionDays`, `observedAt` and `expiresAt`. The
custodian independently checks the subscription and resource group, captures
the unmodified [ARM policy GET response body](https://learn.microsoft.com/rest/api/storagerp/blob-containers/get-immutability-policy),
and conveys the manifest digest separately. The policy must be the exact
`audit-ack-worm/immutabilityPolicies/default` on the bound account, with a
quoted non-wildcard ETag, `Locked` state, the approved retention days and
both protected-append flags explicitly `false`. Neither an old WORM container
nor a transformed or ambiguous response is accepted. Timestamps must be
UTC to whole seconds (`YYYY-MM-DDTHH:MM:SSZ`); the observation must already
have occurred and expire within five minutes of observation.

Before opening the sink, the worker commits a
write intent in the same PostgreSQL ledger, bound to that full scope, the
batch ID, and the length and SHA-256 of the canonical batch bytes. Only
the invocation that receives confirmation of a new intent can create.
The SDK adapter checks the exact key first; only `BlobNotFound` permits
one conditional Block Blob create (`If-None-Match: *`). It compares the
bytes and, for a confirmed create, the returned ETag before acknowledging
the byte SHA-256. The worker rechecks retention freshness before and after the
intent call and again in the SDK transport before dispatching the PUT, even if
token acquisition took time. A monotonic deadline prevents an in-progress
run from gaining time when the wall clock steps backward.

An existing intent permits only a verifier read of that same key.
Missing, unreadable, or different objects leave the batch pending; they
never permit another create. An intent mismatch stops before Blob I/O.
Even a crash or preflight failure before sending the PUT consumes create
permission once the intent commits. There is no reset or rearm path.
Fresh retention evidence on a later invocation does not restore create
permission.
Like the [joint WORM lab](../../audit-worm-horizondb/export/README.md),
this trades availability for safety after an uncertain write. Unlike its
fsynced owner-only intent files and explicit recovery mode, this uses the
bound SQL ledger's synchronous commit, with no separate directory to
choose on restart. Do not retry from a rolled-back, restored, or recreated
ledger that might lack the intent. The batch envelope and ten ACK fields
are **identical** to filesystem mode.

Close the source as above, and include the exact `blob` binding in the
independently pinned ACK seal. The separate SQL observer emits the binding
from the ledger, and `issue` requires an exact match and reconstructs the
byte digests before issuing the ACK checkpoint. Pass the checkpoint and
its independently conveyed pin to `delivery_acks.readback_blob(...,
route=..., route_sha256=...)`. It uses the bound reconciliation identity only, requires
the exact current-blob inventory and byte digests, and rechecks inventory
and ETags without a database connection. Neither the filesystem ACK
reader nor the v1 reader, scheduler, or PITR readers accept this checkpoint.

Run both offline fixtures with `SDK_PYTHON` from the virtualenv containing
[`requirements-blob.txt`](requirements-blob.txt), and `PG_BIN`/`PG_PSQL`
pointing to the disposable PostgreSQL 17 tools:

```sh
"$SDK_PYTHON" -B -m unittest discover -s labs/p3/audit/export -p test_ack_blob_transport.py -v
PG_BIN="$PG_BIN" PG_PSQL="$PG_PSQL" "$SDK_PYTHON" -B -m unittest discover \
  -s labs/p3/audit/export/checkpoint -p test_delivery_acks_sql.py -v
```

The first fixture remaps only the pinned socket to a local TLS listener:
wrong hostname, wrong CA, or wrong peer receive no HTTP bytes; bad pins,
target drift, and request overrides are rejected. The PG17 fixture
intercepts IMDS and the SDK's Blob connection pool, checks the exact
writer/verifier/reconciliation identities and operations, and exercises
conditional creation, crash/retry, and independent checkpoint readback.
It also advances past retention expiry during writer token acquisition and
checks that no PUT is sent, including on retry with fresh evidence.
Neither fixture makes Azure calls.

**No live ACK Blob CLI, deployment, or unpinned ACK fallback is enabled.**
These fixtures qualify the repository-local SDK transport, not private
endpoint ownership or reachability on Azure, credential/process isolation,
scoped RBAC, or live enforcement of a `Locked` policy on the bound container.
The retention gate relies on the custodian for the origin, timestamp and
approved scope of the pinned evidence; it does not attest those properties
or query ARM. Recovery does not prove the original object version or observe
retention metadata. This is not production audit schema or authority to use
live or retained storage.

## Private Azure Blob sink

Install the SDKs from `requirements-blob.txt` in the runner's virtual
environment. Apply [the one-time destination binding](db/README.md#optional-blob-binding)
to a fresh socket-only ledger before the first claim. Run with only the
two explicitly assigned managed identities, from a host that resolves
the bound account to its approved Blob private endpoint:

```sh
python3 -I -B labs/p3/audit/export/export_batch.py --socket PRIVATE_SOCKET_DIR \
  --blob --writer-client-id WRITER_UUID --reader-client-id READER_UUID
```

The destination is fixed by the database: `audit-worm/<ledgerId>/batch-<19-digit ID>.json`
on the bound Azure Storage account. The reader first checks the exact key;
only `BlobNotFound` permits a write. The writer creates a Block Blob with
`If-None-Match: *`, no overwrite or automatic write retry. New writes
require an independent read back of the same ETag and bytes. A retry of
an existing batch reads those bytes without asking the create-only writer
to write again. Access denials, mismatches and uncertain outcomes leave
the batch pending and return nonzero.

The SDK fixture intercepts requests locally and tests the actual managed
identity selectors, request headers and failure behavior without contacting
Azure. It does not by itself prove Azure RBAC or WORM. The Azure lab uses
separate writer and reader RBAC assignments on one disposable host; this is
not production process isolation.

## Independent checkpoint readback

For a **closed synthetic ledger** with no outstanding uploads, run the
readback from a separate approved host using only a third identity with
`Storage Blob Data Reader` on the `audit-worm` container. The host must
resolve the approved account through Private Link; the command does not
validate networking or retention policy.

Supply a v1 JSON checkpoint with `schemaVersion: 1`,
`target: {"account": "...", "ledgerId": "..."}`, and `batches`, an array
of at most 32 entries with `batchId`, `size` (bytes), and `sha256` (lowercase
hex of the exact published bytes). Batch IDs are strictly increasing,
but need not be consecutive. The complete expected batch set and the
checkpoint file's SHA-256 must come from an approved source independent
of the exporter and the Blob listing. A matching digest does not
authenticate an untrusted source.

```sh
python3 -E -s -B labs/p3/audit/export/reconcile_blob.py \
  --checkpoint CLOSED_CHECKPOINT.json --checkpoint-sha256 TRUSTED_SHA256 \
  --reader-client-id RECONCILER_UUID
```

The command lists only current blobs under the bound ledger prefix, reads
each expected block blob, and then checks that the inventory and ETags did not
change. It emits only a status and fixed reason code: `0` (`healthy`)
for an exact set and content match, `1` (`alert`) for drift, or `2`
(`invalid`) when inputs or the observation cannot be verified. Treat
both nonzero statuses as requiring investigation. It never writes to
Blob or tries to repair a mismatch. The two lists are not a snapshot:
do not use this command to certify an active prefix. See the [independent
checkpoint issuer](checkpoint/README.md) for freeze, drain and seal.

### Opt-in scheduled readback

The [oneshot and timer](systemd/) run the same verifier on one closed prefix
per invocation. They are templates to stage **only after approval** on a
separate Linux VM (systemd 246 or later), never on the shared machine or
against retained WORM labs. Attach only the approved user-assigned managed
identity, with `Storage Blob Data Reader` on the single target `audit-worm`
container and no other grants. Give the dedicated noninteractive OS account
`edi-p3-blob-reconciler` (and group of the same name) no writer, database or
export access. Enforce approved private DNS/egress for IMDS and Blob and
keep the prefix closed throughout. The verifier cannot attest to these
conditions, the actual role assignments, or retention policy.

Stage the three Python modules (`scheduled_readback.py`, `reconcile_blob.py`,
`export_batch.py`) and the virtual environment with `requirements-blob.txt`
under `/opt/edi-p3-audit-readback/`, owned and writable only by trusted
administrators. Under `/etc/edi-p3-audit-readback/`, stage:

- `input/checkpoint.json`: the exact approved v1 checkpoint bytes.
- `input/approval.json`: the exact separately approved JSON below, with the
  independent checkpoint digest, canonical nonzero reader client UUID, and a
  mandatory UTC expiry. The account and ledger are selected only by the
  pinned checkpoint. No writer, endpoint or reader override is accepted.
- `trust/approval.sha256`: one lowercase SHA-256 digest of the **exact
  approval bytes**, with an optional final LF, obtained via a separate
  authenticated approval channel. Do not compute a trusted pin from an
  untrusted package or accept its accompanying digest as approval.

```json
{
  "schemaVersion": 1,
  "checkpointSha256": "<approved checkpoint digest>",
  "readerClientId": "<approved managed identity client UUID>",
  "expiresUtc": "YYYY-MM-DDTHH:MM:SSZ"
}
```

Keep the trust directory writable only by the approval administrator, not
the input supplier, exporter, or service user. The reader needs only
traverse/read access to protected directories and regular, nonsymlink
files (for example `root:edi-p3-blob-reconciler`, directories `0750`, files
`0640`). Use a trusted synchronized UTC clock. An expired approval
prevents admission; a readback that starts in time but finishes at or after
expiry cannot emit `healthy`. An admitted run can continue reading until
its run timeout; expiry does not revoke Azure credentials.

After an administrator stages the reviewed units on that dedicated host,
run `systemd-analyze verify` on both units and `systemctl daemon-reload`.
Start `edi-p3-audit-readback.service` once and check its exit status and
`journalctl -u edi-p3-audit-readback.service` before starting
`edi-p3-audit-readback.timer`. Nothing is enabled at boot by default.
The timer first runs after one second and then every five minutes from the
last start, without overlap or catch-up. The oneshot starts with a cleared
environment and systemd kills a run that exceeds 120 seconds. Stop the
timer and service before replacing or withdrawing the approved inputs.

Each completed run emits one JSON line: exit `0`/`healthy` with
`checkpoint_verified`, exit `1`/`alert` with `checkpoint_drift`, or exit
`2`/`invalid` with `approval_expired`, `checkpoint_unverifiable`, or
`blob_observation_failed`. These verdicts contain `status`, `reason`, the
verified `approvalSha256` pin, and the expected `checkpointSha256` from
that approval. An expected digest on a failure is not proof of a Blob
match. Failures before approval verification (`invalid_arguments` and
`approval_unverifiable`) emit only `status` and `reason`; they cannot be
attributed to a verified approval. The standalone `reconcile_blob.py`
command and its output are unchanged. The scheduled gate only lists and
reads Blob, with no writes, repair, notifications, or retained results
other than local service/journal output.

**Missing runs are not healthy.** A stopped timer, unavailable host,
timeout, failed service startup, unexpected process failure, or unavailable
journal can leave no verdict. A systemd exit status alone is not a verdict.

#### Opt-in journal result evaluation

Run `check_readback_results.py` locally for inspection, or preferably on an
independently scheduled host so a stopped reader cannot also stop the
check. It is an offline Python 3.11+ command and needs no SDK, Blob
credentials, or checkpoint file. Stage it with the same three Python
modules as the scheduled readback. Obtain the expected machine ID and the
**currently active** approval and its exact-byte pin independently of the
journal. The pinned approval supplies the expected checkpoint digest and
expiry. Do not select any of these inputs from journal messages.

For example, after a trusted collector has authenticated the reader and
preserved its original journal records, use a protected, newly exported
snapshot; do not reuse an old file when collection or export fails:

```sh
journalctl --directory "$AUTHENTICATED_JOURNAL_DIR" --quiet --no-pager \
  --since "$SNAPSHOT_START_UTC" --output=json \
  --output-fields=_MACHINE_ID,_SYSTEMD_UNIT,_SYSTEMD_INVOCATION_ID,_TRANSPORT,MESSAGE \
  "_MACHINE_ID=$READBACK_MACHINE_ID" "_SYSTEMD_UNIT=edi-p3-audit-readback.service" \
  "_TRANSPORT=stdout" > "$RESULTS_JSONL" &&
python3 -EsB labs/p3/audit/export/check_readback_results.py \
  --snapshot "$RESULTS_JSONL" --machine-id "$READBACK_MACHINE_ID" \
  --approval "$CURRENT_APPROVAL" --approval-pin "$TRUSTED_APPROVAL_PIN_FILE" \
  --max-age-seconds "$APPROVED_MAX_AGE_SECONDS"
```

The evaluator accepts at most 64 newline-terminated JSON records of at
most 4096 bytes each. Each must be stdout from the pinned machine and
fixed service unit, with its original `_SYSTEMD_INVOCATION_ID` and
`__REALTIME_TIMESTAMP` (microseconds since the UTC epoch, **not** export,
ingest, or arrival time). It compares the latest distinct invocation to
the evaluator's current UTC, using both the approved maximum age (whole
seconds) and the approval expiry. Identical replays do not extend
freshness. Conflicting replays, future times, and ambiguous latest times
fail closed. The latest result is selected before checking its binding,
so a newer failure or wrong binding cannot be hidden behind an older
success.

| Exit | Result |
|---|---|
| `0` / `healthy` | A fresh `checkpoint_verified` matches both current pins, before expiry. |
| `1` / `alert` | `checkpoint_drift` matches both current pins, or there is no current result: empty, overdue, before the required window, wrong binding, or expired approval. |
| `2` / `invalid` | Observation or verification failed, such as a bound `blob_observation_failed` or `checkpoint_unverifiable`, an unbound diagnostic or legacy verdict, or invalid/unreadable inputs. |

Use the fixed JSON `reason` to distinguish drift from no current result:
`readback_result_missing`, `readback_result_overdue`,
`readback_result_before_window`, `readback_result_binding_mismatch`, or
`readback_approval_expired`.
Poll independently even if nothing arrives; investigate collection
failures and both nonzero exit codes. Choose the age limit and polling
interval from the approved run cadence, 120-second timeout, timer
accuracy, clock tolerance, and delivery lag. An age check detects a gap
after its deadline, not immediately when a run starts or fails to start.
To require a result in a particular expected run window (or after
approval activation), also pass `--not-before-utc YYYY-MM-DDTHH:MM:SS[.ffffff]Z`
with an independently known inclusive lower bound and evaluate after that
run's completion/collection deadline.

JSON field names and digest strings do **not** authenticate a sender.
Use synchronized, trusted clocks and a collector that authenticates the
specific reader, protects the snapshot, preserves original timestamps
and IDs, and supplies a complete relevant window including newer
failures. The evaluator does not detect omission, rollback, or forgery
by a compromised reader, collector, or approval source; replaying only
an earlier still-current record can hide a withheld newer record in an
incomplete snapshot. It does not collect journals, assess timer
installation, attest to WORM retention, or deliver alerts.

A NIC-free Debian 13 rehearsal recorded separate systemd invocations for a
bad pin, expired approvals, and missing Blob SDK dependencies. With a
shortened timer interval, stopping the timer stopped results. The evaluator
ran outside the guest on its exported journal and distinguished the latest
observation failure, an overdue result replayed with a new arrival time,
and an empty snapshot. Local tests with the pinned SDK intercept requests
in process. Neither test contacts Azure or proves managed-identity access,
locked-WORM acceptance, authenticated result collection, or external
missing-run alerting.

#### Opt-in authenticated local result pull

[`transfer_readback_results.py`](transfer_readback_results.py) adds a separate,
one-shot reader endpoint and evaluator command. Like the SQL watchdog local
rehearsal, it uses two test TLS identities. In this case the evaluator initiates
a read-only pull over TLS 1.3. Only `127.0.0.1` and the enrolled port are used.
The reader accepts one connection and one fixed request for that enrollment;
the requester cannot select a path, unit, checkpoint, or query. There are no
retries, forwarding, shared-host unit installs, or alerts. Run the synthetic
TLS fixture from the repository root with Python 3.11+ and `openssl`:

```sh
python3 -EsB -m unittest discover -s labs/p3/audit/export -p 'test*readback*.py' -v
```

For a manual loopback rehearsal, use two separate `0700` directories owned by
the respective local processes' users, with trusted parent directories and
protected inputs. In each, stage:

- `identity.pem` and `identity.key`: this role's self-signed test leaf and its
  unencrypted private key (`0600`). Use distinct key pairs; include
  `IP:127.0.0.1` in the reader's certificate SAN.
- `peer.pem`: only the other role's exact test leaf. The TLS contexts use no
  system roots; both validate the peer certificate and pin its SHA-256 over DER.
- `approval.json` and `approval.sha256`: the same current, separately approved
  exact bytes and independent pin used by the scheduled readback.
- `enrollment.json` and `enrollment.sha256`: the same closed enrollment and
  independently trusted lowercase SHA-256 of its exact bytes (optional final
  LF in the pin file). The enrollment binds the allowed leaf pair, reader
  machine ID, current approval/checkpoint pins, and evaluation window:

  ```json
  {
    "schemaVersion": 1,
    "port": 18443,
    "readerMachineId": "<original journal machine ID>",
    "approvalSha256": "<approved approval digest>",
    "checkpointSha256": "<approved checkpoint digest>",
    "readerCertSha256": "<reader leaf DER digest>",
    "evaluatorCertSha256": "<evaluator leaf DER digest>",
    "maxAgeSeconds": 30,
    "notBeforeUtc": null
  }
  ```

  `maxAgeSeconds` is an integer from 1 to 3600. Set `notBeforeUtc` to an
  independently determined UTC lower bound as above when requiring a specific
  run window. The fixture's freshness settings are not production objectives.

By default, stage `journal.jsonl` **only** in the reader bundle: a fresh,
complete export for the relevant window, using the fixed unit and stdout
filters above. For this local exercise it may be synthetic; do not serve an old
file after an export failure. Default `serve` does not run `journalctl`.

```sh
# Start the reader first, then pull from another process within its budget.
python3 -EsB labs/p3/audit/export/transfer_readback_results.py serve "$READER_BUNDLE"
python3 -EsB labs/p3/audit/export/transfer_readback_results.py pull "$EVALUATOR_BUNDLE"
```

On a dedicated, approved systemd Linux reader, use on-demand acquisition
instead of staging a file:

```sh
python3 -EsB labs/p3/audit/export/transfer_readback_results.py serve "$READER_BUNDLE" --live-journal
```

`pull` and the enrollment schema are unchanged. Live mode requires an
independently determined, non-null `notBeforeUtc` in the pinned enrollment,
at or before current UTC and no earlier than the epoch. After mutual TLS and
the fixed request are verified, the reader invokes `/usr/bin/journalctl` once,
with no shell, pager, or requester-controlled arguments. It queries the local
system journal as JSON, with `--since` set to the exact inclusive bound in
epoch seconds and microseconds, and matches the enrolled `_MACHINE_ID`, fixed
`_SYSTEMD_UNIT=edi-p3-audit-readback.service`, and `_TRANSPORT=stdout`.
It also validates these fields and the original timestamp against the window
before sending any data. Use an account with approved read access to the
relevant journal; do not run this mode on a shared host or grant journal
access just for the test. `journalctl` may omit journal segments it cannot
see without reporting them, so even success does not prove complete access.

Nonzero exit, execution failure, any stderr diagnostic (including permission
errors), malformed or out-of-window records, excess output, and a timeout
abort the live transfer. The reader stops a stalled or overflowing child; it
never substitutes `journal.jsonl` or sends partial data. A successful empty
query transfers an empty snapshot, not a healthy result. The acquisition
shares the same five-second monotonic budget as listening, handshake and
transfer, shortened by approval expiry. Raw stdout is limited to the same
262,208 bytes as the frame (64 records of 4096 bytes each, plus LF).

Both sources send only the six fields used by the evaluator, preserving the
original invocation ID, microsecond real-time timestamp, and `MESSAGE`
(including both binding hashes) unchanged. They do not send approvals,
checkpoints, or Blob contents. Partial or oversized responses are rejected.

`serve` exits `0` after a successful transfer; that says nothing about readback
health. `pull` uses the exit/status contract above. Neither a failed fetch nor
an empty response falls back to cached health. In the evaluator bundle, only a
strictly newer, fully received and validated snapshot advances the watermark
(`observed-<enrollment-digest>.jsonl`, at most 64 distinct recent records). A
newer authenticated negative, unbound, or wrong-binding verdict can advance it
but cannot qualify a healthy result. Exact replays do not rewrite state or
extend freshness; older snapshots return `readback_result_rollback`, and
conflicting retained invocation IDs or ambiguous latest timestamps fail
closed. Give each enrollment its own protected trust inputs; losing state or
starting a new enrollment loses that watermark.

The synthetic TLS tests run on one host. They substitute a subprocess for
`journalctl` to exercise live-mode success, failures, and deadlines without
reading a host journal. A separate local replay transferred four archived
records from the NIC-free Debian 13 journal through the two CLI processes
without changing their invocation IDs, timestamps, or verdicts. The evaluator
reported the bound SDK observation failure with a fixture-only 3600-second age
limit and an overdue result with a 30-second limit. Neither test is evidence
of a current readback.

In a NIC-free Debian 13 rehearsal, `--live-journal` also called the real
`journalctl` and transferred the scheduled service's bound SDK-observation
failure. The exact original microsecond was included; moving the lower
bound forward by one microsecond produced `readback_result_missing`, even
with a healthy staged snapshot present. Both CLI processes ran in the same
guest. This qualifies local journal acquisition, not an actual Blob readback.

The transport authenticates possession of the two enrolled test private keys
and protects the verdicts in transit on loopback. It does not authenticate
journal provenance independently of the reader, attest to the service,
machine, managed identity, approval issuer, clock or Blob state, or establish
that a snapshot is complete. A reader can still omit runs the evaluator has
never seen. This does not qualify host-to-host collection or isolation,
dedicated-host journal access, crash-proof storage, Azure permissions,
locked-WORM acceptance, independent scheduling, or external missing-run alerts.
