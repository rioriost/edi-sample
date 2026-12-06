# P3 EDI writer-failover evidence watcher

The **offline gate** follows or verifies a local stream for one planned
HorizonDB writer failover in a dedicated Japan East lab. It never invokes an
Azure mutation. Guest adapters reuse the real Rust EDI pipeline, but do not
constitute a live runner. The tests generate their evidence locally; no live
EDI failover has been demonstrated here.

```sh
python3 -B labs/p3/edi-ha/watch.py watch plan.json p2-config.json records/
python3 -B labs/p3/edi-ha/watch.py verify plan.json p2-config.json records/
python3 -B -m unittest discover -s labs/p3/edi-ha
```

The custody tests use OpenSSH and the `age` and `age-keygen` tools.
Install both age binaries in the same trusted directory on `PATH`, or
set `EDI_P3_TEST_AGE_TOOLS` to that absolute directory. CI uses age 1.3.2
with a pinned archive SHA-256.

`watch` starts on an empty directory in the 120 seconds before the scheduled
start. It emits `ready` only after a recent fully verified functional ACK, not
just a health check. An independently authorized operator must wait for that
receipt with the approved run ID and plan hash, then send **one** planned request
before `request_by_utc`.
The guest keeps sampling through the cutover. `verify` checks a closed stream
without clock waiting or emitting `ready`. Both return 0 with a
`verified-local-receipt`, or 1 with a fixed rejection step. A rejection or
interruption is not permission to redo anything.

## Input contract

- `p2-config.json` uses the full
  [P2 tenant-flow config](../../p2-e2e/scripts/tenant-flow.py): canonical, distinct
  managed identity client IDs and three distinct private IPv4 addresses,
  validated tenant, HorizonDB writer, Blob account and Service Bus host.
  Bind it independently to the approved dedicated assets and identity grants
  before running anything. The watcher further pins the Japan East writer's
  first label to `azhdp3ediha<13 lowercase alphanumerics>`, Blob to
  `stp3ediha<same suffix>` and Service Bus namespace to
  `sb-edi-horizondb-p3-edi-ha-<first 8 chars of subscription ID>`. It does not
  resolve DNS or attest identity grants itself.
- `plan.json`: `version: 1`, canonical nonzero `run_id` UUID, exact `cluster_id`
  (`/subscriptions/<lowercase UUID>/resourceGroups/rg-edi-horizondb-p3-edi-ha/providers/Microsoft.HorizonDb/clusters/<writer label>`),
  `config_sha256` from `p2_evidence.config_fingerprint` (same encoding as the
  P2 checkpoint), `start_utc < request_by_utc < finish_by_utc` and
  `sample_limit_s` (integer, 1–45). A run window is at most 300 seconds;
  up to 32 serial attempts, each bounded by the sample limit, with no silent
  gap between attempts longer than the same limit.
- A `version: 2` plan has all the same fields plus
  `sql_observer: {client_id,object_id}`. These are distinct canonical nonzero
  UUIDs, neither of which may reuse a P2 config ID. The expected SQL login
  `edi_observer_a` or `edi_observer_b` comes from the approved P2 tenant, not
  from the capture. `edi_tenant_a` or `edi_tenant_b` still names the row scope.
  The plan hash binds the same record and marker wire formats. Version 1
  remains readable for historical evidence, not as the independent SQL
  observation path for a new live run.
- The [held attempt factory](held_attempt.py) also requires
  `data_observers: {blob:{client_id,object_id},bus:{client_id,object_id}}`
  in the v2 plan. All four IDs must differ from each other, from the SQL
  observer, and from the writer and apply-reader identities, including
  their object IDs in the protected grant manifests. Each data observer
  receives a separate canonical JSON manifest (`P2.json_bytes`) with
  `version:1`, `plan_sha256`, `tenant_id`, `client_id` and `object_id`.
  The plan and these manifests are pinned separately. Earlier v2 plans
  without these fields retain their local evidence format.
- Both files and every evidence record are owner-only regular files, mode
  `0400`. In the owner-only `0700` directory, append `000001.json`,
  `000002.json`, etc. Each JSON object contains only `type`, `at` (strictly
  increasing UTC `YYYY-MM-DDTHH:MM:SS.ffffffZ`), `previous_sha256` (SHA-256 of
  the preceding file's exact bytes, first anchored to `plan.json`), and
  `data`. A trusted local collector sequences guest/ARM observations using
  synchronized UTC and seals each complete bounded record before exposing
  its final name atomically, create-only (e.g. fsync and chmod a sibling
  staging file, hard-link it without replacement, then unlink staging and
  fsync the records directory). Never rewrite or append to a record.
  The verifier rechecks the exact directory and hashes at the end.
  This protects consistency, not authenticity or WORM retention: keep the
  separately sourced ARM and guest measurements with protected provenance
  and independently anchor the plan and final hashes. Do not retain tokens,
  signed LRO URLs, TLS keys, raw payloads or SDK logs in this stream.

Records in order:

| `type` | Exact `data` fields and meaning |
|---|---|
| `ready` | `writer`, `db_tls`, `nodes`, `inventory`. Zero closed-scope baseline. `writer` is `{fqdn,ip,private_endpoint_id}`; PE is `.../providers/Microsoft.Network/privateEndpoints/pe-edi-horizondb-p3-edi-ha-db` in the same scope. `db_tls` is `TLSv1.3` with pinned CA and verified name expected from the guest. `nodes` is exactly two `{id,zone,role}` rows, `/pools/defaultpool/nodes/` IDs under the cluster, distinct zone strings, roles `writer` and `reader`. |
| `begin` | `key`, `attempt` (global contiguous counter from 1), `resume` (`ingress`, `apply`, or `publish`), `writer`, `db_tls`. The key is generated by `fixture_key(run_id, ordinal)`; no external order or partner is permitted. |
| `request` | `method: "POST"`, `path: "<cluster_id>/failover"`, `api_version: "2026-10-01-preview"`, `mode: "planned"`, `http_status: 202`, canonical `request_id`. `at` is the observed dispatch time, not LRO completion or response arrival. The collector must faithfully record every attempt, including an unknown POST result or a second call (both disqualify). |
| `reversal` | Same `request_id`, `lro_http_status: 200`, `lro_status: "Succeeded"`, `writer`, `nodes`. Independent terminal observation for this request and readback of the same two IDs/zones with exchanged roles and unchanged writer/PE. `at` is when both are observed. |
| `transient` | `key`, `at_stage`, `sqlstate`, `sql`, `blob_sha256`, `broker`, `dispatch`, `partner`. Only `08006`, `08007`, `57P01` observed for the actual `ingress` or `apply` operation and independently reconciled by read-only SQL and Blob readback are accepted. `broker`, `dispatch`, `partner` must all be empty. Verified `pending` ingress continues on the **same key** at `apply` (no POST); exact applied/unpublished state continues at `publish` (no reapply). At most these two forward transitions per key. A generic timeout, 5xx, missing evidence, auth/TLS failure, or any uncertain publish/settlement/dispatch/ACK must stop the run; no replay or automated repair. |
| `ack` | `key`, `sql` (P2 completed/confirmed snapshot), `blob_sha256` (verified generated bytes), `broker`, `sequence`, `dispatch`, `partner`, `functional_ack: {delivery_id,auth:"partner",http_status:204}`. `at` is the verified functional ACK observation. Broker trace has exactly `send-started`, `sent`, `received`, `completed`; the first three bind the P2 message ID and hash, `received` adds `sequence`, `count: 0`, `locked_until` (epoch seconds); `completed` has only `stage`. The accepted peek and received sequence must match. `dispatch` contains exactly `{stage:"dispatch-started",delivery_id,sha256}`; the independent synthetic HTTPS journal `partner` contains exactly `{delivery_id,sha256}` with the same ID/hash. Emit pre-egress traces for every attempt, not just successful ones. |
| `final` | `writer`, `db_tls`, `inventory` from a new read-only reconciliation after fencing all writers. Inventory has `sql` keyed by message key, `blobs` (object hashes), `broker` (`{message_id,sha256,sequence}`), `dispatch` and `partner` (as above), and `queue: {active:0,dead_letter:0}`. Values cover the *entire* dedicated tenant/agreement, container, queue, and journal; list entries in operation order, not a filter that hides extras. |

The receipt requires an ACK before the POST, an observed attempt overlapping
the request-to-reversal window, and a fresh order started and ACKed after
the reversal (a resumed key does not count as fresh). All accepted operations
and exact effect, publication, settlement and delivery evidence must persist
and reconcile without extras. `cutover_ack_bracket_ms` is the last pre-request
to first fresh post-reversal ACK sample; `max_sampled_ack_interval_ms` is
the largest interval between successive verified ACKs. Both include sampling
and processing time; neither is outage duration or production RTO.

## Independent inventory producer

```sh
python3 -B labs/p3/edi-ha/inventory.py plan.json p2-config.json inventory-bundle/ "$PINNED_MANIFEST_SHA256"
```

Run once for the fenced `ready` baseline and once after all writers have
stopped for `final`. This process **only reads sealed local files**. It emits
the watcher's `type`, `at` and `data` plus a separate `provenance` object.
The sequencer takes that `data` (adding independently observed ARM `nodes`
for `ready`) and adds the watcher's preceding-record hash; keep the producer
receipt, manifest and original source artifacts alongside the stream.
The watcher compares the resulting inventory with the ACK observations;
it does not authenticate the collectors. Do not generate the inventory by
copying prior ACK records.

The mode-`0700` bundle contains `manifest.json` and exactly the six files
below, each owner-only and sealed `0400`. A custodian independent from the
workload and stream sequencer pins the exact manifest SHA-256 out of band.
`manifest.json` fields: `version` (must match the plan), `plan_sha256`, `phase: "ready"` or
`"final"`, `fence: {epoch,from,to}` (canonical nonzero UUID and UTC window
within the plan/sample cutoff), and `sources`. Each filename's stem keys
one `sources` entry `{observer_id,scope,captured_at,sha256}`. Each observer
has a distinct canonical nonzero provenance UUID; `scope` must equal the
corresponding plan-bound result of `inventory.scopes(cfg, writer, run_id,
sql_observer=plan.get("sql_observer"), data_observers=plan.get("data_observers"))`.
Use actual observed scope and times, not copied assumptions. The producer
checks each exact source digest and rereads the sealed files before output.
The fence is an independent attestation that writers were held, not a
lock this program acquires. File caps are 96 KiB (8 KiB for the manifest).

| File | Read-only supplier contract |
|---|---|
| `sql.json` | `{writer,db_tls,result}`. [`SqlReads`](sql_reads.py) uses the pinned private IP and CA, `verify-full`, and TLS 1.3 as both the minimum and maximum. It checks `\conninfo` from the same `psql` invocation for the expected peer and negotiated TLS 1.3, supplying both `db_tls` and `result.session.tls`. Backend TLS is not consulted: HorizonDB can terminate TLS before the backend. The tenant-scoped `REPEATABLE READ READ ONLY` MVCC statement checks `edi_p2`, PG17, effective/session role, scope, read-only mode and active RLS per table, then projects actual rows from **all** ten P2 tables with no run/key/agreement filter. Each projected row begins with tenant, agreement and key; remaining columns are listed in `SQL_COLUMNS`. An overflow sentinel (65 rows from any table), non-fixture row, unexpected agreement/key or effect, or missing/extra audit or ACK row rejects. This covers the dedicated tenant's RLS-visible rows, not other tenants. |
| `blob.json` | `{before,reads,after}`. Two complete unfiltered lists of the dedicated raw container's current objects, `{at,next:null,items:[{name,etag,size,kind:"BlockBlob"}]}` each; no truncated page or expected-name lookup substituted for a listing. Between lists, record each actual bounded byte range read: `{name,if_match,etag,http_status:206,at,body_b64}`. Use the listed ETag as `If-Match`, range `0..size-1`, and capture response ETag and bytes. Only exact generated fixture bytes and identical manifests pass. |
| `queue.json` | `{before,after}`; both contain `{at,metrics,peek}` on the same dedicated queue during the fence. Read fresh exact `active`, `dead_letter`, `scheduled`, `transfer`, and `transfer_dead_letter` counts, all zero, plus non-mutating successful main and DLQ peeks `{"active":[],"dead_letter":[]}`. A missing metric, failed peek, or nonempty result cannot be replaced with a zero. Do not receive/settle, drain or change the queue to obtain this evidence. |
| `provider.json` | Complete list of independent **provider peeks** taken after each accepted publication and **before consume**; archive through the fence. Each row has `{message_id,sequence,body_b64,body_type:"DATA",enqueued_at,peeked_at}`. Record original Azure message ID, sequence, bytes and enqueue time; do not generate these from SQL or a sender trace, or infer them from queue counts. ID and bytes must match the generated P2 event, IDs and sequences must be unique, and the watcher's ACK later must bind the same sequence. Already-settled events cannot be reconstructed at final. |
| `dispatch.jsonl`, `partner.jsonl` | Complete newline-terminated, payload-free pre-egress intent journal and independent synthetic HTTPS partner journal. Dispatch row is `{stage:"dispatch-started",delivery_id,sha256}` and partner row `{delivery_id,sha256}` (P2's journal format). Require exact order, matching SQL delivery IDs and generated outbox hash; empty files are valid only at baseline. Seal a stable complete read, including the final newline; never silently drop partial lines. |

Use only canonical base64 for actual bounded generated bytes from the Blob
and Service Bus readers; the output contains hashes, not bodies. Each supply
adapter must keep its own time and size limits and validate live access
independently. The pin and observer labels bind trusted captures; they do not
prove that a caller with control of all inputs collected them honestly.

For a v2 SQL source, both `user` and `session_user` must equal the observer
login, and `scope` must equal the tenant row role. The SQL manifest source
also pins the observer login, client ID and object ID. `sql_statement(observer=True)`
reads the stored outbox digest, not raw outbox bytes. A trusted independent
collector must verify the live Entra-to-database mapping; the offline
verifier cannot authenticate a token or derive its object ID from SQL output.
The legacy live adapters do not run v2 plans.

When `data_observers` is present, the Blob and provider sources pin both
independent identity IDs. `queue.json` uses the separately read ARM counts
and binds its two data-plane peeks to the same Bus observer in `peek_identity`.
The result-only Bus connection carries the checked message digest, not a
body. The writer regenerates only the known synthetic bytes for its receipt;
the independent custodian still archives the original provider observation.

For the scoped v2 held plan, the [custody importer](inventory_custody.py)
can assemble the bundle instead of copying source metadata by hand.
Each collector encodes its original artifact and source metadata with
[`encode_source`](inventory_source.py), binding it to one plan, source
kind, `ready` or `final`, and fence epoch. `CapturedInventory.envelope()`
does this for SQL, Blob, provider and queue captures. The held SQL
observer yields `(accept_one, capture_inventory)`. Only the local
supervisor calls `capture_inventory(orders, opened=..., deadline=...)`
under its own fence; the writer-facing result protocol cannot request it.
Transfer the six sealed `<kind>.source.json` files separately from the
writer result paths. The `0700` source directory must contain exactly those
six files plus their detached signatures when required, all owned by the
custodian and mode `0400`.

The held Rust leaf seals `dispatch-intent.raw` before HTTPS. The launcher
compares it with the same leaf's stderr before writing the JSONL copy used
for ACK validation. The default local fixture runs the partner under the
writer UID and does not establish independent custody.

For the opt-in separate receiver, the writer's externally pinned activation
can include `partner: {url,observer_invocation,ca,ca_sha256,client_pem,client_sha256}`.
The [receiver context](held_partner.py) yields `(url, accept_one)` after
checking the receiver UID, cgroup and invocation. The supervisor must
release that invocation, bind the original URL to the writer activation
and schedule `accept_one()` serially under the lease. Use a CA dedicated
to the receiver's `127.0.0.1` server identity and pin the exact writer leaf
DER digest on the receiver side. In opt-in mode, use two additional
writer `LoadCredential=` entries named `partner-ca.pem` and
`partner-client.pem`. The `ca` and `client_pem` fields must point to those
exact names under `/run/credentials/<writer-unit>`. Their pins come from
the trusted activation; the two files are not included in the gateway
credential manifest. The client PEM contains the client certificate
and key. Never reuse the gateway server key or include any key bytes
in the activation JSON.

Give the writer unit a private `/run/edi-partner-private` mount:
`tmpfs,noswap`, `nosuid,nodev,noexec`, at most 1 MiB, and a `0700` root
directory owned by the dedicated writer UID. It must not be shared with
the host or receiver. The writer verifies the exact credential file set,
both digests and the empty private mount before obtaining grants.
Dedicate the UID to this invocation: the original systemd credential
files can be readable by the same UID outside the private mount namespace.
For each native dispatch it rechecks the pins, creates a `0400` copy
of only the client PEM, and removes that copy after the child exits
or the attempt fails. The Rust leaf rechecks both pins; it does not
accept the ACL-backed `0440` systemd client file directly. Confirm
the unit's mount is gone on forced termination.

In this mode, the writer cannot start the legacy partner on failure. Its
`partner-result.jsonl` is only a projection of the authenticated 204 echo
for functional ACK validation. The receiver's `NN.partner.jsonl` files
are the independent originals; do not copy the writer's projected ACK
evidence into custody.
The receiver component has been exercised with the real Rust transport on
loopback. Use the [separate systemd entry](#held-partner-execstart) to keep
its key and archive outside the writer's account. This is not independently
fenced collection on Azure.

On the trusted Linux host, [bind the delivery capture](host_delivery_capture.py)
to the approved writer `inputs/work` and receiver archive before launching
either service. Put both `0700` service-owned directories under root-controlled
parents and use distinct dedicated UIDs and collector IDs. `ready()` captures
both empty roots inside the ready window. In the writer launch factory, pass
the original bound release socket and its `ServiceBinding` to
`retain_peer("dispatch", binding, peer)` before returning the binding to the
latch. For the receiver, pass `retain_peer=partial(capture.retain_peer,
"partner")` to `release_and_enroll()`. It retains the original pidfd before
the receiver can start listening.

Call `final()` once with the independently pinned ACK hash, acknowledged
count and the supervisor's `FenceProof` covering the final epoch and window.
Both original main processes must have been reaped and their cgroups absent
on the pinned boot before and after the read. Verify the target kernel
distinguishes exit from reap via pidfd `POLLHUP` before scheduling a run.
The Ubuntu 24.04 generic `6.8.0-151` guest did not report this event after
reaping; the collector rejected final capture. The collector reads only the
native dispatch intents and receiver receipts; a writer's ACK projection
cannot substitute for either. Keep the two original snapshots and their
capture records in `OUTPUT/verified` with the returned pins. Use the two
source envelopes for separate signing and custody only after receiving the
successful capture receipt. This does not observe external writes or replace
the all-host process-fence and inventory reconciliation.

On a digest-pinned, NIC-less Debian 13 ARM64 guest, final capture rejected
either original service still running and copied three byte-exact synthetic
originals per source after both were reaped. This qualified local capture
only, not Azure execution, external write fencing, or signed transport.

The [delivery source projector](delivery_inventory.py) takes one frozen,
collector-owned snapshot per kind. Its `0700` directory contains the sealed
`0400` originals named `01.dispatch-intent.raw`, `02.dispatch-intent.raw`,
etc. for dispatch, or `01.partner.jsonl`, `02.partner.jsonl`, etc. for the
partner. No missing, extra, or partial records are accepted. Use an empty
snapshot only at `ready`. The pinned `0400` capture record contains
`{version:1,plan_sha256,kind,phase,fence,observer_id,captured_at,record_sha256}`.
The `record_sha256` array pins the native bytes in ordinal order; obtain the
capture pin independently. Use a separate capture, observer invocation,
and signing key for each kind.

```sh
python3 -B labs/p3/edi-ha/delivery_inventory.py \
  plan.json p2-config.json capture.json CAPTURE_SHA256 snapshot/ sources/
```

Seal and retain the capture record, original snapshot and projection receipt
with the signed envelope. The projector preserves native partner receipt
bytes and projects dispatch metadata from the pre-send original, not from
ACKs. Only run it on a snapshot an independent supervisor acquired under
the fence. It neither reads a live writer directory nor proves who acquired
the records.

The custodian obtains each envelope SHA-256 through an approved,
independently authenticated route. Seal an independent `0400`
`custody.json` with `{version:1,plan_sha256,phase,fence,source_sha256}`;
`source_sha256` maps all six kinds to their envelope digests, not the
digests of the enclosed artifacts. Pin the custody file itself separately.
Do not calculate substitute pins from an untrusted delivery.

```sh
python3 -B labs/p3/edi-ha/inventory_custody.py \
  plan.json p2-config.json custody.json CUSTODY_SHA256 sources/ NEW_OUTPUT
```

The importer reuses the full inventory reconciliation and publishes
`NEW_OUTPUT/verified` only on success. The inventory receipt includes
the manifest SHA-256 for subsequent checks.

For cross-host evidence, require detached source signatures. Register each
observer's exact invocation UUID and a distinct Ed25519 public key before
exchange. Seal the policy `signers.json` as `0400`:
`{version:1,plan_sha256,signers:{<kind>:{observer_id,public_key},...}}`.
Each `public_key` is the canonical `ssh-ed25519 BASE64` value without a
comment. Put the exact policy SHA-256 in `custody.json` as
`signers_sha256` before pinning the custody record. A signed custody record
cannot be imported without its policy and all six signatures.

Each observer signs only the envelope approved in that pinned custody
record, using the [one-source signer](inventory_sign.py). For example:

```sh
python3 -B labs/p3/edi-ha/inventory_sign.py \
  plan.json p2-config.json custody.json CUSTODY_SHA256 signers.json \
  sql observer-sources/ "$OBSERVER_KEY"
```

Approve the capture pin through an independent route; do not generate it
from an untrusted staging file. The signer checks the plan, source scope,
invocation, phase, fence and capture time before using the key. It verifies
the signature against the enrolled key before it publishes a new `0400`
`sql.source.json.sig` next to the exact envelope. It will not overwrite a
signature, use an SSH agent, or prompt for a passphrase.
Provision the assigned key as a signer-owned, single-link `0400` file in a
private `0700` directory under trusted parents; use protected non-swapping
runtime storage for deployed signing keys. Give each signer only its own
key and a separate, signer-owned source staging directory. Never give these
keys to the writer or the custodian.

Deliver each `.sig` alongside its unchanged envelope and add
`--signers signers.json` to the importer command.
The signed receipt records the custody and signer policy pins. Retain the
sealed envelopes, signatures, policy and custody record with the receipt
for independent replay. The unsigned path is only for local evidence
whose provenance is established separately.

Signatures authenticate the envelope bytes against an enrolled key. They
do not encrypt transfers, prove trustworthy capture or Azure provenance,
or acquire a writer fence.

### Ciphertext-only handoff

For transfer through a staging location that must not see the originals,
have the custodian generate its own native X25519 age identity (the
default of `age-keygen`). Keep it under the custodian's dedicated UID,
as a single-link `0400` file in a `0700` directory under trusted parents.
Do not grant extra ACLs or share the UID. Use non-swapping runtime storage,
disable process memory swap and dumps, and recover the identity through
approved key custody, not from the transport location.
Independently verify its public recipient (`age1...`) and put it in
`custody.json` as `age_recipient` **before** distributing the custody
SHA-256 over the independent approval route. Observers receive only the
public recipient, never the identity. The six signer keys stay separate.

With `age_recipient` and `signers_sha256` present, every observer must
encrypt to the pinned recipient. The signer seals only
`<kind>.source.age` in the separate `0700` outbox. It does not publish an
unencrypted `.sig` or replace existing ciphertext:

```sh
python3 -B labs/p3/edi-ha/inventory_sign.py \
  plan.json p2-config.json custody.json CUSTODY_SHA256 signers.json \
  sql observer-sources/ "$OBSERVER_KEY" \
  --age-bin-dir "$AGE_BIN_DIR" --outbox observer-outbox/
```

Deliver only the six ciphertext files, preserving the original bytes.
Stage them in a custodian-owned `0700` inbox as `0400` files, then use:

```sh
python3 -B labs/p3/edi-ha/inventory_custody.py \
  plan.json p2-config.json custody.json CUSTODY_SHA256 ciphertext-inbox/ NEW_OUTPUT \
  --signers signers.json --age-bin-dir "$AGE_BIN_DIR" --age-identity "$AGE_IDENTITY"
```

The importer checks the identity against the pinned recipient, decrypts
in memory, checks the exact custody SHA-256 inside each packet, then
verifies all six signatures and reconciles the original bytes before
publishing `verified`. Unencrypted input cannot satisfy an encrypted
request. `AGE_BIN_DIR` is a trusted absolute install path, and the
custodian needs both `age` and `age-keygen`. Retain the ciphertext,
policy, custody record and receipt for replay. Ciphertext protects the
contents, not file names, sizes or availability. These tools do not
perform network delivery or provision keys; the Azure transfer route,
key isolation and capture fence still need separate qualification.

## Azure topology and independent ARM observation

The [azd project](azure.yaml) defines a dedicated Japan East lab. `foundation`
creates the scoped identities and a private Service Bus namespace. Bind the
bootstrap object ID and Service Bus private DNS names to the foundation's live
ARM results. The default `legacy` topology then uses `full`; its only inbound exception is tenant A
(`10.66.0.4`) to the identity-free progress observer (`10.66.0.5:8443`); the
observer cannot reach the data-service subnet.

For this integrated lab, export `EDI_DEPLOYMENT_PROFILE=production-like`
before running azd for `foundation`, `dependencies` (held only), or `full`.
If unset, the hook defaults to `development-test` and rejects those stages
before querying Azure. Profile IDs are exact and case-sensitive: empty,
unknown, or whitespace-padded values also reject those stages. This is a
startup guard, not deployment approval; it does not change the templates.
Held `closed` ignores the profile so containment remains available even
when the setting is missing or invalid. Existing scope and transition
checks still apply.

Set the same value explicitly in the guest launcher environment for the
managed EDI processes, including in the held writer unit below. Setting it
in the azd shell does not set it inside a guest or grant any writer access.

Set `AZURE_P3_EDI_HA_TOPOLOGY=held` on **every** stage for the separate SQL
(`10.66.0.8:8444`), Blob (`10.66.0.9:8445`) and Bus (`10.66.0.10:8446`)
observers. Use a fresh lab; topology cannot change on an existing group.
Only Tenant A can initiate these result connections. Each observer NIC can
reach only its assigned private endpoint IPv4 and port for data access.
No `held` VM has an attached identity in the current profiles. Tenant B
also has no data path. The unattached Blob observer identity is a reader
at `raw-a`; the Bus observer identity has Data Receiver at `outbox-a`, a
role that also permits settlement. Verify the management-only code and
process isolation separately. Provision the SQL observer's read-only
database role separately and verify its UAMI mapping.

For `held`, validate and review each complete change set before provisioning:

1. `foundation` creates only the dedicated resource group, 14 unattached
   UAMIs, and the private Premium Service Bus namespace and default
   network rule set. The held UAMIs share one group-scoped module to avoid
   the Provider validator's nested-deployment expansion limit. Their
   resource IDs and tags are unchanged. The `legacy` foundation is
   unchanged. Require both a warning-free Provider validation and a
   complete `Create`-only what-if as described below.
2. `dependencies` creates the VNet, NAT, private data services, tenant-scoped
   grants and private endpoints. This stage accepts no SSH key or install
   egress and creates no VMs. Supply `AZURE_P3_EDI_HA_PRINCIPAL_IDS` in this
   and subsequent stages: a JSON map from the full foundation UAMI names to
   their ARM `principalId` values, for both tenants' Blob reader/writer and
   Bus sender/receiver plus the held Blob and Bus observers. The hook matches
   each pin to its role before provision. Verify this stage creates no VMs and read the provisioned
   endpoints, NICs and DNS zone groups independently through ARM.
3. `full` with `AZURE_P3_EDI_HA_ALLOW_INSTALL_HTTPS=true` accepts a
   throwaway ed25519 public key and `AZURE_P3_EDI_HA_PE_IPS`, a JSON object
   with `db`, `blob` and `bus` IPv4 strings from that readback. The scope hook
   requires three distinct addresses in the endpoint subnet and matches them
   to live approved connections, NICs, and zone groups. Install can open
   HTTPS for signed dependencies but attaches no VM identities. Stage the
   [boot guard](#imds-boot-guard) and its optional serial receipt before
   deallocation. These VMs use Azure-managed Boot Diagnostics, which
   needs no guest egress or customer storage account; `legacy` is unchanged.
4. Stop all install sessions and deallocate all seven identity-free VMs.
   With the same pins, set `AZURE_P3_EDI_HA_STAGE=closed` and
   `AZURE_P3_EDI_HA_ALLOW_INSTALL_HTTPS=false`. This updates both NSG
   layers without recreating the VNet or endpoints or attaching any VM
   identity. The scope hook requires all seven VMs to already use managed
   Boot Diagnostics in this stage. The resource-group `ediHaStage` tag
   and scope hook reject reopening the install stage. Reject a `closed` what-if that replaces
   any VM or NIC or attaches any identity. Verify unchanged topology on
   identical-input reapply. The current profiles stop here: there is no
   identity-attachment stage. Before adding one, independently verify
   effective rules, closure of old sessions, the boot-time firewall and
   non-root denial on every guest, and a return to the deallocated state.
   A stage tag or a successful deployment is not proof of those checks.

### Fresh held foundation evidence

Before requesting stage-specific approval, render the exact candidate from
the repository's `.bicepparam` using Bicep CLI 0.49.2 and already restored
modules:

```sh
python3 -B labs/p3/edi-ha/prepare_held_foundation.py NEW_PRIVATE_DIRECTORY \
  --bicep /absolute/path/to/bicep --run-id RUN_ID --expires-at EXPIRES_UTC
```

`RUN_ID` has the form `p3-ediha-YYYYMMDDtHHMMz` and sets the UTC start;
`EXPIRES_UTC` is whole UTC seconds no more than eight hours later. The
offline command writes the compiler's exact `template.json` and
`parameters.json` bytes as `0400` in a new `0700` directory and prints their
SHA-256 digests, the dedicated scope and expected 17 creates. It does not
inherit Azure credential environment variables or stage overrides, contact
Azure, or issue an approval. Review the exact files and scope before
permitting any ARM call.

After stage-specific approval, use the same sealed files within that window.
The azd `held` / `foundation` scope hook rejects a not-yet-started, expired,
or over-eight-hour run before contacting ARM and rechecks the window before
returning success. This is a timing guard, not approval of the input digests.
Independently verify the effective Azure Policy assignments, including
inherited management-group assignments, before applying. A passing what-if
does not rule out delayed `DeployIfNotExists` diagnostic settings. Do not
provision if an applicable policy can send namespace logs outside the
approved trial scope.
Independently verify that the dedicated RG is absent before and after the
preview. Save the unfiltered subscription-scope `validate` result with
`--validation-level Provider` as `validate.json`, and the separately invoked
`what-if` result with `--validation-level Provider --result-format
FullResourcePayloads --no-pretty-print` as `what-if.json`. Use the same
files, subscription, Japan East and incremental mode for both; keep the
azd preview and policy readback separately. Do not retry with a weaker
validation level to suppress a warning.

The custodian checks the command inputs and receipt provenance before
sealing a `capture.json` with exactly `version` (integer `1`), `captured_at`
(UTC with six fractional digits and a `Z` suffix), `template_sha256`,
`parameters_sha256`, `validation_sha256`, and `what_if_sha256`. Keep all
five files `0400` in a custodian-owned `0700` directory. Obtain the two
approved input digests and the reviewed capture digest independently:

```sh
python3 -B labs/p3/edi-ha/verify_held_foundation.py CAPTURE_DIRECTORY \
  TEMPLATE_SHA256 PARAMETERS_SHA256 CAPTURE_SHA256
```

The [offline gate](verify_held_foundation.py) requires all 17 exact resource
IDs in both captures, with only `Create` rows in what-if. It matches the
validation template hash and typed parameters, rejects warnings even when
what-if lists every resource, and verifies the no-public-access, no-local-auth
and no-trusted-bypass Service Bus settings. A what-if response does not itself
attest its input hashes; that association is the custodian's responsibility.
The result does not authorize or perform deployment, prove quota or deny
policy drift, or substitute for post-deployment readback.

### Post-foundation dependency pins

Before reviewing `held` / `dependencies`, obtain independent, unfiltered
ARM management-plane readbacks of the completed `held` foundation. Do not
substitute deployment outputs, hand-entered client/principal IDs, a proposed
parameter file, or zones inferred from a hostname.

Use the [offline verifier](verify_held_foundation_readback.py) with two
independently obtained SHA-256 pins, not hashes supplied solely by the
evidence directory:

```sh
python3 -B labs/p3/edi-ha/verify_held_foundation_readback.py CAPTURE_DIRECTORY \
  SCOPE_SHA256 CAPTURE_SHA256
```

Seal all files `0400` in a custodian-owned `0700` directory. `scope.json`
has exactly `version` (integer `1`), `subscription_id`, `resource_group_id`
(full ARM ID), `location`, `topology`, `stage`, `deployment_run`, `expires_at`
(whole UTC seconds with `Z`), `tenant_id`, and `network_default_action`.
It must name the dedicated Japan East lab, `held` / `foundation`, and the
approved run. `network_default_action` pins the reviewed ARM reading:
`Deny` or explicitly approved `Allow`, a value ARM has returned even with
public access disabled. Either requires both public-network controls
disabled, local auth and trusted bypass off, and empty IP/VNet rules.
Never switch the expected action just to make a failed read pass.

`capture.json` has exactly `version` (integer `2`), `scope_sha256`,
`captured_at` (UTC with six fractional digits and `Z`), and `reads` (a
filename-to-SHA-256 object for all and only the following captures):

| Raw file | Source |
|---|---|
| `group.json`, `resources.json`, `identities.json` | ARM-backed CLI group show, unfiltered group resource list, and group UAMI list; retain their original JSON object/arrays |
| `bus-namespace.json`, `bus-rules.json`, `bus-link.json` | Namespace GET, `networkRuleSets/default` GET, and `privateLinkResources` LIST under that namespace (Service Bus API `2024-01-01`) |
| `bus-privateEndpointConnections.json`, `bus-queues.json`, `bus-topics.json` | The three corresponding Service Bus child LISTs; each must be empty |
| `bus-diagnostic-settings.json` | Namespace extension LIST at `<namespace ARM ID>/providers/Microsoft.Insights/diagnosticSettings` (API `2021-05-01-preview`); must be complete and either empty or match the exact organization-policy `setByPolicy-MCAPSGovernance` setting |
| `roles-descendants.json`, `roles-effective.json` | Unfiltered ARM resource-group-scoped assignment LIST covering the RG and descendants (`2022-04-01`), and the independent effective scope CLI list including inherited assignments |

Retain original JSON bytes, including ARM LIST `value` envelopes; any
non-null continuation link on these ARM lists is a rejection. The custodian
must verify the collection source, scope, coverage, and time before sealing;
no token, keys, or signed URLs belong in the captures. The gate checks
exactly 14 UAMIs and the namespace in the ordinary resource inventory,
matches all UAMI names/IDs/run tags and 28 distinct UUIDs, and rejects any
local or lab-identity RBAC, disagreement between the two visible RBAC views,
any unapproved namespace diagnostic setting, or a stale run. On success its v2 receipt
emits the identity mapping plus
`dependency_pins`: `bootstrapPrincipalId`, ten `heldPrincipalIds` keyed by
identity name, and `serviceBusPrivateDnsZones` taken only from the verified
`requiredZoneNames`. No pins are emitted on rejection. Keep the receipt
private; it proves the saved observations, not current Azure state,
deployment provenance, authorization, or absence of subsequent drift.
The `held` preprovision hook repeats the diagnostic settings check before
`dependencies` or `full`. It does not impose this check on `closed` or on
emergency containment. Neither an empty readback nor an empty check in the
hook substitutes for the independent pre-apply review of delayed policies.

The November 29 archive passed the original v1 verifier in historical replay
only. It lacks the namespace diagnostic settings list; it is not valid v2
evidence. Do not add a synthetic empty list to an old capture. The local
automated positive fixture is synthetic and is not live evidence.

### ARM and data-plane observation

```sh
python3 -B labs/p3/edi-ha/arm_observer.py plan.json p2-config.json DEPLOYMENT_RUN_TAG
```

The ARM observer only reads the approved subscription and lab. During the
window it binds the canonical writer to its approved private endpoint, NIC
address, and private DNS record and reads both pool-qualified node IDs,
zones and roles. A caller must keep these receipts separate from guest ACKs
and from the independently authenticated planned operation's POST and terminal
LRO reads. An `arm-observed` receipt alone is not evidence that a specific
failover was issued or completed.

[Qualification](qualify.py) requires separate pins for the ARM evidence
and the two inventory manifests. Pass `plan`, `p2_config`, `records`,
the sealed `arm` JSON, `ready` and `final` bundle directories, then their
SHA-256 pins in ARM/ready/final order. The ARM document binds `version`,
`plan_sha256`, and `deployment_run` to `before` and `after` observer
receipts, a `post` receipt (watcher request fields plus `sent_at`, response
`at`, and `operation_path`), and a `terminal` GET receipt (response `at`,
`method`, `operation_path`, `api_version`, `request_id`, `http_status`,
`status`). Use the path only: never archive the signed LRO query in this
document. The watcher request record uses the POST send time, even
though its receipt can only be written after acceptance. The verifier
rejects an unrelated request, stale role observations, or a final
inventory fence that opened before the final ACK. The pins do not
authenticate their suppliers; obtain them from independent, trusted
observers rather than from the writer or an untrusted evidence bundle.

With the `p3-edi-ha-diagnostics` build feature and the explicit
`EDI_P3_HA_RUN_ID` set to the sealed plan's UUID, the Rust gateway and worker
emit fixed local stderr markers for allowlisted, operation-bound PostgreSQL
SQLSTATEs. The dispatcher records the exact delivery ID and payload digest
after a database attempt is created and before sending to the loopback mock.
An unrecorded intent stops the send. Keep stderr private; HTTP responses and
the default/P2 behavior are unchanged. A marker does not establish commit or
partner state.

The [evidence bridge](evidence_bridge.py) plugs into the existing Rust Service
Bus worker. In the private work directory, seal `plan.json`, `p2-config.json`,
and `broker-attempt.json` (exact fields `action`, `plan_sha256`, `ordinal`,
`key`, `sequence`). `sequence` is null for `publish`, or the sequence from an
independent provider peek for `consume`. The bridge appends create-only
intent/outcome journals for one action on one generated key, refusing a
second send, mismatched receipt, or unexpected settlement without repair.

## Guest adapters and remaining live work

[`attempt.py`](attempt.py) composes one HTTPS ingress, the Rust apply
worker, broker publication/peek/settlement, one mock delivery and authenticated
functional ACK. It uses `SqlReads` for SQL and [`AzureReads`](azure_reads.py)
for Blob content and actual Service Bus peeks. No adapter retries an uncertain
egress. Only exact typed database errors plus verified durable state and
absence of egress allow the watcher to advance to the next stage.

`run_guest` seals the attempt's `begin` before allowing any mutation. The
executor checks admission and the monotonic cutoff before each ingress,
apply, send, settlement, dispatch, or ACK callback. Cancellation closes
admission before calling the external fence; a thread already admitted may
still finish, and its exit alone cannot resolve the attempt. Only a
validated and sealed ACK or reconciled transition clears that attempt.
This local barrier does not control any other process or host and cannot
supply the independent fence proof.

`run_held_guest` is the [held-worker entry](PROCESS-FENCE.md#host-admission-and-live-object-binding)
for an audited systemd `ExecStart`. It compares the sealed plan's exact
bytes and run ID with separately supplied pins, then waits on the original
supervisor socket and verifies the independent zero baseline. Only then
does it call the attempt factory with the same plan and config byte
snapshots; a late release, wrong invocation, stale baseline or invalid
pin cannot start that factory. It receives the validated invocation and
the earlier of the verified release expiry and the plan/baseline deadline.
A late factory result is rejected before EDI admission. The factory supplies
an async context: partial setup is unwound during context entry, and the
runner releases prepared assets on rejection, cancellation, or completion.
Once work is admitted, the stop request precedes asset cleanup.
The local [held attempt factory](held_attempt.py) composes the pinned
mutation adapters and the separate SQL, Blob and Bus result clients.
Its setup requests no bearer and opens no external connection. The
lifecycle has been exercised with synthetic adapters, not deployed as
a complete service. The held observers require separate authenticated releases
while the writer remains held so the custodian can capture the zero baseline
first. The [data inventory capture](data_inventory_capture.py) reuses the
released Blob reader for complete lists and exact ranges. The Bus result
server commits the original provider row to its private, create-only archive
before returning a digest; the custodian keeps it separate from writer
receipts. Queue evidence requires two fresh, independently collected ARM
GETs and two empty main/DLQ peeks. Retain the original ARM responses
separately. These adapters do not acquire a fence or authenticate the ARM
collector on their own. The held worker
seals its final ACK and submits a one-way stop request; it cannot attest
the removal of its own cgroup or seal `handoff`. Its `ExecStart` must wait
for supervisor-controlled termination rather than exit on request
submission. [`StopSender`](worker_stop.py) and the [host stop monitor](PROCESS-FENCE.md#host-admission-and-live-object-binding)
were exercised together with a synthetic systemd unit in isolated Debian
13, including a different sender and missing notifications. A separate
systemd deadline unit also stopped a synthetic writer when its supervisor
was killed or suspended. The held writer entry and supervisor services
are not deployed to Azure. The legacy SQL and ingest adapters still
require a root coordinator and must not be used by the held writer.

### Held writer `ExecStart`

Use the [held writer entry](held_writer.py) only from the supervisor's
one-shot launch path. From the pinned root-owned guest archive, run:

```ini
Environment=EDI_DEPLOYMENT_PROFILE=production-like
ExecStart=/usr/bin/python3 -IB <trusted-workspace>/labs/p3/edi-ha/held_writer.py --activation <private-run-directory>/activation.json --activation-sha256 <approved-sha256>
```

Give the unit `Type=notify`, `NotifyAccess=main`, the approved dedicated
user/group with no supplementary groups, a private mount namespace,
`ProtectControlGroups=yes`, `MemorySwapMax=0`, `NoNewPrivileges=yes`,
an empty capability set, `LimitCORE=0`, `Restart=no` and `KillMode=control-group`.
Use no lifecycle hooks, and keep the independent stop deadline and
supervisor/watchdog armed. Provision the private no-swap credential mounts
and disable direct writer IMDS access before launch. The worker does not
configure the host, start itself, or attest to process removal.

Put `activation.json` in a supervisor-owned directory with no untrusted
writers; the file is a regular root-owned `0444` or `0644` file. Supply its
SHA-256 separately through the trusted unit. Its exact fields are:

| Fields | Values |
|---|---|
| `version`, `run_id`, `plan_sha256`, `ready_manifest_sha256` | Version 1, the approved run UUID, exact plan bytes and fresh independent zero-inventory manifest. The plan also pins the config. |
| `uid`, `cgroup`, `supervisor_pid`, `release_deadline_monotonic_ns`, `fence_at`, `ack_goal` | Dedicated numeric UID, exact systemd service cgroup, root supervisor PID, absolute host monotonic release cutoff in nanoseconds, plan-bounded UTC fence and ACK target 3–32. |
| `writer_identity_sha256`, `blob_reader_identity_sha256`, `loopback_manifest_sha256`, `sdk_runtime_sha256` | Independently reviewed manifests for the two issuer scopes, loopback and published SDK. |
| `binary_dir`, `sha256` | Absolute published writer release directory, including `horizondb.pem` and `platform-ca.pem`; asset pins for the four Rust binaries, `partner`, `evidence-bridge`, `servicebus-bridge` and `servicebus-ca`. |
| `results` | Exactly `sql`, `blob` and `bus`; each has `observer_invocation`, absolute `ca`/`cert`/`key` paths and `peer_sha256` (the observer certificate's DER digest). Supply distinct keys from an invocation-private, non-swapping store. |
| `partner` (optional) | Pinned canonical loopback URL and a fourth, distinct observer invocation. Supply the CA and client PEM paths with their SHA-256 pins as described above; omitting this field retains the legacy fixture. |
| `progress` (optional) | Exactly `ca`, `cert`, `key` (absolute local paths) and `peer_sha256` (the approved progress observer's DER leaf digest). Enable only with the separately started [held progress observer](#private-progress-observation); omission retains stdout-only progress. |
| `task_gate` (optional) | Exactly `true` to require [independent direct-child enrollment](PROCESS-FENCE.md#host-admission-and-live-object-binding) before the writer passes credentials on stdin. Omit only for existing fixture paths without this gate. |

Beside it, the supervisor binds distinct root-owned `0660` Unix seqpacket
listeners (`release`, `writer`, `reader`, `stop`, plus `tasks` when
`task_gate` is enabled) in the writer's group, with the original root
supervisor as the socket peer. The root-owned
`inputs/` directory contains `plan.json`, `p2-config.json`, `writer_ids`,
`blob_reader_ids`, `ready/`, `receipts/` and `work/` with their existing sealed
file and private directory modes. Do not copy a previous run's policy or
manifest. After release and baseline checks, the main PID establishes the
private progress session if enabled, binds the real factory, and signals
readiness only after the open receipt is durable, before the first attempt.
That signal is not an ACK, an end-to-end readiness measurement, or fence
proof. The worker stays in its unit after sending a stop request or
rejecting the run; the supervisor reconciles the outcome and verifies
termination independently.

With the task gate enabled, a missing or rejected `tasks` peer cannot
fall back to the ungated path. The writer requests enrollment after
the native leaf's `held-credentials-ready` marker and before writing
to its anonymous stdin pipe. This confirms live binding of the direct
child, not every descendant or completion of a write.

On a signed Ubuntu 24.04 amd64 guest with no NIC, the real entry remained
held until release, reached systemd readiness, started the real Rust gateway
against a synthetic DB peer, and sent an abort tied to the exact `begin`
receipt. The supervisor independently confirmed pidfd termination and
cgroup and credential removal. This qualifies the local startup and abort
path, not Azure credential isolation, a successful EDI transaction or the
live progress-marker freshness threshold.

[`held_credentials.py`](held_credentials.py) validates a separately pinned
loopback TLS and mock-partner manifest after the held release and zero
baseline. It accepts a read-only, non-swapping systemd credential mount
with either owner-only files or an exact ACL for the writer UID. Linux
systemd can supply ACL-backed files as `0440`; the existing Rust gateway
requires owner-only access. The helper can stage an exact `0400` copy in
a bounded, private `tmpfs,noswap` mount for the lifetime of a gateway
child, without relaxing the Rust check. A synthetic Debian 13 service
proved TLS 1.3, pin and invocation rejection, and no remaining credential
path after normal exit or a forced stop. A subsequent isolated Debian
run launched the actual Rust gateway in local mode as the admitted
non-root unit: the `0440` systemd source was rejected, the staged `0400`
copy allowed certificate-verified TLS 1.3, and wrong credentials were
rejected before backend access. The child was reaped and the staged file
and credential directory disappeared. This does not wire the Azure
adapter, acquire an Azure identity, verify a database write, or release
EDI writes. IMDS, binary and network isolation and external reconciliation
remain independent live gates.

### Held partner `ExecStart`

In the same host network namespace as the writer, launch the
[partner entry](held_partner_service.py) under a different dedicated
user and group, with no supplementary groups:

```ini
ExecStart=/usr/bin/python3 -IB <trusted-workspace>/labs/p3/edi-ha/held_partner_service.py --activation <partner-run-directory>/activation.json --activation-sha256 <approved-sha256>
```

Use the writer unit's manager and process protections above. In particular,
set `Type=notify`, `NotifyAccess=main`, `Delegate=no`, no lifecycle hooks,
`ProtectControlGroups=yes`, `MemorySwapMax=0`, `NoNewPrivileges=yes`,
empty `CapabilityBoundingSet=` and `AmbientCapabilities=`, `LimitCORE=0`,
`Restart=no` and `KillMode=control-group`. Bound both startup and runtime
in the manager. Do not grant the receiver an Azure identity or reuse a
writer credential mount. Use `LoadCredential=` for exactly `partner-ca.pem`,
`partner-server.pem` and `partner-server.key`: the entry verifies the
read-only, non-swapping systemd mount and all three pins before binding TLS.

The root supervisor stages `plan.json`, `p2-config.json` and a canonical
`activation.json` in a root-owned directory with no untrusted writers;
all three are regular `0444` or `0644` files. Supply the activation digest
separately. The activation has these exact fields:

| Fields | Values |
|---|---|
| `version`, `run_id`, `plan_sha256` | Version 1, the approved run UUID and a pin of the exact scoped v2 plan. |
| `supervisor_pid`, `uid`, `writer_uid`, `cgroup` | Original root supervisor PID, two distinct non-root numeric UIDs, and the precise `/system.slice/<unit>.service` receiver cgroup. |
| `release_deadline_monotonic_ns`, `archive`, `receipt_goal` | Absolute monotonic upper bound for the release grant and receiver lease, fresh receiver-owned `0700` archive under a root-owned parent, and a count of 3–32 receipts matching the intended writer ACK goal. |
| `writer_leaf_sha256`, `credentials_sha256` | SHA-256 of the writer client leaf DER and the map of the three exact systemd credential file digests. |

Bind a single root-owned `0660` Unix seqpacket listener `release` in
that directory, in the receiver group. The
[host enrollment helper](host_partner_enrollment.py) binds the accepted
peer to the original activating systemd main PID, invocation and cgroup,
sends one bounded release for that plan, and accepts only one endpoint
frame from the same credentialed process. Only then take the returned URL
and invocation into the separately approved writer `partner` policy.
Observe `active/running` for the same invocation before releasing the
writer; the endpoint frame alone is not manager readiness. Do not reuse
the socket, location, or invocation after failure. The listener serves
only the approved sequence beginning at the plan's start and exits after
the exact count or the first failure. Treat process exit and receiver
originals as inputs to, not replacements for, independent stop and custody
verification.

On a signature-verified, NIC-less Ubuntu 24.04 amd64 guest, the receiver
had no listener or originals before release. The monitor enrolled the
same systemd invocation that reached readiness. A synthetic client under
a different UID sent three TLS 1.3 requests; all three `0400` originals
matched byte for byte. Cross-UID reads of the keys and receiver originals
failed with `EACCES`. A fresh unit with the wrong writer leaf pin produced
neither an ACK nor an original. Both units exited and their cgroups and
credential mounts disappeared. This isolates the receiver in the fixture;
it does not qualify the actual Rust writer in that unit pairing or establish
a live Azure stop or inventory fence.

The SDKs now accept [explicit credential providers](PROCESS-FENCE.md#required-live-integration)
for HorizonDB, Blob and Service Bus without fallback on the explicit path.
The [held apply adapter](held_apply.py) is the first opt-in caller. It
binds Tenant A's v2 `HeldPreflight`, pinned `edi-p2-apply` binary and DB
trust roots, and obtains separate DB and **Blob reader** grants only when
invoked. It waits for the child's process-protection handshake before
sending one bounded frame on anonymous stdin. The original P2 CLI and
root coordinator remain unchanged. The held attempt wires this adapter
locally; it does not authorize an Azure grant or EDI write.

The [local SQL observer rehearsal](sql-observer/README.md) qualifies separate
SELECT-only tenant roles under forced RLS. The v2 evidence path checks them
independently of the writer and rejects a v1 source manifest. It does not
activate a managed reader: the legacy `SqlReads` still uses a writer login
for v1 only.

The [v2 SQL reader](sql_observer_reads.py) is for a **separate observer
service**, not a credential-bearing adapter inside a writer. It requires an
independently pinned plan, cgroup path, invocation, fixed lease, Entra
tenant, executable digest and CA. Its [Linux runtime gate](observer_runtime.py)
disables process dumps and requires the pinned unit's read-only cgroup v2
mount, no-new-privileges, empty capability sets, and zero swap limit and
usage. The unit must configure `ProtectControlGroups=yes`,
`NoNewPrivileges=yes`, `CapabilityBoundingSet=`, `AmbientCapabilities=`
and `MemorySwapMax=0` before `ExecStart`. The reader rechecks these
conditions before requesting a token and before launching the helper.
An isolated Debian 13 ARM64 systemd run verified the initial seal and
subsequent read-only check, and rejected the wrong cgroup, unlimited swap,
a writable cgroup mount, and a nonempty capability bounding set. This
fixture had no credentials or network interface. It does not attest
continuous isolation, credential erasure or Azure Ubuntu behavior.

The reader requests a token for the exact observer principal and
HorizonDB audience, checks the claims and remaining validity, then passes
the token to the fixed-query helper via stdin only. There is no ambient
identity fallback. The helper connects only to the plan's pinned private IP
with hostname-verified TLS 1.3. It reads the same
[`inventory.sql`](sql-observer/inventory.sql) as the PostgreSQL 17 fixture
in a read-only transaction. Build it separately with
`cargo build --locked --offline --features p3-sql-observer --bin edi-p3-sql-observer`;
normal P2 guest preparation does not build it.

The [result-only channel](sql_observer_results.py) gives the writer a
`SqlResultReads` adapter with no DB credential. It uses mutually
authenticated TLS 1.3, a distinct leaf per invocation, pins the plan and
both original systemd invocations, and accepts only fresh, bounded,
single-exchange replies for a fixed synthetic inventory selector. The
observer and writer independently verify the inventory, including the
login and row scope. No token, raw outbox payload, or arbitrary query
crosses this channel. A rejected exchange closes that side to further
requests; readiness and final inventory still use independent evidence.

The channel has only been exercised on loopback with synthetic SQL
results. The draft private `.4`→`.8:8444` route is not deployed; `.5`
remains marker-only. A supervisor must independently stage invocation
pins, constrain the transport and both original processes, and enforce
the leases. The [managed principal binding gate](sql-observer/managed/)
separately checks UAMI ARM identifiers and PostgreSQL login mapping for
an already registered role; its local fixture emulates the provider and
does not attest Azure issuance. An approved issuer, observer-only network
and identity, non-root credential containment through token expiry, and
managed principal and data-plane verification are still required.

On the Mac Studio, a disposable Debian 13 ARM64 VM with no network
interface ran the packaged Rust helper and Python reader under a dedicated
non-login systemd account. A synthetic PostgreSQL endpoint bound only to
guest loopback confirmed the fixed TLS 1.3 exchange and rollback. The
helper refused root, an untrusted CA, and a response echoing the synthetic
token. A same-UID probe could inspect an unprotected control pipe but
could not access the helper's credential pipe. The test substitutes only
the fixture's CA pins and does not qualify Azure Ubuntu, Azure identity,
or token containment after the supervised processes stop.

The [local credential client](observer_credential_channel.py) is an
explicit provider for that reader, not for the writer. Its [supervisor
endpoint](host_observer_credentials.py) binds a dedicated Unix packet socket
to the original held systemd invocation and checks the actual sender PID
and UID on each request. It accepts only the approved observer login,
principal, run, plan and SQL audience before their fixed lease expires.
A fresh nonce binds the reply to its request; replay, malformed ancillary
data and closed admission fail without a credential response.

On the Mac Studio, a separate Debian 13 ARM64 VM with no network
interface exercised the exact channel sources under real systemd.
The original non-root `MainPID` received the synthetic token. A fork
with the same UID and inherited connection was rejected before the
provider ran. Closing admission during acquisition or returning a token
after the request deadline also prevented delivery. The fixture used its
own supervisor lock; it did not test the live admission service or
whether a child can read a response already queued on an inherited socket.

The supervisor must independently stage the scope, own both launch and
closure, and serialize delivery against closure. The issuer callback runs
outside the admission guard and must enforce its own deadline. Keep the
socket and bearer out of all children except for the reader's existing
bounded stdin handoff to its SQL helper; close-on-exec alone does not
isolate a socket from forked children. This channel does not issue Azure
tokens, wire a live service, or revoke a token already delivered.

The [root IMDS provider](host_imds_issuer.py) can supply the `acquire`
callback for both writer grant channels and the `issue_token` callback
for an observer. It is not part of the unprivileged guest bundle. The
supervisor must pin its unit cgroup, VM ID and exact request approvals
independently of the worker. The provider checks the original process,
dump and swap controls before metadata or token access and again before
return. It uses only the approved VM's link-local IMDS endpoint and checks
the requested identity, audience and deadline. Its tests use synthetic
responses; neither the guest's process-level IMDS isolation nor Azure
token issuance and containment through expiry have been verified.

A signed NIC-less Ubuntu 24.04 amd64 guest qualified the firewall itself.
Its minimal image was missing Netfilter modules. The fixture restored only
the three exact files from the signed package for the running kernel; do
not reuse these generic-kernel files on an Azure kernel. With nftables
1.0.9, root reached a synthetic IMDS listener, while an unprivileged user
could reach a separate loopback listener but not the IMDS address,
including as an IPv4-mapped IPv6 address. Identical reapply preserved the
rules and handles; missing and drifted tables were rejected without writes.
This did not exercise Azure IMDS or issue any real token.

### IMDS boot guard

Stage these reviewed files from the `edi-ha` directory as trusted root
on the `held` guests in the identity-free install stage only:

```sh
install -D -o root -g root -m 0644 host_imds_firewall.py /opt/edi/held-host/host_imds_firewall.py
install -D -o root -g root -m 0644 systemd/edi-held-imds.service /etc/systemd/system/edi-held-imds.service
install -D -o root -g root -m 0644 systemd/systemd-networkd.service.d/10-edi-held-imds.conf \
  /etc/systemd/system/systemd-networkd.service.d/10-edi-held-imds.conf
```

Verify the hashes, root ownership and that parent directories are not
writable by workers. The image must already provide pinned Python and
`/usr/sbin/nft`, `CAP_NET_ADMIN` for the guard service, and `nf_tables`
support for its exact kernel. Neither the files nor package installation
are part of the unprivileged bundle or azd profile. The drop-in pulls in
the guard; do not enable it separately or restart the network to change
a live guest. On the next boot, systemd waits for the guard to install or
verify its exact table before starting `systemd-networkd`. A failed guard
blocks that start; it does not stop initramfs, cloud-init or a different
network manager from configuring a route.

On the next boot of a signed NIC-less Ubuntu 24.04 amd64 fixture, the
guard was active 2.471097 s before the stock networkd process started.
Rule drift and a missing script each caused a dependency failure with no
networkd PID and no rule change. This proves systemd ordering on the
fixture, not route ordering or real IMDS isolation on Azure.

On each identity-free `closed` boot, independently verify this same-boot
ordering, the effective NSGs and that no earlier or alternate path gives a
non-root service an IMDS route. Check the rules read-only with
`/usr/bin/python3 -IB /opt/edi/held-host/host_imds_firewall.py` as trusted root
before attachment and again before workload release; any failure blocks
admission. Verify service-context denial and root issuer access on the
approved Azure image in their separately gated tests. Keep rules in force
through token expiry; a firewall reload can invalidate an earlier boot
check. Do not repair drift or reopen access during a held run. See the
[process fence](PROCESS-FENCE.md#required-live-integration) for the remaining
trust assumptions.

### Closed boot readbacks

For a separately authorized identity-free boot, install the optional
[`edi-held-boot-receipt.service`](systemd/edi-held-boot-receipt.service)
at `/etc/systemd/system/edi-held-boot-receipt.service` and
[`held_boot_receipt.py`](held_boot_receipt.py) at
`/opt/edi/held-host/held_boot_receipt.py` during the install stage, as
root. Stage `CLOSURE_CHALLENGE=<32 lowercase hex digits>` in a root-only
`0400` `/opt/edi/held-host/boot-receipt.env`; use a fresh, distinct
challenge (not all zeros) per VM. Enable the receipt unit without starting it.
After both units start in the next boot, it checks the exact
boot ordering and re-reads the rules without writes. It emits only its
short receipt to `ttyS0`; never send credentials or EDI data to the
serial log. An isolated Ubuntu 24.04 amd64 boot emitted exactly one
receipt, which the offline parser accepted. Azure delivery has not been
tested.

For an independently approved `version: 2` closure scope, use the
[offline media renderer](prepare_held_boot.py) instead of copying the
guard and receipt assets individually:

```sh
python3 -B labs/p3/edi-ha/prepare_held_boot.py SCOPE_JSON SCOPE_SHA256 NEW_MEDIA_DIRECTORY
```

Use the custodian's `0400` scope and independently obtained digest, with
the exact seven ARM `vmId` values, distinct challenges and a future
`not_before`. Pin the manifest and scripts after review. The new `0700`
output directory contains a `0400` manifest and one `0400` script per
role. Before running each script, independently match its SHA-256 and
byte count to the manifest and the target's UUID to `hosts[ROLE].vm_id`.
The guest checks its hostname and cutoff but cannot attest its ARM
identity. The script contains no credentials.

Run the pinned script once as root, only in the separately authorized,
identity-free `full` install stage, before `not_before`. The approved
image must already have `/usr/bin/python3`, `/usr/sbin/nft`, systemd and
kernel-compatible `nf_tables`; the installer neither provides nor fetches
them. It refuses to overwrite drift and enables only the receipt for the
next boot, without reloading the manager, starting units or changing
firewall rules. Require successful execution, empty script stderr and
exactly the complete stdout line:

```text
p3-held-boot-install-ok host=HOST challenge=CHALLENGE scope_sha256=SCOPE_SHA256
```

If separately authorized for transport, Linux Action Run Command is for
this install stage only: its output is bounded and it needs the approved
outbound Azure connectivity. Do not widen either NSG layer or replay a
failed, partial or uncertain installation. For acceptance, require the
[offline install verifier](verify_held_install.py) to match all seven
receipts before proceeding to the closed-boot capture. Regardless of
the outcome, apply the independently authorized deallocation or
containment plan. The install verifier does not block containment.
After `closed`, use only the management-plane readbacks below; the
install line is not a boot or closure receipt.

For the install verifier, keep the exact rendered `manifest.json` and
seven scripts, pinned `scope.json`, and these `0400` records in one
custodian-owned `0700` directory:

| Record | Capture |
|---|---|
| `group.json`, `inventory.json` | Unfiltered JSON from `az group show` and `az vm list` for the pinned subscription and lab RG, before any install action. |
| `<role>.before.json`, `<role>.after.json` | Unfiltered JSON from `az vm get-instance-view --ids` for the exact ARM VM resource ID, immediately before and after the action. |
| `<role>.result.json` | Unfiltered JSON from the one authorized Action Run Command. Preserve the actual CLI exit code and the observed launch and return times separately. |
| `install.json` | Custodian-reviewed manifest of the captures and their original SHA-256 values, described below. |

`install.json` has exactly `version` (integer `2`), `scope_sha256`,
`manifest_sha256`, `baseline_at` (when both baseline reads completed),
`group_sha256`, `inventory_sha256`, and `hosts` keyed by the same seven
roles as the scope. Each role records `before_at`, `action_started_at`,
`action_returned_at`, `after_at`, `before_sha256`, `response_sha256`,
`after_sha256`, `script_sha256` (the actual submitted bytes), and
`exit_code` (integer). Record UTC timestamps with six fractional digits
and a `Z` suffix. Per-host times must be strictly ordered and finish
before the scope's `not_before`. Don't reconstruct missing results or
timestamps. Have the custodian convey the reviewed install-record digest
separately from the capture, as with the original scope and media pins:

```sh
python3 -B labs/p3/edi-ha/verify_held_install.py CAPTURE_DIRECTORY \
  SCOPE_SHA256 MANIFEST_SHA256 INSTALL_SHA256
```

`held-install-readbacks-verified` binds the outputs and installed-media
pins to the running, identity-free VM generations in those captures.
This is offline verification of a trusted custodian's association of
command, target, time and result. Action Run Command does not attest
the submitted hash or VM generation in its output. The verifier
neither calls Azure nor authorizes a stage, and does not replace the
deallocated and effective-NSG readbacks.

The rendered scripts include
[`50-edi-held-imds-probe.conf`](systemd/edi-held-boot-receipt.service.d/50-edi-held-imds-probe.conf)
under `/etc/systemd/system/edi-held-boot-receipt.service.d/`. This
opt-in extends only the receipt service's capabilities so it can start
probes under explicit user and group IDs. After `network-online.target`,
the receipt requires a direct IPv4 TCP connection to `169.254.169.254:80`
under UID 0 before and after a 900 ms connection timeout under UID/GID
65534 with no supplementary groups or process capabilities. It sends no
application bytes and does not request metadata or a token. An absent
route, connection error, accessible non-root socket, or changed firewall,
boot, or unit invocation does not qualify. Do not opt in on a shared or
identity-bearing host. Use a fresh identity-free `closed` lab and authorize
the exact connect-only probe before the boot.

The v2 serial line includes the same challenge, boot ID and guard/networkd
timestamps as v1, plus the monotonic probe completion time. Its verifier
requires the v2 line on all seven hosts when the pinned scope selects v2.
V1 order-only captures remain readable but cannot satisfy that scope.
On an isolated Ubuntu 24.04 amd64 guest with no NIC, the v2 unit emitted
one independently parsed receipt. The synthetic listener saw two root
connections, zero non-root connections and no application bytes. Adding
a rule to the guarded table caused a subsequent run to fail before any
additional connection. This is a bounded reachability observation of one
UID and one destination, not proof that all callers are prevented from
getting or keeping credentials or that Azure IMDS behaves the same way.

An independent custodian runs the [read-only collector](held_closed_collect.py)
in three phases. Use a new capture directory and an independently pinned,
custodian-owned `0400` `scope.json` outside it. Use the same digest and directory
for every phase:

```sh
python3 -B labs/p3/edi-ha/held_closed_collect.py before CAPTURE_DIRECTORY SCOPE_SHA256 --scope SCOPE_JSON
python3 -B labs/p3/edi-ha/held_closed_collect.py running CAPTURE_DIRECTORY SCOPE_SHA256
python3 -B labs/p3/edi-ha/held_closed_collect.py deallocated CAPTURE_DIRECTORY SCOPE_SHA256
```

Run `before` while all seven VMs are deallocated. Only after it succeeds,
the separately authorized operator can start them once. Run `running`
after Azure accepts all seven start requests. Within the capture deadline,
the collector reads the exact identity-free inventory (accepting
`Succeeded` or `Updating` provisioning during `start/action`) and, for
each host, waits for an explicit `PowerState/running` (`Succeeded` or
`Updating`) before reading Boot Diagnostics and both effective NSG layers,
without opening a guest connection. Only this initial wait retries an
absent power state, `deallocated`, or `starting`. A changed identity,
malformed or conflicting statuses, or failed provisioning stop the
capture. The post-capture running check requires an explicit
`PowerState/running` (`Succeeded` or `Updating`), while both deallocated
checks require `Succeeded` and `PowerState/deallocated`. The operator
must deallocate the VMs even if collection fails, then run `deallocated`
after successful collection to confirm the final state. The first two
phases stop accepting evidence two minutes before the capture deadline
to reserve operator time for deallocation. Do not retry a claimed phase
or reuse the challenges on a new trial. Readbacks already obtained are sealed
under `pending` as they arrive, including effective NSG or serial responses
rejected by validation. Use them only for diagnosis, never to authorize a
transition. Only a complete, verified capture is published under `verified`.

The collector seals the following files with mode `0400` in a `0700`
directory:

| File | Expected content |
|---|---|
| `scope.json` | Independently SHA-256-pinned object: `version` (`1` for the order-only receipt, `2` for the TCP probe), `deployment_run`, `expires_at` (same second-precision UTC as the ARM tag), `not_before` and `not_after` (microsecond UTC), `endpoint_ips` (`db`, `blob`, `bus`) and `hosts` mapping each role to `{vm_id, challenge}`. The window is at most 15 minutes and ends at least one hour before expiry. |
| `<phase>.group.json`, `<phase>.inventory.json` | Full CLI JSON from `az group show` and `az vm list`, for the exact closed lab at each phase. |
| `<role>.before.json`, `<role>.running.json`, `<role>.running-confirmed.json`, `<role>.deallocated.json` | Full `az vm get-instance-view` JSON for the same VM before start, bracketing the running reads, and after confirmed deallocation. |
| `<role>.before.boot.log`, `<role>.effective-nsg.json`, `<role>.boot.log` | Pre-start serial bytes (no held receipt), running `az network nic list-effective-nsg` JSON, and the running serial bytes containing the receipt. The collector also preserves the original TSV if the CLI wraps the bytes, and saves the first in-window serial output without a receipt as `<role>.boot-first-cli.tsv` if observed. |
| `<role>.timeline.json` | Actual capture times (`serial_before`, `before`, `running`, `effective_nsg`, `serial`, `running_confirmed`, `deallocated`) in UTC as `YYYY-MM-DDTHH:MM:SS.ffffffZ`. |

Use the seven role names `a`, `b`, `bootstrap`, `observer`, `sql-observer`,
`blob-observer` and `bus-observer`. Do not reuse a receipt or substitute
the current clock for a missing capture time.

```sh
python3 -B labs/p3/edi-ha/held_closed_readback.py CAPTURE_DIRECTORY/verified SCOPE_SHA256
```

The verifier makes no Azure calls. It checks the exact seven identity-free
VMs, both effective NSG rule sets, per-VM receipt, same-boot ordering and
the return to deallocated state. Both the pinned subnet and role-specific NIC
NSGs must be present. Azure CLI may repeat the exact `resourceGroup` on a
reference and serialize an all-address selector as `0.0.0.0/0` plus `::/0`.
Neither form permits alternate endpoints or ports. A separate Network Manager
group must be in the same scope and contain exactly one rule:
`DefaultIPv6OutboundDeny`, denying outbound traffic to literal IPv6 host
addresses. Extra groups, administrative permits (including `AlwaysAllow`),
and unknown metadata are rejected. This response format was observed in the
separate SQL diagnostic; it has not been verified live on the seven held VMs.

The local scope digest and sealed files do not authenticate the source of a
capture; use the independent custodian. A successful result is not approval
to attach an identity or release a writer, and does not prove that earlier or
alternate paths were blocked, or that token access and containment work.

### Held observer runtime qualification

On the offline Debian 13 ARM64 systemd fixture, the runtime gate and
authenticated credential channel passed one synthetic observation through the
unchanged Rust helper over TLS 1.3. Unlimited swap was rejected before any
issuer call or SQL connection. The credential socket was absent from the
helper's sampled kernel FD list after exec. The fixture used a mock PostgreSQL
endpoint; this component-level run did not exercise the result listener.

The [held SQL observer entry](held_sql_observer.py) composes those pieces
without exposing the credential-bearing reader to the writer. It waits
on a distinct release connection from the pinned supervisor before
starting the result listener, and clamps the reader and listener to the
shorter release lease. A separate offline systemd run used the actual entry
and returned one pending order over TLS 1.3 mTLS after release. It observed
no listener, issuer call or SQL connection while held, and the fixture-run
listener stopped accepting at the release lease. A writer leaf signed by
the fixture CA and carrying the expected SAN, but not the pinned leaf, was
rejected before credential issuance. This used synthetic credentials and
the mock PostgreSQL endpoint; deployment admission, Azure network controls,
and isolation through real token expiry are not qualified.

### Isolated Azure Ubuntu runtime probe

The [azd runtime lab](runtime/) runs the probe at first boot with no data
identity, guest network path, VM agent or application. Independently retrieve
the managed boot log from the exact lab VM, then bind the receipt to its planned
run:

```sh
python3 -I -B labs/p3/edi-ha/runtime/read_probe.py "$BOOT_LOG" "$RUN_ID"
```

Exit `0` is a qualified probe; a valid receipt for a nonqualified guest exits
`2`. A rejected receipt emits a diagnostic instead of a result. Add
`--format-only` to emit the exact verified static mismatching event format,
without changing the nonqualified status. The probe does not read task names
or trace buffers. Set `azd env set AZURE_P3_RUNTIME_PROBE_MODE compatibility`
for that probe. On the pinned Azure Ubuntu image, `sched_process_fork` uses dynamic
`comm` fields and moves the PID offsets; the legacy profile refuses it.

The separate `AZURE_P3_RUNTIME_PROBE_MODE=trace-records` mode uses a new
isolated VM and a run-specific tag. Its filtered synthetic capture exports
only the committed records of a temporary cgroup and two child creations.
It verifies the event inventory before export, zeros alignment padding and
omits unused page tails. Verify and decode its managed boot log from this
directory:

```sh
python3 -B -m runtime.read_trace_records "$BOOT_LOG" "$RUN_ID"
```

The explicit offline `azure-linux-7.0-fork` profile verifies the actual
sample and drops task names from decoded output. The checked-in
[synthetic sample](runtime/fixtures/azure-linux-7.0-fork.json) reproduces the
boot payload, not a continuous host trace or a writer-stop proof. See
[the Azure evidence](../../../.azure/deployment-plan.md#azure-ubuntu-イメージ互換性の独立ゲート).

### Terminal tenant-A guest preflight

[`guest_preflight.py`](guest_preflight.py) is a standalone, no-write check for
the **existing closed tenant-A VM**. Run it as root from the separately
verified P2-format workspace, with the prepared venv and no environment
overrides. The command does not stage files or build anything:

```sh
cd /var/lib/edi-p2-e2e/<verified-archive-sha256>/workspace
env -i PATH=/usr/bin:/bin LC_ALL=C HOME=/nonexistent RES_OPTIONS='timeout:2 attempts:2' \
  /usr/bin/timeout --kill-after=3s 50s ./venv/bin/python -I -B \
  labs/p3/edi-ha/guest_preflight.py "$PINNED_READINESS_SHA256"
```

In the root-owned, mode-`0700` `.p2-guest` directory, pre-stage root-owned
regular `0400` files `plan.json`, `p2-config.json`, `horizondb.pem` (the
prepared P2 two-root CA bundle), and `readiness.json`. The custodian pins
the exact bytes of `readiness.json` independently of the guest. Its complete
v1 contract is:

| Field | Required contents |
|---|---|
| `version` | `1` |
| `plan_sha256`, `p2_config_sha256` | Lowercase SHA-256 of exact file bytes; the v1 plan also binds the canonical P2 config fingerprint |
| `tenant_id` | Canonical Entra tenant UUID from trusted ARM readback |
| `identities` | Exactly `db_client_id`, `raw_writer_client_id`, `raw_reader_client_id`, `sender_client_id`, `receiver_client_id`. Each value is `{client_id,object_id}` from the matching `db-a`, `blob-writer-a`, `blob-reader-a`, `bus-sender-a`, or `bus-receiver-a` user-assigned identity's ARM `clientId` and `principalId`. Bind assignments and data roles to the exact lab assets independently before sealing. |
| `binary_sha256` | Trusted build hashes, keyed by `edi-local-gateway`, `edi-p2-apply`, `edi-p2-broker`, `edi-p2-dispatch` in `target/debug`. The preflight hashes but never executes them. |

During the plan's start-to-request window, bounded by `sample_limit_s`, the
check verifies the tenant-A VM via link-local IMDS and the three exact DNS
address sets. It validates the two compiled-in CA pins and binds all five
direct IMDS JWTs to their pinned identifiers, issuer, tenant, service
audience and lifetime. It trusts direct IMDS on the closed VM; it does not
fetch signing keys or independently verify JWT signatures. Only the bound
DB/Blob-reader/Bus-receiver tokens reach their read-only clients. It checks
TLS 1.3 and zero RLS-visible rows in stock `edi_p2`, scans the whole current
`raw-a` container twice, and peeks `outbox-a` and its DLQ without receiving or
settling. No credential, provider payload or raw diagnostic is printed.

A compact terminal `guest-preflight-ok` receipt binds the run, plan, custodian
pin, and observation times. This is not the watcher's `ready` marker, a
functional ACK, a writer fence, or authorization to fail over. An empty
peek is not a queue metric and cannot prove settlement or absence of an
unexpected delivery. Keep independently read ARM queue metrics, writer
fences and terminal poll/role evidence for any later qualification. Do not
grant the tenant receiver management rights for metrics. On rejection,
timeout or missing receipt, stop.

`python3 -B labs/p3/edi-ha/guest_bundle.py PRIVATE_OUTPUT_DIR` creates the
local P2-compatible guest transport bundle, adding only named EDI HA
adapters to the already allowlisted Rust and P2 sources. It neither contacts
Azure nor runs a guest or failover. Pin its archive and script hashes before copying it to a fresh lab runner.
The existing preparation archive does not gain this entrypoint: rebuild and
independently pin a new archive before any separately approved use.

On the identity-free `held` installation pass, stage the SDK media separately
from the source archive. Use the reviewed
[Ubuntu 24.04 amd64/Python 3.12 lock](requirements-noble-amd64.lock) containing
the direct and transitive wheel hashes. Verify the wheel bytes before transfer;
use only wheels as inputs. With the signed Ubuntu `python3.12-venv` package
already installed, run `bash labs/p3/edi-ha/prepare-sdk.sh WHEELHOUSE SDK_STAGE`
from the independently verified source. Both absolute directories must be
root-owned `0700`; stage wheels as root-owned `0600` files. Use a fresh private
stage for each attempt. Before invoking pip, the installer accepts only exact
package versions and wheel hashes from the lock; it rejects pip options,
requirements includes, and URLs. The venv bootstrap uses a fixed
`SOURCE_DATE_EPOCH` so `ensurepip` writes hash-based rather than timestamped
bytecode. Locked wheel installation still disables compilation and uses only
the local wheelhouse. The installer verifies the installed dependency set
and SDK imports, and emits the lock hash only on
success. It does not publish the venv to a workload or qualify the rest of the
guest installation. Do not copy or release a partially prepared environment.
Infrastructure CI runs the P3 EDI Python suite on Ubuntu with the same lock
and fails if any test is skipped, including those that need the actual SDKs.

For a release candidate, prepare the venv **in place** in a fresh root:root
`0700` directory `/opt/edi/held-sdk/<release-id>` (64 lowercase hexadecimal
digits, not all zero). Its ancestors must be root-owned, traversable and
not writable by group or others. Do not copy or move the venv; console
scripts contain its absolute path. With the verified lock hash and a
dedicated worker group whose membership the operator has checked, run:

```sh
/usr/bin/python3 -I -B labs/p3/edi-ha/sdk_runtime.py seal \
  "$SDK_STAGE" "$APPROVED_LOCK_SHA256" "$WORKER_GID"
/usr/bin/python3 -I -B labs/p3/edi-ha/sdk_runtime.py publish \
  "$SDK_STAGE" "$INDEPENDENTLY_APPROVED_MANIFEST_SHA256"
```

Seal records the install receipt, final path, worker GID and the exact
contents and modes of the venv without opening the stage to the worker.
Publish independently rechecks the tree and enables read/execute only for
the scoped group. Pip's staging data and receipts remain root-only. A
same-pin recheck is read-only; a mismatched pin, changed tree, unexpected
links or ACLs must be rejected. This is a local filesystem handoff, not
authorization to start systemd units or proof of the base OS, shared
libraries, Rust binaries, CA bundle, IMDS isolation or Azure closure.

Stage native files separately, still without any VM identity. For each
profile, copy only the verified regular files into a root:root `0700`
directory with trusted ancestors; the files and `native-runtime.json`
must be root:root `0400`. The writer profile contains `edi-local-gateway`,
`edi-p2-apply`, `edi-p2-broker`, `edi-p2-dispatch`, `horizondb.pem` and
`platform-ca.pem`. The `sql-observer` profile contains only
`edi-p3-sql-observer` and `horizondb.pem`. Assign a different dedicated
group to each profile. The reviewed manifest has `version: 1`, `profile`,
`worker_gid` and `files` (exact basename to `bytes` and `sha256`).
Encode it as sorted, compact ASCII JSON followed by one newline. Approve
its SHA-256 from the independently verified build and CA evidence, not
from an untrusted guest copy.

Pre-create `/opt/edi/held-native` as root:root `0755`, with trusted
traversable ancestors. Publish each profile on the guest from the pinned
source archive:

```sh
/usr/bin/python3 -I -B labs/p3/edi-ha/native_runtime.py \
  "$PRIVATE_INPUT" "$INDEPENDENTLY_APPROVED_MANIFEST_SHA256" "$PROFILE" "$WORKER_GID"
```

Only a completely verified bundle appears under
`/opt/edi/held-native/<manifest-sha256>`; it grants read/execute only to
the scoped group, with CAs non-executable and the manifest root-only.
Reapply verifies the input and published bytes without replacing them.
Keep the profile paths and asset pins in trusted activation inputs.
This installer does not launch a unit, install shared libraries, grant
credentials or qualify Azure endpoint access.

For the [held writer adapter](held_attempt.py), add the published manifest
to the unit with `LoadCredential=sdk-runtime.json:/opt/edi/held-sdk/<release-id>/sdk-runtime.json`,
beside the five loopback files. Create the named writer user and group with
the approved UID/GID before activation; keep supplementary groups empty.
Supply the separately approved SHA-256 of this exact installed tree
through trusted `ExecStart` inputs, never from that credential directory
or a digest computed by the worker. Do not assume a fresh SDK build
produces the same tree digest. After release and the independent
baseline, the worker checks the exact credential store for its UID and
invocation, reads the manifest without following links, rehashes the tree
under its actual UID and groups, and rechecks the lease before binding
either credential client. A missing file, drift, or cancellation stops
setup. The Service Bus sidecar uses only the verified interpreter.
This handoff is not a replacement for supervision of the complete unit.

For managed Blob and Service Bus endpoints, record the digest of the
approved, versioned platform trust bundle used by the lab. Keep normal
chain and canonical hostname verification on the private IP route. The
held broker accepts a PEM bundle up to 256 KiB and verifies its pin
before handing it off to the Python sidecar, which checks it again.
Blob reads currently use the guest's default platform trust; verify
that store independently on the Azure guest before activation.
The digest checks the lab input, not a particular public leaf, issuer,
or root. Refresh and requalify the trust bundle on CA updates; do not
copy the HorizonDB-specific lab trust set to either service. See
[Azure guidance on certificate pinning](https://learn.microsoft.com/azure/security/fundamentals/certificate-pinning).

Action Run Command returns after execution and is not a readiness signal.
[Managed Run Command instance view](https://learn.microsoft.com/azure/virtual-machines/linux/run-command-managed#get-execution-status-and-results)
is a candidate private management-plane transport for short fixed guest
markers. Qualify its freshness in the dedicated lab without a failover
first; the trailing 4 KiB and provider delivery latency are not a timing
guarantee. [`run_command_calibration.py`](run_command_calibration.py)
renders a write-free guest script for one fresh calibration nonce and
observes only that command on the dedicated tenant-A VM. All three beacons
must be read while running and within 4 seconds of emission, leaving one
second of the guest's 5-second freshness budget, before a successful terminal
receipt. Terminal-only output does not pass. Calibration issues no failover
and does not authorize an operation. If readiness or the inventory fence
cannot be observed within the window, do not send the POST. Historical
SQL-only HA cannot qualify EDI.

### Private progress observation

[Private mTLS calibration](PRIVATE-CALIBRATION.md) uses a separate
[azd/Bicep pair](calibration/) with no application, data-plane identities,
public ingress or failover permissions. It measures when an independent
guest actually receives each marker; Azure Run Command is used to launch
the bounded processes and collect their terminal receipts, not as the
timing path. The calibration receipt is not a live `ready` marker.

[`private_progress.py`](private_progress.py) carries the actual guest
callback's one fixed marker over a dedicated, pinned mTLS 1.3 session.
Start the observer before plan start, then establish `connect_progress()`
on tenant A and pass the yielded callback to `run_guest`. The observer
records the exact ACK and begin references, receive time and exclusive
expiry without waiting for the guest to finish. The guest waits for write
admission of the new ingress attempt, not merely its read-only preparation.
Its receipt must be bound
to the underlying independent evidence and delivered to the authorized
operator before expiry; admission does not prove that the request reached
the database or that the attempt is still running. This integration is local; replay the
calibration on the provisioned EDI topology before considering any POST.

The held writer's pinned `progress` option uses the existing
`10.66.0.4` → `10.66.0.5:8443` route. Independently approve the same exact
plan bytes and each peer's DER leaf pin. Use the existing progress leaf
roles (`tenant-a.private-progress.test` with client authentication and
`observer.private-progress.test` with server authentication), with distinct
leaves/keys under the approved CA. The local TLS files must pass the existing
owner/mode checks; keep keys in each role's private non-swapping store.
Start the observer before plan start with the regular plan and mTLS
arguments plus `--held`, `--sender-ip 10.66.0.4` and
`--observer-ip 10.66.0.5`. Without `--held` the observer still requires
the legacy pre-start handshake.

The held writer connects only after the authenticated release and fresh
independently pinned zero baseline. TCP/TLS and the observer's authenticated
confirmation of the plan pin must finish on both sides in
`[start_utc, min(start_utc + 1 s, request_by_utc))`, and on the writer
strictly before its authenticated preflight deadline. A missed setup
window means no durable `open`, write admission, `READY`, retry, or stdout
fallback; the independent stop deadline remains armed. A send failure
after admission uses the ordinary abort/stop path. The observation receipt
and marker rules are unchanged: complete-frame age at most **4 s**,
exclusive marker expiry, and at most 100 ms of marker I/O (also capped by
expiry). Local loopback TLS tests do not qualify deployed timing or
authorize an operation.

[Offline process-fence verification](PROCESS-FENCE.md) checks independently
pinned controller, writer and post-ACK fence evidence against final
inventory timing. A separate [host latch and cgroup binding primitive](PROCESS-FENCE.md#host-admission-and-live-object-binding)
support one-shot launch admission, but neither proves writer termination
nor replaces the independent inventory. A real trial still needs a
trusted supervisor and collector covering every writer and its descendants.

## Local no-failover rehearsal evidence

[`rehearsal.py`](rehearsal.py) is a separate, offline gate. It does not run the
guest, call Azure, or relax `watch.py` or `qualify.py` acceptance for an actual
failover.

```sh
python3 -B labs/p3/edi-ha/rehearsal.py plan.json p2-config.json guest-records/ \
  ready/ final/ arm-before.json arm-after.json observer-progress.json "$GUEST_HEAD_SHA256" \
  "$READY_MANIFEST_SHA256" "$FINAL_MANIFEST_SHA256" "$ARM_BEFORE_SHA256" "$ARM_AFTER_SHA256" \
  "$OBSERVER_PROGRESS_SHA256" --process-fence fence-scope.json linux-fence.json \
  "$FENCE_SCOPE_SHA256" "$FENCE_GATE_SHA256" "$LINUX_FENCE_SHA256"
```

Supply the complete v1 journal (sealed `0400` files in a `0700` directory),
the exact terminal `guest_head_sha256` from its clean handoff, two
independently pinned complete inventory bundles, and two
separately pinned `0400` `arm-observed` receipts, plus the independently
sealed and pinned `0400` progress observer receipt. Obtain the pins out of band
from trusted custodians; do not derive them from untrusted input at
verification time. The guest chain must be exactly `open`, 3–32 serial
fresh `begin`/`ack` pairs, and `handoff`. Transient/resume, failover, unknown,
missing, or extra records reject. The baseline and each sample must fit
their plan windows. The progress observer receipt must match the exact
previous ACK and following begin bytes and timestamps in that journal,
with age within 4 seconds and completed TLS validation before both the
exclusive marker expiry and the marked attempt's ACK. A journal that only admits the
possibility of a marker no longer qualifies; seal and deliver what the
independent observer actually saw.

For a held worker, only the independent collector may append `handoff` to
its own copy of the ACK-only journal. [`build_held_handoff`](rehearsal.py)
replays that copy against the pinned baseline, pre-run ARM and observer
receipts, final ACK and separately verified supervisor proof. It returns
the same v1 handoff record to seal, not a Linux proof or a passing rehearsal.

The ARM receipts must bind the same plan, deployment, writer/PE path, and
two node IDs, zones and roles. The before observation is at or before ready
close and within one sample window of guest open. The after observation is
at or after handoff and final close, within one sample window of final close
and before plan finish. Final inventory must reconcile exactly with the
ACKs, use the handoff's new epoch, and be collected between fencing (no
earlier than the last ACK) and the exclusive `inventory_before` deadline.
The pinned final `provider.json` must contain the same original pre-consume
peek for each ACK, including enqueue/peek times, not a reconstruction from
ACKs or normalized publication summaries.

The separate scope and Linux report must be sealed `0400`, independently
pinned, and validated under [the process-fence contract](PROCESS-FENCE.md).
The command recomputes the exact fence gate from the guest ACK/handoff and
inventories, compares it with the gate custodian's pin, and requires the
scope's runtime window to match the plan. To obtain the gate for independent
review and pinning, replace the entire `--process-fence` option and its
arguments with `--project-fence-gate`. Projection emits
`rehearsal-fence-gate-projected`, not qualification.

Only the combined command can emit `qualified-edi-rehearsal-only-evidence`;
rejection exits 1. This verifies consistency of the supplied evidence,
including the fence report, not collection provenance, failover, RTO,
operator handoff, or absence of external POSTs or intervening role changes. The gate
trusts the independent suppliers to collect complete scoped inventories and
journals, archive actual provider and ARM observations, synchronize clocks,
attest the write fence, and keep it in force through collection. Hashes bind
the supplied evidence; they cannot establish collection, custody, or fencing
on their own. This is not authorization to send a POST or repeat a run.
