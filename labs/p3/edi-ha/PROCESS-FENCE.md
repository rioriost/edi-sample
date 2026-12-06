# Offline post-ACK Linux writer-process fence

The outside coordinator's `run_guest` calls a trusted `fence_writes`
adapter. `run_held_guest`, which runs inside the writer cgroup, only
requests a stop. The rehearsal and HA gates check handoffs or inventory
fence windows, not the Linux launcher or its children. `process_fence.py`
checks that missing evidence separately for the
dedicated P3 Rust EDI HA experiment. It reads only local files. It does not
operate a fence, query Linux or Azure, authorize a POST, or qualify a phase,
failover, RTO, or inventory. A valid fence does not remove the need for the
separate final reconciliation.

```sh
python3 -B labs/p3/edi-ha/process_fence.py scope.json gate.json evidence.json \
  "$SCOPE_SHA256" "$GATE_SHA256" "$EVIDENCE_SHA256"
```

Provide three owner-only `0400` regular files on a trusted local filesystem.
Pins are lowercase SHA-256 of exact file bytes, obtained **out of band** from
the three trusted sources below, not calculated from the files under review.
Documents use strict ASCII JSON with exact fields (including nested objects),
canonical nonzero hyphenated UUIDs, and UTC `YYYY-MM-DDTHH:MM:SS.ffffffZ`.
Input size limits are 16 KiB, 8 KiB, and 96 KiB respectively. Success emits
`process-fence-evidence-verified` with the bindings and counts; failure emits
`rejected` and exits 1. Old evidence can be verified historically against
its own independently pinned gate. It cannot satisfy a new run/epoch; all
observations must be fresh within the selected gate's bounded window.

## 1. Approved scope

The scope approver pins this document for the sealed P3 plan and for the
verified boots, independently of the guest and the evidence file. The pin
attests **coverage**: it enumerates every eligible writer entry point for
this run, even those not launched. Names alone cannot establish coverage.

| Field | Value |
|---|---|
| `version` | `1` |
| `run_id`, `plan_sha256`, `start_utc`, `finish_by_utc`, `sample_limit_s` | Exact plan UUID, digest and window (span at most 300 s, sample limit an integer 1–45 s) |
| `hosts` | Map of 1–3 approved VM UUIDs to `{boot_id, supervisor_invocation_id}`; both values are UUIDs |
| `paths` | Exactly `tenant-a/probe`, `tenant-b/write`, `bootstrap`. Each maps one or more eligible unit names to `{host_id, cgroup}` |

Use globally distinct `.service` or `.scope` unit names, at most 16 total.
`host_id` is the approved VM UUID above, not a hostname. `cgroup` is the
exact, absolute cgroup v2 path relative to the unified hierarchy root, with
the unit name as its last component; scoped unit cgroups on a host must not
overlap. Every scoped host must be used. Do not omit a path because its
workload was reportedly idle.

## 2. Expected final gate

An independent gate custodian pins a projection of the validated plan,
guest journal and ready/final inventory manifests. This verifier does not
replay those validations. Project real receipts, not an expectation copied
from the process report. Use `rehearsal.py --project-fence-gate` with the
normal rehearsal inputs to produce `process_fence_gate`. The custodian
verifies live provenance independently and pins that object as compact
ASCII JSON in the emitted key order, without a trailing newline
(`P2.json_bytes`). The joined rehearsal verifier recomputes those same
bytes from the validated inputs and checks that pin separately. The
projection itself is neither Linux evidence nor rehearsal qualification:

| Field | Source |
|---|---|
| `version`, `run_id`, `plan_sha256` | `1` and the same plan identifiers |
| `ready_epoch`, `fence_epoch` | Ready manifest epoch and the distinct clean handoff epoch; final manifest must use the handoff epoch |
| `ack_sha256`, `ack_at` | Exact bytes' digest and UTC of the final sealed ACK. This digest is the `FenceRequest.guest_head_sha256` and the handoff row's `previous_sha256` |
| `guest_head_sha256`, `handoff_at` | Exact bytes' digest and UTC of the sealed **handoff** row; not the ACK digest |
| `fenced_at`, `inventory_before` | Clean handoff's fence time and exclusive inventory deadline |
| `final_from`, `final_to` | Exact `fence.from`/`fence.to` times in the independent final manifest |

The fence is after the last ACK and no later than handoff or inventory
open. Handoff and final close must precede `inventory_before`, which equals
`min(plan finish, last ACK + sample limit)`.

## 3. Independent Linux report

The Linux evidence custodian, independent of the guest/writer principal,
pins a report with `version: 1` or `version: 2`, the approved `scope_sha256`, `gate` (the
exact gate object above), `hosts`, and `units`. The report may be assembled
after final close; the supervisor's live fence is first bound to the final
ACK hash, not to a handoff hash that doesn't yet exist. Report maps must
cover exactly the approved hosts and units. Only the Linux report is
versioned here; scope, gate, and receipt schemas remain at `version: 1`.
A receipt for a v2 report also has `evidence_version: 2`.
The verifier never falls back between versions or mixes formats in a report.

Each `hosts` entry is keyed by VM UUID and contains:

| Field | Evidence |
|---|---|
| `boot_id`, `supervisor_invocation_id` | The approved identities, unchanged from launch audit through final close |
| `launch_control` | `"durable-run-latch"`: supervisor-enforced closure for the named run/epoch, not just observation |
| `audit_from` | Exact plan start; complete launch audit already in place before any eligible work |
| `closed_at`, `pending_launches` | Latch applied between final ACK and `fenced_at` inclusive, with zero queued launches (integer `0`) |
| `held_through` | Fresh confirmation of continuous closure through both handoff and final close, strictly before `inventory_before` |

Each `units` entry is keyed by the approved unit name and contains the exact
`host_id`, `cgroup`, and integer `launch_count` from the complete supervisor
audit. Both versions accept one invocation of a dedicated enclosing unit
per writer that ran; short-lived workers are children, not new unit invocations.

* **`launch_count: 0`:** The only additional field is `ledger_committed_at`,
  confirming a durable zero-launch record between host closure and
  `fenced_at`, inclusive. Not seeing a process, having a powered-off host,
  or missing a log is not zero-launch evidence. A tenant-B or bootstrap unit
  that did run needs its own full fenced row.
* **`launch_count: 1`:** Add `invocation_id` (canonical UUID),
  `terminal: {at, invocation_id, active_state, sub_state}` with matching
  invocation and manager-observed `inactive`/`dead`, and the
  version-specific cgroup record below.
* Each launched row also needs
  `ledger: {committed_at, writes_drained_at, started, reaped}`. `started`
  and `reaped` are maps from the same immutable `PID:start_ticks` identities
  (within the approved boot and invocation) to start and reap UTC times,
  up to 256 identities per unit. Starts must be in the audited window
  through latch closure; each child must be reaped by the drain evidence.
  `writes_drained_at` is the independent post-closure confirmation that
  admitted and in-flight work is resolved, not an inference from exit.
  `committed_at` attests that the complete terminal ledger was durable no
  earlier than the manager terminal observation, cgroup evidence or drain
  confirmation, and no later than `fenced_at`. At least one tenant-A/probe
  unit must have launched with actual child evidence.

### Version 1: extant empty cgroup

Require `cgroup_v2: {at, populated, nr_descendants}` with both counts
integer `0` from kernel `cgroup.events` and `cgroup.stat`. Observe terminal
state after closure, then read the same bound cgroup while it still exists.
If the manager removed it before the read, there is no v1 proof.

### Version 2: positive removal of the bound cgroup

For each launched row, require `cgroup_removal` **instead of** `cgroup_v2`.
It contains exactly `ownership: "supervisor-exclusive"`, `bound`, and
`removed`. Both records contain these exact identity/time fields:

| Field | Value |
|---|---|
| `host_id`, `boot_id`, `supervisor_invocation_id` | The approved scope identities for that unit |
| `invocation_id`, `cgroup` | The exact systemd unit invocation and scoped cgroup v2 path for that row |
| `kernel_id` | Same positive unsigned 64-bit cgroup object ID in both records, captured without truncating the kernel's generation-bearing identity; not a PID, path hash, or path-derived guess |
| `at` | UTC of the binding observation or of the successful removal, respectively |

`removed` additionally contains `operation: "cgroup-v2-rmdir"`, `result: 0`
(integer success of the cgroup removal operation), and the exact `fence_epoch` and `ack_sha256` of
the active fence. The supervisor must bind the live object before any unit
work can start; `bound.at` is within the plan from start through closure
and no child can start earlier. After latch closure, the successfully
removed object must match the binding, and the manager must be observed
terminal for that invocation at or after removal. The ledger must already
be durable by `fenced_at`. One host cannot reuse an object ID for two
writer rows. Removal before closure, missing paths, and `ENOENT` are not
positive evidence.

### Read-only adapter for a sealed trace export

`cgroup_observation.collect(stream_raw, continuity_raw, binding_raw, *,
continuity_sha256, binding_sha256)` returns only a v2 `cgroup_removal` row or
raises `Rejected`. It does not read tracefs or parse untrusted `trace_pipe`
text. All three inputs are strict ASCII JSON bytes. Obtain the two exact-byte
pins from independent trusted custodians, not from the inputs under review.

The profile is based on upstream Linux v6.12. [`cgroup_mkdir`][mkdir] is
emitted on the successful creation path before activation, so the trace
event alone is not the independent live binding. [`cgroup_rmdir`][rmdir] is
emitted only after `cgroup_destroy_locked()` succeeds and removes the
directory; the already-not-live branch returns zero **without** an event.
The [trace payload][trace-fields] includes the hierarchy `root`, the full
`u64` object `id`, `level`, and `path`. Use only the default unified
hierarchy (`root: 0`); the reviewed v2 operations do not implement rename.
The trusted normalizer must verify equivalent semantics on its actual
kernel build and reject ambiguous paths or a truncated payload. The
adapter derives `result: 0` only from the positive removal tracepoint, not
from a status supplied by the trace export or a generic syscall return.

| Input | Exact fields/content |
|---|---|
| Stream (up to 96 KiB / 512 events) | JSON array of normalized `{seq, boot_ns, event, root, level, id, path}` rows. `event` is `cgroup_mkdir` or `cgroup_rmdir`; `seq` numbers the export from 1. `boot_ns` is an integer trace timestamp in nanoseconds using the `boot` clock. Preserve every v2 lifecycle event in nondecreasing clock order, not just rows for the writer. Use full hierarchy-relative absolute paths (bounded to 512 characters in this adapter). |
| Continuity (up to 8 KiB) | `version: 1`, `capture_id`, `host_id`, `boot_id`, `profile: "linux-cgroup-v2-mkdir-rmdir-v1"`, `clock: "boot"`, `coverage: "continuous-all-v2-mkdir-rmdir"`, integer `lost_events: 0`, `event_count`, `stream_sha256`, `start` and `end` anchors `{boot_ns, at}`, and integer `max_error_us` (1–2000). The digest pins the stream bytes. |
| Supervisor binding (up to 8 KiB) | `version: 1`, `capture_id`, `ownership: "supervisor-exclusive"`, the six identity fields from `bound`, `bound_at`, `start_utc`, `closed_at`, `fenced_at`, `observe_through` (later of handoff and final close), `inventory_before`, `fence_epoch`, and `ack_sha256`. The custodian binds the actual live object and invocation; it must not infer the binding or ownership from the trace. `capture_id` is a fresh canonical nonzero UUID for the observation. |

Continuity must independently attest that the dedicated capture spans plan
start through `observe_through`, ends before the inventory cutoff, and
has no missed events from any participating CPU. The producer must check
[trace clock and per-CPU buffer loss][trace-clock], plus coverage at the
edges, resets, disabled tracing, CPU coverage changes and any transport/
reader loss. Zero counters, contiguous **export-assigned** sequence
numbers, and hashes alone cannot detect omissions. The anchors certify a
bounded clock correlation to the gate timeline for the whole interval,
not just its endpoints; reject clock discontinuities. The adapter checks
anchor consistency and uses the uncertainty bounds to reject events
straddling a required boundary. `removed.at` is the conservative UTC
upper bound, so the verifier's subsequent manager observation cannot
predate removal within that uncertainty.

The adapter needs exactly one creation before binding and one successful
removal after closure, with no same-path replacement or same-ID reuse
observed through final close. It does not establish systemd terminal state,
exclusive enforcement, the launch latch, child reaping, or write drain.

[`tracefs_snapshot.decode_snapshot`](tracefs_snapshot.py) converts binary
output from a stopped, dedicated tracefs instance to the stream format
above. Pass the exact event layouts, controls, online CPU list, stats from
before extraction, and full `trace_pipe_raw` pages for each CPU. The
default profile uses 4 KiB pages and a little-endian 64-bit Linux v6.12
ABI. Do not mix buffers or use trace text: its displayed timestamps can
lose nanoseconds. The decoder cross-checks record counts and rejects
positive overrun, drop or prior read counters, missing CPU data, ambiguous
same-time events across CPUs, and unrecognized layouts. It does not open
tracefs or attest coverage between the captured endpoints.

An isolated Debian 13 ARM64 test used the `boot` clock in delta mode, with
creation and removal on different CPUs. Both decoded events matched the
full kernel handle read while the cgroup existed, and their timestamps
fell within the observed boot-clock bracket. This was an ABI check, not
continuous Azure capture or reconstruction of a complete writer fence.

The explicit offline `azure-linux-7.0-fork` profile also checks the
[Ubuntu Azure x86-64 dynamic fork layout][azure7-fork], both contiguous
NUL-terminated name ranges and [ring record alignment][azure7-ring].
A separate closed Azure lab reconciled four real synthetic records with
its own two `fork`/`waitpid` results and the live cgroup handle. The
[fixture](runtime/fixtures/azure-linux-7.0-fork.json) has sanitized padding
and only those four records. In a separate synthetic capture, the
supervisor may opt in with `include_forks=True, profile=AZURE_LINUX_7_FORK`.
The helper requires the matching kernel release and architecture, verifies
the layouts before enabling tracing, compares exact metadata before
extraction, and records the explicit profile in the manifest. This branch
has local test coverage; the filtered Azure boot sample did not exercise
it. Neither enables the live writer or proves coverage of its activity.

[`capture_trace`](tracefs_capture.py) is the corresponding acquisition
helper for an independently controlled supervisor. It requires the exact
scope pin, host and boot, a fresh capture UUID, a root-only (`0700`)
tracefs mount, and a private persistent evidence directory. It does not
mount tracefs or touch the default buffer. Arm it before the plan starts;
call `finish(deadline=...)` after the observation to stop once, sample the
edge clocks, read every online CPU's stats before any consuming read, and
seal the original metadata and pages. The default profile reads only the
two unfiltered lifecycle events using the `boot` clock in delta mode. A capture failure
does not yield qualified evidence. Context exit removes only its owned
instance; use independent supervision for process death, which might
leave that instance behind.

`snapshot.json` is a hash index of the exact acquisition bytes and
normalized stream. `trace-snapshot-decoded` is not a continuity report.
The UTC/boot brackets and edge configuration checks cannot rule out a
clock adjustment, CPU change, reset or competing reader between edges.
The independent collector must still validate these conditions, gate
coverage and the pinned capture on the actual Azure host. In isolated
Debian 13, the helper preserved two CPU buffers and the kernel handle
match, rejected a filter change, and removed both owned instances.

For an **isolated synthetic** host only, `include_forks=True` additionally
records unfiltered `sched:sched_process_fork` in the same instance and
retains its binary layout and originals. This separate profile records
host-wide task births (processes and threads), even for a grandchild
that exits before readout. The decoder emits TID pairs, not task names,
but raw pages may contain task names. Do not send the mixed stream to
the default cgroup-only adapter.

[`verify_coverage`](fork_inventory.py) compares those descendant task
creations with an independent inventory. It requires the main service
TID to be live-bound after its sole PID 1 launch, an independent boot-time
bracket around launch and binding, and exact cgroup creation/removal for
the same kernel object. It rejects missing descendants, ambiguous TID
reuse, late births, nested cgroups and conflicting cgroup identities.
Debian 13 ARM64 captured a child, a short-lived grandchild, and a native
thread; intentionally omitting the grandchild failed reconciliation.
The relationship is creator ancestry, not an assertion about the
process that will wait for each child. This checker still needs an
independently attested continuous stream and exclusive cgroup attachment;
it does not classify TIDs into thread groups, prove reap or drain, or
satisfy the existing `FenceProof` gate.

## Host admission and live object binding

[`HostLatch`](host_latch.py) has no CLI and is intended for a trusted
supervisor, not the writer, and is not in the writer guest bundle. It arms only before the pinned plan starts,
on the approved host and boot, from a persistent, supervisor-only `0700`
parent on a trusted local filesystem. The first instance creates and
syncs a run-ID directory; no later instance or restart can rearm that
directory, even if initialization or a launch was interrupted. The
supervisor supplies exactly one trusted synchronous launcher per scoped
unit on its host. The latch syncs each one-shot launch intent before
calling the launcher; no launch is queued. A missing completion record is
unresolved, not zero launches. A factory must return the live binding of
the still-held service before its monotonic deadline; it must never leave
a delayed launch behind. The latch seals the boot, exact unit, invocation,
cgroup handle, PID with start ticks, worker UID, socket cookie, and binding
time. It rejects a bare invocation ID, stale or out-of-scope bindings, and
reuse of an invocation or kernel object. A sealed binding does not release
the service to write.

[`bind_activating_peer`](systemd_binding.py) observes the non-root socket
peer from the supervisor-owned launch path. It requires both `SO_PEERCRED`
and `SO_PEERPIDFD` (Linux 6.5 or later; the actual kernel must expose it on
x86_64 or aarch64). It binds the peer to the exact activating
`Type=notify` service before `READY=1`, checking the manager invocation,
main PID, process start time, and cgroup across the observation. It reads
empty lifecycle hook arrays directly over systemd D-Bus; a missing
`systemctl show` line is not evidence that a hook is absent. A reaped peer
may cause `SO_PEERPIDFD` to return `EINVAL`; failures never fall back to
opening a numeric PID. Use only a reviewed held `ExecStart` in the trusted
host namespaces. Neither the binding nor the latch intercepts a process
that bypasses the supervisor.

The held-peer binding and latch were exercised together on isolated
Debian 13 ARM64 with Linux `6.12.118+deb13-cloud-arm64` and systemd 257.13.
The exact non-root process bound, while a different process of the same
UID, an actual lifecycle hook, and an exited peer were rejected. No EDI
write grant, Azure guest support, or qualified fence was exercised.

For the supervisor that owns the accepted `AF_UNIX/SOCK_SEQPACKET` socket,
`HostLatch.release(unit, peer, deadline=...)` is a separate one-shot call.
Arm the stop monitor below before calling it. Only a no-credential,
no-write marker transport calibration can explicitly opt out with
`calibration_only=True`.
It syncs `<unit>.release-intent.json`, then rebinds the still-activating
peer. `SO_COOKIE` distinguishes two connections even when both were opened
by the same process, and the fresh invocation, boot, and cgroup must also
match. One nonblocking send queues a bounded packet binding run, plan,
invocation, and host-monotonic expiry no later than the initial launch
deadline. `<unit>.release-queued.json` means the kernel accepted the packet
for delivery, not that the worker read it. Failure after writing the intent
blocks a retry and prevents `closed-admission-only`, even if the worker
may already have seen the packet.

`HostLatch.admit_writer_credential` is limited to the scoped `tenant-a/probe`
path. It checks the exact run, plan, original service binding and credential
socket cookie and serializes a nonblocking send with durable closure. The
one-shot credential socket binds before release and must differ from both
the release and stop sockets. The guard requires a durably queued release
protected by the stop monitor, rejects calibration, and does not extend the
release lease. New admissions fail once closure begins; one admitted send
must finish before closure can commit.

The audited `ExecStart` must call [`wait_for_release`](worker_release.py)
on its original socket before sending `READY=1`, starting a child, or
obtaining any write capability. Use a supervisor-owned socket path under a
root-owned directory, the same PID/user/time namespaces at both ends, and
pass no socket descriptors to other processes. The worker checks the Unix
peer's root UID, pinned run and plan, its manager's invocation, and the
deadline, then closes the channel. The packet carries no credential and
does not replace the per-action write deadlines or enforce IMDS isolation.
An isolated Debian 13 worker created a synthetic marker only after the
matching packet; a second connection from the same process and a release
attempt after closure produced no marker. No real EDI writes were run.

[`run_held_guest`](guest_driver.py) connects this worker-side check to the
guest lifecycle. It holds the sealed plan and config byte snapshots, the
out-of-band run and plan pins, and systemd's invocation for the original
socket. It checks the fresh independent baseline and passes the verified
invocation and effective deadline to the attempt factory. The factory can
only start before the packet's authenticated expiry, even if the worker's
local wait deadline is later. A factory that returns late cannot start EDI;
its entered async context is closed by the runner. The context must unwind
partially acquired assets if entry fails or is cancelled. Exit only releases
assets and cannot suppress a rejection. After admission, independent stop
submission precedes cleanup even on cancellation. Local cleanup is not a
fence or proof of token revocation. Expiry is a preflight gate, not a
credential's lifetime or the write deadline. Tests use synthetic adapters:
do not bypass the current adapters' root boundary.

After the final ACK is durable and local admission is closed, the held entry
submits one bounded `FenceRequest` and does not wait for `FenceProof`.
`guest-stop-requested` is not a handoff. The worker's separate
[`StopSender`](worker_stop.py) is the `request_stop` callback. Connect its
socket before release from the same main process and never inherit or
transfer it. Use the same namespace and root-owned listener requirements
as for the release socket. It sends one nonblocking packet binding the
run, plan, invocation, journal head, and monotonic deadline; it never
retries or waits for proof.

On the supervisor, call `latch.arm_stop(unit, stop_peer, receive_by=...,
stop_by=..., fence_epoch=..., watchdog=...)` after launch binding and
before release.
This restricts the single-host latch to that writer for the run, rebinds
the second socket to the exact activating invocation, and seals
`<unit>.stop-armed.json`. The monitor checks per-packet kernel credentials,
the still-live pinned pidfd and original cgroup membership. A child of the
same UID using the main process's inherited connection is refused.
Choose `receive_by < stop_by` using host-monotonic time, with enough
time left for latch sync, manager stop and external verification.
Read `monitor.result(timeout=...)` while the latch remains open. Missing
release or request, rejected credentials or malformed packet causes an
aborted closure, then a stop request for the bound unit. The plan hash
is used as the abort's genesis binding in the absence of an accepted
journal head, not as evidence of an ACK. A close error still attempts
the stop and is not clean. Both `closed-admission-only` and
`systemd-stop-queued` are **not** termination proof.

The audited writer must stay idle until the supervisor has closed the
latch and initiates termination; natural exit before closure cannot prove
v2 removal. The monitor runs in the supervisor process and checks the
manager and cgroup before queuing the stop, but that sequence is not
atomic. Exclusive control of all three services is required. The
[`WatchdogUnits`](systemd_watchdog.py) inputs name the current root
supervisor service, the separate unprivileged deadline service and its
expected invocation. Run both as `Type=exec` and `NotifyAccess=none`,
without restarts or lifecycle hooks. The writer must order itself
`After=` and `BindsTo=` both exact units. All three units must use
`KillMode=control-group` and immediate `KillSignal=SIGKILL`. The deadline
unit uses a finite, nonrandom `RuntimeMaxSec`, so worker notifications
can't extend its budget. Pre-arm it independently of the stop-monitor
thread. Use new, exclusive unit names for every run. Do not restart or
extend a unit after arming. This is a containment mechanism for the
synthetic HA lab, not a graceful shutdown policy for production.

The supervisor checks its own invocation and main PID, three distinct
cgroups, both live dependencies, and the manager's absolute runtime
deadline at arming and again before release. Put the native deadline
strictly after `receive_by` and at least 500 ms before `stop_by`; this
reserve is a minimum admission check, not a measured OS scheduling SLA.
The deadline service can stop the writer even when the supervisor is
suspended or cannot complete a journal sync. Losing the supervisor stops
the writer without waiting for the deadline. The fallback needs a
responsive manager and kernel and does not produce clean closure or
prove reaping, external drain, or continued coverage. Separate hosts
still need their own closed admission and termination evidence.

On isolated Debian 13 ARM64, both supervisor `SIGKILL` and a stalled
supervisor at the native deadline stopped the real synthetic systemd
writer. Missing dependency was rejected before release; the clean
monitor path also succeeded without stopping the supervisor.

The collector stays outside the writer cgroup. Once the live supervisor
has confirmed the bound removal, manager terminal state, child reaping
and external-write resolution, the collector takes a protected snapshot
ending at the independently pinned ACK. [`build_held_handoff`](rehearsal.py)
checks that exact ACK-only journal and the supervisor's independently
verified run/plan/ACK/epoch and time before building the separate v1
handoff record. The collector seals it in its own snapshot before the
cutoff and still joins final inventory and independently pinned Linux
evidence. The serializer neither observes the live host nor accepts a
worker stop request as proof.

Closure denies new launches before waiting for an already admitted factory.
It also disables fresh releases. A send already admitted at the final check
is serialized before closure is durably recorded; closure does not recall a
queued packet or stop a worker that was already released.
The one attempted close binds the epoch and sealed guest head. A late,
interrupted, rejected, or unresolved close is not clean. Preserve the
original private journal through final inventory. `closed-admission-only`
confirms just the closure, not child exit, external write drain, or an
all-host fence. Do not copy it into a `FenceProof` or infer proof from the
existence of `closed.json`; the separate confirmation time is from after
the durable write.

[`read_kernel_id`](cgroup_identity.py) is a Linux-only binding primitive.
It checks the actual boot ID and unified mount, opens the expected path
component by component without following symlinks, and asks for the
opened object's handle with `name_to_handle_at(AT_EMPTY_PATH)`. The
reviewed [kernfs handle layout][kernfs] carries the same native `u64`
`kn->id` as [`cgroup_id()`][cgroup-id] in the tracepoint, including generation
bits. The function refuses unsupported handles or a different mount;
there is no path/inode fallback. Invoke before the scoped worker can run,
in the trusted host namespaces, with independently attested manager
invocation and ownership. The helper does not establish those facts or
observe removal.

## Required live integration

Before any eligible writer can exist, a trusted boot/OS supervisor must own
all launch paths for the approved credentials and units. It must keep its
launch ledger and per-run latch outside guest-worker control, keep children
and descendants inside the right non-delegated cgroup, and gate direct,
queued, timer-triggered and automatic restart paths. It must not release
the held worker until the binding is durably sealed and current. In
Azure, a non-root UID alone does not constrain the VM's managed identities:
prove that no process outside the reviewed launch path can obtain or keep
a write credential, including access to the [IMDS identity endpoint][imds].
Independently control VM administration, extensions and Run Command.
[Azure Metadata Security Protocol][msp] can add per-user/executable IMDS
restrictions, but Microsoft treats these as defense in depth. Neither
those rules nor a fixed UID bind access to a systemd invocation or recall
an issued token. On Linux, provisioning a VM is not sufficient to configure
the Guest Proxy Agent; verify the active enforcement and denied callers on
the pinned image. Qualify effective network and credential isolation before
opening a live data path.

[`host_imds_firewall.py`](host_imds_firewall.py) is the held lab's host-local
IPv4 guard. From the trusted host network namespace, the root setup step
creates one dedicated nftables table. The output chain drops traffic to
IMDS unless the socket belongs to UID 0. Root traffic returns to the
normal host rules; this guard does not grant network access. The setup
provisions no identities and makes no IMDS requests. Verify the table
before attaching an identity and before release. Missing or changed rules
block admission; `--install` refuses to replace an existing table.
The host must prevent untrusted namespaces, privileged rules changes,
root-owned IMDS proxies, root-owned network sockets passed to a worker,
and pre-existing unapproved token holders. Protect
the whole interval through token expiry, including reboots and firewall
reloads. After deallocation, the next boot must reestablish the guard
before a non-root service has an IMDS route; a successful check on the
previous boot does not prove that ordering. The [held boot units](README.md#imds-boot-guard)
make successful firewall setup a prerequisite for `systemd-networkd`.
They do not govern initramfs or alternate networking, and a successful
oneshot does not continuously monitor the table. The trusted supervisor
must block release if read-only revalidation fails. UID 0 is trusted
infrastructure, not an invocation identity; the firewall does not replace
the per-request issuer or process fence.

For an authorized identity-free closure, the optional
[v2 boot receipt](README.md#closed-boot-readbacks) brackets a non-root
TCP timeout with two successful root connections to the same numeric
destination. It sends no HTTP request and reads the guard before and after
the probe. The receipt is for the sampled boot and UID only; the pinned
observer still has to verify effective rules and deallocation, and assess
the real workload's credential paths before releasing a writer.

[HorizonDB](../../../src/horizondb.rs) and [Blob](../../../src/azure_blob.rs)
accept a supplied SDK `TokenCredential`. The [Service Bus bridge](../../../adapters/servicebus/bridge.py)
accepts a separate credential factory per publish or consume session. Offline
tests check the SDK's exact scope and verify that explicit provider errors
do not fall back to ambient IMDS. The original P2 entry points still use
managed identity as before. No held Azure worker calls these interfaces yet.

The [host writer issuer](host_writer_credentials.py) accepts separate,
independently pinned object IDs for the v2 Tenant A writer's database, raw
Blob writer, and Service Bus sender and receiver identities. It rejects the
raw reader and the observer, derives the audience from the selected role,
and checks the returned token's claims and lifetime before delivery.
Arm `serve_writer_tokens` after `arm_stop` and before `release`, pinning the
original activating peer and an absolute receive cutoff no later than the stop
monitor's receive cutoff. Each bounded request binds its role, scope, nonce,
lease and actual kernel PID/UID; replay and foreign senders close the channel.
The host rechecks pidfd, start ticks and cgroup before acquisition and send.
Provider I/O stays outside the latch; if closure wins during acquisition a
token cannot be sent. The [writer client](writer_credential_channel.py)
requires the original non-root process, protected runtime, exact
`HeldPreflight`, and a packet from the pinned root supervisor. It verifies
claims before returning only the requested role's token and expiry.
Do not pass the channel FD to child processes; close-on-exec alone does not
isolate a socket from forked children. This does not recall queued or
delivered data, provide the Azure issuer, or prove a write drain.

On a no-NIC Debian 13 ARM64 VM, the exact writer IPC code bound the original
non-root systemd `MainPID`, the durable release and the native watchdog.
Only the released worker received the synthetic Service Bus sender token.
Closure during issuer I/O and an already expired token prevented delivery.
The watchdog was verified but not allowed to expire in this test.

For apply, arm `serve_blob_reader_tokens` after the writer channel and
before release. Its only role is `raw_reader_client_id`. Its own manifest
pin binds the same plan and Entra tenant to the configured client ID and a
distinct object ID. The latch rejects a cookie shared with the writer,
release, or stop channel. Neither credential socket can request the
other's role, even though the raw reader and raw writer share an audience.
Both grants remain bound to the original process and the same release and
closure deadlines. This is separate from the independent SQL observer and
does not establish the Azure role assignment or token issuer.

The [opt-in apply launcher](held_apply.py) binds those two scopes to the
same `HeldPreflight` and accepts the matching client callbacks. It checks
its original process, both grants' claims and expiry, the binary hash,
the built-in DB CA pins,
and the protected non-root runtime. Only after the child has disabled
dumpability and core dumps does it emit `held-credentials-ready\n`. The
launcher then sends one EOF-terminated JSON object (at most 33,792 bytes,
read within two seconds) on anonymous stdin:
`{version:1,deadline_unix_ms,deadline_monotonic_ns,db:{token,expires_on},blob:{token,expires_on}}`.
Expiry is Unix seconds. Both deadlines are bounded by the same attempt and
release lease (at most 45 seconds). The
[`--p3-held-credentials-stdin`](../../../src/bin/edi_p2_apply/held_credentials.rs)
leaf uses explicit DB and Blob SDK credentials without IMDS fallback.
No token appears in arguments, environment, or files. Malformed results
or timeout trigger child cleanup and an uncertain outcome, not a retry.
Process cleanup does not reconcile a write that might already have committed.
In a separate no-NIC systemd VM test, the packaged launcher and Rust leaf
exchanged synthetic grants, then rejected a non-private DB address before
connecting. Wrong reader identity and expired or stepped-clock deadlines
failed closed, and all four test children were reaped. That run did not
use writer IPC, test a forced supervisor stop, or authenticate to a backend.

For a task-gated activation, arm [the host task gate](host_task_gate.py)
after the stop monitor and before release. Its task inventory must already
own the original main pidfd. `HostLatch` claims the separate `tasks`
connection for the exact activating writer; its cookie must differ from
all other channels. It rejects confirmation before a protected release
is durably queued, after admission closes, or if the request exceeds the
exact release lease. Do not sample or reconcile the inventory concurrently
with this gate.

The [writer client](worker_task_gate.py) sends only the child PID, run,
plan, invocation, sequence and remaining deadline. The supervisor checks
per-packet credentials, live pidfd and exact cgroup, then checks that the
proposed child is a live process leader whose current parent is the
original writer. The host samples outside the latch lock and checks
admission again for the nonblocking reply. The latch serializes that
reply with durable closure, but cannot recall a queued response or
serialize the writer's later stdin write. Only the matching response
permits the launcher to pass the existing envelope on stdin. The original
deadline and native input timeout do not change; the writer may already
hold its grant.
Abort on any failed confirmation or channel loss; do not retry an uncertain
handoff. Neither end passes the task socket to a child.

This gate covers direct native leaves launched by the audited writer
and lets the observer sample other live tasks at that point. It does
not capture every descendant created after stdin, quiesce the kernel
trace, prove write drain, or qualify the live progress-marker limit.
Exact independent fork and pidfd reconciliation remain mandatory.

On isolated Debian 13 ARM64, a dedicated non-root systemd fixture used
the protected release and stop monitor, the real task gate, and the real
Rust apply stdin barrier. The leaf received only deliberately invalid
input, which it rejected before provider I/O. Both CPU buffers
independently corroborated the apply process and its two Tokio threads;
the supervisor confirmed their reaping and cgroup removal. This is a
local apply-path result, not a deployment or a full writer attempt.

The [opt-in Linux dispatch leaf](../../../src/bin/edi-p2-dispatch.rs) uses
the same handshake with a DB-only envelope (at most 17,408 bytes). It
permits only a Tenant A synthetic send to the existing trusted loopback
HTTPS partner, not interrupted-state repair. Deadline or uncertain send
requires external reconciliation, not retry. The [held dispatch launcher](held_dispatch.py)
requires the prior publication and settlement journal, reserves the dispatch
once, and syncs the reservation before starting the leaves. On the held path,
the Rust leaf creates `dispatch-intent.raw` once, owner-readable only, and syncs
both the file and its directory before HTTPS send. A failed intent write
prevents the send but cannot roll back the committed DB reservation. A confirmed
result requires the original intent bytes to match stderr, and the HTTPS
partner receipt to match the delivery. Keep the original on uncertainty; it
proves intent, not transmission or receipt. Legacy P2 dispatch still uses the
existing stderr and receipt checks. The original lives under the writer UID
until the independent supervisor captures it; capture after reaping does not
prove that a compromised writer never altered it while alive. The default
local partner fixture also runs under that UID and cannot supply independent
receiver originals.

The opt-in [held partner receiver](held_partner.py) is a separate service
component. Give it its own non-root UID, cgroup, TLS server credential and
private archive. The independently bound supervisor owns its release and
lifecycle; the writer does neither. The receiver admits only the pinned
writer TLS leaf and the next generated payload over TLS 1.3, and syncs its
original before returning the exact delivery-ID echo. The writer holds a
separate client credential in its systemd credential store. Only a pinned
copy staged in the writer's private non-swapping mount is exposed to the
Rust leaf, for that child only. The systemd source mount does not protect
against another process with the same UID. The writer caches only the
authenticated result. No retry or fallback is allowed after independent partner
activation. The [systemd entry](held_partner_service.py) takes release and
returns its endpoint over the original supervisor connection before
signaling readiness. The [host enrollment helper](host_partner_enrollment.py)
binds that connection to the activating systemd main PID and invocation
and checks the credentials on the endpoint packet. No enrolled endpoint
or 204 echo is a stop or fence receipt.

The [host delivery collector](host_delivery_capture.py) binds both native
directory descriptors and observes their empty state before launch. It
retains the original pre-release socket pidfds, not numeric PID lookups.
For final capture it requires the supervisor's after-drain fence for the
independently pinned ACK. It checks both original main pidfds for reaping
and checks current cgroup absence on the same boot before and after
reading. A stop request, exited-but-unreaped process, replaced source
directory, or missing original cannot produce a capture receipt. An
absent cgroup is not evidence of its historical removal or proof that
children were reaped; the independent trace and ledger still gate the
live fence. Do not feed a writer-created `FenceProof` or deploy this
collector inside a service UID/cgroup.

The held dispatch launcher and real mock partner ran in a no-NIC Debian 13
ARM64 systemd fixture. The original non-root worker reached the partner over
certificate-verified TLS 1.3 before requesting only the DB grant. A wrong
settlement sequence started neither process. An isolated DB refusal left no
dispatch intent or partner receipt; the original dispatch and partner
processes were both reaped, and the occupied reservation blocked a retry.
Release, broker evidence, and grant issuance were synthetic. This test
does not establish DB authorization, delivered EDI, or a full stop fence.

The [held gateway launcher](held_gateway.py) sends DB and Blob **writer**
grants for the exact synthetic order. A separate leaf accepts only the
functional ACK for the delivery ID bound to both dispatch and partner
receipts; it takes a DB-only frame. Each leaf binds its numeric loopback
HTTPS listener to one operation and admits at most one matching request.
In a no-NIC Debian 13 ARM64 systemd fixture, both operations used the actual
launcher and staged owner-only credentials over TLS 1.3. Wrong authentication
and fixture inputs were rejected, the valid requests reached the unavailable
backend, and replay was rejected. The ACK leaf rejected an extra Blob grant.
Both clock deadlines cut off stalled TLS; all six children were reaped and the
staged files removed. This used synthetic grants and dispatch receipts, not
the production issuer, a delivery, or Azure authentication.

The [held broker launcher](held_broker.py) sends DB plus only the Service Bus
sender or receiver grant for that operation. After a second protected
readiness response the Rust relay passes only the Bus grant to the
[sidecar](evidence_bridge.py), which rechecks the role, claims and deadline.
Neither path falls back to ambient identity. Publication and settlement
retain the exclusive reservation and journal, and held mode will not
dead-letter a mismatched delivery or retry an uncertain effect.

In a no-NIC Debian 13 ARM64 fixture, the original non-root systemd worker
started the frozen Rust broker and its actual Python sidecar. A synthetic
PostgreSQL peer accepted the DB grant, and the Bus-only pipe reached the
SDK's local TLS 1.3 WebSocket refusal. The wrong Bus object and both EOF
cases caused no Bus traffic; the second-pipe EOF was tested directly on
the Python entry point. Every started child was reaped and the cgroup
removed. This does not qualify AMQP, Azure authorization, or external
write reconciliation.

In a second fixture, both real descendants remained live on the original
cgroup while the local peer held the TLS 1.3 WebSocket upgrade for 144 ms.
An authenticated abort closed admission; systemd confirmed SIGKILL and
cgroup removal in 11.851 ms against a 2 s test bound. All three original
pidfds proved reaping. No upgrade, AMQP, journal entry or retry occurred.
This tests targeted stop before an external operation, not cancellation or
reconciliation of an in-flight Azure send or settlement.

[HeldEgress](held_egress.py) composes those four launchers for `Attempt`
without constructing the legacy root-only adapter. It does not open a
credential channel, start a process, or issue a write at construction.
[The held factory](held_attempt.py) binds this composition to the released
plan, two separate mutation-side grant sockets, and three result peers with
distinct invocation and certificate pins. Asset loading asks for no grant,
and failed or cancelled setup closes the grant sockets. Initial private
DNS checks are not a network fence. All held Rust writer leaves dial the
single numeric DB private endpoint from the plan-bound config. The
canonical writer hostname is verified over TLS 1.3 only; no DNS fallback
or ambient credential is allowed. Legacy P2 keeps its existing connection
behavior. With the updated ARM64 dispatch binary under systemd, a local
observer saw the PostgreSQL SSLRequest at the exact pinned address, even
though hostname resolution pointed elsewhere. Refused TLS yielded no
PostgreSQL startup bytes. Live private endpoint routing and Azure
authorization still need verification.

The [Blob evidence producer](blob_observer_reads.py) is limited to a
separately supervised observer. Its pinned identity differs from both
the raw writer and the apply reader. It checks the explicit grant's
claims and both deadlines before using it, then reads an unfiltered
inventory, a conditional exact range per object, and the inventory
again. The SDK's Blob transport connects only to the pinned IPv4
endpoint over certificate-verified TLS 1.3, rejects other methods,
paths and proxies, and never needs an ambient credential.
Grant [Storage Blob Data Reader at the container scope](https://learn.microsoft.com/azure/storage/blobs/assign-azure-role-data-access)
only, not at the account or resource group.

The [Blob result-only channel](blob_observer_results.py) verifies the
complete readback on the observer before sending only fixture digests,
ETags and capture times. Writer and observer pin the plan, separate
identity manifest, and both original invocations. The fixed candidate
`.4`→`.9:8445` route uses pinned-leaf mutual TLS 1.3. Writer cancellation
closes local result admission but is not proof of observer shutdown.
Loopback tests use synthetic inventory; the route, Azure issuer and
container-scoped RBAC are not deployed.

Service Bus `Peek` is nondestructive, but the queue-scoped
[Data Receiver role](https://learn.microsoft.com/azure/service-bus-messaging/explorer#prerequisites)
also permits receive and settlement. A separate observer using that role
must keep its token outside the writer and constrain the observer to peek.
Do not count role assignment alone as read-only enforcement.
[Peek returns up to the requested count](https://learn.microsoft.com/azure/service-bus-messaging/message-browsing);
a short batch does not establish that the main queue has no further
messages. The dead-letter subqueue must be checked separately. In the
pinned Python SDK 7.15.0, async Peek opens the normal receiver link and
configures `prefetch_count + 1` link credit. `prefetch_count=0` alone
does not prove that the observer has no receiving side effects. Keep
that legacy path out of the held observer. The [bounded AMQP observer](bus_peek.py)
opens only `$cbs` and the main or DLQ `$management` links over verified TLS
1.3 to the fixed numeric private endpoint. It requires the expected synthetic
message and a subsequent explicit 204, or independent 204s on both entities
for an empty observation. The pinned SDK did this against a local AMQP peer;
the live Service Bus response and queue-scoped RBAC are not yet qualified.

[The held data launchers](held_data_observer.py) use a dedicated credential
socket per observer. The separate v1 data frame binds its manifest digest and
audience without changing the SQL frame. Neither listener nor grant request
is started before authenticated release. The [Bus result channel](bus_observer_results.py)
uses its own pinned-leaf mTLS on the candidate `.4`→`.10:8446` route and
returns only the checked digest, timestamps, sequence or empty status.
Neither it nor the Blob result channel carries a provider bearer. Readiness
and final evidence require separate sealed captures; the scoped v2 plan
pins both data observer IDs and binds the queue peeks independently of ARM
counts. The live issuers, private routes and collection workflow are not
deployed; these reads do not prove external write drain.

A joined no-NIC Debian 13 ARM64 systemd fixture used the original activating
process's four distinct sockets (release, stop, writer and reader). There were
no issuer calls before the durable release. It then passed separate synthetic
DB and raw-reader grants through `HeldApply`, and used a separate DB-only
grant for the dispatch leaf. Both Rust leaves reached the isolated DB
connection rejection and were reaped. Closing admission during Blob grant
acquisition prevented delivery and started neither leaf. This qualified the
handoffs, not live service authentication, write drain, or forced child stop.
The fixture predates the shared launcher and did not exercise the current
dispatch launcher or a full held EDI attempt.

An authorized issuer must still bind the intended invocation, tenant, role
and audience, reject late issuance, and demonstrate that credentials cannot
be obtained or retained outside the permitted processes through their expiry.
The existing read-only preflight credentials and local TLS assets cannot be
reused as write credentials. Binding a provider to an invocation does not
revoke a bearer token; [Azure caches managed identity tokens][mi-cache], so a
role change cannot be treated as an immediate fence. Independent write
reconciliation is a separate gate.

The [held loopback credential helper](held_credentials.py) is limited to
local TLS and synthetic bearer material. It checks individually pinned
files and rejects a swappable or writable credential mount, wrong
invocation, excess ACL access, or a stale staging file. The worker's
separate writable staging mount is deliberately limited to `tmpfs,noswap`
and at most 1 MiB. Unit teardown must remove that private namespace and
stop every process that could hold its copy. A retained descriptor or
asset exported across the unit's boundary is outside this guarantee;
the helper is not a revocation mechanism.

Closing the latch must serialize with launch admission and prevent delayed work from starting
after closure; it must fail closed on supervisor interruption and not
reopen within the run. A changed boot or supervisor invocation makes this
proof unusable. A snapshot of process names or even grouped terminal and
cgroup reads cannot show that workers won't start later.

Systemd [prunes unit cgroups on inactive/failed transitions][prune], so
terminal state and a still-present empty cgroup are not guaranteed to
coexist. For v2 an independent, trusted host-side POSIX/cgroup integration
must record the manager's invocation and kernel object while it exists
on the unified hierarchy. It must observe actual successful cgroup
directory removal, capturing the identity of the object removed and the
operation's success together (for example via a kernel removal observer
that records only successful removals). Do not reconstruct identity by
looking up the path afterward. The producer must correlate the kernel
event with the supervisor's active latch and sealed ACK, and corroborate
the subsequent manager terminal state with original invocation-bound
manager records, even if an inactive unit no longer exposes the ID.
Pin the resulting report independently of the guest and retain the
original records. A path-only notification, an attempted removal,
an observation gap, or removal of a replacement object is not proof.
The supervisor must exclusively control attachment, migration, and
recreation of writer cgroups through final close; a writer-delegated
subtree does not establish this.

[`ReapObserver`](child_reap.py) is a host-only observer for **already
enumerated** child lifetimes. Before a child can exit, bind its
independently recorded PID and start ticks while its process pidfd is
still live, and check its membership in the bound cgroup object in the
current boot. Once child admission is closed, poll the complete
independently audited set within the cutoff. The observer counts a
child only after its original pidfd reports both `POLLIN` and `POLLHUP`
and fdinfo has `Pid: -1`; `POLLIN` alone is exit, not reap. It returns UTC
**observation** times, not precise reap times, and does not perform a
parent's `waitpid`. It is one-shot and supplies no complete result when
any child is missing, unbound, unconfirmed, or late. Kernels without the
[pidfd hangup semantics][pidfd] are not supported by this path.

The observer was exercised against a real Debian 13 systemd child's
live, held-zombie and reaped states. It is not a launch inventory
producer. A child absent from both caller's lists is still invisible;
integration must independently cover short-lived, nested and
automatically reaped children. Do not populate `ledger.reaped` from an
exit event, numeric PID disappearance, or a worker's self-report.

[`observe_tasks`](host_task_inventory.py) is the host-only join for the
isolated fork-trace profile. Capture the boot-clock lower bound before
launch and supply the original held main peer's pidfd before release.
The observer reads `cgroup.threads` through the directory FD bound to the
same kernel object, checks each live task's start ticks and thread group,
and retains a process pidfd for each leader and a `PIDFD_THREAD` handle
for each nonleader. Sample before admission closes. After shutdown,
`reconcile` requires the exact independently pinned fork trace, matching
task births, strict reaping of every handle (including the original main),
and current cgroup absence on the pinned boot. `started` and `reaped`
are UTC **observation** times. `thread_groups` records the Linux TGID per
`TID:start_ticks`; retain it alongside the trace, not as a substitute for
the process-fence verifier.

Sampling is not lossless. A child born and reaped between samples must
still appear in the independent trace and causes rejection if it was not
live-bound. Do not catch that failure and rerun the same observation or
fill the missing pidfd from the trace. To qualify a workload, arrange
for its task lifetimes to be observable, measure the actual path and
reject any undercount. The caller still owns continuous all-CPU capture
and clock attestation, exclusive cgroup attachment, admission closure,
manager terminal evidence and external-write drain. A reconciled task
set is not `FenceProof` and cannot authorize failover.

[Linux permits removal with no child groups or live processes][kernel],
but zombies can remain, and removal cannot settle an ambiguous external
write. With either version, retain the original durable launch and
child terminal records and verify the latch on all approved hosts through
final collection. Confirm in-flight work from trusted completion records,
including async or threaded work surviving coroutine cancellation.
Use synchronized UTC and bounded monotonic deadlines at collection; gaps,
clock discontinuities, unknown writes or identity changes are not evidence.
The verifier checks consistency and custody pins, not the truth of raw OS
or service claims or behavior outside the evidenced interval. It installs
nothing, invokes no supervisor or privilege tooling, and changes no scope.

[prune]: https://github.com/systemd/systemd/blob/a4c05c9ddab3cc80e57174c9a6d6cc55e5e56eb7/src/core/unit.c#L2814-L2820
[imds]: https://learn.microsoft.com/azure/virtual-machines/instance-metadata-service#security-and-authentication
[msp]: https://learn.microsoft.com/azure/virtual-machines/metadata-security-protocol/advanced-configuration
[mi-cache]: https://learn.microsoft.com/entra/identity/managed-identities-azure-resources/managed-identities-faq#are-managed-identities-tokens-cached
[kernel]: https://docs.kernel.org/admin-guide/cgroup-v2.html#organizing-processes
[pidfd]: https://github.com/torvalds/linux/blob/v6.12/fs/pidfs.c
[mkdir]: https://github.com/torvalds/linux/blob/v6.12/kernel/cgroup/cgroup.c#L5811-L5855
[rmdir]: https://github.com/torvalds/linux/blob/v6.12/kernel/cgroup/cgroup.c#L5965-L6059
[trace-fields]: https://github.com/torvalds/linux/blob/v6.12/include/trace/events/cgroup.h#L54-L91
[trace-clock]: https://www.kernel.org/doc/html/v6.12/trace/ftrace.html
[azure7-fork]: https://git.launchpad.net/ubuntu/+source/linux-azure-7.0/tree/include/trace/events/sched.h?id=b57e09c1f3ab5be419013da9c8d2679c7537ff4b#n396
[azure7-ring]: https://git.launchpad.net/ubuntu/+source/linux-azure-7.0/tree/kernel/trace/ring_buffer.c?id=b57e09c1f3ab5be419013da9c8d2679c7537ff4b#n3908
[kernfs]: https://github.com/torvalds/linux/blob/v6.12/fs/kernfs/mount.c#L67-L80
[cgroup-id]: https://github.com/torvalds/linux/blob/v6.12/include/linux/cgroup.h#L324-L327
