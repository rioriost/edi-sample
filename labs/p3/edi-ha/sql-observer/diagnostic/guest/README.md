# HorizonDB capability diagnostic: guest

Use only on the dedicated Ubuntu Noble runner, after independent readback of
the identity-free install, deallocation, effective runtime Internet denial,
then attachment of the one approved bootstrap UAMI. Verify the runner
(`10.65.0.0/26`), Japan East cluster/primary, UAMI client ID, and the canonical
writer FQDN's exact private endpoint NIC and private DNS match (`10.65.0.64/26`).
The guest checks the pinned approval, its hostname and client/bearer scope; it
does not attest ARM state, recheck DNS or change the network. A scope digest
authenticates nothing unless supplied through the independent approval channel.

Stage this reviewed `guest.py`, an unchanged copy of
[`capability.sql`](../../managed/capability.sql), the approved CA PEM (up to 16
KiB), and a root-only (`0600` or `0400`) JSON scope at absolute paths. Files
and directories must be root-owned, non-symlinked and not group/world writable.
Trust the signed Noble PostgreSQL 16 CLI/libpq and the base image's system
loader, libraries and Python. Use the dedicated root context, with no
debugging/tracing, dump collectors or swap.

Render this scope from the approvals (replace angle-bracketed values):

```json
{
  "version": 1,
  "phase": "runtime",
  "resource_group": "rg-edi-horizondb-p3-sql-diagnostic",
  "runner": "vm-edi-horizondb-p3-sql-diagnostic",
  "writer": "<canonical writer FQDN>",
  "private_endpoint_ipv4": "<approved PE IPv4>",
  "bootstrap_client_id": "<approved lowercase client UUID>",
  "bootstrap_object_id": "<approved lowercase object UUID>",
  "bootstrap_tenant_id": "<approved lowercase tenant UUID>",
  "database": "postgres",
  "ca_sha256": "<approved lowercase PEM digest>",
  "sql_sha256": "33b6ee8b47bdbb48d337e17774e28ef372246b0f01a604ab84b477826d2ec1e8",
  "not_before": "<YYYY-MM-DDTHH:MM:SSZ>",
  "expires_at": "<YYYY-MM-DDTHH:MM:SSZ>"
}
```

Have the independent verifier approve the exact scope bytes and supply its
SHA-256 and the separate CA and SQL pins. The UTC window is at most 15 minutes.
Leave time **before** `not_before` for the identity-free `closed` verification
boot and remaining ARM operations. The installer publishes
[`edi-sql-diagnostic.service`](edi-sql-diagnostic.service) and a root-owned
`0600` `/opt/edi/sql-diagnostic/launch.env` during `install`:

```ini
SCOPE_SHA256=<approved scope digest>
CA_SHA256=<approved CA digest>
SQL_SHA256=<approved SQL digest>
RESULT_CHALLENGE=<fresh 32-character lowercase hexadecimal value>
```

### Identity-free media delivery

Use the reviewed [`client-packages.json`](client-packages.json) pins from the
Ubuntu `noble-updates` main amd64 index. Independently validate the Ubuntu
archive signature (`F6ECB3762474EDA9D21B7022871920D1991BC93C`), the index hash
from `InRelease`, and both package entries. Resolve
`azure.archive.ubuntu.com` again for each delivery and use an IPv4 currently
in the ARM `AzureCloud` service tag. Do not widen the NSG or use a saved
address without reconfirming it. Compare approved scope and CA digests before
rendering.

From `diagnostic/`, with a private local output directory and explicit VM and
subscription IDs:

```sh
umask 077
python3 -B prepare_install.py \
  --scope "$scope_file" --scope-sha256 "$APPROVED_SCOPE_SHA256" \
  --ca "$ca_pem" --ca-sha256 "$APPROVED_CA_SHA256" \
  --mirror-ipv4 "$MIRROR_IPV4" --challenge "$RESULT_CHALLENGE" "$install_script"
```

Record the script SHA-256 and get independent sign-off on the exact bytes
(at most 32 KiB).
Do not include credentials. After verifying the running `install` VM has no
identity, confirm its Azure VM agent and cloud-init are ready, then use one
[Action Run Command](https://learn.microsoft.com/azure/virtual-machines/linux/run-command)
while the installation HTTPS rule is still in effect:

```sh
az vm run-command invoke --subscription "$AZURE_SUBSCRIPTION_ID" --ids "$vm_id" \
  --command-id RunShellScript --scripts "@$install_script" --output json >"$install_result" &&
  python3 -B verify_azure_readback.py install "$install_result" "$RESULT_CHALLENGE"
```

Require a terminal response with exactly one stdout line
`p3-sqldiag-install-ok challenge=<RESULT_CHALLENGE>` and no script error.
Azure action success alone is not an installation receipt. The installer
directly fetches bounded, TLS-verified bytes (no redirects or proxies),
checks every package digest and control record before extracting package data.
It publishes only the pinned `psql` and `libpq.so.5` regular files under
`/opt/edi/sql-diagnostic/client`. It does not install Debian packages, run
maintainer scripts, modify the dpkg database or depend on the Perl-based
`pg_wrapper`. It verifies that the system loader resolves the private
libpq and all base-image dependencies, then checks the exact client version.
An identical-input reapply verifies the existing bytes without fetching media.
The installer enables the unit without starting it. Do not start it manually
or reboot the open VM. If transfer, `client-loader`, integrity or publication
checks fail, stop the workflow; do not attach identity, widen egress, or
repin the packages during that run.

The previous system-package installation failed the dependency gate on the
fixed Azure marketplace image. The receipt did not identify a missing package.
The private client no longer uses the failing package-installation path;
the intended image must still pass the loader gate in a fresh run.

The `closed` VM can briefly boot without identity before `not_before` for
Azure effective NSG readback. The unit's `ExecCondition` emits
`p3-sqldiag-early:<challenge>` on that boot and skips the service before any
IMDS token request or attempt marker. After readback, deallocate and follow
the `ready` stage. Start the `ready` VM once, **inside** the approved runtime
window. The service then claims a persistent attempt directory before
executing and does not retry.
For managed boot diagnostics, stdout has the prefix `p3-sqldiag:<challenge> `
on the one result line. Stderr goes to the local journal. The challenge
distinguishes fresh console output; it is not authorization or attestation.

The equivalent direct invocation (not the closed Azure execution path) is:

```sh
/usr/bin/python3 -IB /opt/edi/sql-diagnostic/guest.py \
  --scope /opt/edi/sql-diagnostic/scope.json --scope-sha256 "$APPROVED_SCOPE_SHA256" \
  --ca /opt/edi/sql-diagnostic/ca.pem --ca-sha256 "$APPROVED_CA_SHA256" \
  --sql /opt/edi/sql-diagnostic/capability.sql --sql-sha256 "$APPROVED_SQL_SHA256"
```

One direct IMDS GET (5 s, no retries) supplies the bearer to `psql`'s fresh
process environment only. The local JWT checks also compare the exact
approved client, object and tenant IDs; these checks are not signature
verification. HorizonDB authenticates the bearer. Privileged guest processes can inspect
process memory and environment. Before requesting the token, the service
rechecks the two exact client files. `psql` uses a per-process loader path
for private libpq without inheriting `LD_LIBRARY_PATH` or `LD_PRELOAD`. It
gets the pinned CA through a sealed anonymous descriptor, dials the pinned IP
with `verify-full` and TLS 1.3, and runs only the fixed SQL on stdin (3 s
connection, at most 15 s process).

Exit zero and one exact `observer-capability-observed` line mean a five-bit
catalog snapshot. Any failure emits only a fixed diagnostic on stderr and is
not evidence of an absent privilege. No object is created or modified and
`lo_create` is not executed. `postgres` does not qualify `edi_p2`; rerender
for `edi_p2` only if it already exists and is independently approved. Neither
result qualifies observer registration, authorization or workload access.

Offline tests (no Azure or PostgreSQL service):
`python3 -B labs/p3/edi-ha/sql-observer/diagnostic/guest/test_guest.py`.
