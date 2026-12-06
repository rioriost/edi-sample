# P3 private Azure audit exporter integration lab

This azd/Bicep project is limited to `rg-edi-horizondb-p3-audit-export`
in Japan East. It does not reuse or lock the [WORM proof lab](../audit-worm/).
The `audit-worm` container here is intentionally **mutable** so that writer
and reader denials attest RBAC, not retention. The database is a disposable
socket-only PostgreSQL 17 on the runner, not HorizonDB. The two identities
share a test VM; this does not demonstrate production process isolation.

1. Validate the dedicated subscription, resource group, SDK versions and
   exact Bicep inputs. Run `azd provision --preview --no-state --no-prompt`
   and an ARM Provider validation and what-if before applying. Confirm
   Blob Private Link and Private DNS, the absence of public ingress, and
   exactly the two expected container assignments and add-only role.
2. If building a fresh runner, use an isolated copy of the input file
   with `allowInstallHttps: true` and run `scripts/prepare-guest.sh` via
   the dedicated VM's Run Command. This installs only public packages on
   a blank VM. Do not send project source or audit data while temporary
   Internet egress is open. Preview and reapply with the default `false`;
   confirm only the install rule was removed and verify the closed state
   before proceeding.
3. Use `python3 -I -B scripts/make-fixture.py --output PRIVATE_NEW_DIR` to
   make the allowlisted, hashed guest bundle. Submit the staged P2 bundle
   protocol scripts in order to the dedicated runner and verify each
   success line, digest and assembly location from `plan.json`. Copy only
   the assembled fixture to a fresh private directory readable by the
   runner's non-root `postgres` user. Invoke `scripts/run-fixture.sh` under
   that user with a clean environment and the attested account and writer
   and reader client IDs (in that order). Accept only `P3_EXPORT_GUEST_OK`
   with the exact two source rows, one verified object, one deliberately
   conflicting object and five RBAC denials. Do not rerun an uncertain
   mutation. The required DNS result inside the runner is `10.63.0.68`.
4. When attested complete or no longer safe to continue, preserve private
   evidence and reconcile the exact inventory before tearing down the
   dedicated group. The module outputs the scoped custom role definition
   ID; verify its absence separately after group cleanup. Do not remove
   other roles or touch the locked WORM lab.

The test simulates a lost response **after** an actual successful Blob
write and denies ledger acknowledgement on the next attempt. It expects
the retry to verify the existing content using the reader and to reach
acknowledgement without a second write. A subsequent conflicting batch
must remain pending, and the original bytes and ETag must not change.

Offline template and guest bundle checks:

```sh
python3 -I -B tests/check-template-shape.py
python3 -B -m unittest discover -s tests -p test_fixture_bundle.py
```
