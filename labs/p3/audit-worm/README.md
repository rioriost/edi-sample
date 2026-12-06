# P3 private Azure audit WORM lab

This is the infrastructure-only azd project for the synthetic Japan East
trial in [the deployment plan](../../../.azure/deployment-plan.md#p3-監査保管ラボ).
It is not a production audit exporter or an approval to use real data.

Bicep creates one dedicated resource group, one storage account, a
container-scoped one-day **unlocked** retention policy, and a mutable
control container. The runner has no public interface or inbound access.
Its subnet has explicit outbound NAT for Azure Run Command over HTTPS;
the probe uses only the attested private Blob endpoint and Azure's
platform DNS and IMDS. Those two platform services bypass ordinary NSG
filtering and their service tags support only explicit deny rules.
The VNet declares both subnets inline to preserve them on incremental
reprovisioning.
Two user-assigned managed identities have exact container-scoped grants:
the test writer can modify the control, and the reader can read only the
audit container. The writer's role is for the differential test, not a
production least-privilege exporter grant.

## Execution order

1. Use a private azd config and evidence workspace, the approved
   subscription and a fresh `edi-horizondb-p3-audit-worm` environment. Fix
   `AZURE_ENV_NAME`, `AZURE_LOCATION`, `AZURE_LAB_RUN_ID`,
   `AZURE_LAB_EXPIRES_AT` and the ephemeral
   `AZURE_LAB_VM_SSH_PUBLIC_KEY` across both provisions. Discard its
   private key; never open SSH. Validate the compiled template and apply
   only after both azd preview and ARM Provider validation and what-if are
   reconciled to this lab. `scripts/guard-preview.py` reports a repeat
   `Modify` as a blocker until explained, not as permission to apply.
2. Read back the live resource inventory, RBAC, network, Blob policy, and
   DNS-to-private-endpoint address. Use the probe's read-only `empty`
   mode to verify both containers are empty and both identities can
   read through Private Link. Reapply the same inputs once while the
   policy is unlocked; reconcile the complete before/after configuration
   before producing audit data.
3. Use a single bounded guest command for the unlocked proof. Check the
   conditional-create and same-key collision results, independently read
   back the expected bytes, and contrast WORM with successful writes and
   deletion on the mutable control. Do not retry an uncertain mutation
   without first reconciling its effect.
4. Lock only if the approved exact account and `audit-worm` policy are
   still unlocked at one day, the probe and all gates passed, and the
   retained inventory is known. Use the current non-wildcard policy ETag
   with the [provider's lock action][lock]. Never run an infrastructure
   reapply after locking this lab. Confirm the lock through an independent
   ARM read, then verify both overwrite and deletion are denied by the
   policy (not by RBAC) while the same identity can still mutate the
   control. Re-read the same locked object; the locked test must create
   no new audit object.
5. After locking, record the service creation time and actual retention,
   then deallocate the runner. Do not try to shorten or remove the locked
   policy or delete the nonempty account. After retention, re-attest the
   one-day locked policy, lab scope and both UAMI assignments. Run
   `probe.py cleanup-expired` through the same private guest path with
   the original run arguments, `WORM_EXPECTED_ETAG` (quoted header value)
   and `WORM_EXPECTED_CREATION_TIME` (the `created` proof field).
   The probe conditionally deletes only the verified object once the
   one-day retention plus a ten-minute margin has elapsed.
   Verify the WORM container is empty, then remove that container through
   ARM before deleting the dedicated group. Verify absence in ARM and
   Azure Resource Graph. Do not delete unknown data or proceed from
   uncertain management or guest receipts.

The local PostgreSQL-to-sink proof is [separate](../audit/export/).
This lab tests synthetic Blob retention and authorization, not the
HorizonDB exporter, regulatory compliance, on-call notification, or
GitHub environment protection.

[lock]: https://learn.microsoft.com/azure/storage/blobs/immutable-policy-configure-container-scope#lock-a-time-based-retention-policy
