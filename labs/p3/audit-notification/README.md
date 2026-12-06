# P3 audit notice queue candidate

This infrastructure-only azd profile deploys only into its dedicated lab,
not the P2 messaging lab, the main EDI deployment, or the WORM labs.
Its dedicated broker module leaves the P2 template unchanged. The local
modules avoid registry restores, deployment telemetry, and key or
connection-string outputs. The [Service Bus adapter](../audit/servicebus_notices.py)
has no worker or recipient in this profile.

On December 1, 2026, the Japan East `namespace` stage provisioned
successfully and was removed. ARM returned `defaultAction=Allow` despite
the template's `Deny`, with public access disabled on both the namespace and
the network rule set. The strict check failed; no reapply, `private` stage,
or send was attempted. See the [deployment evidence](../../../.azure/deployment-plan.md#7-validation-proof).

| Stage | Resources | Gate before any Azure apply |
|---|---|---|
| `namespace` | Dedicated resource group in Japan East and one non-public Premium namespace (1 MU), with local authentication and trusted-service bypass disabled | Exact lab approval, ownership and reserved names checked; bounded spend and expiry confirmed; Azure Policy and Provider validation/what-if match this inventory |
| `private-route` | Dedicated queue, two unattached managed identities, one isolated VNet and its Private Endpoint/DNS; no role assignments | Live namespace readback, exact namespace ID pin, and separate approval of the complete preview for the eight declared resources |
| `private-rbac` | Two direct queue-scoped role assignments only | Ungranted private route readback, exact sender/receiver principal ID pins, and separate approval of the complete preview with those literal IDs |

If the provider returns a different DNS suffix or another required zone,
stop. This candidate intentionally has no alternate zone or public routing
fallback. The original combined `private` deployment input is no longer
supported. Earlier stages are not rollbacks; ARM incremental deployment
does not delete resources omitted by a stage.

After an approved `namespace` deployment and before previewing `private-route`,
run this read-only check with the exact ID and lifecycle values from that
approval. Do not select an arbitrary namespace or reuse expired values.

```sh
python3 -I -B labs/p3/audit-notification/check_namespace.py \
  "$AUDIT_NOTICE_NAMESPACE_ID" "$APPROVED_OWNER" "$APPROVED_EXPIRY"
```

The namespace check issues five bounded ARM GETs against the specified
subscription: resource group, namespace, network rules, Private Link
resource metadata and namespace diagnostic settings. It returns the
canonical host and DNS zone only if the IDs, tags, security controls,
endpoint and single required zone match, the diagnostic inventory is
complete and empty, and the expiry has not elapsed. The default checker
requires `defaultAction=Deny`.
The result is a prerequisite readback, not approval, complete inventory,
proof of routing or authority to run azd.

For a separately approved Private Link-only trial, set
`AZURE_P3_NOTICE_NETWORK_DEFAULT_ACTION=Allow` in the azd environment and
append `--private-link-only` to the checker command. The alternative must
match `noticeNetworkMode=PrivateLinkOnly` on both the group and namespace,
and `defaultAction=Allow` on the rule set. Both public network settings
must still be `Disabled`, local authentication and trusted-service bypass
must be off, and both filter lists must be empty. This mode does not turn
on public networking. See [Service Bus network rule semantics](https://learn.microsoft.com/azure/service-bus-messaging/service-bus-ip-filtering#default-action-and-public-network-access).
Do not use the flag to waive a mismatch on a deployment approved for `Deny`.
In the separately approved Japan East trial, the same-input reapply left
the ARM configuration unchanged. A credential-free public HTTPS request
was explicitly rejected before and after the reapply. The lab was removed.
This does not qualify the `private` stage, AMQP, or recipient delivery.
Before production use, enforce a guard against later public enablement.

In a subsequent Japan East trial, the namespace prerequisite passed live
readback. The former combined stage's Provider what-if reported 10 creates
but returned unresolved UAMI references for both role assignments. Nothing
from that stage was applied. The split stages now use the following gates:

1. For `private-route` and `private-rbac`, set
   `AZURE_P3_NOTICE_PINNED_NAMESPACE_ID` to the approved namespace ARM ID.
   The template rejects an ID that does not match the derived lab namespace.
2. After an approved `private-route` deployment, append `--private-route`
   to the readback command (and `--private-link-only` for that mode).
   It checks the deployed route and queue, requires zero direct assignments
   on the queue and no direct ancestor grants to either lab identity, and
   returns the two `grantPrincipals` but no runtime endpoint IPv4.
3. Pin those exact IDs as `AZURE_P3_NOTICE_SENDER_PRINCIPAL_ID` and
   `AZURE_P3_NOTICE_RECEIVER_PRINCIPAL_ID`. For `private-rbac`, run
   `azd hooks run preprovision`, then require a complete Provider what-if
   containing only the two expected queue-scoped assignments with those
   literal IDs, and get separate approval.
   Apply through POSIX azd with hooks enabled. The preprovision hook reads
   the route, queue and identities again, matches both pins, and requires
   either no grants or the complete expected pair for an approved reapply.
   It rejects a partial pair. A direct ARM apply would bypass this hook;
   use ARM only for independent validation and readback.
4. After the approved grant apply, append `--private` instead of
   `--private-route`. Both modes require the approved connection on both
   sides, the isolated subnet, one private NIC IPv4, a completed DNS link,
   an A record matching that IPv4, and exact queue settings including TTL,
   dead-lettering and no forwarding. `--private` additionally requires
   both exact grants and returns `privateEndpointIpv4` and `queueName`
   only if all checks pass before the approved UTC expiry.

In the split-stage trial, ARM verified `private-route`, but an inherited
management-group `DeployIfNotExists` policy subsequently attached a
diagnostic setting targeting a workspace outside the lab. The lab was
removed without granting RBAC or sending messages. A later exact-ID ARM
and Resource Graph read confirmed that the destination workspace is in
West US 2. That destination is incompatible with the domestic-only
notification requirement, regardless of whether any trial logs arrived.
Every checker mode,
including the grant hook, now rejects any namespace diagnostic setting.
An empty result is a snapshot, not evidence that policy will stay
inactive: the setting appeared about ten minutes after the namespace
deployment and was absent from what-if. Before a new live trial, obtain
an eligible subscription and documented inherited-policy review from
the governance owner; do not disable the policy or repoint its workspace
to pass this check. See the [deployment evidence](../../../.azure/deployment-plan.md#7-validation-proof).

This is management-plane evidence only. An approved trial must pass the
current `privateEndpointIpv4` to the [notice adapter](../audit/#dedicated-queue-retry-rehearsal).
It must still verify live DNS and TLS, effective permissions including
cross-role denials, and authenticated recipient delivery. The role list
does not prove the absence of group-derived, eligible or otherwise
unexercised access, or establish that a runner holds the intended identity.

`main.parameters.json` binds the exact environment and region plus the
approved stage, owner, expiry and network default action. Set
`AZURE_P3_NOTICE_NETWORK_DEFAULT_ACTION` to the approved value (`Deny` for
the strict mode). There is no default stage. An expiry tag is not a limit on
spend or automatic cleanup. Resource names and both role
assignment GUIDs derive from stable resource IDs, not generated principal
IDs or timestamps. Both private stages still need live Provider what-if,
independent ARM readback and, if approved, same-input reapply. For reapply
require no effective changes in the complete Provider what-if; a hook
success alone does not establish idempotence.

The route template now declares the writable values Azure returned in the
first trial: the identities' isolation scope, the endpoint's IPv4 family,
the VNet's Private Endpoint policy, and the queue's partition flag, size
limits and duplicate-detection window. This preserves the observed
configuration; duplicate detection stays disabled. ARM readback checks
the same values. The DNS zone group declares only its named zone mapping,
not the provider-owned child ID, type, ETag or provisioning state. These
fields appeared separately in what-if; the revised route has not yet been
reapplied live, and the reapply gate does not ignore them automatically.

The queue has a one-minute lock, one-day TTL, and at most five deliveries.
Expiration dead-letters instead of silently removing the message from the
main queue, and idle deletion is disabled. Broker deduplication is off, so
the recipient must handle stable ID retries. Operators still need to monitor
and reconcile DLQ entries; the profile does not install an alert, DLQ
consumer, or auto-forwarding. It declares no Geo-Replication, Geo-DR pair,
peering, public endpoint, or application host.

The **Infrastructure CI** Bicep job lints and compiles this profile without
Azure credentials, then checks the exact stage and resource inventory,
network controls, queue settings and authorization scope. It also exercises
the namespace checker against synthetic ARM responses without running Azure
CLI. This is not a test of Azure policy or permissions. Live qualification still requires a
separately approved domestic receiver and data path, DNS and TLS readback,
send/receive cross-role denials, positive receipt tests for both notice
reasons, a separate human ACK, and an approved teardown.
