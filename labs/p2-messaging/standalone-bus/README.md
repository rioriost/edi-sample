# Standalone development/test Service Bus

This infrastructure-only azd profile is for synthetic EDI messaging in the
dedicated `rg-edi-horizondb-devtest-bus` in Japan East. It does not configure
application audit notifications, integrate with a production-like EDI lab, or
attach identities to a host. Service Bus Premium accrues charges while provisioned.

Use the [approved scope](../../../.azure/deployment-plan.md#p3-開発テスト用の構成選定2026-12-03-jst)
and a private azd environment named `edi-horizondb-devtest-bus`. For each stage,
run azd preview, independent Provider validation and complete what-if before
applying. Do not treat omitted resources in an incremental stage as deletions.

| `EDI_DEVTEST_BUS_STAGE` | Required gate and result |
|---|---|
| `namespace` | Target RG absent. Creates one Premium namespace (1 MU) and its network rule set. Both public network settings, local auth and trusted bypass must be disabled. An `Allow` default action with empty filters does not enable public access. |
| `private-route` | Independently confirm the approved West US 2 diagnostic destination, `allLogs`, and the namespace's single required Private DNS zone. Creates the endpoint and DNS for the isolated VNet, two outbox queues and four unattached identities. |
| `queue-rbac` | Set `EDI_DEVTEST_BUS_PRINCIPAL_IDS` to a JSON object with the four distinct ARM-readback principal IDs keyed by `sender-a`, `receiver-a`, `sender-b` and `receiver-b`. Preview and apply only four direct grants, each on its matching queue. |

Verify namespace diagnostics again, the approved endpoint connection, matching
IPv4 and Private DNS A record, both queues, and all four role assignments after
the final apply. Check that `allLogs` is the only enabled diagnostic group and
there are no enabled metrics or additional destinations. Azure can return
explicitly disabled `audit` and `AllMetrics` entries. A successful ARM deployment
is not evidence that an authorized client can resolve the hostname and exchange
messages, or that logs have been ingested. A later client requires separate
approval and a connection to this VNet. Use the
[Service Bus-only guest probe](../README.md#service-bus-only-developmenttest-probe)
to exercise these dedicated queues after such approval. Delete nothing on the
basis of this configuration approval alone.
