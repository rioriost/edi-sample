# P2 messaging lab

This lab is restricted to the dedicated `rg-edi-horizondb-p2-messaging` in Japan East. It tests Azure Blob Storage and Service Bus Premium with synthetic `order-v1` data, not the Rust/HorizonDB/HTTPS end-to-end flow. Use the approved subscription, budget, expiry and cleanup scope from the [deployment plan](../../.azure/deployment-plan.md#9-p2-azure-データプレーン検証計画). Premium can incur charges while idle; the expiry tag does not delete resources.

Use a private `AZD_CONFIG_DIR` and an explicitly scoped `azd` environment in this directory. Configure `AZURE_P2_MSG_STAGE=namespace`, `AZURE_P2_MSG_BUS_ZONES=[]`, `AZURE_P2_MSG_OWNER`, `AZURE_P2_MSG_EXPIRES_AT` (UTC `YYYY-MM-DDTHH:MM:SSZ`), and `AZURE_P2_MSG_SSH_PUBLIC_KEY` (empty for the namespace stage). That stage creates only the private-only, Entra-only Premium namespace and its network rules. The provider can report `defaultAction=Allow` even when `publicNetworkAccess=Disabled`; check that public access, trusted-service bypass and local authentication remain disabled. Review both Provider validation and a complete what-if before applying it.

For `full`, read the namespace's `serviceBusEndpoint` and Private Link `requiredZoneNames` from ARM. Pass the approved zone names as a JSON array in `AZURE_P2_MSG_BUS_ZONES` and an ephemeral OpenSSH **public** key in `AZURE_P2_MSG_SSH_PUBLIC_KEY`. Do not change subscription DNS features. Review the `full` preview independently. No public VM ingress is provisioned. The lab attaches all eight identities to one VM; this tests entity RBAC, not host isolation. The built-in Blob Data Contributor role grants more than the probe uses (including delete and overwrite), within its one container only.

Use the exact successful `full` deployment name and its approved expiry:

```bash
python3 -B run-lab.py --subscription "$subscription" --deployment "$deployment" --expiry "$expiry"
python3 -B run-lab.py --subscription "$subscription" --deployment "$deployment" --expiry "$expiry" --run
```

The first command reads ARM and emits a configuration digest. The second additionally invokes the Azure VM guest agent and requires `P2_MESSAGING_OK` in bounded output. If needed, the guest installs `python3-venv` from signed Ubuntu Noble `main` and `universe` repositories via HTTPS. It installs pinned SDK versions in a temporary Python environment using the official PyPI index, verifies expected PE addresses and TLS, and uses explicit managed identities. No raw payload or token is printed. Each invocation uses a fresh run ID. Run again following a reviewed same-input apply, and compare the ARM digest and guest result. Only delete the dedicated group under current explicit cleanup approval, after checking group tags, scope, and in-flight operations.

## Blob-only development/test probe

The guest `probe.py` can run the same synthetic `order-v1` checks in a separately approved Japan East Blob-only lab. It does not create resources, invoke a remote guest, need the Service Bus SDK, or connect to Service Bus. The combined lab remains the default; `run-lab.py` and its `P2_MESSAGING_OK` evidence are unchanged.

On the approved private Azure VM, after independent ARM and policy readback, run with the pinned Blob dependencies in `requirements.txt`:

```bash
python3.12 -B probe.py --blob-only --storage "$account" --blob-ip "$blob_pe_ip" \
  --client-ids-json "$blob_client_ids_json" --run-id "$fresh_run_id"
```

Provide the Blob Private Endpoint IPv4 from the fixed `10.240.34.16/28` lab subnet, a fresh 32-character lowercase hexadecimal run ID, and exactly `blob-writer-a`, `blob-reader-a`, `blob-writer-b`, `blob-reader-b` with distinct managed identity client UUIDs. Scope each role to its `raw-a` or `raw-b` private container. The probe checks DNS and TLS, conditional creation and byte-for-byte readback, and cross-tenant and reader-write denials. It writes synthetic data and reports `P2_BLOB_ONLY_OK` only on success. Use a disposable account, not any retained WORM account. This probe does not replace the required policy, Defender, anonymous/off-network checks or approval and cleanup steps in the [deployment plan](../../.azure/deployment-plan.md#p3-開発テスト用の構成選定2026-12-03-jst). It is not Service Bus, HA, or PITR evidence.

## Service Bus-only development/test probe

After separate approval for a private Azure guest and synthetic message traffic in the [standalone Service Bus lab](standalone-bus/), run from that guest using the `aiohttp`, `azure-identity` and `azure-servicebus` pins in `requirements.txt`. No Storage SDK or account is required.

```bash
python3.12 -B run_bus_probe.py --bus-endpoint "$service_bus_endpoint" --bus-ip "$bus_pe_ip" \
  --client-ids-json "$bus_client_ids_json" --run-id "$fresh_run_id"
```

Independently verify the Private Link, diagnostic destination, and queue RBAC before running. Use the `sb-edidev-…` namespace's HTTPS ARM endpoint and Private Endpoint IPv4 in `10.77.0.0/27`. Map `bus-sender-a`, `bus-receiver-a`, `bus-sender-b`, and `bus-receiver-b` to the corresponding managed identity **client IDs**, not the principal IDs used for the role grants. The guest must have those four identities attached and the run ID must be fresh (32 lowercase hex characters). Use empty, dedicated queues with no other producers or consumers.

The probe checks pinned DNS/TLS, duplicate detection, abandon/redelivery, completion, and cross-tenant and wrong-role denials. It leaves unexpected messages unsettled and does not purge queues. `P2_SERVICE_BUS_ONLY_OK` indicates broker-only success, not host identity isolation, application delivery, audit-log ingestion, or P3 acceptance. The combined lab remains the default and its `P2_MESSAGING_OK` marker is unchanged.

The launcher runs the SDK probe once in a child process. Its 420-second deadline is independent of the child's event loop and SDK cancellation. If the child is still running at the deadline, the launcher kills it and reports `P2_SERVICE_BUS_ONLY_NO_GO stage=watchdog reason=DeadlineExceeded`, without retrying. Budget for this deadline inside the approved lease and reserve time for evidence collection and cleanup.

The launcher opts into fixed `P2_SERVICE_BUS_ONLY_OP` `begin`/`ok` records on stdout with UTC timestamps and monotonic elapsed milliseconds on successful operations. These distinguish sends, delivery validation, settlement, the final empty receive, and sender/receiver link close without logging message IDs, bodies, tokens, or exception text. Collect the records separately from the acceptance sequence: a clean exit, the original 11 `_STAGE` records and `_OK` are still required. A launcher deadline or missing record is not proof that the broker rejected an operation. Direct `probe.py --service-bus-only` without `--trace-bus-operations` retains its existing output and does not use this external deadline.

### Sender-link factor isolation

`sender_link_factors.py` is a link-only worker, not a deployment command or an acceptance probe. It fixes `outbox-a` and one sender identity while varying the legacy DNS loop and legacy identity HTTP settings independently. The SDK's `get_token` callback emits `token` markers inside `sender-open`; it is not prefetched. In the pinned PyAMQP SDK, a WebSocket refusal can stop link acquisition before that callback. A token success is also not a sender-link success.

Run the local tests with the lab dependencies: `python -B -m unittest discover -s labs/p2-messaging -p test_sender_link_factors.py`. Both peers are loopback fixtures, and the token is synthetic. The test substitutes AMQP readiness for the identity HTTP checks; it does not prove Azure link readiness. A separately approved live caller must provide a closed route, a fresh process per arm, an external deadline, and a durable terminal observation independent of serial output. It must not log token values or raw exceptions.

## Rust outbox integration

The independent SDK probes above do not run the EDI application. The Rust `service-bus` feature adds a separate P2 worker using the [supported Python SDK](https://learn.microsoft.com/azure/service-bus-messaging/service-bus-messaging-overview#client-libraries) over child-process pipes. There is no bridge listener. The tenant argument selects both the local PostgreSQL role and `outbox-a` or `outbox-b`; use that queue's **sender UAMI** with `publish` and its **receiver UAMI** with `consume`. Only the latter can settle deliveries. The bridge uses AMQP over WebSockets with certificate verification, no key/SAS or proxy fallback. This worker targets an approved private Azure VM with IMDS for managed identity; it does not support the Container Apps managed identity endpoint.

Build and validate from the repository root without Azure credentials:

```bash
bridge_venv="$(mktemp -d)/venv"
uv venv --python 3.12 "$bridge_venv"
uv pip install --python "$bridge_venv/bin/python" -r adapters/servicebus/requirements.txt
"$bridge_venv/bin/python" -B -m unittest discover -s adapters/servicebus
cargo test --locked --features service-bus --bin edi-p2-broker
bash scripts/test-edi-local.sh
bash scripts/test-edi-local.sh --service-bus
```

In an approved environment with the correct managed identity, Private DNS, and a disposable **local** `edi_local` database, build and invoke the worker as below. The bundled bridge requires `production-like` because it contacts real Service Bus even though the database is local. Local mock-bridge tests require no opt-in.

```bash
cargo build --locked --features service-bus --bin edi-p2-broker
export EDI_DEPLOYMENT_PROFILE=production-like
target/debug/edi-p2-broker publish "$socket_dir" a "$namespace_host" "$sender_client_id" "$python" "$bridge"
target/debug/edi-p2-broker consume "$socket_dir" a "$namespace_host" "$receiver_client_id" "$python" "$bridge"
```

`namespace_host` is the canonical Service Bus hostname without the scheme. Use absolute paths for the DB socket directory, interpreter, and trusted `adapters/servicebus/bridge.py`. Each `publish` scans one bounded batch; a failure stops that batch, leaving the unconfirmed entry pending for retry with the same `MessageId`. Each `consume` reads at most one Peek-Lock delivery. It completes only after the consumer ledger and delivery commit, including on replay. Invalid envelopes go to the DLQ with a fixed reason; missing outbox rows and DB failures leave the delivery uncompleted. A lost settlement reply is an error, not evidence that the broker rejected it. The CLI has no polling scheduler. For the separate feature-gated HorizonDB connection, see the [P2 application runtime](../p2-sql/scripts/README.md#p2-application-runtime-local-preparation); that path has not run in this component lab.
