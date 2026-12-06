# P3 HA/PITR SQL fixture

Use only the dedicated Ubuntu 24.04 runner and the lab bootstrap UAMI. Before delivering the source, run [`prepare-client.sh`](../ops/prepare-client.sh). It installs the client from the signed Ubuntu Noble repositories and verifies both official CA fingerprints. Close the temporary Internet rule and verify effective egress before staging this fixture. The drill uses private DNS, IMDS, and SQL; the Azure VM agent uses the Azure-only HTTPS rule to return its result.

The fixture checks the root-owned bundle contains exactly those two pinned certificates. It requires the absolute Ubuntu psql 16 client, TLS 1.3 with `verify-full` and client `\conninfo` proof, and a DNS match to the independent ARM endpoint address. Use the actual provider RW names, not guesses. Supply the lab UAMI's canonical client and object IDs, not tokens. No guest management calls or role grants are needed.

```bash
umask 077
guest=labs/p3/ha-pitr/scripts/guest.py
common=(--client-id "$BOOTSTRAP_CLIENT_ID" --object-id "$BOOTSTRAP_OBJECT_ID")
source=(--fqdn "$SOURCE_FQDN" --expected-ip "$SOURCE_ARM_PE_IP")
target=(--fqdn "$TARGET_FQDN" --expected-ip "$TARGET_ARM_PE_IP")
/usr/bin/python3 -I "$guest" seed "${common[@]}" "${source[@]}" > seed.json
/usr/bin/python3 -I "$guest" watch "${common[@]}" "${source[@]}" \
    --seed-evidence seed.json --start-at "$WATCH_START_UTC" --duration 300
/usr/bin/python3 -I "$guest" restore-check "${common[@]}" "${target[@]}" --seed-evidence seed.json
```

For failover, agree on a whole-second UTC start no more than 180 seconds in the future at guest invocation, allowing Run Command delivery and preflight time. Launch one `watch` Run Command, then independently send the single approved failover POST at **start + 30 seconds**. Do not start a second guest command during the watch. Check the returned actual start time; if preflight misses the agreed start it fails closed. Keep `seed.json` root-only; `restore-check` may use a protected copy on the target's private runner. A failed `seed` is **not** retryable; inspect the lab separately, since a commit may already have occurred. The fixture never repairs or drops data.

If the watch stops on an unclassified error, first confirm the original failover is terminal and that the writer's private route is unchanged. Use `post-failover` with the source arguments, `--seed-evidence seed.json`, and `--acknowledged-ids N` from that exact failed watch. This separately reconciles persisted effects without rewrites or further failover operations; it cannot establish a cutover gap or resume the watch.

Each invocation emits one compact JSON object: `version`, `status`, `mode` once parsed, and on success `tls: "TLSv1.3"`; failures instead include a fixed `step` and sometimes a fixed `cause`, psql exit and phase, one SQLSTATE, or partial watch metrics. The noninteractive psql lost-connection trailer is recognized only for exit 2, and an immediate-shutdown warning is retryable only with that trailer. Authentication, certificate, permission, and unknown errors still stop the watch. No raw errors are logged. Successful mode fields:

- `seed`: `fixture_id`, `source_fqdn`, `source_ip`, `before_utc`, `post_commit_utc`, `restore_point_utc`, `after_utc`, `before_rows: 1`, `after_rows: 1`, `watch_rows: 0`, `balance: 0`, `aggregate_count: 2`. The separate DB observation and whole-second `restore_point_utc` are strictly after the before-marker commit; use `restore_point_utc` for PITR. The after marker is committed later.
- `watch`: fixture/source fields, `scheduled_start_utc`, `started_utc`, `finished_utc`, `duration_seconds`, `first_success_utc`, `last_success_utc`, `acknowledged_ids`, `transient_attempts`, `uncertain_attempts` (a write may have run), `replay_count`, `outage_observed`, `max_observed_gap_ms`, `max_ack_interval_ms`, and the independently reconciled marker/count/balance fields. Only watched writes require a read-write session (`PGTARGETSESSIONATTRS`) and retry a read-only route or SQLSTATE `25006`, always with the same operation ID. The outage gap is measured between positive acknowledgements bracketing at least one transient attempt; `null` when not bracketed. The maximum interval between any two sampled acknowledgements includes the cadence and is not downtime. The watch reserves time at the end for reconciliation and fails if any ID remains uncertain.
- `post-failover`: fixture/source fields, `acknowledged_ids`, `unacknowledged_effects` (0 or 1), and the reconciled marker/count/balance fields. The read-only query checks contiguous IDs, one effect per ID, and the original two markers. The one additional ID is permitted because the operation during the failed attempt could have committed without a response.
- `restore-check`: fixture/source name, `target_fqdn`, `target_ip`, `restore_point_utc`, `before_utc` matching the source, `after_utc: null`, `before_rows: 1`, `after_rows: 0`, `watch_rows: 0`, `balance: 0`, `aggregate_count: 1`. It uses a read-only connection setting and transaction.

Offline checks: `python3 -B -m unittest discover -s labs/p3/ha-pitr/tests -p test_guest.py`.
