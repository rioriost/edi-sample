# Private mTLS observation calibration

The deleted P3 EDI lab's Managed Run Command missed all three preterminal
`≤4 s` freshness gates. This standalone calibration measures a different,
one-way path in the dedicated lab. A qualified receipt does **not** retry or
qualify Managed Run Command, establish live-attempt readiness, or count as EDI
or failover evidence. Existing gates are unchanged.

## Prerequisites

- Use Python 3.12 with OpenSSL TLS 1.3 support on both approved lab peers.
  The commands below use the path from the checkout root. For a staged
  run, copy only `private_calibration.py` and substitute its installed path.
  The script depends only on the Python standard library.
- Only `10.66.0.4` (sender) and `10.66.0.5` (observer), TCP `8443` to the
  observer, in the dedicated `10.66.0.0/24` VNet. Restrict ingress to the exact
  sender; do not expose the port publicly. The CLI rejects any other tuple.
  The observer binds only its private address, and the sender binds its exact
  source address. One connection, no retry, discovery, DNS lookup, or fallback.
- Provision a short-lived, nonproduction fixture CA and two separately keyed
  leaves signed directly by it. The observer leaf must have the single DNS
  SAN `observer.private-calibration.test` and `serverAuth` EKU; the sender
  leaf must have the single DNS SAN `sender.private-calibration.test` and
  `clientAuth` EKU. The observer name is used for SNI and hostname verification
  independently of the numeric destination. There is no CN fallback.
- Each host needs the CA PEM, its own single leaf PEM, and its own unencrypted
  key PEM, provisioned before calibration (no CA signing key on either host).
  Use regular files owned by the invoking user, each at most 16 KiB, with
  `0600`/`0400` permissions for the key and no group/other writes to the
  certificates. Supply the **other** leaf's approved SHA-256 of DER as 64
  lowercase hex digits without colons. Derive and distribute the pins
  beforehand from the approved fixture certs, not from a network connection.
  For a public fixture leaf PEM, `openssl x509 -in leaf.pem -outform DER |
  openssl dgst -sha256 -r` prints the digest in its first field.
- Confirm both clocks are synchronized to UTC before starting. There is no
  skew allowance in the freshness gate: a timestamp even 1 μs in the future
  or more than 4 s old rejects. Clock skew biases one-way age, so do not qualify
  an unsynchronized pair or change clocks to pass.

## One run

Generate a new calibration-only UUID and shared UTC start (the example gives
90 seconds of setup time). Use these exact values on both hosts. Start the
observer first, then start the sender before the shared start. The adapter
rejects a past start or one more than 120 seconds away. Never reuse a run ID
or reuse the same window for a retry; there is no persistent replay database.

```sh
RUN_ID=$(python3.12 -B -c 'import uuid; print(uuid.uuid4())')
START_UTC=$(python3.12 -B -c 'from datetime import datetime, timedelta, timezone; print((datetime.now(timezone.utc) + timedelta(seconds=90)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"))')
```

In the observer shell, set `RUN_ID` and `START_UTC` to the generated values,
`CA`, `CERT`, and `KEY` to its fixture file paths, and `PEER_SHA256` to the
approved **sender** leaf pin. Then run:

```sh
python3.12 -B labs/p3/edi-ha/private_calibration.py observe \
  --sender-ip 10.66.0.4 --observer-ip 10.66.0.5 --port 8443 \
  --run-id "$RUN_ID" --start-utc "$START_UTC" \
  --ca "$CA" --cert "$CERT" --key "$KEY" --peer-sha256 "$PEER_SHA256"
```

In the sender shell, set the same `RUN_ID` and `START_UTC`, its own fixture
paths, and `PEER_SHA256` to the approved **observer** leaf pin. Then run:

```sh
python3.12 -B labs/p3/edi-ha/private_calibration.py send \
  --sender-ip 10.66.0.4 --observer-ip 10.66.0.5 --port 8443 \
  --run-id "$RUN_ID" --start-utc "$START_UTC" \
  --ca "$CA" --cert "$CERT" --key "$KEY" --peer-sha256 "$PEER_SHA256"
```

The sender timestamps the first marker before TCP and TLS, so its age
includes connection establishment and handshake. The observer timestamps
each complete marker as it arrives, before validating it, not by reading
sender logs afterward. After marker 3 the sender stays in the same stream for
at least another 16 seconds before sending an explicit terminal frame.
The first send may be up to 1 s after the shared start; every later frame
must be 16–17 s after its predecessor. The observer requires a clean TLS
shutdown without trailing data. Both UTC and monotonic deadlines bound the
run; the observer's final deadline is at most 58 s after the shared start.

Both commands emit a single JSON receipt. Only the observer's `qualified`
receipt in scope `private-one-way-observation-only` reports the three
preterminal observations, their exact ages in microseconds, and timing for
the terminal frame. `sent` is transport completion only; `rejected` is
nonzero with a fixed reason code and no credentials, raw frames, or peer
certificate material. There is no cleartext listener or application response.
Markers never execute commands or change resources. There are no Azure
calls, tokens, EDI writes, or failover actions.

## Local regression test

```sh
cd labs/p3/edi-ha
python3.12 -B -m unittest -v test_private_calibration
```

The socket tests use an internal loopback seam (not a CLI mode), generated
disposable certificates, real TLS, and shorter spacing. The parser tests
exercise the production timestamp, spacing, and freshness boundaries.
