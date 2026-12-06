# P3 private Key Vault rotation lab

This azd/Bicep project allows only the dedicated `rg-edi-horizondb-p3-secret-rotation`
and `rg-edi-horizondb-p3-cert-rotation` in Japan East. It tests Key Vault
versioning and RBAC without using live credentials, partner certificates,
or Azure account keys. It does not prove renewal or on-call delivery.

1. Use a private azd environment with the approved subscription and
   deadline, unique run tag and throwaway SSH public key. Inspect Azure
   Provider validation and the full `azd provision --preview --no-state`
   difference before applying. Run a second preview and provision with
   identical inputs. Verify the vault and two exact role assignments,
   PE/DNS, no public VM NIC, and the runner's Azure/Key Vault-only egress.
2. Invoke the matching probe once on the attested runner as an unprivileged
   user via Run Command with `python3 -I -B`. Pass the vault name, private
   IPv4, writer client ID and reader client ID in that order. These are
   not credentials. Use only explicit versions during canary, rollback,
   return to new and old-credential revocation.
3. If an operation is unconfirmed, stop and inspect before attempting any
   mutation. When deleting the dedicated resource group, verify ARM and
   Resource Graph absence and report the vault's scheduled purge date
   separately. Purge protection is intentional; never attempt early purge
   or recover the soft-deleted vault to retry.

| Lab | Probe and acceptance proof |
|---|---|
| Secret | `scripts/probe.py`; `P3_SECRET_ROTATION_OK`: two versions created, one disabled, one reader write denial, one disabled read denial, six receiver accepts and one denial. |
| Certificate | `scripts/probe_certificate.py` staged together with `probe.py`; Linux `memfd` and OpenSSL 3 are required. `P3_CERTIFICATE_ROTATION_OK`: two X.509 versions imported, one disabled, reader import/PATCH and old backing-secret read denied, six mTLS accepts and one receiver denial. |

The certificate drill imports short-lived synthetic PKCS#12 credentials using
Certificates Officer and retrieves the pinned backing secret using a separate
Secrets User identity. Keys are generated inside the guest, not delivered in
the fixture or written to files. The loopback receiver verifies both TLS peers
and uses a leaf allowlist; removing the old leaf is separate from disabling its
Key Vault version. An already-loaded key is not revoked by a vault change.

## Offline certificate expiry check

`scripts/check_certificate_expiry.py` needs Python 3.11+ and a trusted OpenSSL
3+ on `PATH`. Give it one public X.509 leaf PEM up to 32 KiB with `CA:FALSE`
(not a bundle, private key, or PKCS#12) and a SHA-256 pin of the leaf's DER bytes: 64 hex
digits from an independently trusted record, **not** from the capture being
checked.

Supply `--observed-at` from the trusted capture record, not from file mtime.
Timestamps use `YYYY-MM-DDTHH:MM:SSZ`; evaluation defaults to the current
UTC clock at second precision. Use `--as-of` only to replay a historical check.
The capture must be no newer than evaluation and no older than
`--max-age-hours` (default 24, inclusive), and must not predate `notBefore`.
`--warn-days` (default 30) counts 24-hour days. Both options take positive
integers.

| Result | Exit | Meaning |
|---|---:|---|
| `P3_CERTIFICATE_EXPIRY_OK` | 0 | Expiry is beyond the warning window. |
| `P3_CERTIFICATE_EXPIRY_NEAR` | 1 | Time remaining is positive and at most the warning window. |
| `P3_CERTIFICATE_EXPIRY_OVERDUE` | 2 | Evaluation is at or after `notAfter`. |
| `P3_CERTIFICATE_EXPIRY_INVALID` | 3 | Evidence is missing, stale, malformed, mismatched, or otherwise unusable. |

Valid results include `not_after` in UTC on stdout. Invalid results report a
reason on stderr.

This checks the supplied snapshot, not which leaf is deployed now, its chain
trust or revocation status, or whether renewal or alert delivery works.

Synthetic replay (from this directory; expected exit 1 at exactly 30 days):

```sh
python3 -I -B scripts/check_certificate_expiry.py tests/fixtures/synthetic-expiry-leaf.pem \
  --expected-sha256 c8277c7a587880fc19d2d60441174db9316477c0dcb7bb6f793d3b56c7a39183 \
  --observed-at 2026-12-01T12:00:00Z --as-of 2026-12-02T00:00:00Z
```

Expiry tests: `python3 -B -m unittest discover -s tests -p 'test_certificate_expiry.py'`.

## Local mTLS presentation and expiry rehearsal

From this directory, on Linux with `memfd`, Python 3.11+ and trusted OpenSSL
3+ (`/usr/bin/openssl` for the fixture and `openssl` on `PATH` for expiry):

```sh
python3 -I -B scripts/rehearse_certificate_expiry.py --timeout-seconds 4
```

This synthetic rotation switches the server leaf on one ephemeral
`127.0.0.1` listener. The scope is that listener's exact address and port and
the DNS SAN `receiver.p3-rotation.invalid` (also the SNI). There is no endpoint
argument, DNS lookup, HTTP request, or cloud/partner connection. The TLS
exchange, including the receiver's verdict, has one monotonic timeout per
observation (required, greater than 0 and at most 10 seconds). OpenSSL fixture
and expiry commands have their own bounded subprocess timeouts.

The observer trusts only the synthetic CA, verifies the server chain and
DNS SAN, and compares the SHA-256 of the DER leaf **from the TLS connection**
with the approved issuance fingerprint before the read-only mTLS challenge.
There is no fallback to the issued PEM or to a keyless connection. Getting
the leaf in a TLS 1.3 handshake does not prove the client was accepted:
evidence is only returned after the existing receiver verifies and allowlists
the synthetic client and acknowledges the same connection. No private keys
are accepted as inputs, persisted, or logged.

The actual presentation time and DER leaf go through the same expiry logic
as the offline check. The rehearsal uses a one-day warning window and expects
`NEAR` for the one-day baseline leaf and `OK` for its two-day replacement.
Exit 0 prints `P3_CERTIFICATE_ROTATION_EXPIRY_OK` with the scope, timestamps,
expiry results and public fingerprints. On a failure (including an expired
leaf that fails TLS verification), exit 3 prints only a sanitized
`P3_CERTIFICATE_EXPIRY_INVALID` reason. An `OVERDUE` result is possible when
replaying still-fresh evidence of a previously valid leaf offline.

This is a local server-leaf rehearsal, not proof of deployed partner TLS,
revocation, Key Vault renewal, or on-call notice delivery. The private vault
drill retains its scope, permissions, and result format.

Local fixture checks: `python3 -B -m unittest discover -s tests` (on macOS,
tests use anonymous pipes instead of Linux `memfd`).
