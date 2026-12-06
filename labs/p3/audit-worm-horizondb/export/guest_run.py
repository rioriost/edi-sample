#!/usr/bin/python3 -I
"""Fixed guest stages for the isolated HorizonDB-to-locked-Blob trial."""

import fcntl
import os
import re
import resource
import stat
import sys
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from pathlib import Path


HERE = Path(__file__).absolute().parent
ROOT = HERE.parents[3]
CONF = Path("/etc/edi-horizondb-p3-audit-worm-db")
STATE = Path("/var/lib/edi-horizondb-p3-audit-worm-db/sql")
BINARY = ROOT / "target/debug/examples/p3-audit-worm-orders"
HEX = re.compile(r"[a-f0-9]{64}")
UTC = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", re.ASCII)


def _trusted_modules():
    if ROOT != ROOT.resolve(strict=True):
        raise ValueError()
    for folder in (*reversed(HERE.parents), HERE, HERE.parent / "sql"):
        info = folder.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError()
    for module in (HERE / "worm_export.py", HERE.parent / "sql/guest.py", HERE.parent / "sql/fixture.py"):
        info = module.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or info.st_nlink != 1:
            raise ValueError()
    sys.path[:0] = [str(HERE), str(HERE.parent / "sql")]


def now():
    return datetime.now(timezone.utc)


def timestamp(raw):
    if not isinstance(raw, str) or not UTC.fullmatch(raw):
        raise ValueError()
    return datetime.fromisoformat(raw)


def _preflight(guest, cfg, blob, credentials):
    guest.connect()
    managed.preflight(guest)
    if not all(guest.get_token(label) for label in managed.LABELS):
        raise ValueError()
    blob._inventory(credentials["blob-reader"], WORM, {})
    blob._inventory(credentials["blob-probe"], CONTROL, {})
    return {"status": "empty", "account": blob.account, "runId": cfg["runId"],
            "observedAt": now().strftime("%Y-%m-%dT%H:%M:%SZ"), "worm": 0, "control": 0}


def _context():
    sql_scope = sql_guest._config()
    cfg = sql_guest._prior.parse_json(sql_guest._trusted_file(CONF / "run-scope.json", 4096, private=True))
    if type(cfg) is not dict or set(cfg) != {"runId", "expiresAt", "binarySha256", "blobIdentities"}:
        raise ValueError()
    until = timestamp(cfg["expiresAt"])
    if not now() + timedelta(minutes=4) < until <= now() + timedelta(hours=4) or not managed._uuid(cfg["runId"]):
        raise ValueError()
    ids = cfg["blobIdentities"]
    if type(ids) is not dict or set(ids) != {"blob-reader", "blob-probe"}:
        raise ValueError()
    used = {cfg["runId"], sql_scope["tenant_id"], *(v for row in sql_scope["identities"].values()
                                                   for v in row.values())}
    for pair in ids.values():
        if type(pair) is not dict or set(pair) != {"client_id", "object_id"}:
            raise ValueError()
        for value in pair.values():
            if not managed._uuid(value) or value in used:
                raise ValueError()
            used.add(value)
    binary = sql_guest._trusted_file(BINARY, 256 * 1024 * 1024)
    if not HEX.fullmatch(cfg["binarySha256"]) or digest(binary) != cfg["binarySha256"]:
        raise ValueError()
    guest = sql_guest.Guest(sql_scope)
    blob = PrivateBlob(sql_scope["blob_account"], PRIVATE_BLOB_IP)
    status, stdout, stderr = guest.run("private-blob-dns", ["/usr/bin/getent", "ahostsv4",
                                       f"{blob.account}.blob.core.windows.net."], timeout=5, cap=4096)
    if status or stderr or {row.split()[0] for row in stdout.splitlines() if row.strip()} != {
            PRIVATE_BLOB_IP.encode("ascii")}:
        raise AuditError("private_blob_dns")
    all_ids = {**ids, "exporter": sql_scope["identities"]["exporter"]}
    credentials = {}
    for label, identity in all_ids.items():
        token = guest.acquire_token("imds-blob-" + label, identity, "https://storage.azure.com/")
        credentials[label] = Credential(identity["client_id"], token)
    return guest, cfg, blob, credentials


def _lock_pin(pin, account, cfg):
    raw = sql_guest._trusted_file(CONF / "locked.json", 2048, private=True)
    if not HEX.fullmatch(pin) or digest(raw) != pin:
        raise AuditError("lock_receipt_digest")
    row = sql_guest._prior.parse_json(raw)
    if (type(row) is not dict or set(row) != {"runId", "account", "container", "state", "retentionDays",
                                            "allowProtectedAppendWrites", "allowProtectedAppendWritesAll",
                                            "etag", "activationObservedAt"}
            or canonical(row | {"etag": None, "activationObservedAt": None}) != canonical({
                "runId": cfg["runId"], "account": account, "container": WORM, "state": "Locked",
                "retentionDays": 1, "allowProtectedAppendWrites": False, "allowProtectedAppendWritesAll": False,
                "etag": None, "activationObservedAt": None})
            or not POLICY_ETAG.fullmatch(row["etag"]) or row["etag"] == "*"
            or not timestamp(row["activationObservedAt"]) <= now() < timestamp(cfg["expiresAt"])):
        raise AuditError("lock_receipt_scope")
    return row


def _order_fixture(guest, cfg, blob, credentials):
    blob._inventory(credentials["blob-reader"], WORM, {})
    target = sql_guest._install()
    guest.connect()
    run = cfg["runId"]
    verify_tenants(guest, run, empty=True)
    scope = guest.config
    clients = [scope["identities"][label]["client_id"] for label in ("tenant-a", "tenant-b")]
    status, output, error = guest.run("rust-fixture", [str(BINARY), scope["writer"], scope["private_endpoint_ipv4"],
                                     str(sql_guest.CA), run, *clients, str(STATE)],
                                     timeout=55, cap=4096)
    if status or error or output.count(b"\n") != 2:
        raise AuditError("rust_fixture_failed")
    verify_tenants(guest, run)
    row = sql_guest.open_installed().observe()
    seal = verify_source(row, run, target, transferred=False)
    return {"status": "source-sealed", "target": target, "runId": run, "tenants": 2, "nativeEvents": 4,
            "pledgeSha256": digest(seal), "sourceSha256": _source_hash(row)}


def _source_hash(row):
    return digest(canonical(sorted(row["source"], key=lambda item: (
        item["tenant_id"], item["message_key"], item["event"]))))


def _export(f, cfg, blob, credentials, gate, pledge_pin, source_pin):
    installed = sql_guest.open_installed()
    original = installed.observe()
    target, = original["targets"]
    run = cfg["runId"]
    seal = verify_source(original, run, target, transferred=False)
    if digest(seal) != pledge_pin or _source_hash(original) != source_pin:
        raise AuditError("external_source_pin")
    reader, probe = credentials["blob-reader"], credentials["blob-probe"]
    blob._inventory(reader, WORM, {})
    blob._inventory(probe, CONTROL, {})
    intents = STATE / "blob-intent"
    intents.mkdir(mode=0o700)
    exporter = LockedExport(blob, target, GateReceipt(blob.account, target["ledgerId"], WORM, "Locked", 1,
                                                       False, False, gate["etag"]),
                            writer=credentials["exporter"], probe=probe, reader=reader,
                            intent_directory=intents)
    transferred = exporter.transfer_once(installed)
    if transferred is None or transferred.blob.batch_id != 1:
        raise AuditError("expected_single_batch")
    observation = installed.observe()
    if verify_source(observation, run, target, transferred=True) != seal or _source_hash(observation) != source_pin:
        raise AuditError("source_changed_under_fence")
    checkpoint, pin = issue_checkpoint(target, seal, pledge_pin, canonical(observation))
    health = installed.reconciliation_health()
    expected_health = dict.fromkeys(("unassignedEvents", "pendingEvents", "inconsistentEvents",
                                     "orphanedAssignments", "inconsistentBatches"), 0)
    expected_health.update(schemaVersion=1, sourceEvents=4, verifiedEvents=4, oldestUnverifiedEventAtUtc=None)
    if canonical(health) != canonical(expected_health):
        raise AuditError("ledger_not_reconciled")
    proof = exporter.prove(checkpoint, pin, batch_id=transferred.blob.batch_id, run_id=run)
    evidence = asdict(proof)
    retention = blob.retention_baseline(reader, target, proof.blob, timestamp(gate["activationObservedAt"]))
    report = {"status": "qualified", "runId": run, "target": target, "sourceSha256": source_pin,
              "health": health, "proof": evidence, "transferOutcome": transferred.outcome, **retention}
    sql_guest._create(f, "qualification.json", canonical(report) + b"\n")
    return report


def main(argv):
    if len(argv) not in (1, 2, 4) or (argv[0], len(argv)) not in (
            ("preflight", 1), ("orders", 2), ("export", 4)):
        raise ValueError()
    command = argv[0]
    guest, cfg, blob, credentials = _context()
    if command == "preflight":
        return _preflight(guest, cfg, blob, credentials)
    gate = _lock_pin(argv[1], blob.account, cfg)
    fd = sql_guest._state()
    try:
        # This is separate from the SQL install lock so that install can attest its own journal.
        with os.fdopen(os.open("trial.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600, dir_fd=fd), "rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            sql_guest._create(fd, f"trial-{command}.started", canonical({"runId": cfg["runId"]}) + b"\n")
            if command == "orders":
                return _order_fixture(guest, cfg, blob, credentials)
            return _export(fd, cfg, blob, credentials, gate, argv[2], argv[3])
    finally:
        os.close(fd)


if __name__ == "__main__":
    try:
        if os.geteuid() != 0 or not sys.flags.isolated:
            raise ValueError()
        os.umask(0o077)
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        _trusted_modules()
        import guest as sql_guest
        import managed
        from fixture import canonical, digest, verify_source, verify_tenants
        from worm_export import (CONTROL, POLICY_ETAG, PRIVATE_BLOB_IP, WORM, AuditError, Credential,
                                 GateReceipt, LockedExport, PrivateBlob, issue_checkpoint)
        sys.stdout.buffer.write(canonical(main(sys.argv[1:])) + b"\n")
    except Exception as error:
        diagnostic = sql_guest._diagnostic(error) if "sql_guest" in globals() else {"stage": "entrypoint"}
        if "AuditError" in globals() and isinstance(error, AuditError):
            diagnostic = {"stage": str(error)}
        print("P3_WORM_TRIAL_FAIL " + repr(diagnostic), file=sys.stderr)
        raise SystemExit(1) from None
