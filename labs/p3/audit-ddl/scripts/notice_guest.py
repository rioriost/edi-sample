#!/usr/bin/python3
"""Verify the sample audit notice queue on a fresh isolated HorizonDB writer."""

from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import pwd
import resource
import sqlite3
import sys
import tempfile

import guest as ddl
import statements as sql


ENVIRONMENT = "edi-horizondb-p3-notice-sql"
QUEUE_ROLES = ("publisher", "receiver")
QUEUE_DIR = ddl.ROOT / "labs/p3/audit/sql-queue"
QUEUE_CLIENT = QUEUE_DIR.parent / "sql_queue_notices.py"
REASONS = ("backlog_age_exceeded", "collector_unavailable")


def configuration(raw):
    config = ddl.parse_json(raw)
    identities = config["identities"]
    if set(identities) != {*sql.LABELS, *QUEUE_ROLES}:
        raise ValueError()
    base = ddl.config_from_json(json.dumps(
        config | {"identities": {label: identities[label] for label in sql.LABELS}}))
    used = {base["tenant_id"], *(value for label in sql.LABELS for value in identities[label].values())}
    for label in QUEUE_ROLES:
        pair = identities[label]
        if type(pair) is not dict or set(pair) != {"client_id", "object_id"}:
            raise ValueError()
        for value in pair.values():
            if not ddl.valid_uuid(value) or value in used:
                raise ValueError()
            used.add(value)
    return base, {label: identities[label] for label in QUEUE_ROLES}


def register_queue_roles(guest, extras):
    guards, writes, verifies = [], [], []
    for label, identity in extras.items():
        role = f"id-{ENVIRONMENT}-{label}"
        sql.LOGIN[label] = role
        role_name = sql.literal(role)
        object_id = sql.literal(identity["object_id"])
        tenant = sql.literal(guest.config["tenant_id"])
        principal = f"FROM pg_catalog.pgaadauth_list_principals(false) WHERE rolname = {role_name} OR objectid = {object_id}"
        guards.append(sql.guard(f"NOT EXISTS (SELECT {principal}) AND NOT EXISTS "
                                f"(SELECT FROM pg_roles WHERE rolname = {role_name})"))
        writes.append(f"SELECT pg_catalog.pgaadauth_create_principal_with_oid("
                      f"{role_name}, {object_id}, 'service', false, false) AS p3_{label} \\gset\n"
                      f"GRANT CONNECT ON DATABASE {sql.DB} TO {sql.ident(role)};\n")
        verifies.append(sql.guard(f"""(SELECT count(*) = 1 AND bool_and(
            rolname = {role_name} AND objectid = {object_id} AND tenantid = {tenant}
            AND principaltype = 'service' AND isadmin = 0 AND ismfa = 0) {principal})"""))
    guest.sql("queue-entra-registration", "bootstrap", sql.BEGIN + sql.guard(sql.API)
              + "".join(guards + writes + verifies) + sql.COMMIT, database="postgres")
    for label in QUEUE_ROLES:
        guest.sql("queue-entra-" + label, label, "", read_only=True)


def install_queue(guest):
    body = (QUEUE_DIR / "install.sql").read_text(encoding="ascii")
    tail = "SELECT queue_id FROM edi_notice.queue_identity;\n"
    if not body.endswith(tail):
        raise ddl.Failure("queue-ddl")
    body = body[:-len(tail)] + "SELECT to_json(queue_id) FROM edi_notice.queue_identity;\n"
    installer = sql.ident(sql.LOGIN["installer"])
    try:
        guest.sql("queue-ddl-lease", "bootstrap", f"GRANT CREATE ON DATABASE {sql.DB} TO {installer};\n")
        identity, = guest.sql("queue-ddl", "installer", body, rows=1,
                              variables=[(role, sql.LOGIN[role]) for role in QUEUE_ROLES])
    finally:
        guest.sql("queue-ddl-revoke", "bootstrap", f"REVOKE CREATE ON DATABASE {sql.DB} FROM {installer};\n",
                  cleanup=True)
    if not ddl.valid_uuid(identity):
        raise ddl.Failure("queue-identity")
    return identity


def expect(actual, expected, stage):
    if actual != expected:
        raise ddl.Failure(stage, reason="result-mismatch")


def exercise(guest, queue_id, event):
    account = pwd.getpwnam("nobody")
    target = sql.literal(queue_id)
    with tempfile.TemporaryDirectory(prefix="edi-notice-state-", dir="/var/tmp") as tmp:
        root = Path(tmp)
        root.chmod(0o711)
        ca_path = root / "horizondb.pem"
        ca_path.write_bytes(ddl.read_root_file(ddl.CA, 16384, private=False))
        ca_path.chmod(0o444)
        stage, journal, replay = (root / name for name in ("stage", "journal", "replay"))
        for path in (stage, journal, replay):
            path.mkdir(mode=0o700)
            os.chown(path, account.pw_uid, account.pw_gid)

        def worker(label, action, *args, status=0):
            name = "worker-" + action
            env = guest.sql_environment(label) | {
                "PATH": str(Path(ddl.PSQL).parent) + ":" + ddl.BASE_ENV["PATH"],
                "PGSSLROOTCERT": str(ca_path),
            }
            code, out, _ = guest.run(name, ["/usr/bin/setpriv", f"--reuid={account.pw_uid}",
                                            f"--regid={account.pw_gid}", "--clear-groups", "--no-new-privs",
                                            "/usr/bin/python3", "-EsB", str(QUEUE_CLIENT), action,
                                            *(str(arg) for arg in args)], timeout=15, env=env, cap=4096)
            if code != status:
                raise ddl.Failure(name, reason=f"exit-{code}-expected-{status}")
            return ddl.parse_json(out)

        for _ in range(2):
            expect(worker("reconciler", "collect", stage, 0, status=1),
                   {"status": "alert", "reason": REASONS[0]}, "collect-backlog")
        reconciler = sql.ident(sql.LOGIN["reconciler"])
        manager = sql.ident(sql.LOGIN["manager"])
        member = f"{sql.RECONCILER} TO {reconciler} WITH ADMIN FALSE, INHERIT TRUE, SET FALSE GRANTED BY {manager}"
        try:
            guest.sql("temp-collector-connect", "bootstrap", f"GRANT CONNECT ON DATABASE {sql.DB} TO {reconciler};\n")
            guest.sql("collector-pause", "manager",
                      f"REVOKE {sql.RECONCILER} FROM {reconciler} GRANTED BY {manager};\n")
            guest.sql("collector-still-connects", "reconciler", "", read_only=True)
            for _ in range(2):
                expect(worker("reconciler", "collect", stage, 0, status=2),
                       {"status": "invalid", "reason": "queue_query_failed"}, "collect-denied")
        finally:
            try:
                guest.sql("collector-resume", "manager", f"GRANT {member};\n", cleanup=True)
            finally:
                guest.sql("revoke-temp-connect", "bootstrap",
                          f"REVOKE CONNECT ON DATABASE {sql.DB} FROM {reconciler};\n", cleanup=True)
        ddl.mark(guest, ddl.claim(guest, event, 1), expect=True)
        expect(worker("reconciler", "collect", stage, 0),
               {"status": "healthy", "reason": "within_limits"}, "collect-recovered")
        uri = (stage / "reconciliation-notices.sqlite3").as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as db:
            opened = db.execute("SELECT notification_id, reason, closed_utc FROM notices ORDER BY opened_utc").fetchall()
        expect([reason for _, reason, _ in opened], list(REASONS), "source-notices")
        if not all(ddl.valid_uuid(ident) and ddl.utc(closed) for ident, _, closed in opened):
            raise ddl.Failure("source-identity")
        wanted = [(ident, reason) for ident, reason, _ in opened]
        first_id = sql.literal(wanted[0][0])
        for label, commands in (
            ("publisher", [f"SELECT * FROM edi_notice.receive({target})"]),
            ("receiver", [f"SELECT edi_notice.enqueue({target}, {first_id}, '{REASONS[0]}')",
                          f"SELECT edi_notice.check_queue({target})"]),
            ("reconciler", [f"SELECT * FROM edi_notice.receive({target})",
                            f"SELECT edi_notice.enqueue({target}, {first_id}, '{REASONS[0]}')",
                            f"SELECT edi_notice.check_queue({target})"]),
        ):
            guest.sql("queue-acl-" + label, label, "BEGIN;\n" + sql.denied(commands + [
                f"SELECT * FROM edi_notice.read_receipt({target}, {first_id})",
                "SELECT * FROM edi_notice.notices",
                "SELECT * FROM edi_notice.queue_identity",
            ]) + "ROLLBACK;\n")

        for cursor in (journal, replay):
            for more in (True, False):
                expect(worker("publisher", "publish", stage, cursor, queue_id),
                       {"published": 1, "hasMore": more}, "publish-or-replay")
            expect(worker("publisher", "publish", stage, cursor, queue_id),
                   {"published": 0, "hasMore": False}, "publish-drained")
        rolled_back, = guest.sql("receipt-rollback", "receiver", "BEGIN;\n"
                                 + f"SELECT row_to_json(r) FROM edi_notice.receive({target}) r;\nROLLBACK;\n", rows=1)
        expect((rolled_back["notification_id"], rolled_back["reason"]), wanted[0], "receipt-rollback")
        receipts = [worker("receiver", "receive", queue_id)["receipt"] for _ in wanted]
        expect([(row["notification_id"], row["reason"]) for row in receipts], wanted, "receipt-ids")
        expect(worker("receiver", "receive", queue_id), {"receipt": None}, "receive-drained")
        stored, = guest.sql("owner-readback", "installer", """
            SELECT COALESCE(json_agg(json_build_object(
                'notification_id', notification_id, 'reason', reason, 'received_at', received_at
            ) ORDER BY queued_at, notification_id), '[]'::json) FROM edi_notice.notices;\n""",
                            rows=1, read_only=True)
        expect(stored, receipts, "durable-receipts")
        if any(not row["received_at"] for row in stored):
            raise ddl.Failure("receipt-timestamp")
        return [{"notificationId": ident, "reason": reason} for ident, reason in wanted]


def main(argv):
    if len(argv) != 1 or os.geteuid() != 0:
        raise ddl.Failure("arguments")
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    config, extras = configuration(ddl.read_root_file(argv[0], 8192, private=True))
    sql.LOGIN.update({label: f"id-{ENVIRONMENT}-{label}" for label in sql.LABELS})
    digest, bodies = sql.load_bodies(ddl.ROOT)
    stamp = "p3-notice-sql-v1:" + hashlib.sha256(json.dumps(
        {key: value for key, value in config.items() if key != "phase"} | {"queueRoles": extras, "sql": digest},
        sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()
    with ddl.take_lock():
        guest = ddl.Guest(config)
        guest.connect()
        for label, identity in extras.items():
            guest.tokens[label] = guest.acquire_token("imds-" + label, identity, ddl.AUDIENCE)
        if not ddl.preflight(guest, stamp):
            raise ddl.Failure("fresh-database")
        print("P3_NOTICE_SQL_PREFLIGHT_PASS identities=9 tls=1.3", flush=True)
        if config["phase"] == "apply":
            ddl.install(guest, stamp, bodies, fresh=True)
            register_queue_roles(guest, extras)
            queue_id = install_queue(guest)
            event = ddl.tenant(guest, "tenant-a", insert=True)
            notices = exercise(guest, queue_id, event)
            print("P3_NOTICE_SQL_PASS " + json.dumps({"durableReceipts": notices}, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except ddl.Failure as error:
        print(f"P3_NOTICE_SQL_FAIL stage={error.stage} reason={error.reason or '-'} sqlstate={error.sqlstate or '-'}",
              flush=True)
        sys.exit(1)
    except (ValueError, KeyError, TypeError, OSError) as error:
        print(f"P3_NOTICE_SQL_FAIL stage=guest reason={type(error).__name__}", flush=True)
        sys.exit(1)
