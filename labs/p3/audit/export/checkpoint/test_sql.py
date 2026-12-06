"""Opt-in disposable, socket-only stock ledger exercise."""

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import unittest
import uuid
from pathlib import Path

from test_issue import HERE, encode_batch, issue, load_checkpoint

ROOT = HERE.parents[4]
READER = "edi_checkpoint_reader"
OUTSIDER = "edi_checkpoint_outsider"
EXPORTER = "edi_test_exporter"
UNAUTHENTICATED = "edi_checkpoint_no_auth"
INSTALLER = "edi_checkpoint_installer"
OBSERVER = "edi_p3_audit_checkpoint.observe()"


@unittest.skipUnless(os.environ.get("PG_BIN"), "set PG_BIN to disposable PostgreSQL 17 tools")
class SocketPostgresTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bin = Path(os.environ["PG_BIN"])
        cls.client = os.environ.get("PG_PSQL", str(cls.bin / "psql"))
        version = subprocess.check_output([cls.bin / "postgres", "--version"], timeout=3)
        if not re.fullmatch(rb"postgres \(PostgreSQL\) 17\.[0-9]+[^\r\n]*\n", version):
            raise RuntimeError("rehearsal requires PostgreSQL 17")
        cls.work = HERE / (".pg-" + uuid.uuid4().hex[:6])
        cls.work.mkdir(mode=0o700)
        cls.addClassCleanup(shutil.rmtree, cls.work)
        cls.data, cls.socket = cls.work / "d", cls.work / "s"
        cls.socket.mkdir(mode=0o700)
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
        subprocess.run([cls.bin / "initdb", "-D", cls.data, "-U", "edi_bootstrap", "--auth-local=trust",
                        "--auth-host=reject", "--no-locale", "--encoding=UTF8"],
                       env=env, capture_output=True, check=True, timeout=20)
        hba = cls.data / "pg_hba.conf"
        hba.write_bytes(f"local edi_p2 {UNAUTHENTICATED} reject\n".encode("ascii") + hba.read_bytes())
        cls.addClassCleanup(cls.stop)
        subprocess.run([cls.bin / "pg_ctl", "-D", cls.data, "-l", cls.work / "log", "-o",
                        f"-c listen_addresses= -k {shlex.quote(str(cls.socket))} -c unix_socket_permissions=0700",
                        "-w", "start"], env=env, capture_output=True, check=True, timeout=20)

    @classmethod
    def stop(cls):
        if (cls.data / "postmaster.pid").exists():
            subprocess.run([cls.bin / "pg_ctl", "-D", cls.data, "-w", "-m", "fast", "stop"],
                           capture_output=True, check=True, timeout=20)

    def pg_command(self, *args, role, db):
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "PGCONNECT_TIMEOUT": "3",
               "PGOPTIONS": "-c statement_timeout=5000 -c client_min_messages=warning"}
        command = [self.client, "-X", "-w", "-qAt", "-h", str(self.socket), "-U", role, "-d", db,
                   "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose", *args]
        return command, env

    def pg(self, *args, role="edi_bootstrap", db="edi_p2", denied=None):
        command, env = self.pg_command(*args, role=role, db=db)
        probe = subprocess.run(command, env=env, capture_output=True, timeout=12)
        if denied is None:
            self.assertEqual(probe.returncode, 0, probe.stderr)
        else:
            self.assertNotEqual(probe.returncode, 0)
            self.assertIn(denied.encode("ascii"), probe.stderr)
        return probe.stdout


class ObservationTests(SocketPostgresTest):
    def seed(self, role, key):
        self.pg("-c", f"""
BEGIN;
SET LOCAL edi.tenant_id = '{role}';
INSERT INTO edi.inbox (tenant_id, agreement_id, message_key, raw_hash)
VALUES (session_user, 'order-v1', '{key}', repeat('a',64));
INSERT INTO edi.audit (tenant_id, agreement_id, message_key, event)
VALUES (session_user, 'order-v1', '{key}', 'received');
COMMIT;""", role=role)

    def observe(self):
        observed = json.loads(self.pg("-f", str(HERE / "observe-reader.sql"), role=READER))
        self.assertEqual(observed, json.loads(self.pg("-f", str(HERE / "observe.sql"))))
        return observed

    def apply_stock(self):
        self.pg("-c", "CREATE ROLE edi_tenant_a LOGIN; CREATE ROLE edi_tenant_b LOGIN; "
                f"CREATE ROLE {READER} LOGIN; CREATE ROLE {OUTSIDER} LOGIN; CREATE ROLE {EXPORTER} LOGIN; "
                f"CREATE ROLE {UNAUTHENTICATED} LOGIN; CREATE ROLE {INSTALLER} LOGIN", db="postgres")
        self.pg("-c", "CREATE DATABASE edi_p2", db="postgres")
        for path in ("db/migrations/0001_p2_edi.sql",
                     "labs/p3/audit/capture/001_capture.sql",
                     "labs/p3/audit/export/db/002_export_ledger.sql",
                     "labs/p3/audit/export/db/003_blob_target.sql"):
            self.pg("-v", "blob_account=syntheticaudit", "-f", str(ROOT / path))
        self.pg("-c", f"GRANT CONNECT ON DATABASE edi_p2 TO {OUTSIDER}, {EXPORTER}, {UNAUTHENTICATED}; "
                f"GRANT edi_p3_audit_export_executor TO {EXPORTER};")

    def install(self):
        setup = str(HERE / "install-reader.sql")
        not_installed = "SELECT to_regnamespace('edi_p3_audit_checkpoint') IS NULL"
        self.pg("-f", setup, db="postgres", denied="55000")

        binding = "edi_p3_audit_export.blob_destination"
        for grant in ("SELECT", "SELECT (account)"):
            self.pg("-c", f"GRANT {grant} ON {binding} TO {OUTSIDER}")
            self.pg("-f", setup, denied="55000")
            self.assertEqual(self.pg("-c", not_installed), b"t\n")
            self.pg("-c", f"REVOKE {grant} ON {binding} FROM {OUTSIDER}")

        view = """CREATE OR REPLACE VIEW edi_p3_audit.events AS
            SELECT tenant_id, agreement_id, message_key, event, actor_role, %s, occurred_at
            FROM edi_p3_audit.capture;"""
        self.pg("-c", view % """repeat('b', 64) COLLATE "C" AS message_sha256""")
        self.pg("-f", setup, denied="55000")
        self.assertEqual(self.pg("-c", not_installed), b"t\n")
        self.pg("-c", view % "message_sha256")

        self.pg("-c", "ALTER TABLE edi.audit DISABLE TRIGGER p3_capture")
        self.pg("-f", setup, denied="55000")
        self.pg("-c", "ALTER TABLE edi.audit ENABLE TRIGGER p3_capture")

        self.pg("-c", f"GRANT edi_p3_audit_export_executor TO {READER} WITH INHERIT FALSE, SET FALSE")
        self.pg("-f", setup, denied="55000")
        self.assertEqual(self.pg("-c", not_installed), b"t\n")
        self.pg("-c", f"REVOKE edi_p3_audit_export_executor FROM {READER}")

        self.pg("-c", f"GRANT edi_p3_audit_export_owner TO {INSTALLER} WITH INHERIT FALSE, SET TRUE; "
                f"ALTER DATABASE edi_p2 OWNER TO {INSTALLER}")
        defaults = "ALTER DEFAULT PRIVILEGES FOR ROLE edi_p3_audit_export_owner"
        self.pg("-c", f"{defaults} GRANT EXECUTE ON FUNCTIONS TO {OUTSIDER}")
        self.pg("-f", setup, role=INSTALLER, denied="55000")
        self.assertEqual(self.pg("-c", not_installed), b"t\n")
        self.assertEqual(self.pg("-c", f"SELECT has_database_privilege('{READER}', 'edi_p2', 'CONNECT')"), b"f\n")
        self.pg("-c", f"{defaults} REVOKE EXECUTE ON FUNCTIONS FROM {OUTSIDER}")
        self.pg("-f", setup, role=INSTALLER)
        self.pg("-c", f"ALTER DATABASE edi_p2 OWNER TO edi_bootstrap; "
                f"REVOKE edi_p3_audit_export_owner FROM {INSTALLER}")
        self.pg("-f", setup, denied="55000")  # no re-adoption or replacement
        self.pg("-v", "blob_account=syntheticaudit", "-f",
                str(ROOT / "labs/p3/audit/export/db/003_blob_target.sql"))

    def assert_interface_acl(self):
        cmd = f"BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; SELECT {OBSERVER}; COMMIT"
        for role in ("edi_tenant_a", "edi_tenant_b", EXPORTER, OUTSIDER):
            self.pg("-c", cmd, role=role, denied="42501")
            self.pg("-c", f"SET ROLE {READER}", role=role, denied="42501")
        self.pg("-c", cmd, role=UNAUTHENTICATED, denied="pg_hba.conf rejects connection")
        self.assertEqual(
            json.loads(self.pg("-c", f"SELECT {OBSERVER}", role=READER)),
            {"error": "invalid_checkpoint_session"},
        )
        self.assertEqual(
            json.loads(self.pg("-c", f"BEGIN READ ONLY; SELECT {OBSERVER}; COMMIT", role=READER)),
            {"error": "invalid_checkpoint_session"},
        )
        # A session assuming the role indirectly cannot read, even if it is trusted to SET ROLE.
        self.assertEqual(json.loads(self.pg("-c", f"BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; "
                         f"SET LOCAL ROLE {READER}; SELECT {OBSERVER}; COMMIT")),
                         {"error": "invalid_checkpoint_session"})
        for forbidden in ("SELECT edi_p3_audit_export.claim_batch(1)",
                          "SELECT edi_p3_audit_export.mark_verified(1, NULL)",
                          "SELECT edi_p3_audit_export.blob_target()",
                          "SELECT account FROM edi_p3_audit_export.blob_destination",
                          "SELECT records FROM edi_p3_audit_export.batches",
                          "SELECT tenant_id FROM edi_p3_audit.events",
                          "SELECT batch_id FROM edi_p3_audit_export.claimed_events",
                          "UPDATE edi_p3_audit_export.batches SET verified_sha256 = NULL",
                          "DELETE FROM edi_p3_audit.capture",
                          "CREATE SCHEMA edi_unexpected",
                          "CREATE TEMP TABLE edi_unexpected (k integer)",
                          "SET ROLE edi_p3_audit_export_owner",
                          "SET ROLE edi_p3_audit_export_executor",
                          f"GRANT edi_p3_audit_export_owner TO {OUTSIDER}",
                          f"ALTER FUNCTION {OBSERVER} VOLATILE"):
            self.pg("-c", forbidden, role=READER, denied="42501")
        self.pg("-c", f"GRANT EXECUTE ON FUNCTION {OBSERVER} TO {OUTSIDER}; "
                f"GRANT USAGE ON SCHEMA edi_p3_audit_checkpoint TO {OUTSIDER}", role=READER)
        self.pg("-c", cmd, role=OUTSIDER, denied="42501")
        self.assertEqual(self.pg("-c", f"""SELECT NOT (
            has_function_privilege('{OUTSIDER}', '{OBSERVER}', 'EXECUTE')
            OR has_schema_privilege('{OUTSIDER}', 'edi_p3_audit_checkpoint', 'USAGE')
            OR has_any_column_privilege('{READER}', 'edi_p3_audit_export.blob_destination',
                                        'SELECT,INSERT,UPDATE,REFERENCES'))"""), b"t\n")

    def test_native_sql_contract_and_full_ledger_refusals(self):
        self.apply_stock()
        self.install()
        self.assert_interface_acl()
        seal = {"schemaVersion": 1, "target": self.observe()["targets"][0],
                "profile": "stock", "batchIds": [1], "sourceEvents": 1}
        self.seed("edi_tenant_a", "first")
        with self.assertRaisesRegex(issue.IssuanceError, "^batch_set_mismatch$"):
            issue.issue(seal, self.observe())
        first = json.loads(self.pg("-c", "SELECT edi_p3_audit_export.claim_batch(1)", role=EXPORTER))
        with self.assertRaisesRegex(issue.IssuanceError, "^pending_batch$"):
            issue.issue(seal, self.observe())
        payload = encode_batch(first)[1]
        sha256 = issue.digest(payload)
        self.pg("-c", f"SELECT edi_p3_audit_export.mark_verified(1, '{sha256}')", role=EXPORTER)
        observation = self.observe()
        self.assertTrue(observation["batches"][0]["recordsMatch"])
        checkpoint, _ = issue.issue(seal, observation)
        self.assertEqual(json.loads(checkpoint)["batches"], [{"batchId": 1, "size": len(payload), "sha256": sha256}])

        self.seed("edi_tenant_b", "outside-seal")
        with self.assertRaisesRegex(issue.IssuanceError, "^source_count_mismatch$"):
            issue.issue(seal, self.observe())
        self.pg("-c", "SELECT setval('edi_p3_audit_export.batches_batch_id_seq', 3)")
        second = json.loads(self.pg("-c", "SELECT edi_p3_audit_export.claim_batch(1)", role=EXPORTER))
        self.assertEqual(second["batchId"], 4)
        self.pg("-c", f"SELECT edi_p3_audit_export.mark_verified(4, '{issue.digest(encode_batch(second)[1])}')",
                role=EXPORTER)
        seal.update(batchIds=[1, 4], sourceEvents=2)
        raw_seal = issue.canonical(seal)
        seal_path = self.work / "seal.json"
        seal_path.write_bytes(raw_seal)
        issued = subprocess.run(
            [sys.executable, "-I", "-B", str(HERE / "issue.py"), "--seal", seal_path,
             "--seal-sha256", issue.digest(raw_seal)],
            input=self.pg("-f", str(HERE / "observe-reader.sql"), role=READER), capture_output=True, timeout=5,
        )
        self.assertEqual(issued.returncode, 0, issued.stderr)
        path = self.work / "checkpoint.json"
        path.write_bytes(issued.stdout)
        account, prefix, expected = load_checkpoint(path, issued.stderr.decode("ascii").strip().split("=", 1)[1])
        self.assertEqual((account, prefix), (seal["target"]["account"], seal["target"]["ledgerId"]))
        payloads = {1: payload, 4: encode_batch(second)[1]}
        self.assertEqual(expected, {f"{prefix}/batch-{bid:019d}.json": (len(data), issue.digest(data))
                                    for bid, data in payloads.items()})

        # A writer digest that agrees with changed claimed data, but not the native row, is still rejected.
        first["records"][0]["message_sha256"] = "b" * 64
        forged = issue.digest(encode_batch(first)[1])
        self.pg("-c", f"""UPDATE edi_p3_audit_export.batches
SET records = jsonb_set(records, '{{0,message_sha256}}', to_jsonb(repeat('b', 64))), verified_sha256 = '{forged}'
WHERE batch_id = 1""")
        with self.assertRaisesRegex(issue.IssuanceError, "^ledger_records_mismatch$"):
            issue.issue(seal, self.observe())
        self.assertNotIn("b" * 64, json.dumps(self.observe()))
        self.pg("-c", """INSERT INTO edi_p3_audit_export.batches (records, verified_sha256)
SELECT b.records, b.verified_sha256 FROM edi_p3_audit_export.batches b CROSS JOIN generate_series(1,31)
WHERE b.batch_id = 1""")
        self.assertEqual(self.observe(), {"error": "invalid_or_oversized_observation"})


if __name__ == "__main__":
    unittest.main()
