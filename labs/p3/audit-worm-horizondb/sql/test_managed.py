"""Contract rehearsal against a fresh PG17 cluster; never reaches a managed server."""

import hashlib
import json
import os
import shutil
import subprocess
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from uuid import UUID, uuid4

import managed as sql


def fixture():
    return {
        "writer": "azhdp3wormdb0123456789abc.rw.synthetic.japaneast.horizondb.azure.com",
        "private_endpoint_ipv4": "10.67.0.69",
        "blob_account": "stp3wormdb0123456789abc",
        "tenant_id": str(UUID(int=100)),
        "identities": {label: {"client_id": str(UUID(int=i)), "object_id": str(UUID(int=i + 20))}
                       for i, label in enumerate(sql.LABELS, 1)},
    }


class ScopeTests(unittest.TestCase):
    def test_wrong_account_and_reused_entra_ids_refused_before_any_connection(self):
        guest = SimpleNamespace(config=fixture() | {"blob_account": "stp3wormdb1123456789abc"})
        with self.assertRaisesRegex(sql.Failure, "sql-assets-or-scope"):
            sql.preflight(guest)
        guest.config = fixture()
        guest.config["identities"]["tenant-a"]["object_id"] = guest.config["identities"]["tenant-b"]["object_id"]
        with self.assertRaisesRegex(sql.Failure, "sql-assets-or-scope"):
            sql.install(guest)


@unittest.skipUnless(os.environ.get("PG_BIN"), "set PG_BIN to disposable PostgreSQL 17 tools")
class PostgresTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pg = Path(os.environ["PG_BIN"])
        cls.psql = os.environ.get("PG_PSQL", str(cls.pg / "psql"))
        version = subprocess.check_output([cls.pg / "postgres", "--version"], timeout=4)
        if not version.startswith(b"postgres (PostgreSQL) 17."):
            raise RuntimeError("local rehearsal requires PostgreSQL 17")
        cls.work = Path(__file__).resolve().parent / (".pg-" + uuid4().hex[:8])
        cls.work.mkdir(mode=0o700)
        cls.addClassCleanup(shutil.rmtree, cls.work)
        cls.data, cls.socket = cls.work / "d", cls.work / "s"
        cls.socket.mkdir(mode=0o700)
        subprocess.run([cls.pg / "initdb", "-D", cls.data, "-U", "postgres", "-A", "trust", "--no-locale"],
                       capture_output=True, check=True, timeout=20)
        cls.addClassCleanup(cls.stop)
        subprocess.run([cls.pg / "pg_ctl", "-D", cls.data, "-l", cls.work / "log",
                        "-o", f"-c listen_addresses= -k {cls.socket} -c unix_socket_permissions=0700",
                        "-w", "start"], capture_output=True, check=True, timeout=20)

    @classmethod
    def stop(cls):
        if (cls.data / "postmaster.pid").exists():
            subprocess.run([cls.pg / "pg_ctl", "-D", cls.data, "-w", "-m", "fast", "stop"],
                           capture_output=True, check=True, timeout=20)

    def setUp(self):
        self.config = fixture()
        self.fail_install = False
        self.boot = sql.ident(sql.LOGIN["bootstrap"])
        self.run_sql(f"""
CREATE ROLE {self.boot} LOGIN CREATEDB CREATEROLE;
CREATE TABLE public.test_principals (rolname name PRIMARY KEY, principaltype text, objectid text,
    tenantid text, ismfa integer, isadmin integer);
ALTER TABLE public.test_principals OWNER TO {self.boot};
INSERT INTO public.test_principals VALUES ({sql.literal(sql.LOGIN['bootstrap'])}, 'service',
    {sql.literal(self.config['identities']['bootstrap']['object_id'])}, {sql.literal(self.config['tenant_id'])}, 0, 1);
CREATE FUNCTION pg_catalog.pgaadauth_list_principals(isadminvalue boolean)
RETURNS TABLE(rolname name, principaltype text, objectid text, tenantid text, ismfa integer, isadmin integer)
LANGUAGE plpgsql AS $f$
BEGIN RETURN QUERY SELECT * FROM public.test_principals; END $f$;
CREATE FUNCTION pg_catalog.pgaadauth_create_principal_with_oid(
    rolename text, objectid text, objecttype text, isadmin boolean, ismfa boolean,
    tenantid text DEFAULT NULL, skipvalidation boolean DEFAULT false) RETURNS text LANGUAGE plpgsql AS $f$
BEGIN
    IF isadmin OR ismfa OR objecttype <> 'service' OR skipvalidation OR tenantid IS NOT NULL THEN
        RAISE check_violation;
    END IF;
    EXECUTE format('CREATE ROLE %I LOGIN NOCREATEDB NOCREATEROLE NOSUPERUSER NOBYPASSRLS', rolename);
    INSERT INTO public.test_principals VALUES
        (rolename, objecttype, objectid, {sql.literal(self.config['tenant_id'])}, 0, 0);
    RETURN 'registered';
END $f$;
ALTER EXTENSION plpgsql ADD FUNCTION pg_catalog.pgaadauth_list_principals(boolean);
ALTER EXTENSION plpgsql ADD FUNCTION pg_catalog.pgaadauth_create_principal_with_oid(text,text,text,boolean,boolean,text,boolean);
""")
        self.addCleanup(self.reset_scope)

    def reset_scope(self):
        self.run_sql("DROP DATABASE IF EXISTS edi_p2;")
        self.run_sql("DROP TABLE public.test_principals;\n"
                     "ALTER EXTENSION plpgsql DROP FUNCTION pg_catalog.pgaadauth_list_principals(boolean);\n"
                     "ALTER EXTENSION plpgsql DROP FUNCTION pg_catalog.pgaadauth_create_principal_with_oid"
                     "(text,text,text,boolean,boolean,text,boolean);\n"
                     "DROP FUNCTION pg_catalog.pgaadauth_list_principals(boolean), "
                     "pg_catalog.pgaadauth_create_principal_with_oid(text,text,text,boolean,boolean,text,boolean);\n"
                     f"DROP ROLE IF EXISTS {', '.join(map(sql.ident, (*sql.LOGIN.values(), *sql.GROUPS)))};\n")

    def run_sql(self, body, *, database="postgres", role="postgres", read_only=False, check=True):
        options = "-c search_path=pg_catalog,pg_temp -c statement_timeout=5000 -c client_min_messages=warning"
        if read_only:
            options += " -c default_transaction_read_only=on"
        result = subprocess.run([self.psql, "-X", "-w", "-qAt", "-h", str(self.socket), "-U", role, "-d", database,
                                 "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose", "-f", "-"],
                                env={"LC_ALL": "C", "PGOPTIONS": options}, input=body.encode("ascii"),
                                capture_output=True, timeout=12)
        if check:
            self.assertEqual(result.returncode, 0, result.stderr.decode("ascii", "replace"))
        return result

    def sql(self, stage, label, script, *, database, read_only, rows, cleanup):
        if stage == "installer-ddl" and self.fail_install:
            script = script.removesuffix(sql.COMMIT) + "DO $$ BEGIN RAISE check_violation; END $$;\n" + sql.COMMIT
        result = self.run_sql(script, database=database, role=sql.LOGIN[label], read_only=read_only, check=False)
        if result.returncode:
            raise sql.Failure(stage, reason=result.stderr.decode("ascii", "replace"))
        output = result.stdout.splitlines()
        self.assertEqual(len(output), rows, (stage, result.stdout, result.stderr))
        return [json.loads(line) for line in output]

    def test_verified_fresh_install_and_no_adoption(self):
        with self.assertRaisesRegex(sql.Failure, "fresh-scope"):
            sql.preflight(self)  # Managed SQL must not run through the local socket.
        with patch.object(sql, "TRANSPORT", "true"):
            with self.assertRaisesRegex(sql.Failure, "fresh-scope"):
                sql.preflight(self)  # Same API signatures in the wrong extension are insufficient.
            with patch.object(sql, "API", sql.API.replace("x.extname = 'pgaadauth'", "x.extname = 'plpgsql'")):
                self.run_sql(f"""INSERT INTO public.test_principals
VALUES ('unexpected_alias', 'service', {sql.literal(self.config['identities']['tenant-a']['object_id'])},
        {sql.literal(self.config['tenant_id'])}, 0, 0);""")
                with self.assertRaisesRegex(sql.Failure, "fresh-scope"):
                    sql.preflight(self)
                self.run_sql("DELETE FROM public.test_principals WHERE rolname = 'unexpected_alias';")
                self.run_sql("CREATE DATABASE edi_p2 TEMPLATE template0;")
                with self.assertRaisesRegex(sql.Failure, "fresh-scope"):
                    sql.install(self)
                self.run_sql("DROP DATABASE edi_p2;")
                self.assertTrue(sql.preflight(self))
                try:
                    target = sql.install(self)
                except sql.Failure as error:
                    self.fail(f"{error.stage}: {error.reason} cleanup={error.cleanup}")
                tenant_oid = sql.literal(self.config["identities"]["tenant-a"]["object_id"])
                self.assertEqual(self.run_sql(f"""SELECT rolname FROM public.test_principals WHERE objectid = {tenant_oid};
SELECT count(*) FROM public.test_principals;""").stdout, b"edi_tenant_a\n8\n")
                self.assertEqual(self.run_sql("""
SELECT (SELECT count(*) FROM edi.audit), (SELECT count(*) FROM edi_p3_audit.capture),
       (SELECT count(*) FROM edi_p3_audit_export.batches), (SELECT count(*) FROM edi_p3_audit_export.claimed_events);
SELECT last_value, is_called FROM edi_p3_audit_export.batches_batch_id_seq;
SELECT account, replace(ledger_id::text, '-', '') FROM edi_p3_audit_export.blob_destination;
""", database=sql.DB).stdout.decode("ascii").splitlines(),
                                 ["0|0|0|0", "1|f", target["account"] + "|" + target["ledgerId"]])
                with self.assertRaisesRegex(sql.Failure, "fresh-scope"):
                    sql.install(self)

                import guest
                with patch.object(guest, "managed", sql):
                    observer = (sql.ROOT / sql.ASSETS[-2]).read_text("ascii")
                    access = guest.Installed(self, target, observer)
                    self.assertEqual(access.observe()["source"], [])
                    access.bind_for_blob()
                    self.assertIsNone(access.claim())
                    self.run_sql("""
BEGIN;
SET LOCAL edi.tenant_id = 'edi_tenant_a';
INSERT INTO edi.inbox (tenant_id, agreement_id, message_key, raw_hash)
VALUES ('edi_tenant_a', 'order-v1', 'runtime-study', repeat('a',64));
INSERT INTO edi.audit (tenant_id, agreement_id, message_key, event)
VALUES ('edi_tenant_a', 'order-v1', 'runtime-study', 'received');
COMMIT;
""", database=sql.DB, role="edi_tenant_a")
                    claimed = access.claim()
                    batch_id, body = guest._batch.encode_batch(claimed)
                    digest = hashlib.sha256(body).hexdigest()
                    self.assertTrue(access.acknowledge(batch_id, digest))
                    snapshot = access.observe()
                    self.assertEqual(snapshot["source"], claimed["records"])
                    self.assertEqual(snapshot["batches"],
                                     [{"batchId": batch_id, "verifiedSha256": digest, "recordsMatch": True}])
                    self.assertEqual(access.reconciliation_health()["verifiedEvents"], 1)

    def test_ddl_error_revokes_both_leases_without_committing_the_ledger(self):
        self.fail_install = True
        with patch.object(sql, "TRANSPORT", "true"), patch.object(
            sql, "API", sql.API.replace("x.extname = 'pgaadauth'", "x.extname = 'plpgsql'")
        ):
            with self.assertRaises(sql.Failure) as raised:
                sql.install(self)
            self.assertEqual(raised.exception.stage, "installer-ddl")
            self.assertEqual(raised.exception.cleanup, [])
            self.assertIn("23514", raised.exception.reason)
        installer = sql.literal(sql.LOGIN["installer"])
        self.assertEqual(self.run_sql(f"""
SELECT has_database_privilege({installer}, 'edi_p2', 'CREATE'),
       pg_has_role({installer}, '{sql.CAPTURE}', 'SET'), pg_has_role({installer}, '{sql.LEDGER}', 'SET'),
       to_regnamespace('edi_p3_audit_export') IS NULL, to_regnamespace('edi_p3_audit_checkpoint') IS NULL;
""", database=sql.DB).stdout, b"f|f|f|t|t\n")


if __name__ == "__main__":
    unittest.main()
