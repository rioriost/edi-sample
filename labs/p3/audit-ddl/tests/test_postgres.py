"""Opt-in disposable PostgreSQL 17 rehearsal; no Azure, network sockets, or production authentication."""

import os
import pwd
import re
import shutil
import subprocess
import sys
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from test_guest import fixture_config, guest, sql
import notice_guest as notices


class SocketGuest(guest.Guest):
    def __init__(self, config, owner):
        super().__init__(config)
        self.owner = owner

    def sql(self, stage, label, script, *, database=sql.DB, read_only=False, rows=0, cleanup=False, variables=()):
        body = sql.session(label, database) + script
        result = self.owner.psql(body, database=database, role=sql.LOGIN[label], read_only=read_only,
                                 check=False, variables=variables)
        if result.returncode:
            codes = guest.STATE.findall(result.stderr)
            if os.environ.get("P3_AUDIT_DDL_REHEARSAL_DEBUG") == "1":
                print(stage, result.stderr.decode("ascii", "replace"))
            raise guest.Failure(stage, sqlstate=codes[0].decode("ascii") if codes else None)
        output = result.stdout.splitlines()
        self.owner.assertEqual(len(output), rows, (stage, result.stdout, result.stderr))
        return [guest.parse_json(line) for line in output]

    def sql_environment(self, label, *, database=guest.sql.DB, read_only=False):
        return guest.BASE_ENV | {"PGHOST": str(self.owner.socket), "PGDATABASE": database, "PGUSER": sql.LOGIN[label]}

    def run(self, stage, argv, *, timeout, env, cap):
        # Mac fixture runs as its existing unprivileged user, using only the private socket.
        self.owner.assertEqual(argv[0], "/usr/bin/setpriv", stage)
        env = env | {"PATH": str(Path(self.owner.client).parent) + ":" + guest.BASE_ENV["PATH"]}
        return guest.bounded([sys.executable, *argv[6:]], timeout=timeout, env=env, cap=cap)


@unittest.skipUnless(os.environ.get("PG_BIN"), "set PG_BIN to disposable PostgreSQL 17 binaries")
class PostgresTests(unittest.TestCase):
    def setUp(self):
        self.server = Path(os.environ["PG_BIN"])
        self.client = os.environ.get("PG_PSQL", str(self.server / "psql"))
        version = subprocess.check_output([self.server / "postgres", "--version"], timeout=3)
        if not re.fullmatch(rb"postgres \(PostgreSQL\) 17\.[0-9]+[^\r\n]*\n", version):
            raise RuntimeError("rehearsal requires PostgreSQL 17")
        self.work = Path(__file__).resolve().parent / (".pg-" + uuid.uuid4().hex[:8])
        self.work.mkdir(mode=0o700)
        self.addCleanup(shutil.rmtree, self.work)
        self.data, self.socket = (self.work / name for name in ("d", "s"))
        self.socket.mkdir(mode=0o700)
        subprocess.run([self.server / "initdb", "-D", self.data, "-U", "postgres", "-A", "trust", "--no-locale"],
                       capture_output=True, check=True, timeout=20)
        self.addCleanup(self.stop)
        subprocess.run([self.server / "pg_ctl", "-D", self.data, "-l", self.work / "log",
                        "-o", f"-c listen_addresses= -k {self.socket} -c unix_socket_permissions=0700",
                        "-w", "start"], capture_output=True, check=True, timeout=20)

    def stop(self):
        if (self.data / "postmaster.pid").exists():
            subprocess.run([self.server / "pg_ctl", "-D", self.data, "-w", "-m", "fast", "stop"],
                           capture_output=True, check=True, timeout=20)

    def psql(self, body, *, database="postgres", role="postgres", read_only=False, check=True, variables=()):
        env = guest.BASE_ENV | {"PGOPTIONS": guest.PG_OPTIONS}
        if read_only:
            env["PGOPTIONS"] += " -c default_transaction_read_only=on"
        command = [self.client, "-X", "-w", "-qAt", "-h", str(self.socket), "-U", role, "-d", database,
                   "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose"]
        for key, value in variables:
            command.extend(("-v", f"{key}={value}"))
        result = subprocess.run([*command, "-f", "-"], env=env,
                                input=body.encode("ascii"), capture_output=True, timeout=12)
        if check:
            self.assertEqual(result.returncode, 0, result.stderr.decode("ascii", "replace"))
        return result

    def mock_principal_catalog(self, config):
        boot = sql.ident(sql.LOGIN["bootstrap"])
        self.psql(f"""
CREATE ROLE {boot} LOGIN CREATEDB CREATEROLE;
CREATE TABLE public.p3_test_principals (rolname name PRIMARY KEY, principaltype text, objectid text UNIQUE,
    tenantid text, ismfa integer, isadmin integer);
ALTER TABLE public.p3_test_principals OWNER TO {boot};
INSERT INTO public.p3_test_principals VALUES ({sql.literal(sql.LOGIN['bootstrap'])}, 'service',
    {sql.literal(config['identities']['bootstrap']['object_id'])}, {sql.literal(config['tenant_id'])}, 0, 1);
CREATE FUNCTION pg_catalog.pgaadauth_list_principals(isadminvalue boolean)
RETURNS TABLE(rolname name, principaltype text, objectid text, tenantid text, ismfa integer, isadmin integer)
LANGUAGE plpgsql AS $f$
BEGIN RETURN QUERY SELECT * FROM public.p3_test_principals; END $f$;
CREATE FUNCTION pg_catalog.pgaadauth_create_principal_with_oid(
    rolename text, objectid text, objecttype text, isadmin boolean, ismfa boolean,
    tenantid text DEFAULT NULL, skipvalidation boolean DEFAULT false) RETURNS text LANGUAGE plpgsql AS $f$
BEGIN
    IF isadmin OR ismfa OR objecttype <> 'service' OR skipvalidation OR tenantid IS NOT NULL THEN
        RAISE check_violation;
    END IF;
    EXECUTE format('CREATE ROLE %I LOGIN NOCREATEDB NOCREATEROLE NOSUPERUSER NOBYPASSRLS', rolename);
    INSERT INTO public.p3_test_principals VALUES
        (rolename, objecttype, objectid, {sql.literal(config['tenant_id'])}, 0, 0);
    RETURN 'registered';
END $f$;
ALTER EXTENSION plpgsql ADD FUNCTION pg_catalog.pgaadauth_list_principals(boolean);
ALTER EXTENSION plpgsql ADD FUNCTION pg_catalog.pgaadauth_create_principal_with_oid(text,text,text,boolean,boolean,text,boolean);
""")

    def test_fresh_reapply_and_readonly_refusal_with_separate_logins(self):
        config = fixture_config()
        config["phase"] = "apply"
        self.mock_principal_catalog(config)
        runner = SocketGuest(config, self)
        stamp = "p3-audit-ddl-v1:disposable-test"
        # A non-pgaadauth extension providing the same function signatures is not accepted.
        with self.assertRaises(guest.Failure) as failure:
            guest.preflight(runner, stamp)
        self.assertEqual(failure.exception.stage, "principal-api")
        self.assertEqual(self.psql("SELECT count(*) FROM public.p3_test_principals;").stdout, b"1\n")
        self.assertEqual(self.psql("SELECT count(*) FROM pg_database WHERE datname = 'edi_p2';").stdout, b"0\n")
        # The managed extension is not available locally; substitute only its extension identity.
        with patch.object(sql, "API", sql.API.replace("x.extname = 'pgaadauth'", "x.extname = 'plpgsql'")):
            _, bodies = sql.load_bodies(guest.ROOT)
            self.assertTrue(guest.preflight(runner, stamp))
            guest.apply(runner, stamp, bodies, fresh=True)
            self.assertFalse(guest.preflight(runner, stamp))
            with self.assertRaises(guest.Failure) as failure:
                guest.preflight(runner, stamp + "-different")
            self.assertEqual(failure.exception.stage, "database-provenance")
            broken = bodies[:-1] + [bodies[-1] + "\nDO $$ BEGIN RAISE insufficient_privilege; END $$;\n"]
            with self.assertRaises(guest.Failure) as failure:
                guest.apply(runner, stamp, broken, fresh=False)
            self.assertEqual(failure.exception.stage, "installer-repeat-ddl")
            self.assertEqual(failure.exception.sqlstate, "42501")
            self.assertFalse(guest.preflight(runner, stamp))  # both leases reclaimed after DDL rollback
            guest.apply(runner, stamp, bodies, fresh=False)
            self.assertEqual(guest.health(runner, 2, 0, 1, 1)["pendingEvents"], 1)
            self.assertEqual(self.psql("SELECT count(*) FROM public.p3_test_principals;").stdout, b"7\n")
            self.psql("GRANT USAGE ON SCHEMA edi_p3_audit TO PUBLIC;", database=sql.DB)
            with self.assertRaises(guest.Failure) as failure:
                guest.preflight(runner, stamp)
            self.assertEqual(failure.exception.stage, "installed-objects")
            self.assertEqual(guest.health(runner, 2, 0, 1, 1)["pendingEvents"], 1)

    def test_notice_worker_replays_actual_audit_events_with_separate_roles(self):
        config = fixture_config()
        extras = {label: {"client_id": str(uuid.UUID(int=900 + i)), "object_id": str(uuid.UUID(int=910 + i))}
                  for i, label in enumerate(notices.QUEUE_ROLES)}
        logins = {label: f"id-{notices.ENVIRONMENT}-{label}" for label in sql.LABELS}
        logins["receipt-reader"] = "p3_fixture_receipt_reader"
        with patch.object(sql, "LOGIN", logins), \
             patch.object(sql, "API", sql.API.replace("x.extname = 'pgaadauth'", "x.extname = 'plpgsql'")):
            self.mock_principal_catalog(config)
            runner = SocketGuest(config, self)
            _, bodies = sql.load_bodies(guest.ROOT)
            self.assertTrue(guest.preflight(runner, "disposable-notice-test"))
            guest.install(runner, "disposable-notice-test", bodies, fresh=True)
            notices.register_queue_roles(runner, extras)
            queue_id = notices.install_queue(runner)
            event = guest.tenant(runner, "tenant-a", insert=True)
            account = pwd.getpwuid(os.getuid())
            with patch.object(notices.pwd, "getpwnam", return_value=account), \
                 patch.object(guest, "read_root_file", return_value=b"no TLS on the test Unix socket"):
                result = notices.exercise(runner, queue_id, event)
            self.check_receipt_reader_permissions(runner, queue_id, result)
        self.assertEqual([row["reason"] for row in result], list(notices.REASONS))
        self.assertEqual(len({row["notificationId"] for row in result}), 2)

    def check_receipt_reader_permissions(self, runner, queue_id, notices_received):
        label = "receipt-reader"
        reader = sql.ident(sql.LOGIN[label])
        target = sql.literal(queue_id)
        function = "edi_notice.read_receipt(uuid, uuid)"
        runner.sql("fixture-reader-create", "bootstrap",
                   f"CREATE ROLE {reader} LOGIN;\nGRANT CONNECT ON DATABASE {sql.DB} TO {reader};\n",
                   database="postgres")
        # The managed installer has already returned its temporary database CREATE grant.
        runner.sql("fixture-reader-schema", "installer",
                   sql.guard("NOT has_database_privilege(current_database(), 'CREATE')")
                   + f"GRANT USAGE ON SCHEMA edi_notice TO {reader};\n")
        queries = [
            f"SELECT row_to_json(r) FROM edi_notice.read_receipt({target}, {sql.literal(row['notificationId'])}) r;\n"
            for row in notices_received
        ]
        with self.assertRaises(guest.Failure) as denied:
            runner.sql("fixture-reader-before-grant", label, queries[0], read_only=True)
        self.assertEqual(denied.exception.sqlstate, "42501")
        runner.sql("fixture-reader-grant", "installer", f"GRANT EXECUTE ON FUNCTION {function} TO {reader};\n")
        runner.sql("fixture-reader-denied-operations", label, sql.denied([
            "SELECT * FROM edi_notice.notices",
            "UPDATE edi_notice.notices SET received_at = NULL",
            f"SELECT * FROM edi_notice.receive({target})",
            f"SELECT edi_notice.enqueue({target}, {sql.literal(notices_received[0]['notificationId'])}, "
            "'backlog_age_exceeded')",
        ]))
        observed = runner.sql("fixture-reader-readback", label, "".join(queries),
                              read_only=True, rows=len(queries))
        stored = runner.sql("fixture-reader-owner-readback", "installer",
                            "SELECT row_to_json(r) FROM (SELECT notification_id, reason, received_at "
                            "FROM edi_notice.notices) r;\n", read_only=True, rows=len(queries))
        self.assertCountEqual(observed, stored)
        runner.sql("fixture-reader-revoke", "installer", f"REVOKE EXECUTE ON FUNCTION {function} FROM {reader};\n")
        with self.assertRaises(guest.Failure) as denied:
            runner.sql("fixture-reader-after-revoke", label, queries[0], read_only=True)
        self.assertEqual(denied.exception.sqlstate, "42501")


if __name__ == "__main__":
    unittest.main()
