"""Disposable PostgreSQL 17 qualification for the EDI SQL observers."""

import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import unittest
import uuid


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(HERE.parent))
from inventory import sql_statement


OWNER = "p3_observer_fixture_owner"
POLICIES = """
SELECT to_jsonb(p) FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid
WHERE c.relnamespace = 'edi'::regnamespace {filter} ORDER BY p.oid;
"""


class PostgresTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        pg_bin = os.environ.get("PG_BIN")
        if not pg_bin:
            raise RuntimeError("set PG_BIN to an existing PostgreSQL 17 bin directory")
        cls.bin = Path(pg_bin).resolve()
        cls.client = Path(os.environ.get("PG_PSQL", cls.bin / "psql")).resolve()
        for tool in (cls.bin / "postgres", cls.bin / "initdb", cls.bin / "pg_ctl", cls.client):
            if not tool.is_file() or not os.access(tool, os.X_OK):
                raise RuntimeError(f"missing executable PostgreSQL tool: {tool}")
        version = cls.run_pg([cls.bin / "postgres", "--version"]).stdout.strip()
        if not re.fullmatch(r"postgres \(PostgreSQL\) 17\.[0-9]+[^\r\n]*", version):
            raise RuntimeError(f"PostgreSQL 17 required, found {version}")
        cls.work = HERE / (".pg-" + uuid.uuid4().hex[:8])
        cls.work.mkdir(mode=0o700)
        cls.addClassCleanup(cls.stop)
        cls.data, cls.socket = (cls.work / name for name in ("d", "s"))
        cls.socket.mkdir(mode=0o700)
        cls.run_pg([cls.bin / "initdb", "-D", cls.data, "-U", "postgres", "--auth-local=trust",
                    "--auth-host=reject", "--no-locale", "--encoding=UTF8"])
        cls.socket_options = ["-c", "listen_addresses=", "-k", str(cls.socket), "-c", "unix_socket_permissions=0700"]
        cls.start(cls.socket_options)
        connection = cls.psql("""
            SELECT inet_server_addr() IS NULL AND current_setting('listen_addresses') = ''
                   AND current_setting('unix_socket_permissions') = '0700';
        """, database="postgres").stdout.strip()
        if connection != "t":
            raise RuntimeError("fixture requires a private Unix socket with TCP disabled")
        cls.psql(file=HERE / "fixture-roles.sql", database="postgres")
        cls.psql(file=ROOT / "db/migrations/0001_p2_edi.sql", role=OWNER)
        cls.psql(file=HERE / "fixture-data.sql")
        cls.baseline = cls.writer_policies()
        cls.baseline_writer_roles = cls.writer_roles()

    @classmethod
    def run_pg(cls, args, *, body=None, check=True):
        env = {"PATH": os.defpath, "LC_ALL": "C", "TZ": "UTC", "PGCONNECT_TIMEOUT": "5"}
        if hasattr(cls, "work"):
            env["TMPDIR"] = str(cls.work)
        result = subprocess.run(args, input=body, env=env, text=True, capture_output=True, timeout=30)
        if check and result.returncode:
            raise RuntimeError(f"{args[0]} ({result.returncode}):\n{result.stderr}\n{result.stdout}")
        return result

    @classmethod
    def start(cls, options):
        cls.run_pg([cls.bin / "pg_ctl", "-D", cls.data, "-l", cls.work / "log",
                    "-o", shlex.join(options), "-w", "start"])

    @classmethod
    def stop_server(cls):
        cls.run_pg([cls.bin / "pg_ctl", "-D", cls.data, "-w", "-m", "fast", "stop"])

    @classmethod
    def stop(cls):
        if (cls.data / "postmaster.pid").exists():
            cls.stop_server()
        shutil.rmtree(cls.work)

    @classmethod
    def psql(cls, body=None, *, file=None, database="edi_p2", role="postgres", check=True):
        return cls.run_pg(
            [cls.client, "-X", "-w", "-qAt", "-h", cls.socket, "-U", role, "-d", database,
             "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose", "-f", file or "-"],
            body=body, check=check,
        )

    @classmethod
    def install(cls, *, check=True):
        return cls.psql(file=HERE / "001_observer.sql", role=OWNER, check=check)

    @classmethod
    def writer_policies(cls):
        return cls.psql(POLICIES.format(filter="AND p.polname <> 'p3_inventory_observer'")).stdout

    @classmethod
    def writer_roles(cls):
        return cls.psql("""
            SELECT to_jsonb(r) FROM pg_roles r
            WHERE rolname IN ('edi_runtime', 'edi_tenant_a', 'edi_tenant_b') ORDER BY oid;
            WITH writer_oids AS (
                SELECT oid FROM pg_roles WHERE rolname IN ('edi_runtime', 'edi_tenant_a', 'edi_tenant_b')
            )
            SELECT to_jsonb(m) FROM pg_auth_members m
            WHERE m.roleid IN (SELECT oid FROM writer_oids) OR m.member IN (SELECT oid FROM writer_oids)
            ORDER BY m.oid;
        """).stdout

    @classmethod
    def outbox_layout(cls):
        return cls.psql("""
            SELECT pg_relation_filenode('edi.outbox'::regclass);
            SELECT a.attname, a.attnum, a.attgenerated, a.attacl, d.oid, pg_get_expr(d.adbin, d.adrelid)
            FROM pg_attribute a LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
            WHERE a.attrelid = 'edi.outbox'::regclass AND NOT a.attisdropped
              AND a.attname IN ('payload', 'payload_sha256') ORDER BY a.attnum;
        """).stdout

    def refused(self, result, state, message=""):
        self.assertNotEqual(result.returncode, 0)
        self.assertRegex(result.stderr, rf"ERROR:\s+{state}:")
        self.assertIn(message, result.stderr)

    def inventory(self, role, scope, *, read_only=False, observer=True):
        begin = "BEGIN READ ONLY;" if read_only else "BEGIN;"
        setting = f"SET LOCAL edi.tenant_id = '{scope}';" if scope is not None else ""
        query = sql_statement(observer=True) if observer else sql_statement()
        result = self.psql(f"{begin}\n{setting}\n{query};\nROLLBACK;", role=role)
        return json.loads(result.stdout)

    def check_inventory(self):
        for number, suffix in enumerate("ab", 1):
            role, tenant, key = (f"edi_observer_{suffix}", f"edi_tenant_{suffix}", f"synthetic-{suffix}")
            other = "edi_tenant_b" if suffix == "a" else "edi_tenant_a"
            with self.subTest(role=role):
                got = self.inventory(role, tenant, read_only=True)
                self.assertEqual(got["session"], {
                    "database": "edi_p2", "user": role, "session_user": role, "scope": tenant,
                    "server_major": 17, "read_only": True, "row_security": dict.fromkeys(got["tables"], True),
                })
                prefix = [tenant, "order-v1", key]
                expected = {
                    "inbox": ["applied", suffix * 64, number, True],
                    "dedup_conflict": ["c" * 64],
                    "orders": ["order-" + key, 2, 100, 200, "JPY"],
                    "effect_ledger": ["create_order", "order-" + key],
                    "outbox": [True, hashlib.sha256(key.encode()).hexdigest()],
                    "audit": ["applied"],
                    "consumer_ledger": ["delivery"],
                    "delivery": ["transport_confirmed"],
                    "delivery_attempt": [f"00000000-0000-0000-0000-{number:012d}"],
                    "ack": ["transport", True],
                }
                self.assertEqual(got["tables"], {table: [prefix + cols] for table, cols in expected.items()})
                read_write = self.inventory(role, tenant)
                self.assertIs(read_write["session"]["read_only"], False)
                self.assertEqual(read_write["tables"], got["tables"])
                for bad in (None, "", other, tenant.upper(), role):
                    denied = self.inventory(role, bad)
                    self.assertEqual(denied["session"]["scope"], bad)
                    self.assertEqual(denied["tables"], {table: [] for table in expected})

                for statement in (
                    "INSERT INTO edi.inbox (tenant_id, agreement_id, message_key, raw_hash) "
                    f"VALUES ('{tenant}', 'order-v1', 'new', repeat('a', 64));",
                    "UPDATE edi.inbox SET fence = 3;",
                    "DELETE FROM edi.inbox;",
                    "UPDATE edi.outbox SET published = false;",
                    "SET ROLE edi_runtime;",
                    f"SET ROLE {tenant};",
                    f"SET ROLE {other};",
                    f"SET ROLE edi_observer_{other[-1]};",
                    f"SET SESSION AUTHORIZATION {tenant};",
                    "SELECT direction FROM edi.inbox;",
                    "SELECT * FROM edi.inbox;",
                    "SELECT started_at FROM edi.delivery_attempt;",
                    "SELECT payload FROM edi.outbox;",
                    "SELECT * FROM edi.outbox;",
                    sql_statement() + ";",
                    "CREATE SCHEMA rejected;",
                    "CREATE TABLE edi.rejected (x int);",
                    "CREATE TEMP TABLE rejected (x int);",
                    "SELECT lo_create(0);",
                    "SELECT pg_logical_emit_message(true, 'fixture', 'message'::text);",
                    "SET row_security = off; SELECT tenant_id FROM edi.inbox;",
                ):
                    with self.subTest(statement=statement):
                        attempt = self.psql(f"BEGIN READ WRITE; SET LOCAL edi.tenant_id = '{tenant}';\n{statement}",
                                            role=role, check=False)
                        self.refused(attempt, "42501")

    def check_drift(self):
        predicate = self.psql("""
            SELECT pg_get_expr(polqual, polrelid) FROM pg_policy
            WHERE polrelid = 'edi.inbox'::regclass AND polname = 'p3_inventory_observer';
        """).stdout.strip()
        cases = (
            ("postgres", "ALTER ROLE edi_observer_a BYPASSRLS;", "ALTER ROLE edi_observer_a NOBYPASSRLS;",
             "observer roles must be isolated"),
            ("postgres", "CREATE ROLE p3_drift_group NOLOGIN; "
                         "GRANT p3_drift_group TO edi_observer_b WITH INHERIT FALSE, SET FALSE;",
             "REVOKE p3_drift_group FROM edi_observer_b; DROP ROLE p3_drift_group;", "observer roles must be isolated"),
            ("postgres", "ALTER DATABASE edi_p2 SET edi.tenant_id = 'edi_tenant_a';",
             "ALTER DATABASE edi_p2 RESET edi.tenant_id;", "without memberships or startup scope"),
            (OWNER, "ALTER POLICY p3_inventory_observer ON edi.inbox USING (true);",
             f"ALTER POLICY p3_inventory_observer ON edi.inbox USING ({predicate});",
             "unexpected observer-applicable policy"),
            (OWNER, "CREATE POLICY unrelated_public ON edi.inbox FOR SELECT USING (true);",
             "DROP POLICY unrelated_public ON edi.inbox;", "unexpected observer-applicable policy"),
            (OWNER, "GRANT UPDATE (state) ON edi.inbox TO edi_observer_a;",
             "REVOKE UPDATE (state) ON edi.inbox FROM edi_observer_a;",
             "unexpected observer or PUBLIC inventory privileges"),
            (OWNER, "REVOKE SELECT (state) ON edi.inbox FROM edi_observer_b;",
             "GRANT SELECT (state) ON edi.inbox TO edi_observer_b;",
             "unexpected observer or PUBLIC inventory privileges"),
            (OWNER, "GRANT SELECT (payload) ON edi.outbox TO edi_observer_a;",
             "REVOKE SELECT (payload) ON edi.outbox FROM edi_observer_a;",
             "unexpected observer or PUBLIC inventory privileges"),
            (OWNER, "GRANT SELECT (payload) ON edi.outbox TO PUBLIC;",
             "REVOKE SELECT (payload) ON edi.outbox FROM PUBLIC;",
             "unexpected observer or PUBLIC inventory privileges"),
            (OWNER, "REVOKE SELECT (payload_sha256) ON edi.outbox FROM edi_observer_b;",
             "GRANT SELECT (payload_sha256) ON edi.outbox TO edi_observer_b;",
             "unexpected observer or PUBLIC inventory privileges"),
            (OWNER, "ALTER TABLE edi.outbox ALTER COLUMN payload_sha256 "
                    "SET EXPRESSION AS (pg_catalog.sha256(pg_catalog.sha256(payload)));",
             "ALTER TABLE edi.outbox ALTER COLUMN payload_sha256 SET EXPRESSION AS (pg_catalog.sha256(payload));",
             "exact stored SHA-256 contract"),
            (OWNER, "ALTER TABLE edi.outbox ALTER COLUMN payload DROP NOT NULL;",
             "ALTER TABLE edi.outbox ALTER COLUMN payload SET NOT NULL;",
             "outbox payload column differs from the expected P2 schema"),
            (OWNER, "GRANT USAGE ON SCHEMA public TO edi_observer_a;",
             "REVOKE USAGE ON SCHEMA public FROM edi_observer_a;", "unexpected observer ownership, ACL"),
            (OWNER, "ALTER TABLE edi.inbox NO FORCE ROW LEVEL SECURITY;",
             "ALTER TABLE edi.inbox FORCE ROW LEVEL SECURITY;", "ten owned P2 tables with forced RLS"),
        )
        for admin, change, restore, message in cases:
            with self.subTest(drift=change):
                self.psql(change, role=admin)
                try:
                    self.refused(self.install(check=False), "P0001", message)
                finally:
                    self.psql(restore, role=admin)
        self.install()

    def check_writer_outbox(self):
        payload = b"\x00\xffEDI\r\n\x80"
        digest = hashlib.sha256(payload).hexdigest()
        for suffix in "ab":
            writer, observer, key = f"edi_tenant_{suffix}", f"edi_observer_{suffix}", f"new-{suffix}"
            begin = f"BEGIN; SET LOCAL edi.tenant_id = '{writer}';"
            with self.subTest(writer=writer):
                statement = (begin + "UPDATE edi.outbox SET published = false RETURNING message_key; ROLLBACK;")
                self.assertEqual(self.psql(statement, role=writer).stdout, f"synthetic-{suffix}\n")
                inserted = self.psql(f"""
                    {begin}
                    INSERT INTO edi.inbox (tenant_id, agreement_id, message_key, raw_hash)
                    VALUES ('{writer}', 'order-v1', '{key}', repeat('a', 64));
                    INSERT INTO edi.orders (tenant_id, agreement_id, order_id, message_key, quantity,
                                            unit_price_minor, total_minor, currency)
                    VALUES ('{writer}', 'order-v1', 'order-{key}', '{key}', 2, 100, 200, 'JPY');
                    INSERT INTO edi.outbox (tenant_id, agreement_id, message_key, payload)
                    VALUES ('{writer}', 'order-v1', '{key}', decode('{payload.hex()}', 'hex'))
                    RETURNING published, encode(payload_sha256, 'hex');
                    COMMIT;
                """, role=writer)
                self.assertEqual(inserted.stdout, f"f|{digest}\n")
                forged = self.psql(f"""
                    {begin}
                    INSERT INTO edi.outbox (tenant_id, agreement_id, message_key, payload, payload_sha256)
                    VALUES ('{writer}', 'order-v1', '{key}', decode('{payload.hex()}', 'hex'), ''::bytea);
                """, role=writer, check=False)
                self.refused(forged, "428C9", 'cannot insert a non-DEFAULT value into column "payload_sha256"')
                for published in (False, True):
                    observed = self.inventory(observer, writer, read_only=True)["tables"]["outbox"]
                    self.assertIn([writer, "order-v1", key, published, digest], observed)
                    computed = self.inventory(writer, writer, read_only=True, observer=False)["tables"]["outbox"]
                    self.assertEqual(sorted(computed), sorted(observed))
                    if not published:
                        self.psql(f"{begin} UPDATE edi.outbox SET published = true WHERE message_key = '{key}'; "
                                  "COMMIT;", role=writer)

    def check_rust_tls(self):
        openssl, cargo = shutil.which("openssl"), shutil.which("cargo")
        if not openssl or not cargo:
            raise RuntimeError("Rust TLS fixture requires existing OpenSSL and Cargo")
        ca, ca_key, cert, key, csr, ext, auth = (
            self.work / name for name in ("ca.pem", "ca.key", "server.pem", "server.key", "server.csr",
                                          "server.ext", "tls-hba.conf")
        )
        host = "azhdp3ediha01abcde234fgh.rw.lab-1.japaneast.horizondb.azure.com"
        self.run_pg([openssl, "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
                     "-subj", "/CN=Disposable EDI Observer CA", "-addext", "basicConstraints=critical,CA:TRUE",
                     "-out", ca, "-keyout", ca_key])
        self.run_pg([openssl, "req", "-new", "-nodes", "-newkey", "rsa:2048",
                     "-subj", f"/CN={host}", "-out", csr, "-keyout", key])
        key.chmod(0o600)
        ext.write_text(f"subjectAltName=DNS:{host}\nextendedKeyUsage=serverAuth\n", encoding="ascii")
        self.run_pg([openssl, "x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key,
                     "-CAcreateserial", "-out", cert, "-days", "1", "-extfile", ext])
        auth.write_text("local all all trust\nhostssl edi_p2 edi_observer_a,edi_observer_b "
                        "127.0.0.1/32 scram-sha-256\n", encoding="ascii")
        tokens = [f"observer.fixture.{secrets.token_urlsafe(24)}" for _ in range(2)]
        self.psql("SET password_encryption = 'scram-sha-256'; "
                  f"ALTER ROLE edi_observer_a PASSWORD '{tokens[0]}'; "
                  f"ALTER ROLE edi_observer_b PASSWORD '{tokens[1]}';")
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        self.stop_server()
        try:
            self.start([*self.socket_options, "-c", "listen_addresses=127.0.0.1", "-p", str(port),
                        "-c", "ssl=on", "-c", f"ssl_cert_file={cert}", "-c", f"ssl_key_file={key}",
                        "-c", "ssl_min_protocol_version=TLSv1.3", "-c", "ssl_max_protocol_version=TLSv1.3",
                        "-c", f"hba_file={auth}"])
            result = subprocess.run(
                [cargo, "test", "--quiet", "--locked", "--offline", "--features", "p3-sql-observer",
                 "--lib", "horizondb::p3_sql_observer::tests::reads_real_pg17_over_tls13_with_scram",
                 "--", "--ignored", "--exact"],
                cwd=ROOT, env={**os.environ, "P3_OBSERVER_TEST_PORT": str(port), "P3_OBSERVER_TEST_CA": str(ca)},
                 input="\n".join(tokens) + "\n", capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("1 passed; 0 failed", result.stdout)
        finally:
            if (self.data / "postmaster.pid").exists():
                self.stop_server()
            self.start(self.socket_options)

    def test_existing_p2_install_and_isolation(self):
        before = self.outbox_layout()
        writers = {role: self.inventory(role, role, read_only=True, observer=False)
                   for role in ("edi_tenant_a", "edi_tenant_b")}
        self.refused(self.install(check=False), "P0001", "ambient PUBLIC privileges")
        self.psql(file=HERE / "fixture-public.sql")
        self.psql("CREATE TABLE edi.other_sensitive (content text); GRANT SELECT ON edi.other_sensitive TO PUBLIC;",
                  role=OWNER)
        self.refused(self.install(check=False), "P0001", "ambient PUBLIC privileges")
        self.assertEqual(self.psql(POLICIES.format(filter="")).stdout, self.baseline)
        self.assertEqual(self.psql("SELECT has_database_privilege('edi_observer_a', 'edi_p2', 'CONNECT');").stdout,
                         "f\n")
        self.psql("DROP TABLE edi.other_sensitive;", role=OWNER)
        self.assertEqual(self.outbox_layout(), before)
        self.psql("ALTER TABLE edi.outbox ADD COLUMN payload_sha256 bytea "
                  "GENERATED ALWAYS AS (pg_catalog.sha256(payload)) STORED;", role=OWNER)
        orphan = self.outbox_layout()
        self.refused(self.install(check=False), "P0001", "unexpected payload_sha256 without observer installation")
        self.assertEqual(self.outbox_layout(), orphan)
        self.psql("ALTER TABLE edi.outbox DROP COLUMN payload_sha256;", role=OWNER)

        self.install()
        first = self.psql(POLICIES.format(filter="")).stdout
        layout = self.outbox_layout()
        self.install()
        self.assertEqual(self.psql(POLICIES.format(filter="")).stdout, first)
        self.assertEqual(self.outbox_layout(), layout)
        for role, expected in writers.items():
            self.assertEqual(self.inventory(role, role, read_only=True, observer=False), expected)
        self.check_inventory()
        self.check_drift()
        self.assertEqual(self.writer_policies(), self.baseline)
        self.assertEqual(self.writer_roles(), self.baseline_writer_roles)
        if os.environ.get("P3_VERIFY_OBSERVER_TLS") == "1":
            self.check_rust_tls()
        self.check_writer_outbox()

        self.psql("ALTER TABLE edi.outbox DROP COLUMN payload_sha256; "
                  "GRANT SELECT (payload) ON edi.outbox TO edi_observer_a, edi_observer_b;", role=OWNER)
        legacy = self.outbox_layout()
        self.refused(self.install(check=False), "P0001", "legacy raw-payload installation or drift")
        self.assertEqual(self.outbox_layout(), legacy)
        self.assertEqual(self.psql(POLICIES.format(filter="")).stdout, first)


if __name__ == "__main__":
    unittest.main()
