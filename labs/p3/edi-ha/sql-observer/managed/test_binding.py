"""Offline binding checks and PostgreSQL 17 catalog diagnostics."""

from copy import deepcopy
from pathlib import Path
import json
import os
import secrets
import shlex
import shutil
import subprocess
import sys
import unittest
from unittest.mock import Mock
import uuid


HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
from observer_binding import (
    BindingReadUnavailable, BindingRejected, CATALOG_LOGIN, IDENTITY_API, IDENTITY_TYPE, SQL_PATH, verify_binding,
)
from arm_observer import SUBSCRIPTION
from p2_evidence import P2, config_fingerprint
from watch import GROUP


def uid(n):
    return str(uuid.UUID(int=n))


CLIENT, OBJECT_A, OBJECT_B, TENANT = map(uid, (0x1234A, 0x1234B, 0x1234C, 0x1234D))
RESOURCE_GROUP = f"/subscriptions/{SUBSCRIPTION}/resourceGroups/{GROUP}"
RESOURCE = f"{RESOURCE_GROUP}/providers/{IDENTITY_TYPE}/id-observer-test"
FUNCTION = "pg_catalog.pgaadauth_list_principals(boolean)"
ROWS = [
    ("edi_observer_a", "service", OBJECT_A.upper(), TENANT.upper(), 0, 0),
    ("edi_observer_b", "service", OBJECT_B, TENANT, 0, 0),
    ("unrelated_admin", "service", uid(20001), TENANT, 0, 1),
]


class ConsumerTests(unittest.TestCase):
    def setUp(self):
        cluster = "azhdp3edihaabcdefghijklm"
        self.cfg = {
            "tenant": "a", "db_host": f"{cluster}.rw.sample.japaneast.horizondb.azure.com",
            "db_ip": "10.66.0.68", "blob_ip": "10.66.0.69", "bus_ip": "10.66.0.70",
            "storage_account": "stp3edihaabcdefghijklm",
            "bus_host": f"sb-edi-horizondb-p3-edi-ha-{SUBSCRIPTION[:8]}.z12.servicebus.azure.net",
            **{key: uid(i) for i, key in enumerate(sorted(k for k in P2.FIELDS if k.endswith("_id")), 1)},
        }
        self.plan = {
            "version": 2, "run_id": uid(602), "config_sha256": config_fingerprint(self.cfg),
            "cluster_id": f"{RESOURCE_GROUP}/providers/Microsoft.HorizonDb/clusters/{cluster}",
            "start_utc": "2030-01-01T00:00:00.000000Z", "request_by_utc": "2030-01-01T00:00:01.000000Z",
            "finish_by_utc": "2030-01-01T00:00:02.000000Z", "sample_limit_s": 1,
            "sql_observer": {"client_id": CLIENT, "object_id": OBJECT_A},
        }
        self.arm = {
            "id": RESOURCE.lower(), "type": IDENTITY_TYPE,
            "properties": {"clientId": CLIENT, "principalId": OBJECT_A, "tenantId": TENANT},
        }
        self.get = Mock(return_value=self.arm)
        self.capture = Mock(return_value=subprocess.CompletedProcess([], 0, b"observer-binding-ok\n", b""))

    def verify(self, **overrides):
        plan = json.dumps(self.plan).encode("ascii")
        options = {
            "plan_sha256": P2.digest(plan), "identity_resource_id": RESOURCE, "entra_tenant_id": TENANT,
            "read_identity": self.get, "capture_sql": self.capture,
        }
        return verify_binding(plan, json.dumps(self.cfg).encode("ascii"), **(options | overrides))

    def test_v2_plan_pins_route_and_uses_arm_client_id_without_asking_sql(self):
        for tenant, object_id in (("a", OBJECT_A), ("b", OBJECT_B)):
            with self.subTest(tenant=tenant):
                self.cfg["tenant"] = tenant
                self.plan["config_sha256"] = config_fingerprint(self.cfg)
                self.plan["sql_observer"]["object_id"] = self.arm["properties"]["principalId"] = object_id
                self.assertEqual(self.verify(), "observer-binding-ok")
                self.get.assert_called_with(RESOURCE, IDENTITY_API)
                req = self.capture.call_args.args[0]
                self.assertEqual((req.fqdn, req.ip, req.login, req.database),
                                 (self.cfg["db_host"], self.cfg["db_ip"], CATALOG_LOGIN, "postgres"))
                self.assertEqual(req.sql, SQL_PATH.read_bytes())
                self.assertEqual(dict(req.variables), {"observer_tenant": tenant, "observer_object_id": object_id,
                                                       "entra_tenant_id": TENANT})

    def test_rejects_unpinned_inputs_before_provider_access(self):
        for bad in ({"plan_sha256": "0" * 64}, {"identity_resource_id": RESOURCE + "/child"},
                    {"identity_resource_id": RESOURCE.replace(GROUP, "rg-elsewhere")},
                    {"entra_tenant_id": OBJECT_A}, {"entra_tenant_id": TENANT.upper()}):
            with self.subTest(bad=bad), self.assertRaisesRegex(BindingRejected, "^observer-binding-input$"):
                self.verify(**bad)

        original = deepcopy(self.plan)
        self.plan["version"] = 1
        del self.plan["sql_observer"]
        with self.assertRaisesRegex(BindingRejected, "^observer-binding-input$"):
            self.verify()
        self.plan = deepcopy(original)
        self.plan["sql_observer"]["client_id"] = self.cfg["db_client_id"]
        with self.assertRaisesRegex(BindingRejected, "^observer-binding-input$"):
            self.verify()
        self.plan = deepcopy(original)
        self.plan.update(start_utc="9999-12-31T23:59:57.000000Z", request_by_utc="9999-12-31T23:59:58.000000Z",
                         finish_by_utc="9999-12-31T23:59:59.000000Z")
        with self.assertRaisesRegex(BindingRejected, "^observer-binding-input$"):
            self.verify()
        self.plan = original
        self.cfg["tenant"] = "b"
        with self.assertRaisesRegex(BindingRejected, "^observer-binding-input$"):
            self.verify()
        self.get.assert_not_called()
        self.capture.assert_not_called()

    def test_arm_mismatches_and_failure_do_not_enter_sql(self):
        for path, alternate in (
            (("id",), RESOURCE + "-other"), (("type",), "Microsoft.HorizonDb/clusters"),
            (("properties", "clientId"), uid(2500)), (("properties", "principalId"), CLIENT),
            (("properties", "tenantId"), uid(2501)), (("properties",), None),
        ):
            with self.subTest(path=path):
                wrong = deepcopy(self.arm)
                (wrong if len(path) == 1 else wrong[path[0]])[path[-1]] = alternate
                self.get.return_value = wrong
                with self.assertRaisesRegex(BindingRejected, "^observer-binding-arm$"):
                    self.verify()
        self.get.side_effect = BindingReadUnavailable("untrusted response content")
        with self.assertRaisesRegex(BindingRejected, "^observer-binding-arm$"):
            self.verify()
        self.capture.assert_not_called()

    def test_only_exact_clean_sql_status_is_accepted(self):
        for step in ("session", "profile", "principal", "role"):
            status = f"observer-binding-{step}"
            self.capture.return_value = subprocess.CompletedProcess([], 0, (status + "\n").encode(), b"")
            with self.subTest(step=step), self.assertRaisesRegex(BindingRejected, f"^{status}$"):
                self.verify()
        for code, out, err in (
            (0, b"", b""), (0, b"observer-binding-ok\nprivate row\n", b""),
            (1, b"observer-binding-ok\n", b""), (0, b"observer-binding-ok\n", b"untrusted provider diagnostic"),
        ):
            self.capture.return_value = subprocess.CompletedProcess([], code, out, err)
            with self.assertRaisesRegex(BindingRejected, "^observer-binding-sql$"):
                self.verify()
        self.capture.side_effect = subprocess.TimeoutExpired("untrusted", 1)
        with self.assertRaisesRegex(BindingRejected, "^observer-binding-sql$"):
            self.verify()


MOCK_CATALOG = """
CREATE FUNCTION pg_catalog.pgaadauth_list_principals(isadminvalue boolean)
RETURNS TABLE (rolname name, principaltype text, objectid text, tenantid text, ismfa integer, isadmin integer)
LANGUAGE plpgsql SECURITY INVOKER AS $$
BEGIN
    IF isadminvalue IS DISTINCT FROM false OR current_setting('transaction_read_only') <> 'on'
       OR current_setting('transaction_isolation') <> 'repeatable read'
       OR current_setting('search_path') <> 'pg_catalog, pg_temp' THEN
        RAISE EXCEPTION 'mock provider requires the exact capture context';
    END IF;
    RETURN QUERY SELECT p.* FROM fixture.principals p;
END;
$$;
ALTER EXTENSION pgaadauth ADD FUNCTION pg_catalog.pgaadauth_list_principals(boolean);
REVOKE EXECUTE ON FUNCTION pg_catalog.pgaadauth_list_principals(boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION pg_catalog.pgaadauth_list_principals(boolean) TO "id-edi-horizondb-p3-edi-ha-bootstrap";
"""


@unittest.skipUnless(os.environ.get("PG_BIN"), "provide PostgreSQL 17 PG_BIN (and PG_PSQL if separate)")
class SocketPostgresFixture(unittest.TestCase):
    init_user = "postgres"

    @classmethod
    def setUpClass(cls):
        pg_bin = Path(os.environ["PG_BIN"]).resolve()
        cls.psql_bin = Path(os.environ.get("PG_PSQL", pg_bin / "psql")).resolve()
        cls.ctl = pg_bin / "pg_ctl"
        if not cls.run_pg([pg_bin / "postgres", "--version"]).stdout.startswith(b"postgres (PostgreSQL) 17."):
            raise RuntimeError("fixture requires PostgreSQL 17")
        cls.work = HERE / (".pg-" + secrets.token_hex(4))
        cls.work.mkdir(mode=0o700)
        cls.addClassCleanup(cls.stop)
        cls.data, cls.socket = (cls.work / name for name in ("d", "s"))
        cls.socket.mkdir(mode=0o700)
        cls.run_pg([pg_bin / "initdb", "-D", cls.data, "-U", cls.init_user, "--auth-local=trust",
                    "--auth-host=reject", "--no-locale", "--encoding=UTF8"])
        options = ["-c", "listen_addresses=", "-k", str(cls.socket), "-c", "unix_socket_permissions=0700"]
        cls.run_pg([cls.ctl, "-D", cls.data, "-l", cls.work / "log", "-o", shlex.join(options), "-w", "start"])
        if cls.psql(b"""SELECT inet_server_addr() IS NULL AND current_setting('listen_addresses') = '';""").stdout != b"t\n":
            raise RuntimeError("fixture requires private socket and no TCP")

    @classmethod
    def run_pg(cls, cmd, *, body=None, check=True):
        env = {"PATH": os.defpath, "LC_ALL": "C", "PGCONNECT_TIMEOUT": "5"}
        if hasattr(cls, "work"):
            env["TMPDIR"] = str(cls.work)
        return subprocess.run(cmd, env=env, input=body, capture_output=True, timeout=30, check=check)

    @classmethod
    def stop(cls):
        if (cls.data / "postmaster.pid").exists():
            cls.run_pg([cls.ctl, "-D", cls.data, "-w", "-m", "fast", "stop"])
        shutil.rmtree(cls.work)

    @classmethod
    def psql(cls, body, *, role=None, database="postgres", variables=(), check=True):
        args = [cls.psql_bin, "-X", "-w", "-qAt", "-h", cls.socket, "-d", database, "-U", role or cls.init_user,
                "-v", "ON_ERROR_STOP=1"]
        for name, value in variables:
            args.extend(("-v", f"{name}={value}"))
        return cls.run_pg([*args, "-f", "-"], body=body, check=check)


class PostgresTests(SocketPostgresFixture):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        # Local profile emulation only. Reuse an installed fixture extension catalog row; no provider installed.
        cls.psql(f"""
            CREATE ROLE "{CATALOG_LOGIN}" LOGIN;
            CREATE ROLE edi_observer_a LOGIN NOINHERIT;
            CREATE ROLE edi_observer_b LOGIN NOINHERIT;
            CREATE ROLE edi_runtime NOLOGIN;
            CREATE ROLE alias_role LOGIN;
            CREATE SCHEMA fixture;
            CREATE TABLE fixture.principals (rolname name, principaltype text, objectid text,
                                             tenantid text, ismfa integer, isadmin integer);
            GRANT USAGE ON SCHEMA fixture TO "{CATALOG_LOGIN}";
            GRANT SELECT ON fixture.principals TO "{CATALOG_LOGIN}";
            UPDATE pg_catalog.pg_extension SET extname = 'pgaadauth' WHERE extname = 'plpgsql';
            {MOCK_CATALOG}
        """.encode("ascii"))

    def capture(self, step="ok", *, tenant="a", object_id=OBJECT_A, role=CATALOG_LOGIN):
        result = self.psql(SQL_PATH.read_bytes(), role=role, variables=(
            ("observer_tenant", tenant), ("observer_object_id", object_id), ("entra_tenant_id", TENANT),
        ), check=False)
        self.assertEqual((result.returncode, result.stdout, result.stderr),
                         (0, f"observer-binding-{step}\n".encode(), b""))

    def set_rows(self, rows):
        # Rows are test constants only, never provider data.
        def literal(value):
            if isinstance(value, str):
                return "'" + value.replace("'", "''") + "'"
            return "NULL" if value is None else str(value)

        literals = ["(" + ", ".join(map(literal, row)) + ")" for row in rows]
        self.psql(("TRUNCATE fixture.principals; INSERT INTO fixture.principals VALUES "
                   + ", ".join(literals) + ";").encode("ascii"))

    def setUp(self):
        self.set_rows(ROWS)

    def test_exact_profiles_for_both_roles(self):
        self.capture()
        self.capture(tenant="b", object_id=OBJECT_B)
        self.capture("session", role="edi_observer_a")
        self.capture("session", tenant="x")
        self.capture("session", object_id="' OR true --")

    def test_both_directions_include_aliases_and_admins_from_all_tenants(self):
        for extra in (
            (ROWS[0][0], "service", uid(3401), TENANT, 0, 0),
            ("alias_role", "service", OBJECT_A, uid(3402), 0, 1),
            ROWS[0],
        ):
            with self.subTest(extra=extra):
                self.set_rows([*ROWS, extra])
                self.capture("principal")

    def test_missing_and_mismatched_principal_rows(self):
        self.set_rows(ROWS[1:])
        self.capture("principal")
        for field, value in ((0, "EDI_OBSERVER_A"), (1, "user"), (1, None), (2, uid(3601)),
                             (3, uid(3602)), (4, 1), (5, 1)):
            with self.subTest(field=field, value=value):
                row = list(ROWS[0])
                row[field] = value
                self.set_rows([tuple(row), *ROWS[1:]])
                self.capture("principal")

    def test_missing_or_elevated_roles_and_any_membership_fail(self):
        for change, undo in (
            ("ALTER ROLE edi_observer_a RENAME TO observer_other", "ALTER ROLE observer_other RENAME TO edi_observer_a"),
            ("ALTER ROLE edi_observer_a NOLOGIN", "ALTER ROLE edi_observer_a LOGIN"),
            ("ALTER ROLE edi_observer_a CONNECTION LIMIT 0", "ALTER ROLE edi_observer_a CONNECTION LIMIT -1"),
            ("ALTER ROLE edi_observer_a CREATEDB", "ALTER ROLE edi_observer_a NOCREATEDB"),
            ("ALTER ROLE edi_observer_a INHERIT", "ALTER ROLE edi_observer_a NOINHERIT"),
            ("ALTER ROLE edi_observer_a REPLICATION", "ALTER ROLE edi_observer_a NOREPLICATION"),
            ("ALTER ROLE edi_observer_a CREATEROLE", "ALTER ROLE edi_observer_a NOCREATEROLE"),
            ("ALTER ROLE edi_observer_a BYPASSRLS", "ALTER ROLE edi_observer_a NOBYPASSRLS"),
            ("ALTER ROLE edi_observer_a SUPERUSER", "ALTER ROLE edi_observer_a NOSUPERUSER"),
            ("GRANT edi_runtime TO edi_observer_a WITH INHERIT FALSE, SET FALSE", "REVOKE edi_runtime FROM edi_observer_a"),
            ("GRANT edi_observer_a TO alias_role", "REVOKE edi_observer_a FROM alias_role"),
        ):
            with self.subTest(change=change):
                self.psql((change + ";").encode())
                try:
                    self.capture("role")
                finally:
                    self.psql((undo + ";").encode())

    def test_rejects_profile_drift_before_invoking_managed_function(self):
        for change, undo in (
            (f"ALTER FUNCTION {FUNCTION} RENAME TO mock_missing",
             "ALTER FUNCTION pg_catalog.mock_missing(boolean) RENAME TO pgaadauth_list_principals"),
            (f"ALTER EXTENSION pgaadauth DROP FUNCTION {FUNCTION}", f"ALTER EXTENSION pgaadauth ADD FUNCTION {FUNCTION}"),
            (f"ALTER FUNCTION {FUNCTION} SECURITY DEFINER", f"ALTER FUNCTION {FUNCTION} SECURITY INVOKER"),
            (f'REVOKE EXECUTE ON FUNCTION {FUNCTION} FROM "{CATALOG_LOGIN}"',
             f'GRANT EXECUTE ON FUNCTION {FUNCTION} TO "{CATALOG_LOGIN}"'),
            ('CREATE FUNCTION pg_catalog.pgaadauth_list_principals(boolean, boolean DEFAULT false) '
             "RETURNS int LANGUAGE sql AS 'SELECT 0'",
             "DROP FUNCTION pg_catalog.pgaadauth_list_principals(boolean,boolean)"),
            (f'GRANT CREATE ON SCHEMA pg_catalog TO "{CATALOG_LOGIN}"',
             f'REVOKE CREATE ON SCHEMA pg_catalog FROM "{CATALOG_LOGIN}"'),
        ):
            with self.subTest(change=change):
                self.psql((change + ";").encode())
                try:
                    self.capture("profile")
                finally:
                    self.psql((undo + ";").encode())

        wrong_result = MOCK_CATALOG.replace("isadmin integer)", "isadmin bigint)")
        drop = f"ALTER EXTENSION pgaadauth DROP FUNCTION {FUNCTION}; DROP FUNCTION {FUNCTION};"
        self.psql((drop + wrong_result).encode())
        try:
            self.capture("profile")
        finally:
            self.psql((drop + MOCK_CATALOG).encode())


class CapabilityPostgresTests(SocketPostgresFixture):
    init_user = CATALOG_LOGIN

    def capture(self, expected, *, database="postgres", variables=None, prelude=b""):
        if variables is None:
            variables = (("capability_database", database),)
        result = self.psql(prelude + (HERE / "capability.sql").read_bytes(),
                           database=database, variables=variables, check=False)
        self.assertEqual((result.returncode, result.stdout, result.stderr),
                         (0, f"observer-capability-{expected}\n".encode(), b""))

    def test_database_local_default_and_explicit_public_privileges(self):
        observed = "observed owner-bootstrap=1 owner-catalog=1 owner-superuser=1"
        function = "FUNCTION pg_catalog.lo_create(oid)"
        schema = "SCHEMA pg_catalog"
        self.capture(f"{observed} public-execute=1 public-usage=1")
        for privilege, obj, execute, usage in (("EXECUTE", function, 0, 1), ("USAGE", schema, 1, 0)):
            with self.subTest(privilege=privilege):
                self.psql(f"REVOKE {privilege} ON {obj} FROM PUBLIC;".encode())
                try:
                    self.capture(f"{observed} public-execute={execute} public-usage={usage}")
                    self.capture(f"{observed} public-execute=1 public-usage=1", database="template1")
                finally:
                    self.psql(f"GRANT {privilege} ON {obj} TO PUBLIC;".encode())

    def test_absent_exact_routine_is_not_a_privilege_result(self):
        self.psql(b"""
            ALTER FUNCTION pg_catalog.lo_create(oid) RENAME TO fixture_lo_create;
            ALTER FUNCTION pg_catalog.lo_creat(integer) RENAME TO lo_create;
        """)
        try:
            self.capture("profile")
        finally:
            self.psql(b"""
                ALTER FUNCTION pg_catalog.lo_create(integer) RENAME TO lo_creat;
                ALTER FUNCTION pg_catalog.fixture_lo_create(oid) RENAME TO lo_create;
            """)

    def test_owner_classification_uses_the_routine_owner_not_the_caller(self):
        self.psql(b"ALTER FUNCTION pg_catalog.lo_create(oid) OWNER TO pg_monitor;")
        try:
            self.capture("observed owner-bootstrap=0 owner-catalog=0 owner-superuser=0 public-execute=1 public-usage=1")
        finally:
            self.psql(f'ALTER FUNCTION pg_catalog.lo_create(oid) OWNER TO "{CATALOG_LOGIN}";'.encode())

    def test_rejects_absent_or_mismatched_pin_and_nonfresh_sessions(self):
        self.capture("session", variables=())
        self.capture("session", variables=(("capability_database", "template1"),))
        self.capture("session", variables=(("capability_database", "postgres' OR true --"),))
        self.capture("session", prelude=b"SET ROLE pg_monitor;\n")
        self.capture("session", prelude=b"SET SESSION AUTHORIZATION pg_monitor;\n")
        self.capture("session", prelude=b"CREATE TEMP TABLE pg_proc (fixture_column integer);\n")


if __name__ == "__main__":
    unittest.main()
