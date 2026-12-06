import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch
from uuid import UUID


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "register-principals.py"
spec = importlib.util.spec_from_file_location("register_principals", SCRIPT)
register = importlib.util.module_from_spec(spec)
spec.loader.exec_module(register)


class RegisterPrincipalsTest(unittest.TestCase):
    def setUp(self):
        self.subscription, self.tenant, self.admin, self.a, self.b, self.a_client, self.b_client = (
            str(UUID(int=n)) for n in range(1, 8)
        )
        self.cluster = "azhddbt123456789abcd"
        self.writer = f"{self.cluster}.rw.fixture.japaneast.horizondb.azure.com"
        group = f"/subscriptions/{self.subscription}/resourceGroups/rg-edi-horizondb-database-per-tenant-fixture"
        cluster_id = f"{group}/providers/Microsoft.HorizonDb/clusters/{self.cluster}"
        self.endpoint_id = f"{cluster_id}/endpoints/{self.cluster}"
        self.admin_id = f"{cluster_id}/microsoftEntraAdministrators/{self.admin}"
        self.a_id, self.b_id = (
            f"{group}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-123456789abcd-{slot}-db"
            for slot in ("a", "b")
        )
        tags = {"stamp": "fixture", "tenancy": "database_per_tenant"}
        self.resources = {}

        def resource(resource_id, props):
            self.resources[resource_id] = {
                "id": resource_id, "properties": props, "tags": dict(tags), "location": "japaneast",
            }

        resource(cluster_id, {
            "provisioningState": "Succeeded", "postgreSqlVersion": "17",
            "network": {"publicAccess": "Disabled", "privateEndpointConnections": []},
        })
        resource(self.endpoint_id, {
            "associatedResourceId": cluster_id, "role": "ReadWrite", "scope": "Cluster",
            "fullyQualifiedDomainName": self.writer,
        })
        resource(self.admin_id, {"principalType": "ServicePrincipal", "principalName": "id-admin"})
        resource(self.a_id, {"principalId": self.a, "clientId": self.a_client, "tenantId": self.tenant})
        resource(self.b_id, {"principalId": self.b, "clientId": self.b_client, "tenantId": self.tenant})
        self.args = [
            "--stamp", "fixture", "--cluster", self.cluster, "--subscription", self.subscription,
            "--tenant-id", self.tenant, "--admin-role", "id-admin", "--admin-object-id", self.admin,
            "--sslrootcert", __file__,
        ]
        self.sql = []
        self.psql_fails = False

    def fake_run(self, command, **kwargs):
        if command[0] == "az":
            self.assertNotIn("PGPASSWORD", kwargs["env"])
            if command[4] not in self.resources:
                raise subprocess.CalledProcessError(1, command)
            return subprocess.CompletedProcess(command, 0, stdout=json.dumps(self.resources[command[4]]))
        self.assertEqual(command[0], "psql")
        self.sql.append((command, kwargs["env"]))
        if self.psql_fails:
            raise subprocess.CalledProcessError(3, command)
        return subprocess.CompletedProcess(command, 0)

    def run_command(self, *flags, error=None):
        with patch.object(register.subprocess, "run", side_effect=self.fake_run), patch.dict(os.environ, {
            "PGPASSWORD": "test-not-a-token", "PGHOSTADDR": "127.0.0.1",
            "PGSSLMODE": "disable", "PGSERVICE": "wrong", "PGOPTIONS": "-c role=wrong",
        }):
            with contextlib.redirect_stderr(io.StringIO()) as stderr, contextlib.redirect_stdout(io.StringIO()) as stdout:
                if error is None:
                    register.main([*self.args, *flags])
                    return stdout.getvalue()
                else:
                    with self.assertRaises(SystemExit) as failure:
                        register.main([*self.args, *flags])
                    self.assertEqual(failure.exception.code, 1)
                    self.assertIn(error, stderr.getvalue())
                    self.assertNotIn("test-not-a-token", stderr.getvalue())
                    self.assertEqual(stdout.getvalue(), "")

    def test_pins_writer_and_uses_the_two_object_ids_not_client_ids(self):
        self.assertIn("no EDI database was created", self.run_command())
        (command, env), = self.sql
        self.assertEqual(command[command.index("--host") + 1], self.writer)
        self.assertEqual(command[command.index("--dbname") + 1], "postgres")
        self.assertEqual({arg for arg in command if arg.endswith("_oid=" + self.a) or arg.endswith("_oid=" + self.b)},
                         {f"a_oid={self.a}", f"b_oid={self.b}"})
        self.assertNotIn("test-not-a-token", command)
        self.assertNotIn("PGHOSTADDR", env)
        self.assertNotIn("PGSERVICE", env)
        self.assertNotIn("role=wrong", env["PGOPTIONS"])
        self.assertEqual(env["PGSSLMODE"], "verify-full")
        self.assertEqual(command[command.index("-f") + 1], str(SCRIPT.with_suffix(".sql")))
        self.assertIn("bootstrap_type=service", command)

    def test_existing_user_admin_is_passed_through_as_the_exact_upn(self):
        upn = "pilot-operator#EXT#@tenant.example"
        self.args[self.args.index("--admin-role") + 1] = upn
        self.resources[self.admin_id]["properties"] = {"principalType": "User", "principalName": upn}
        self.assertIn("no EDI database was created", self.run_command())
        (command, _), = self.sql
        self.assertEqual(command[command.index("--username") + 1], upn)
        self.assertIn("bootstrap_type=user", command)
        self.assertIn(f"bootstrap_oid={self.admin}", command)

    def test_group_administrator_or_oversize_upn_never_reaches_sql(self):
        upn = "x" * 64 + "@tenant.example"
        self.args[self.args.index("--admin-role") + 1] = upn
        props = {"principalType": "Group", "principalName": upn}
        self.resources[self.admin_id]["properties"] = props
        self.run_command(error="User or ServicePrincipal")
        props["principalType"] = "User"
        self.run_command(error="user principal name")
        self.assertEqual(self.sql, [])

    def test_explicit_creation_runs_the_guarded_migration_on_the_same_pinned_writer(self):
        self.assertIn("tenant schema installation is still required", self.run_command("--create-databases"))
        (command, env), = self.sql
        migration = Path(command[command.index("-f") + 1])
        self.assertEqual(migration.parts[-3:], ("db", "migrations", "0001_stamp_databases.sql"))
        self.assertTrue(migration.is_file())
        self.assertEqual(command[command.index("--host") + 1], self.writer)
        self.assertEqual(command[command.index("--dbname") + 1], "postgres")
        self.assertEqual(env["PGSSLMODE"], "verify-full")

    def test_explicit_schema_install_starts_in_postgres_with_only_the_requested_slot(self):
        self.assertIn("schema installed in edi_dbt_b", self.run_command("--install-schema", "b"))
        (command, env), = self.sql
        self.assertEqual(command[command.index("-f") + 1], str(SCRIPT.with_name("install-schema.sql")))
        self.assertIn("stamp_schema_db=edi_dbt_b", command)
        self.assertNotIn("stamp_schema_db=edi_dbt_a", command)
        self.assertEqual(command[command.index("--host") + 1], self.writer)
        self.assertEqual(command[command.index("--dbname") + 1], "postgres")
        self.assertEqual(env["PGSSLMODE"], "verify-full")

    def test_missing_swapped_duplicate_or_wrong_tenant_binding_never_reaches_sql(self):
        a = self.resources[self.a_id]
        b = self.resources[self.b_id]
        for readback, message in (
            (None, "exit status 1"),
            (b, "ARM resource ID"),
            ({**a, "properties": {**a["properties"], "principalId": self.b}}, "not distinct"),
            ({**a, "properties": {**a["properties"], "tenantId": self.subscription}}, "Entra tenant"),
        ):
            with self.subTest(message=message):
                if readback is None:
                    del self.resources[self.a_id]
                else:
                    self.resources[self.a_id] = readback
                self.run_command(error=message)
                self.assertEqual(self.sql, [])

    def test_rejects_mismatched_writer_and_reports_sql_failure(self):
        endpoint = self.resources[self.endpoint_id]["properties"]
        endpoint["fullyQualifiedDomainName"] = "other.rw.fixture.japaneast.horizondb.azure.com"
        self.run_command("--create-databases", error="writer endpoint did not match")
        self.assertEqual(self.sql, [])
        endpoint["fullyQualifiedDomainName"] = self.writer
        self.psql_fails = True
        self.run_command("--create-databases", error="exit status 3")
        self.assertEqual(len(self.sql), 1)


if __name__ == "__main__":
    unittest.main()
