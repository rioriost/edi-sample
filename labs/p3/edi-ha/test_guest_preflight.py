"""Exercise terminal readiness with sealed local fixtures and mocked private I/O."""

import asyncio
import base64
from contextlib import redirect_stdout
from datetime import timedelta
import io
import json
import os
import shutil
import socket
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import guest_preflight as guest
from test_azure_reads import Sdk
from test_watch import Fixture, sealed, uid, workspace
from watch import P2, Rejected, config_fingerprint, evidence_directory, utc_now, wall_text


TENANT = uid(401)
NOW = 1_800_000_000


def fixture(subscription=guest.SUBSCRIPTION, tenant="a", *, current=False):
    value = Fixture(subscription)
    cfg = value.cfg
    cfg.update(tenant=tenant, db_ip="10.66.0.68", blob_ip="10.66.0.69", bus_ip="10.66.0.70")
    value.plan["config_sha256"] = config_fingerprint(cfg)
    if current:
        now = utc_now()
        value.plan.update(start_utc=wall_text(now - timedelta(seconds=1)),
                          request_by_utc=wall_text(now + timedelta(seconds=20)),
                          finish_by_utc=wall_text(now + timedelta(seconds=30)), sample_limit_s=20)
    return value


def manifest(plan, config, cfg):
    return {
        "version": 1, "plan_sha256": P2.digest(plan), "p2_config_sha256": P2.digest(config), "tenant_id": TENANT,
        "identities": {key: {"client_id": cfg[key], "object_id": uid(501 + index)}
                       for index, key in enumerate(guest.AUDIENCES)},
        "binary_sha256": {name: P2.digest(name.encode("ascii")) for name in guest.BINARIES},
    }


def imds_reply(client, oid, audience, now, overrides=None, *, header=None):
    def enc(raw):
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    claims = {"oid": oid, "appid": client, "tid": TENANT, "iss": f"https://sts.windows.net/{TENANT}/",
              "aud": audience, "iat": now - 20, "nbf": now - 20, "exp": now + 1800}
    claims.update(overrides or {})
    jwt = ".".join(map(enc, (P2.json_bytes(header or {"alg": "RS256"}), P2.json_bytes(claims), b"mock-signature")))
    return {"token_type": "Bearer", "access_token": jwt}


class SealedInputs(unittest.TestCase):
    def test_hash_pins_do_not_allow_a_different_tenant_or_subscription(self):
        for tenant, subscription, accepted in (("a", guest.SUBSCRIPTION, True), ("b", guest.SUBSCRIPTION, False),
                                                ("a", uid(701), False)):
            with self.subTest(tenant=tenant, subscription=subscription), workspace() as work:
                value = fixture(subscription, tenant)
                plan = value.raw()
                config = P2.json_bytes(value.cfg)
                data = P2.json_bytes(manifest(plan, config, value.cfg))
                for name, raw in (("plan.json", plan), ("p2-config.json", config), ("readiness.json", data)):
                    sealed(work / name, raw)
                with evidence_directory(work) as fd:
                    pin = P2.digest(data)
                    if not accepted:
                        with self.assertRaisesRegex(Rejected, "tenant-a-scope"):
                            guest.inputs(fd, pin)
                        continue
                    self.assertEqual(guest.inputs(fd, pin)[3], value.cfg)
                    with self.assertRaisesRegex(Rejected, "manifest-pin"):
                        guest.inputs(fd, "0" * 64)
                    path = work / "p2-config.json"
                    path.unlink()
                    sealed(path, config + b"\n")
                    with self.assertRaisesRegex(Rejected, "manifest-binding"):
                        guest.inputs(fd, pin)
                    path.unlink()
                    sealed(work / "other.json", config)
                    path.symlink_to(work / "other.json")
                    with self.assertRaises(OSError):
                        guest.inputs(fd, pin)

    def test_identity_inventory_rejects_mismatched_clients_and_shared_object_id(self):
        value = fixture()
        config, plan = P2.json_bytes(value.cfg), value.raw()
        for key, update in (("db_client_id", {"client_id": uid(999)}),
                            ("sender_client_id", {"object_id": uid(501)})):
            with self.subTest(key=key), workspace() as work:
                data = manifest(plan, config, value.cfg)
                data["identities"][key].update(update)
                raw = P2.json_bytes(data)
                for name, body in (("plan.json", plan), ("p2-config.json", config), ("readiness.json", raw)):
                    sealed(work / name, body)
                with evidence_directory(work) as fd, self.assertRaisesRegex(Rejected, "identity-pin"):
                    guest.inputs(fd, P2.digest(raw))

    def test_bad_ca_or_binary_hash_stops_before_network(self):
        value = fixture(current=True)
        config, plan = P2.json_bytes(value.cfg), value.raw()
        data = P2.json_bytes(manifest(plan, config, value.cfg))
        with workspace() as root:
            work, debug = root / ".p2-guest", root / "target/debug"
            work.mkdir(mode=0o700)
            debug.mkdir(mode=0o700, parents=True)
            for name, raw in (("plan.json", plan), ("p2-config.json", config),
                              ("readiness.json", data), ("horizondb.pem", b"untrusted CA")):
                sealed(work / name, raw)
            with (
                patch.object(guest, "root_directory", side_effect=lambda path, **_: evidence_directory(path)),
                patch.object(guest, "os", SimpleNamespace(geteuid=lambda: 0, environ={})),
                patch.object(guest, "binary_hash", return_value="0" * 64),
                patch.object(guest, "network_checks") as network,
            ):
                with self.assertRaisesRegex(guest.Failure, "ca-pins"):
                    guest.preflight(root, P2.digest(data))
                with patch.object(P2, "verify_ca"), self.assertRaisesRegex(guest.Failure, "binary-pins"):
                    guest.preflight(root, P2.digest(data))
                network.assert_not_called()


class TokenTests(unittest.TestCase):
    def test_claim_binding_rejects_wrong_identity_resource_or_lifetime(self):
        client, oid = uid(501), uid(502)
        validate = lambda reply: guest.token_claims(reply, client, oid, TENANT, guest.DB,
                                                    now=NOW, valid_until=NOW + 90)
        valid = imds_reply(client, oid, guest.DB, NOW)
        self.assertEqual(validate(valid), (valid["access_token"], NOW + 1800))
        for override in (
            {"oid": uid(777)}, {"tid": uid(777)}, {"appid": uid(777)}, {"azp": uid(777)},
            {"aud": "https://ossrdbms-aad.database.windows.net.example"}, {"iss": "https://sts.windows.net/"},
            {"exp": NOW + 90}, {"exp": NOW + guest.MAX_TOKEN_LIFE}, {"exp": str(NOW + 1800)},
            {"iat": NOW + 1}, {"nbf": NOW + 1}, {"nbf": True},
        ):
            with self.subTest(override=override), self.assertRaises(Rejected):
                validate(imds_reply(client, oid, guest.DB, NOW, override))
        with self.assertRaises(Rejected):
            validate(imds_reply(client, oid, guest.DB, NOW, header={"alg": "none"}))

    def test_entrypoint_failure_never_reports_exception_contents(self):
        with patch.object(guest.resource, "setrlimit"), patch.object(guest.logging, "disable"), \
             patch.object(guest.warnings, "filterwarnings"), \
             patch.object(guest, "preflight", side_effect=ValueError("private credential")), \
             redirect_stdout(io.StringIO()) as out:
            self.assertEqual(guest.main(None, ["a" * 64]), 1)
        self.assertEqual(json.loads(out.getvalue()),
                         {"version": 1, "status": "guest-preflight-rejected", "step": "runtime"})


class ProbeTests(unittest.TestCase):
    def run_checks(self, concern=None, *, sql_output=lambda out: out):
        value = fixture(current=True)
        plan, cfg = value.raw(), value.cfg
        data = manifest(plan, P2.json_bytes(cfg), cfg)
        jwt = {}
        keys = []
        sql_called = []
        sdk = Sdk(cfg, value.p2, [value.key(1)] if concern == "blob" else [])
        if concern == "dead-letter":
            sdk.messages[sdk.dlq] = [object()]

        async def resolve(host, port):
            peers = {
                (cfg["db_host"], 5432): cfg["db_ip"],
                (f"{cfg['storage_account']}.blob.core.windows.net", 443): cfg["blob_ip"],
                (cfg["bus_host"], 443): cfg["bus_ip"],
            }
            ip = peers[host, port]
            return {(socket.AF_INET, ip), (socket.AF_INET6, "::1")} if concern == "dns" else {(socket.AF_INET, ip)}

        def command(args, _work, *, timeout, env=None, stdin=None):
            self.assertGreater(timeout, 0)
            if args[0] == "/usr/bin/curl":
                self.assertIn("Metadata: true", args)
                self.assertIn("--noproxy", args)
                url = urlsplit(args[-1])
                self.assertEqual((url.scheme, url.netloc), ("http", "169.254.169.254"))
                params = parse_qs(url.query)
                if url.path == "/metadata/instance/compute":
                    reply = {"resourceId": guest.VM_ID if concern != "vm" else guest.VM_ID[:-1] + "b",
                             "location": "japaneast"}
                    return 0, P2.json_bytes(reply) + b"\n200", b""
                self.assertEqual(url.path, "/metadata/identity/oauth2/token")
                key, = [name for name, identity in data["identities"].items()
                        if [identity["client_id"]] == params["client_id"]]
                self.assertEqual(params["resource"], [guest.AUDIENCES[key]])
                keys.append(key)
                identity = data["identities"][key]
                reply = imds_reply(identity["client_id"], identity["object_id"], guest.AUDIENCES[key],
                                   int(time.time()), {"oid": uid(800)} if concern == key else None)
                jwt[key] = reply["access_token"]
                return 0, P2.json_bytes(reply) + b"\n200", b""
            sql_called.append(True)
            self.assertEqual(args, ["/vetted/psql", "-XwqAt", "-v", "ON_ERROR_STOP=1", "-f", "-"])
            self.assertEqual({key: env[key] for key in ("PGHOSTADDR", "PGHOST", "PGDATABASE", "PGUSER",
                                                       "PGSSLMODE", "PGSSLMINPROTOCOLVERSION",
                                                       "PGSSLMAXPROTOCOLVERSION", "PGSSLROOTCERT",
                                                       "PGGSSENCMODE", "PGPASSWORD")},
                             {"PGHOSTADDR": cfg["db_ip"], "PGHOST": cfg["db_host"], "PGDATABASE": "edi_p2",
                              "PGUSER": "edi_tenant_a", "PGSSLMODE": "verify-full",
                              "PGSSLMINPROTOCOLVERSION": "TLSv1.3", "PGSSLMAXPROTOCOLVERSION": "TLSv1.3",
                              "PGSSLROOTCERT": str(work / "horizondb.pem"), "PGGSSENCMODE": "disable",
                              "PGPASSWORD": jwt["db_client_id"]})
            statement = stdin.decode("ascii")
            self.assertTrue(statement.startswith("\\conninfo\nBEGIN REPEATABLE READ READ ONLY; "
                                                 "SET LOCAL edi.tenant_id = 'edi_tenant_a';\nSELECT "))
            self.assertTrue(statement.endswith("; ROLLBACK;\n"))
            self.assertNotRegex(statement, r"\b(UPDATE|DELETE|INSERT|CREATE|COMMIT)\b")
            self.assertNotRegex(statement, r"pg_stat_ssl|'tls'")
            tables = {name: [] for name in P2.TABLES}
            if concern == "sql":
                tables["audit"] = [["edi_tenant_a", "unexpected-agreement", "unexpected-key", "received"]]
            out = {"session": {
                "database": "edi_p2", "user": "edi_tenant_a", "session_user": "edi_tenant_a", "scope": "edi_tenant_a",
                "server_major": 17, "read_only": True,
                "row_security": dict.fromkeys(P2.TABLES, True),
            }, "tables": tables}
            conninfo = (f'You are connected to database "edi_p2" as user "edi_tenant_a" on host "{cfg["db_host"]}" '
                        f'(address "{cfg["db_ip"]}") at port "5432".\n'
                        'SSL connection (protocol: TLSv1.3, cipher: TLS_AES_256_GCM_SHA384, compression: off)\n')
            return 0, sql_output(conninfo.encode("ascii") + P2.json_bytes(out) + b"\n"), b""

        def use_azsdk(*, raw_reader, receiver):
            self.assertEqual(raw_reader._token, jwt["raw_reader_client_id"])
            self.assertEqual(receiver._token, jwt["receiver_client_id"])
            return sdk

        with (
            workspace() as work,
            patch.object(guest, "resolve", resolve),
            patch.object(guest.P2, "command", command),
            patch.object(guest.P2, "verify_ca"),
            patch.object(shutil, "which", return_value="/vetted/psql"),
            patch("sql_reads.os", SimpleNamespace(geteuid=lambda: 0, path=os.path)),
            patch.object(guest, "_AzureSdk", use_azsdk),
        ):
            deadline = utc_now() + timedelta(seconds=8)
            finish = deadline + timedelta(seconds=10)
            writer = {**value.route["writer"], "ip": cfg["db_ip"]}
            asyncio.run(guest.network_checks(plan, cfg, data, work, work / "horizondb.pem", deadline,
                                             time.monotonic() + 8, finish, writer))
            return keys, sql_called, sdk.calls

    def test_all_five_imds_identities_and_zero_scope_reads_with_proxy_tls(self):
        keys, sql_called, calls = self.run_checks()
        self.assertCountEqual(keys, guest.AUDIENCES.keys())
        self.assertEqual(sql_called, [True])
        self.assertEqual([call for call in calls if call[0] == "container"],
                         [("container", fixture().cfg["raw_reader_client_id"], "raw-a")])
        self.assertEqual(sum(call[0] == "list" for call in calls), 2)
        self.assertEqual([call[1] for call in calls if call[0] == "receiver"], ["outbox-a", "outbox-a"])
        self.assertEqual([call[1] for call in calls if call[0] == "peek"], [None, Sdk.dlq])

    def test_stale_or_mismatched_client_transport_rejects_the_sql_read(self):
        for case, transform in (
            ("stale SQL-only result", lambda out: out.split(b"\n", 2)[2].replace(
                b'"read_only":true', b'"read_only":true,"tls":"TLSv1.3"')),
            ("wrong name", lambda out: out.replace(b".rw.sample.", b".rw.other.")),
            ("wrong address", lambda out: out.replace(b'"10.66.0.68"', b'"10.66.0.71"')),
            ("wrong client TLS", lambda out: out.replace(b"TLSv1.3", b"TLSv1.2")),
            ("multiple TLS observations", lambda out: b"\n".join(
                (out.splitlines()[0], out.splitlines()[1], out.split(b"\n", 1)[1]))),
            ("SQL asserted TLS", lambda out: out.replace(b'"read_only":true', b'"read_only":true,"tls":"TLSv1.3"')),
        ):
            with self.subTest(case=case), self.assertRaisesRegex(guest.Failure, "empty-baseline"):
                self.run_checks(sql_output=transform)

    def test_wrong_vm_extra_dns_address_bad_token_and_any_nonempty_scope_reject(self):
        for concern, step in (("vm", "vm-scope"), ("dns", "private-dns"), ("sender_client_id", "imds-claims"),
                              ("sql", "empty-baseline"), ("blob", "empty-baseline"), ("dead-letter", "empty-baseline")):
            with self.subTest(concern=concern), self.assertRaisesRegex(guest.Failure, step):
                self.run_checks(concern)
