#!/usr/bin/env python3
"""Offline tests for the tenant harness and its fault evidence."""

from contextlib import contextmanager, redirect_stdout
import http.client
import importlib.util
import io
import os
from pathlib import Path
import secrets
import shutil
import ssl
import subprocess
import unittest
from unittest.mock import AsyncMock, patch
import uuid


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(f"{name}.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


tenant = load("tenant-flow")
adapter = load("fault-bridge")


@contextmanager
def workspace():
    work = tenant.ROOT / f"tenant-test-{secrets.token_hex(12)}"
    work.mkdir(mode=0o700)
    try:
        yield work
    finally:
        shutil.rmtree(work)


def cfg():
    raw = {
        "tenant": "a", "db_host": "p2-test.rw.abcdef.japaneast.horizondb.azure.com",
        "db_ip": "10.0.0.4", "blob_ip": "10.0.0.5", "bus_ip": "10.0.0.6",
        "storage_account": "samplep2", "bus_host": "samplep2.servicebus.windows.net",
    }
    return {**raw, **{key: str(uuid.uuid4()) for key in tenant.FIELDS if key.endswith("_id")}}


class FixtureTests(unittest.TestCase):
    def test_config_ambiguity_fails_without_echo(self):
        with workspace() as work:
            path = work / "config.json"
            original = cfg()
            path.write_bytes(tenant.json_bytes(original))
            self.assertEqual(tenant.config(path), original)
            path.write_bytes(tenant.json_bytes(original)[:-1] + b',"tenant":"secret-evidence"}')
            logs = io.StringIO()
            with redirect_stdout(logs), patch.dict(os.environ, {"EDI_DEPLOYMENT_PROFILE": "production-like"}):
                self.assertEqual(tenant.main([str(path), "initial"]), 1)
            self.assertEqual(logs.getvalue(), "P2-E2E tenant=unknown phase=initial check=config result=fail\n")

    def test_profile_is_checked_before_config_or_network(self):
        for env in ({}, {"EDI_DEPLOYMENT_PROFILE": "development-test"}, {"EDI_DEPLOYMENT_PROFILE": ""}):
            with (self.subTest(env=env), patch.dict(os.environ, env, clear=True),
                  redirect_stdout(io.StringIO()) as logs, patch.object(tenant, "config") as config,
                  patch.object(tenant.sys, "stderr", io.StringIO()) as err):
                self.assertEqual(tenant.main(["unused.json", "initial"]), 1)
                self.assertIn("check=deployment-profile result=fail", logs.getvalue())
                self.assertIn("EDI_DEPLOYMENT_PROFILE=production-like", err.getvalue())
                config.assert_not_called()

    def test_p2_and_p3_bootstrap_require_opt_in_before_processing_arguments(self):
        bash = shutil.which("bash")
        if not bash or subprocess.run([bash, "-c", '(( BASH_VERSINFO[0] >= 5 ))'], timeout=5).returncode:
            self.skipTest("requires Bash 5 as used on the Ubuntu guest")
        for prefix, count, marker in (([], 5, "p2-e2e-bootstrap"), (["--p3-edi-ha"], 7, "p3-edi-ha-bootstrap")):
            result = subprocess.run(
                [bash, tenant.SCRIPTS / "bootstrap-guest.sh", *prefix, *(["unused"] * count)],
                capture_output=True, text=True, timeout=5, env={"PATH": tenant.CLEAN_ENV["PATH"]},
            )
            self.assertEqual((result.returncode, result.stdout), (1, f"{marker} FAIL step=deployment-profile\n"))

    def test_gateway_passes_only_the_selected_profile_to_its_clean_environment(self):
        with workspace() as work, patch.dict(os.environ, {
            "EDI_DEPLOYMENT_PROFILE": "production-like", "AZURE_FEDERATED_TOKEN_FILE": "/not/read",
        }):
            flow = tenant.Flow(cfg(), work / "unused-db-ca", work, work / "unused-state")
            with patch.object(tenant, "listener") as listener:
                flow.gateway()
            self.assertEqual(listener.call_args.kwargs["env"],
                             {**tenant.CLEAN_ENV, "EDI_DEPLOYMENT_PROFILE": "production-like"})

    def test_pending_resume_never_reposts_and_stops_before_apply_if_blob_check_fails(self):
        with workspace() as work:
            flow = tenant.Flow(cfg(), work / "unused-db-ca", work, work / "unused-state")
            key = tenant.INITIAL[0]
            with (
                patch.object(flow, "verify_snapshot") as snapshot,
                patch.object(flow, "http_order") as order,
                patch.object(flow, "apply") as apply,
                patch.object(tenant, "assert_blob", new_callable=AsyncMock, side_effect=tenant.Failure) as blob,
                self.assertRaises(tenant.Failure),
            ):
                flow.transaction("unused-gateway", key, "confirm", self.fail, resume_pending=True)
            snapshot.assert_called_once_with(key, state="pending")
            blob.assert_awaited_once_with(flow.cfg, tenant.json_bytes(flow.order(key)))
            order.assert_not_called()
            apply.assert_not_called()

    def test_pending_resume_rejects_nonempty_later_case_before_processing(self):
        with workspace() as work:
            flow = tenant.Flow(cfg(), work / "unused-db-ca", work, work / "unused-state")

            def guard(key, *, state):
                if key == tenant.INITIAL[0]:
                    self.assertEqual(state, "pending")
                else:
                    self.assertIsNone(state)
                    raise tenant.Failure

            with (
                patch.object(flow, "verify_snapshot", side_effect=guard),
                patch.object(flow, "transaction") as transaction,
                self.assertRaises(tenant.Failure),
            ):
                flow.initial("unused-gateway", self.fail, resume_pending=True)
            transaction.assert_not_called()

    @unittest.skipUnless(shutil.which("openssl", path=tenant.CLEAN_ENV["PATH"]), "requires OpenSSL")
    def test_loopback_partner_records_real_verified_https_before_reply_or_drop(self):
        with workspace() as work:
            flow = tenant.Flow(cfg(), work / "unused-db-ca", work, work / "unused-state")
            flow.create_fixture()
            trust = ssl.create_default_context(cafile=str(flow.trust))
            payload = b'{"a":1}'
            uid = str(uuid.uuid4())
            for mode in ("confirm", "drop"):
                with self.subTest(mode=mode):
                    journal = work / mode
                    with flow.partner(mode, journal) as url:
                        conn = http.client.HTTPSConnection("127.0.0.1", int(url.split(":")[-1].split("/")[0]),
                                                           context=trust, timeout=4)
                        try:
                            conn.request("POST", "/deliveries", payload, {
                                "Content-Type": "application/json", "X-EDI-Delivery-ID": uid,
                            })
                            if mode == "confirm":
                                response = conn.getresponse()
                                self.assertEqual(response.status, 204)
                                self.assertEqual(response.getheader("X-EDI-Delivery-ID"), uid)
                            else:
                                with self.assertRaises(http.client.RemoteDisconnected):
                                    conn.getresponse()
                        finally:
                            conn.close()
                        self.assertEqual(tenant.records(journal), [{"delivery_id": uid, "sha256": tenant.digest(payload)}])


class FaultTests(unittest.IsolatedAsyncioTestCase):
    def session(self, role, mode, sha="unused"):
        config = adapter.bridge.configuration(
            [role, "a", "samplep2.servicebus.windows.net", str(uuid.uuid4())], {},
        )
        return adapter.instrument(mode, "expected", sha)(config, None)

    async def test_publish_reply_loss_only_follows_actual_acceptance(self):
        body = '{"x":1}'
        sha = tenant.digest(body.encode())
        line = tenant.json_bytes({"op": "send", "message_id": "expected", "body": body}) + b"\n"
        session = self.session("publish", "after-send", sha)
        with patch.object(adapter.bridge.Session, "request", new_callable=AsyncMock) as send:
            with patch.object(adapter, "record") as evidence:
                send.side_effect = adapter.bridge.Failure("send")
                with self.assertRaises(adapter.bridge.Failure):
                    await session.request(line)
                evidence.assert_not_called()
                send.side_effect = None
                send.return_value = adapter.bridge.frame("ok")
                with self.assertRaises(adapter.ReplyLost):
                    await session.request(line)
                evidence.assert_called_once_with("sent", message_id="expected", sha256=sha)
                send.reset_mock()
                forged = line.replace(b"expected", b"unrelated")
                with self.assertRaises(adapter.bridge.Failure):
                    await session.request(forged)
                send.assert_not_awaited()

    async def test_before_complete_leaves_real_settlement_uninvoked(self):
        session = self.session("consume", "before-complete")
        session.locked_until = 101
        with (
            patch.object(adapter.time, "time", side_effect=[100, 102]),
            patch.object(adapter.asyncio, "sleep", new_callable=AsyncMock) as sleep,
            patch.object(adapter.bridge.Session, "request", new_callable=AsyncMock) as settle,
            patch.object(adapter, "record") as evidence,
        ):
            with self.assertRaises(adapter.ReplyLost):
                await session.request(b'{"op":"complete"}\n')
            sleep.assert_awaited_once_with(2)
            evidence.assert_called_once_with("before-complete")
            settle.assert_not_awaited()

    async def test_after_complete_records_only_acknowledged_settlement(self):
        session = self.session("consume", "after-complete")
        line = b'{"op":"complete"}\n'
        with (
            patch.object(adapter.bridge.Session, "request", new_callable=AsyncMock) as settle,
            patch.object(adapter, "record") as evidence,
        ):
            settle.side_effect = adapter.bridge.Failure("complete")
            with self.assertRaises(adapter.bridge.Failure):
                await session.request(line)
            evidence.assert_not_called()
            settle.side_effect = None
            settle.return_value = adapter.bridge.frame("ok")
            with self.assertRaises(adapter.ReplyLost):
                await session.request(line)
            evidence.assert_called_once_with("completed")


if __name__ == "__main__":
    unittest.main()
