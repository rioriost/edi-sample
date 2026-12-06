from contextlib import contextmanager
from pathlib import Path
import signal
import unittest
from unittest.mock import patch

import held_gateway as gateway
from ingest_apply import Outcome
from test_held_apply import CA
from test_held_dispatch import DeliveryFixture
from test_watch import uid, workspace
from watch import P2, Rejected, decode


BINARY = Path("/opt/edi/edi-local-gateway")


class GatewayFixture(DeliveryFixture):
    def __init__(self, path):
        super().__init__(path)
        self.proc = self.partner
        self.capture.ready_port.return_value = 23456
        self.capture.finish.return_value = (-signal.SIGKILL, b"https://127.0.0.1:23456\n", b"")
        self.child.side_effect = self.child_context
        self.delivery_id = self.record["dispatch"][0]["delivery_id"]

    @contextmanager
    def gateway_env(self):
        with self.environment(), patch.object(gateway, "gateway_credentials") as credentials, \
                patch.object(gateway, "_https_order", return_value=(201, True)) as post, \
                patch.object(gateway.os, "killpg") as kill:
            credentials.return_value.__enter__.return_value = self.loopback.credentials
            self.post, self.kill = post, kill
            yield

    def connect(self, **options):
        return gateway.HeldGateway(
            self.plan.raw(), self.plan.cfg, scope=self.writer_scope, preflight=self.preflight,
            acquire_writer=self.writer, loopback=self.loopback, uid=self.binding.worker_uid,
            cgroup=self.binding.cgroup, binary=BINARY, binary_sha256="a" * 64, ca=CA, work=self.path, **options,
        )

    def receipts(self):
        self.reservation.mkdir(mode=0o700)
        for path, rows in (("dispatch.jsonl", self.record["dispatch"]), ("partner.jsonl", self.record["partner"])):
            P2.private_write(self.reservation / path, b"".join(P2.json_bytes(row) + b"\n" for row in rows))


class HeldGatewayTests(unittest.TestCase):
    def test_ingress_uses_exact_fixture_and_distinct_raw_writer_grant(self):
        with workspace() as path:
            f = GatewayFixture(path)
            with f.gateway_env():
                worker = f.connect()
                f.writer.assert_not_called()
                self.assertEqual(worker.ingress(f.key, deadline=3).outcome, Outcome.REPORTED_SUCCESS)
                self.assertEqual([call.args[0] for call in f.writer.call_args_list],
                                 ["db_client_id", "raw_writer_client_id"])
                self.assertEqual(f.child.call_args.kwargs["env"], {
                    **P2.CLEAN_ENV, "EDI_DEPLOYMENT_PROFILE": "production-like",
                    "EDI_P3_HA_RUN_ID": f.plan.run_id, "EDI_P3_HA_MESSAGE_KEY": f.key,
                })
                cfg = f.plan.cfg
                self.assertEqual(f.child.call_args.args[0], (
                    BINARY, "--p3-held-credentials-stdin", "a", cfg["db_host"], cfg["db_ip"], CA, cfg["db_client_id"],
                    cfg["storage_account"], cfg["raw_writer_client_id"],
                    f.loopback.certificate, f.loopback.key, f.loopback.credentials,
                ))
                envelope = decode(f.capture.send_input.call_args.args[0])
                self.assertEqual(envelope["blob"]["token"], f.token(f.writer_scope.request("raw_writer_client_id", 2)))
                f.post.assert_called_once_with(23456, f.loopback.trust, f.loopback.tenant_token,
                                               P2.json_bytes(worker._fixture.order(f.key)), 2, path="/orders")
                f.kill.assert_called_once_with(f.proc.pid, signal.SIGKILL)

    def test_ack_correlates_receipts_first_and_never_takes_blob_grant(self):
        with workspace() as path:
            f = GatewayFixture(path)
            f.receipts()
            with f.gateway_env():
                worker = f.connect()
                with self.assertRaisesRegex(Rejected, "^held-gateway-ack-evidence$"):
                    worker.functional_ack(f.key, uid(999), deadline=3)
                f.writer.assert_not_called()
                f.child.assert_not_called()
                f.post.return_value = (204, True)
                self.assertEqual(worker.functional_ack(f.key, f.delivery_id, deadline=3), f.record["functional_ack"])
                f.writer.assert_called_once_with("db_client_id", preflight=f.preflight, deadline=2)
                self.assertNotIn("blob", decode(f.capture.send_input.call_args.args[0]))
                self.assertEqual(f.child.call_args.kwargs["env"]["EDI_P3_HA_DELIVERY_ID"], f.delivery_id)
                f.post.assert_called_once_with(23456, f.loopback.trust, f.loopback.partner_token,
                                               P2.json_bytes({"delivery_id": f.delivery_id, "kind": "functional",
                                                              "accepted": True}), 2, path="/acks")

    def test_independent_partner_ack_does_not_accept_legacy_receipt_as_fallback(self):
        with workspace() as path:
            f = GatewayFixture(path)
            f.receipts()
            with f.gateway_env():
                worker = f.connect(independent_partner=True)
                with self.assertRaisesRegex(Rejected, "^held-gateway-ack-evidence$"):
                    worker.functional_ack(f.key, f.delivery_id, deadline=3)
                f.writer.assert_not_called()
                (f.reservation / "partner.jsonl").rename(f.reservation / gateway.PARTNER_RESULT)
                f.post.return_value = (204, True)
                self.assertEqual(worker.functional_ack(f.key, f.delivery_id, deadline=3), f.record["functional_ack"])

    def test_ambiguous_gateway_response_is_not_retried(self):
        with workspace() as path:
            f = GatewayFixture(path)
            with f.gateway_env():
                f.post.return_value = (None, False)
                with self.assertRaisesRegex(Rejected, "^held-gateway-outcome-unknown$"):
                    f.connect().ingress(f.key, deadline=2)
                f.child.assert_called_once()
                f.post.assert_called_once()
