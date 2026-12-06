import base64
from contextlib import contextmanager, nullcontext
from io import BytesIO
import os
from pathlib import Path
import time
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

import egress
import evidence_bridge as sidecar
import held_broker as broker
from test_guest_preflight import NOW
from test_held_apply import CA, Fixture
from test_watch import START, sealed, workspace
from watch import P2, Rejected, decode, evidence_directory, plan_for


BINARY = Path("/opt/edi/edi-p2-broker")
PYTHON = Path("/opt/edi/venv/bin/python")
BUS_CA = Path("/opt/edi/servicebus.pem")
TRUST = b"fixture trust snapshot"
PLATFORM_SIZED_TRUST = (TRUST * 8192)[:180_744]


class BrokerFixture(Fixture):
    def __init__(self, path):
        super().__init__(path)
        self.key = self.plan.key(1)
        self.log = self.plan.ack(1)["broker"]
        self.capture.finish.side_effect = self.finish

    def finish(self, _):
        work = self.child.call_args.kwargs["work"]
        action = self.child.call_args.args[0][1]
        rows = self.log[:2] if action == "publish" else self.log[2:]
        P2.private_write(work / f"{self.key}-{action}.jsonl", b"".join(P2.json_bytes(row) + b"\n" for row in rows))
        return (0, b"published=1\n" if action == "publish" else b"broker=created\n", b"")

    @contextmanager
    def broker_env(self):
        with self.environment(), patch.object(broker, "_verified_sidecar", return_value=PYTHON), \
                patch.object(broker, "_verified_bus_ca", return_value=TRUST), \
                patch.object(egress, "utc_now", return_value=START):
            yield

    def connect(self):
        cfg = self.plan.cfg
        return broker.HeldBroker(
            self.plan.raw(), cfg, config_raw=P2.json_bytes(cfg), scope=self.writer_scope, preflight=self.preflight,
            acquire_writer=self.writer, python=PYTHON, bridge_sha256="b" * 64, sdk_bridge_sha256="c" * 64,
            uid=self.binding.worker_uid, cgroup=self.binding.cgroup,
            binary=BINARY, binary_sha256="a" * 64, ca=CA, bus_ca=BUS_CA, bus_ca_sha256=P2.digest(TRUST), work=self.path,
        )


class HeldBrokerTests(unittest.TestCase):
    def test_bus_trust_snapshot_denies_wrong_pin_writable_file_and_symlink(self):
        with workspace() as path:
            ca, link = path / "bus.pem", path / "link.pem"
            bundle = PLATFORM_SIZED_TRUST
            sealed(ca, bundle)
            link.symlink_to(ca)
            fstat = os.fstat

            def root_owner(fd):
                real = fstat(fd)
                return SimpleNamespace(st_mode=real.st_mode, st_size=real.st_size, st_uid=0)

            with (evidence_directory(path) as root, patch.object(broker, "root_directory", return_value=nullcontext(root)),
                  patch.object(os, "fstat", side_effect=root_owner)):
                digest = P2.digest(bundle)
                self.assertEqual(broker._verified_bus_ca(ca, digest), bundle)
                with self.assertRaises(Rejected):
                    broker._verified_bus_ca(ca, "4" * 64)
                with self.assertRaises(OSError):
                    broker._verified_bus_ca(link, digest)
                ca.chmod(0o420)
                with self.assertRaises(Rejected):
                    broker._verified_bus_ca(ca, digest)
                oversized = b"x" * (256 * 1024 + 1)
                sealed(path / "large.pem", oversized)
                with self.assertRaisesRegex(Rejected, "^held-broker-ca$"):
                    broker._verified_bus_ca(path / "large.pem", P2.digest(oversized))

    def test_exact_roles_and_independent_peek_gate(self):
        with workspace() as path:
            f = BrokerFixture(path)
            message_id, body = f.plan.p2.broker_event(f.key)
            provider = {"message_id": message_id, "body_b64": base64.b64encode(body).decode("ascii"),
                        "body_type": "DATA", "sequence": 1, "enqueued_at": f.plan.at(0), "peeked_at": f.plan.at(0)}
            with f.broker_env():
                worker = f.connect()
                with self.assertRaisesRegex(Rejected, "^held-broker-evidence$"):
                    worker.consume(1, provider, deadline=3)
                f.writer.assert_not_called()
                self.assertEqual(worker.publish(1, deadline=3), f.log[:2])
                with self.assertRaisesRegex(Rejected, "^provider-peek$"):
                    worker.consume(1, provider | {"body_b64": "YQ=="}, deadline=3)
                self.assertEqual(worker.consume(1, provider, deadline=3), f.log)
                self.assertEqual([call.args[0] for call in f.writer.call_args_list],
                                 ["db_client_id", "sender_client_id", "db_client_id", "receiver_client_id"])
                cfg = f.plan.cfg
                self.assertEqual(f.child.call_args.args[0], (
                    BINARY, "consume", "--p3-held-credentials-stdin", "a", cfg["db_host"], cfg["db_ip"], CA,
                    cfg["db_client_id"], cfg["bus_host"], cfg["receiver_client_id"], PYTHON, egress.BRIDGE,
                ))
                envelope = decode(f.capture.send_input.call_args.args[0])
                self.assertEqual(envelope["bus"]["token"], f.token(f.writer_scope.request("receiver_client_id", 2)))
                attempt = f.child.call_args.kwargs["work"] / "broker-attempt.json"
                raw = P2.limited_read(attempt, 2048, private=True)
                row = decode(raw)
                self.assertEqual(row["sequence"], provider["sequence"])
                self.assertEqual(row["bus_object_id"], f.writer_scope.request("receiver_client_id", 2).object_id)
                self.assertEqual(row["bus_ca_sha256"], P2.digest(TRUST))
                with evidence_directory(attempt.parent) as root:
                    self.assertEqual(sidecar.load_sealed("bus-ca.pem", dir_fd=root), TRUST)
                self.assertNotIn(envelope["bus"]["token"].encode(), raw)

    def test_lost_relay_result_does_not_retry_reserved_work(self):
        with workspace() as path:
            f = BrokerFixture(path)
            with f.broker_env():
                worker = f.connect()
                f.capture.finish.side_effect = None
                f.capture.finish.return_value = (1, b"", b"")
                with self.assertRaisesRegex(Rejected, "^held-broker-outcome-unknown$"):
                    worker.publish(1, deadline=3)
                with self.assertRaisesRegex(Rejected, "^held-broker-reserved$"):
                    worker.publish(1, deadline=3)
                f.child.assert_called_once()

    def test_sidecar_rechecks_claims_and_rejects_extra_db_or_expired_frame(self):
        with workspace() as path:
            f = BrokerFixture(path)
            request = f.writer_scope.request("sender_client_id", 2)
            attempt = {"plan_sha256": request.plan_sha256, "invocation_id": request.invocation_id,
                       "tenant_id": request.entra_tenant_id, "bus_object_id": request.object_id}
            plan, (_, _, finish), _ = plan_for(f.plan.raw(), f.plan.cfg)
            wire = sidecar.bridge.configuration(("publish", "a", f.plan.cfg["bus_host"], request.client_id), {})
            valid = {"version": 1, "deadline_unix_ms": NOW * 1000 + 1500, "deadline_monotonic_ns": 2_000_000_000,
                     "bus": {"token": f.token(request), "expires_on": NOW + 1800}}
            with f.broker_env(), patch.object(sidecar, "time", SimpleNamespace(
                time_ns=lambda: NOW * 10**9, monotonic_ns=lambda: 500_000_000,
            )):
                def check_frame(frame):
                    return sidecar._held_grant(P2.json_bytes(frame) + b"\n", attempt, plan, finish, wire, request.role)

                self.assertEqual(check_frame(valid)[0], f.access(request))
                for bad in (
                    valid | {"db": valid["bus"]},
                    valid | {"bus": valid["bus"] | {"expires_on": NOW + 1801}},
                    valid | {"deadline_unix_ms": NOW * 1000 - 1},
                    valid | {"bus": valid["bus"] | {"token": f.token(f.writer_scope.request("receiver_client_id", 2))}},
                ):
                    with self.assertRaises(Rejected):
                        check_frame(bad)


class HeldSidecarTests(unittest.IsolatedAsyncioTestCase):
    async def test_run_held_rejects_replaced_endpoint_and_requires_sealed_ca_before_grant(self):
        for case in ("changed-ip", "missing-ca", "valid"):
            with workspace() as path, self.subTest(case=case):
                f = BrokerFixture(path)
                plan = f.plan.raw()
                cfg = f.plan.cfg
                request = f.writer_scope.request("sender_client_id", 2)
                work = path / f"{f.key}-publish"
                work.mkdir(mode=0o700)
                attempt = {"action": "publish", "plan_sha256": P2.digest(plan), "ordinal": 1, "key": f.key,
                           "sequence": None, "uid": f.binding.worker_uid, "cgroup": f.binding.cgroup,
                           "invocation_id": request.invocation_id, "tenant_id": request.entra_tenant_id,
                           "bus_object_id": request.object_id, "bus_ca_sha256": P2.digest(PLATFORM_SIZED_TRUST)}
                config = cfg | ({"bus_ip": "10.66.0.71"} if case == "changed-ip" else {})
                sealed(work / "plan.json", plan)
                sealed(work / "p2-config.json", P2.json_bytes(config))
                sealed(work / "broker-attempt.json", P2.json_bytes(attempt))
                if case != "missing-ca":
                    sealed(work / "bus-ca.pem", PLATFORM_SIZED_TRUST)
                source, output, access, tls = BytesIO(b"grant\n"), BytesIO(), object(), object()
                argv = ("publish", "a", cfg["bus_host"], request.client_id)
                with (patch.object(sidecar, "sys", SimpleNamespace(platform="linux",
                                                                  stdout=SimpleNamespace(buffer=output))),
                      patch.dict(os.environ, {}, clear=True), patch.object(Path, "cwd", return_value=work),
                      patch.object(sidecar, "_pipe"), patch.object(sidecar, "_PipeLines", return_value=source),
                      patch.object(sidecar, "protected_runtime"), patch.object(sidecar, "utc_now", return_value=START),
                      patch.object(P2, "network", side_effect=AssertionError("no resolver")) as dns,
                      patch.object(sidecar, "_bus_tls", return_value=tls) as trust,
                      patch.object(sidecar, "_held_grant", return_value=(
                          access, time.monotonic_ns() + 10**9, time.time_ns() + 10**9,
                      )) as grant, patch.object(sidecar.signal, "setitimer"),
                      patch.object(sidecar, "_held_operation", new_callable=AsyncMock, return_value=0) as run):
                    if case == "valid":
                        self.assertEqual(await sidecar.run_held(argv), 0)
                        trust.assert_called_once_with(PLATFORM_SIZED_TRUST, P2.digest(PLATFORM_SIZED_TRUST))
                        grant.assert_called_once()
                        self.assertEqual(run.await_args.args[-3:], (access, cfg["bus_ip"], tls))
                    else:
                        rejected = (self.assertRaisesRegex(Rejected, "^p2-binding$") if case == "changed-ip" else
                                    self.assertRaises(FileNotFoundError))
                        with rejected:
                            await sidecar.run_held(argv)
                        self.assertEqual(output.getvalue(), b"")
                        grant.assert_not_called()
                        trust.assert_not_called()
                        run.assert_not_called()
                    dns.assert_not_called()

    async def test_sdk_session_records_one_send_and_never_uses_ambient_identity(self):
        with workspace() as path:
            f = BrokerFixture(path)
            request = f.writer_scope.request("sender_client_id", 2)
            argv = ["publish", "a", f.plan.cfg["bus_host"], request.client_id]
            wire = sidecar.bridge.configuration(argv, {})
            message_id, body = f.plan.p2.broker_event(f.key)
            outbound = P2.json_bytes({"op": "send", "message_id": message_id, "body": body.decode("ascii")}) + b"\n"
            source, output = BytesIO(outbound + outbound), BytesIO()
            source.remaining = lambda: 5
            journal_path = path / f"{f.key}-publish.jsonl"

            async def accept(*_, **_options):
                self.assertEqual(sidecar.decode(journal_path.read_bytes()), f.log[0])

            link = SimpleNamespace(send_messages=AsyncMock(side_effect=accept))
            client = SimpleNamespace(get_queue_sender=Mock(return_value=link), close=AsyncMock())
            sdk = SimpleNamespace(client=Mock(), credential=Mock(), message=Mock())
            tls = object()
            with (evidence_directory(path) as root, patch.object(sidecar.bridge, "load_sdk", return_value=sdk),
                  patch.dict(os.environ, {"EDI_DEPLOYMENT_PROFILE": "production-like"}),
                  patch.object(sidecar, "_held_bus_client", return_value=client) as bound):
                result = await sidecar._held_operation(root, "publish", f.key, None, wire, argv,
                                                       source, output, f.access(request), "10.66.0.70", tls)
            self.assertEqual(result, 1)
            self.assertEqual(output.getvalue(), b'{"status":"ready"}\n{"status":"ok"}\n{"status":"error","code":"protocol"}\n')
            self.assertEqual([decode(line) for line in journal_path.read_bytes().splitlines()], f.log[:2])
            sdk.credential.assert_not_called()
            sdk.client.assert_not_called()
            bound.assert_called_once()
            self.assertEqual(bound.call_args.args[2:], ("10.66.0.70", tls, source.remaining))
            link.send_messages.assert_awaited_once()
            client.close.assert_awaited_once()
