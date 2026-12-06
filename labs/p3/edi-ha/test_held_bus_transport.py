"""Loopback-only wire tests for the pinned Service Bus writer."""

import asyncio
from contextlib import AsyncExitStack, asynccontextmanager
from io import BytesIO
import logging
import os
import shutil
import socket
import ssl
import time
import unittest
from unittest.mock import patch

import evidence_bridge as sidecar
from p2_evidence import Evidence, P2, fixture_key
from test_private_progress import mutual_tls_fixtures
from test_watch import uid, workspace
from watch import Rejected, decode, evidence_directory
from writer_credential_channel import WriterAccessToken

try:
    import aiohttp
    from aiohttp import web
    from azure.servicebus import __version__ as sdk_version
    from azure.servicebus._pyamqp._decode import decode_frame, decode_payload
    from azure.servicebus._pyamqp._encode import encode_frame, encode_payload
    from azure.servicebus._pyamqp.endpoints import Source, Target
    from azure.servicebus._pyamqp.error import AMQPError
    from azure.servicebus._pyamqp.message import Header, Message, Properties
    from azure.servicebus._pyamqp.outcomes import Accepted, Rejected as RejectedOutcome
    from azure.servicebus._pyamqp.performatives import (
        AttachFrame, BeginFrame, CloseFrame, DetachFrame, DispositionFrame, FlowFrame, OpenFrame,
        SASLMechanism, SASLOutcome, TransferFrame,
    )
    from azure.servicebus._pyamqp.utils import amqp_long_value, amqp_timestamp_value
except ImportError:
    pinned_sdk = False
else:
    pinned_sdk = sdk_version == "7.15.0" and aiohttp.__version__ == "3.14.5"


@unittest.skipUnless(pinned_sdk and shutil.which("openssl") and ssl.HAS_TLSv1_3,
                     "requires the pinned SDKs and local OpenSSL TLS 1.3")
class HeldBusTests(unittest.IsolatedAsyncioTestCase):
    host, ip = "isolated.servicebus.windows.net", "10.66.0.70"
    key = fixture_key(uid(720), 1)
    sequence = 19

    def setUp(self):
        self.message_id, self.body = Evidence("a").broker_event(self.key)
        self.dials, self.names, self.upgrades, self.bearers = [], [], [], []
        self.attaches, self.transfers, self.settlements = [], [], []

    async def asyncSetUp(self):
        loop = asyncio.get_running_loop()
        self.addCleanup(loop.set_debug, loop.get_debug())
        loop.set_debug(False)  # Deliberately rejected local TLS handshakes are expected.
        for module in ("_base_handler_async", "_async_utils"):
            self.enterContext(patch.object(logging.getLogger(f"azure.servicebus.aio.{module}"), "disabled", True))

    @asynccontextmanager
    async def local_service(self, handler, *, name=None, version=ssl.TLSVersion.TLSv1_3, wrong_ca=False):
        errors = []

        async def upgrade(request):
            self.upgrades.append((
                request.host, request.path, request.transport.get_extra_info("ssl_object").version(),
                request.headers.get("Authorization"), request.headers.get("Sec-WebSocket-Protocol"),
            ))
            try:
                return await handler(request)
            except web.HTTPException:
                raise
            except Exception as error:
                errors.append(error)
                raise

        app = web.Application()
        app.router.add_get("/$servicebus/websocket", upgrade)
        loop = asyncio.get_running_loop()
        connect = loop.sock_connect
        async with AsyncExitStack() as stack:
            files = stack.enter_context(workspace())
            mutual_tls_fixtures(files, "unused.test", name or self.host)
            trusted = files
            if wrong_ca:
                trusted = stack.enter_context(workspace())
                mutual_tls_fixtures(trusted, "unused.test", self.host)
            raw = (trusted / "ca.pem").read_bytes()
            client_tls = sidecar._bus_tls(raw, P2.digest(raw))
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.maximum_version = context.minimum_version = version
            context.load_cert_chain(files / "observer.pem", files / "observer.key")
            context.set_servername_callback(lambda _, name, _ctx: self.names.append(name))
            runner = web.AppRunner(app)
            await runner.setup()
            stack.push_async_callback(runner.cleanup)
            site = web.TCPSite(runner, "127.0.0.1", 0, ssl_context=context)
            await site.start()
            port = runner.addresses[0][1]

            async def mapped(sock, address):
                self.dials.append(address)
                self.assertEqual(address, (self.ip, 443))
                await connect(sock, ("127.0.0.1", port))

            forbidden = AssertionError("ambient transport")
            with (patch.object(loop, "sock_connect", mapped),
                  patch.object(loop, "getaddrinfo", side_effect=forbidden) as resolve,
                  patch.object(socket, "getaddrinfo", side_effect=forbidden) as system_resolve,
                  patch.object(ssl, "create_default_context", side_effect=forbidden) as default_context,
                  patch.dict(os.environ, {"EDI_DEPLOYMENT_PROFILE": "production-like",
                                          "HTTPS_PROXY": "http://127.0.0.1:1",
                                          "SSL_CERT_FILE": str(files / "ca.pem")}, clear=True)):
                yield client_tls
            resolve.assert_not_called()
            system_resolve.assert_not_called()
            default_context.assert_not_called()
        if errors:
            raise errors[0]

    async def exchange(self, role, tls, *, ip=None):
        argv = (role, "a", self.host, uid(722 if role == "publish" else 723))
        wire = sidecar.bridge.configuration(argv, {})
        if role == "publish":
            raw = P2.json_bytes({"op": "send", "message_id": self.message_id, "body": self.body.decode()}) + b"\n"
            sequence = None
        else:
            raw = b'{"op":"receive"}\n{"op":"complete"}\n'
            sequence = self.sequence
        source, output = BytesIO(raw), BytesIO()
        limit = time.monotonic() + 4
        source.remaining = lambda: limit - time.monotonic()
        token = WriterAccessToken(f"synthetic-{role}", int(time.time()) + 3600)
        get_token = sidecar._HeldBusCredential.get_token

        async def track(cred, *scopes):
            self.bearers.append((role, scopes))
            return await get_token(cred, *scopes)

        with (workspace() as work, evidence_directory(work) as root,
              patch.object(sidecar._HeldBusCredential, "get_token", track)):
            result = await sidecar._held_operation(root, role, self.key, sequence, wire, argv,
                                                   source, output, token, ip or self.ip, tls)
            stages = [decode(line)["stage"] for line in (work / f"{self.key}-{role}.jsonl").read_bytes().splitlines()]
            return result, [decode(line) for line in output.getvalue().splitlines()[1:]], stages

    def protocol(self, operation, *, fault=None):
        data_node = f"amqps://{self.host}/outbox-a".encode()

        async def peer(request):
            ws = web.WebSocketResponse(protocols=("AMQPWSB10",), compress=False)
            await ws.prepare(request)

            async def send(frame, channel=0, kind=b"\0"):
                header, payload = encode_frame(frame, kind)
                await ws.send_bytes(header + channel.to_bytes(2, "big") + payload)

            async def read():
                raw = memoryview(await ws.receive_bytes(timeout=2))
                self.assertEqual(len(raw), int.from_bytes(raw[:4], "big"))
                return int.from_bytes(raw[6:8], "big"), *decode_frame(raw[8:])

            for header in (b"AMQP\x03\x01\x00\x00", b"AMQP\x00\x01\x00\x00"):
                self.assertEqual(await ws.receive_bytes(timeout=2), header)
                await ws.send_bytes(header)
                if header[4] == 3:
                    await send(SASLMechanism([b"ANONYMOUS"]), kind=b"\x01")
                    _, op, fields = await read()
                    self.assertEqual((op, fields[0], fields[2]), (0x41, b"ANONYMOUS", self.host.encode()))
                    await send(SASLOutcome(0, None), kind=b"\x01")
            handles, delivered, cbs = {}, False, False
            while True:
                channel, op, fields = await read()
                if op == 0x10:
                    self.assertEqual(fields[1], self.host.encode())
                    await send(OpenFrame("fixture", None, 32768, 15, None, None, None, None, None, None))
                elif op == 0x11:
                    await send(BeginFrame(channel, 1, 128, 128, 15, None, None, None), channel)
                elif op == 0x12:
                    name, handle, role, _, rcv_mode, source, target, *_ = fields
                    node = (source if role else target)[0]
                    self.attaches.append((operation, node, role))
                    self.assertIn(node, (b"$cbs", data_node))
                    handles[node, role] = handle
                    if node == data_node:
                        self.assertTrue(cbs)
                        self.assertEqual(role, operation == "consume")
                        if role:
                            self.assertEqual(rcv_mode, 1)
                    await send(AttachFrame(name, handle, not role, None, rcv_mode,
                                           Source(source[0]), Target(target[0]), None, None,
                                           0 if role else None, None, None, None, None), channel)
                    if not role:
                        await send(FlowFrame(1, 128, 1 + cbs, 128, handle, 0, 1), channel)
                elif op == 0x14:
                    message = decode_payload(fields[11])
                    outcome = Accepted()
                    if fields[0] == handles.get((b"$cbs", False)):
                        self.assertFalse(cbs)
                        cbs = True
                        props = message.application_properties
                        self.assertEqual((props[b"operation"], props[b"name"], message.value),
                                         (b"put-token", f"sb://{self.host}/outbox-a".encode(),
                                          f"synthetic-{operation}".encode()))
                        self.transfers.append((operation, "cbs"))
                        reply = bytearray()
                        encode_payload(reply, Message(
                            properties=Properties(correlation_id=message.properties.message_id),
                            application_properties={"status-code": 200},
                        ))
                        await send(TransferFrame(handle=handles[b"$cbs", True], delivery_id=1,
                                                 delivery_tag=b"cbs", settled=True, payload=reply), channel)
                    else:
                        self.assertEqual(fields[0], handles.get((data_node, False)))
                        self.assertFalse(fields[4])
                        self.assertEqual((message.properties.message_id, message.data), (self.message_id.encode(), [self.body]))
                        self.transfers.append((operation, "data"))
                        if fault == "busy":
                            outcome = RejectedOutcome(AMQPError(condition=b"com.microsoft:server-busy"))
                    await send(DispositionFrame(True, fields[1], None, True, outcome, None), channel)
                elif op == 0x13 and fields[4] == handles.get((data_node, True)) and (fields[6] or 0) > 0 and not delivered:
                    delivered = True
                    payload = bytearray()
                    encode_payload(payload, Message(
                        header=Header(delivery_count=0), data=[self.body], properties=Properties(message_id=self.message_id),
                        message_annotations={
                            b"x-opt-sequence-number": amqp_long_value(self.sequence),
                            b"x-opt-locked-until": amqp_timestamp_value(int((time.time() + 30) * 1000)),
                        },
                    ))
                    await send(TransferFrame(handle=fields[4], delivery_id=2, delivery_tag=b"1" * 16,
                                             settled=False, payload=payload), channel)
                elif op == 0x15 and fields[1] == 2:
                    self.assertEqual((fields[0], fields[3], set(fields[4])), (True, False, {"accepted"}))
                    self.settlements.append(operation)
                    if fault == "detach":
                        await send(DetachFrame(handles[data_node, True], True, None), channel)
                    else:
                        await send(DispositionFrame(False, 2, None, True, Accepted(), None), channel)
                elif op == 0x18:
                    await send(CloseFrame(None))
                    return ws
                else:
                    self.assertIn(op, (0x13, 0x15, 0x16, 0x17))

        return peer

    async def test_real_sdk_uses_separate_queue_links_and_confirmed_outcomes(self):
        for role, expected in (("publish", ["send-started", "sent"]), ("consume", ["received", "completed"])):
            async with self.local_service(self.protocol(role)) as tls:
                status, replies, stages = await self.exchange(role, tls)
            self.assertEqual((status, stages, replies[-1]), (0, expected, {"status": "ok"}))
        data = f"amqps://{self.host}/outbox-a".encode()
        self.assertCountEqual(self.attaches, [
            (role, node, is_receiver) for role in ("publish", "consume")
            for node, is_receiver in ((b"$cbs", False), (b"$cbs", True), (data, role == "consume"))
        ])
        self.assertEqual(self.transfers, [("publish", "cbs"), ("publish", "data"), ("consume", "cbs")])
        self.assertEqual(self.settlements, ["consume"])
        self.assertEqual(self.bearers, [(role, (sidecar.bridge.SERVICE_BUS_SCOPE,)) for role in ("publish", "consume")])
        self.assertEqual(self.dials, [(self.ip, 443)] * 2)
        self.assertEqual(self.names, [self.host] * 2)
        self.assertEqual(self.upgrades, [(self.host, "/$servicebus/websocket", "TLSv1.3", None, "AMQPWSB10")] * 2)

    async def test_broker_failure_does_not_repeat_send_or_fall_back_to_management(self):
        for role, fault, op, expected in (
            ("publish", "busy", "send", ["send-started"]),
            ("consume", "detach", "complete", ["received"]),
        ):
            async with self.local_service(self.protocol(role, fault=fault)) as tls:
                status, replies, stages = await self.exchange(role, tls)
            self.assertEqual((status, stages, replies[-1]), (1, expected, {"status": "error", "code": op}))
        self.assertEqual(self.dials, [(self.ip, 443)] * 2)
        self.assertEqual(self.transfers, [("publish", "cbs"), ("publish", "data"), ("consume", "cbs")])
        self.assertEqual(self.settlements, ["consume"])
        self.assertEqual(len(self.attaches), 6)

    async def test_bad_certificate_version_and_ip_do_not_reach_upgrade_or_cbs(self):
        async def forbidden(_request):
            self.fail("TLS admission must precede WebSocket upgrade")

        for options in ({"name": "wrong.test"}, {"wrong_ca": True}, {"version": ssl.TLSVersion.TLSv1_2}):
            with self.subTest(options=options):
                async with self.local_service(forbidden, **options) as tls:
                    self.assertEqual((await self.exchange("publish", tls))[0], 1)
        for ip in ("127.0.0.1", "10.66.0.67", "10.66.0.127", "::ffff:10.66.0.70"):
            async with self.local_service(forbidden) as tls:
                self.assertEqual((await self.exchange("publish", tls, ip=ip))[0], 1)
        self.assertEqual(self.dials, [(self.ip, 443)] * 3)
        self.assertEqual(self.upgrades, [])
        self.assertEqual(self.bearers, [])

    async def test_redirect_and_wrong_subprotocol_are_not_followed(self):
        async def redirect(_):
            raise web.HTTPFound(location="https://127.0.0.1:1/unexpected")

        async def wrong_protocol(request):
            ws = web.WebSocketResponse()
            await ws.prepare(request)
            self.assertEqual((await ws.receive(timeout=2)).type, aiohttp.WSMsgType.CLOSE)
            return ws

        with patch.object(logging.getLogger("aiohttp.websocket"), "disabled", True):
            for handler in (redirect, wrong_protocol):
                async with self.local_service(handler) as tls:
                    self.assertEqual((await self.exchange("publish", tls))[0], 1)
        self.assertEqual(len(self.upgrades), 2)
        self.assertEqual(self.dials, [(self.ip, 443)] * 2)
        self.assertEqual(self.bearers, [])

    async def test_stalled_upgrade_is_bounded_and_never_authenticates(self):
        release = asyncio.Event()

        async def stall(_request):
            await release.wait()
            return web.Response(status=503)

        async with self.local_service(stall) as tls:
            try:
                with patch.object(sidecar.bridge, "IO_SECONDS", 0.5):
                    self.assertEqual((await self.exchange("publish", tls))[0], 1)
            finally:
                release.set()
        self.assertEqual(len(self.upgrades), 1)
        self.assertEqual(self.dials, [(self.ip, 443)])
        self.assertEqual(self.bearers, [])

    def test_trust_asset_denies_wrong_pin_and_leaf_only(self):
        with workspace() as files:
            mutual_tls_fixtures(files, "unused.test", self.host)
            ca = (files / "ca.pem").read_bytes()
            leaf = (files / "observer.pem").read_bytes()
            for raw, pin in ((ca, "0" * 64), (leaf, P2.digest(leaf)), (b"", P2.digest(b""))):
                with self.assertRaisesRegex(Rejected, "^held-bus-ca$"):
                    sidecar._bus_tls(raw, pin)

    def test_trust_asset_loads_platform_sized_pem_and_rejects_oversize(self):
        with workspace() as files:
            mutual_tls_fixtures(files, "unused.test", self.host)
            ca = (files / "ca.pem").read_bytes()
            bundle = ca * (180_744 // len(ca) + 1)
            context = sidecar._bus_tls(bundle, P2.digest(bundle))
            self.assertEqual(context.cert_store_stats()["x509_ca"], 1)
            self.assertTrue(context.check_hostname)
            oversized = ca * (256 * 1024 // len(ca) + 1)
            with self.assertRaisesRegex(Rejected, "^held-bus-ca$"):
                sidecar._bus_tls(oversized, P2.digest(oversized))
