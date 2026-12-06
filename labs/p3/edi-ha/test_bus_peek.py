"""Verify the bounded Service Bus management request and WebSocket boundaries."""

import asyncio
from contextlib import AsyncExitStack, asynccontextmanager
from datetime import timedelta
import os
import shutil
import ssl
import unittest
from unittest.mock import AsyncMock, patch

import bus_peek as bus
from p2_evidence import Evidence, fixture_key
from test_private_progress import mutual_tls_fixtures
from test_watch import uid, workspace
from watch import utc_now


try:
    from aiohttp import web
    from azure.core.credentials import AccessToken
    from azure.servicebus import __version__ as sdk_version
    from azure.servicebus._pyamqp._encode import encode_frame, encode_payload
    from azure.servicebus._pyamqp._decode import decode_frame, decode_payload
    from azure.servicebus._pyamqp.endpoints import Source, Target
    from azure.servicebus._pyamqp.error import AMQPConnectionError
    from azure.servicebus._pyamqp.message import Message, Properties
    from azure.servicebus._pyamqp.performatives import (
        AttachFrame, BeginFrame, CloseFrame, FlowFrame, OpenFrame, SASLMechanism, SASLOutcome, TransferFrame,
    )
    from azure.servicebus._pyamqp.utils import amqp_int_value, amqp_long_value, amqp_timestamp_value
except ImportError:
    sdk_version = None


@unittest.skipUnless(sdk_version == bus._SDK_VERSION, "requires the pinned Service Bus SDK and aiohttp")
class PeekTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, {}, clear=True))
        self.run_id = uid(600)
        now = utc_now()
        self.start, self.deadline, self.finish = (
            now - timedelta(seconds=2), now + timedelta(seconds=3), now + timedelta(seconds=10),
        )
        self.host, self.ip = "isolated.servicebus.windows.net", "10.66.0.70"
        self.credential = AsyncMock()
        self.reads = bus._BusPeek({"bus_host": self.host, "bus_ip": self.ip},
                                  {"run_id": self.run_id, "sample_limit_s": 5}, self.start, self.finish, self.credential)
        self.entities = []
        self.client = AsyncMock()

        @asynccontextmanager
        async def open_management(host, ip, entity, credential, remaining):
            self.assertEqual((host, ip, credential), (self.host, self.ip, self.credential))
            self.assertGreater(remaining(), 0)
            self.entities.append(entity)
            yield self.client

        self.enterContext(patch.object(bus, "_management", open_management))

    def expected(self):
        return Evidence("a").broker_event(fixture_key(self.run_id, 1))

    def reply(self, seq=19, *, state=0, body=None):
        key, expected = self.expected()
        raw = bytearray()
        encode_payload(raw, Message(
            data=[expected if body is None else body], properties=Properties(message_id=key),
            message_annotations={
                b"x-opt-sequence-number": amqp_long_value(seq),
                b"x-opt-enqueued-time": amqp_timestamp_value(int(utc_now().timestamp() * 1000)),
                b"x-opt-message-state": amqp_int_value(state),
            },
        ))
        envelope = bytearray()
        encode_payload(envelope, Message(value={"messages": [{"message": bytes(raw)}]}))
        return 200, b"OK", decode_payload(memoryview(envelope))

    async def test_request_body_is_bounded_and_only_for_queue_management(self):
        self.client.mgmt_request_async.side_effect = [self.reply(), (204, b"No Content", Message())]
        row = await self.reads.provider_peek(1, deadline=self.deadline)
        self.assertEqual(row["sequence"], 19)
        self.assertEqual((row["message_id"], row["body_b64"]),
                         (self.expected()[0], bus.encoded(self.expected()[1])))
        calls = self.client.mgmt_request_async.await_args_list
        self.assertEqual(self.entities, ["outbox-a"])
        self.assertEqual(len(calls), 2)
        for args, start in zip(calls, (1, 20), strict=True):
            wire = bytearray()
            encode_payload(wire, args.args[0])
            self.assertEqual(decode_payload(memoryview(wire)).value,
                             {b"from-sequence-number": start, b"message-count": 1})
            self.assertEqual(args.kwargs["operation"]["VALUE"], "com.microsoft:peek-message")
            self.assertEqual(args.kwargs["node"], b"outbox-a/$management")

    async def test_complete_read_requires_explicit_empty_after_first_message(self):
        for reply, reason in (
            (self.reply(20), "bus-peek-extra"),
            ((202, b"Accepted", Message()), "bus-peek-response"),
            ((204, b"No Content", Message(value={b"messages": []})), "bus-peek-response"),
        ):
            with self.subTest(reason=reason):
                self.client.mgmt_request_async.side_effect = [self.reply(), reply]
                with self.assertRaisesRegex(bus.ReadError, f"^{reason}$"):
                    await self.reads.provider_peek(1, deadline=self.deadline)
        for first, reason in ((self.reply(state=1), "bus-peek-identity"),
                              (self.reply(body=b"wrong"), "bus-peek-message")):
            with self.subTest(reason=reason):
                self.client.mgmt_request_async.side_effect = [first]
                with self.assertRaisesRegex(bus.ReadError, f"^{reason}$"):
                    await self.reads.provider_peek(1, deadline=self.deadline)

    async def test_empty_requires_both_entity_management_nodes(self):
        self.client.mgmt_request_async.side_effect = [(204, b"", Message()), (204, b"", Message())]
        result = await self.reads.closed_peeks(deadline=self.deadline)
        self.assertEqual(result["peek"], {"active": [], "dead_letter": []})
        self.assertEqual(self.entities, ["outbox-a", "outbox-a/$DeadLetterQueue"])
        self.assertEqual([call.kwargs["node"] for call in self.client.mgmt_request_async.await_args_list],
                         [b"outbox-a/$management", b"outbox-a/$DeadLetterQueue/$management"])


@unittest.skipUnless(sdk_version == bus._SDK_VERSION and shutil.which("openssl") and ssl.HAS_TLSv1_3,
                     "requires the pinned Service Bus SDK and OpenSSL TLS 1.3")
class WebSocketTests(unittest.IsolatedAsyncioTestCase):
    host, ip = "isolated.servicebus.windows.net", "10.66.0.70"

    @asynccontextmanager
    async def local_service(self, handler):
        names, targets = [], []
        app = web.Application()
        app.router.add_get(bus._PATH, handler)
        loop = asyncio.get_running_loop()
        connect = loop.sock_connect
        async with AsyncExitStack() as stack:
            runner = web.AppRunner(app)
            await runner.setup()
            stack.push_async_callback(runner.cleanup)
            files = stack.enter_context(workspace())
            mutual_tls_fixtures(files, "unused.test", self.host)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
            context.load_cert_chain(files / "observer.pem", files / "observer.key")
            context.set_servername_callback(lambda _, name, _ctx: names.append(name))
            site = web.TCPSite(runner, "127.0.0.1", 0, ssl_context=context)
            await site.start()
            port = runner.addresses[0][1]

            async def mapped(sock, address):
                targets.append(address)
                self.assertEqual(address, (self.ip, 443))
                await connect(sock, ("127.0.0.1", port))

            client_tls = ssl.create_default_context(cafile=files / "ca.pem")
            with (patch.object(ssl, "create_default_context", return_value=client_tls),
                  patch.object(loop, "sock_connect", mapped), patch.dict(os.environ, {}, clear=True)):
                yield names, targets

    async def test_management_transport_dials_only_pinned_address_and_refuses_redirect(self):
        seen, protocols = [], []

        async def upgrade(request):
            seen.append((request.method, request.path, request.host,
                         request.transport.get_extra_info("ssl_object").version(), request.headers.get("Authorization")))
            if len(seen) == 2:
                raise web.HTTPFound(location=f"https://{self.host}/unexpected")
            ws = web.WebSocketResponse(protocols=("AMQPWSB10",), compress=False)
            await ws.prepare(request)
            protocols.append(await ws.receive_bytes(timeout=2))
            return ws

        credential = AsyncMock()
        async with self.local_service(upgrade) as (names, targets), asyncio.timeout(3):
            for error in (AMQPConnectionError, bus.ReadError):
                with self.assertRaises(error):
                    async with bus._management(self.host, self.ip, "outbox-a", credential, lambda: 2):
                        self.fail("closed or redirected WebSocket cannot open management")
        credential.get_token.assert_not_awaited()
        self.assertEqual(protocols, [b"AMQP\x03\x01\x00\x00"])
        self.assertEqual(seen, [("GET", bus._PATH, self.host, "TLSv1.3", None)] * 2)
        self.assertEqual(names, [self.host] * 2)
        self.assertEqual(targets, [(self.ip, 443)] * 2)

    async def test_real_sdk_exchanges_only_cbs_and_management_links(self):
        attached, requests = [], []
        token = "synthetic-only"
        opened = utc_now()
        run_id = uid(600)
        name, body = Evidence("a").broker_event(fixture_key(run_id, 1))
        connections = iter((("outbox-a", (1, 20)), ("outbox-a", (1,)), ("outbox-a/$DeadLetterQueue", (1,))))

        async def peer(request):
            entity, sequence_requests = next(connections)
            sequences = iter(sequence_requests)
            management = (entity + "/$management").encode("ascii")
            ws = web.WebSocketResponse(protocols=("AMQPWSB10",), compress=False)
            await ws.prepare(request)

            async def send(frame, channel=0, kind=b"\0"):
                header, payload = encode_frame(frame, kind)
                await ws.send_bytes(header + channel.to_bytes(2, "big") + payload)

            async def read():
                raw = memoryview(await ws.receive_bytes(timeout=2))
                self.assertEqual(len(raw), int.from_bytes(raw[:4], "big"))
                return int.from_bytes(raw[6:8], "big"), *decode_frame(raw[8:])

            for header, sasl in ((b"AMQP\x03\x01\x00\x00", True), (b"AMQP\x00\x01\x00\x00", False)):
                self.assertEqual(await ws.receive_bytes(timeout=2), header)
                await ws.send_bytes(header)
                if sasl:
                    await send(SASLMechanism([b"ANONYMOUS"]), kind=b"\x01")
                    _, op, fields = await read()
                    self.assertEqual((op, fields[0], fields[2]), (0x41, b"ANONYMOUS", self.host.encode("ascii")))
                    await send(SASLOutcome(0, None), kind=b"\x01")
            links, transfers = {}, 0
            while True:
                channel, op, fields = await read()
                if op == 0x10:
                    await send(OpenFrame("fixture", None, 8192, 15, None, None, None, None, None, None))
                elif op == 0x11:
                    await send(BeginFrame(channel, 1, 128, 128, 15, None, None, None), channel)
                elif op == 0x12:
                    link_name, handle, role, _, _, source, target, *_ = fields
                    node = (source if role else target)[0]
                    self.assertIn(node, (b"$cbs", management))
                    attached.append((node, role))
                    links[node, role] = handle
                    await send(AttachFrame(link_name, handle, not role, None, None, Source(source[0]), Target(target[0]),
                                           None, None, 0 if role else None, None, None, None, None), channel)
                    if not role:
                        await send(FlowFrame(1, 128, 1 + transfers, 128, handle, 0, 4), channel)
                elif op == 0x14:
                    transfers += 1
                    message = decode_payload(fields[11])
                    props = message.application_properties
                    node = next(node for (node, role), handle in links.items() if not role and handle == fields[0])
                    requests.append((node, props[b"operation"]))
                    reply_value = None
                    if node == b"$cbs":
                        self.assertEqual(message.value, token.encode("ascii"))
                        self.assertEqual(props[b"name"], f"sb://{self.host}/{entity}".encode("ascii"))
                        status = {"status-code": 200}
                    else:
                        sequence = next(sequences)
                        self.assertEqual(message.value, {b"from-sequence-number": sequence, b"message-count": 1})
                        status = {"statusCode": 200 if sequence_requests == (1, 20) and sequence == 1 else 204}
                        if status["statusCode"] == 200:
                            encoded = bytearray()
                            encode_payload(encoded, Message(
                                properties=Properties(message_id=name), data=[body], message_annotations={
                                    b"x-opt-sequence-number": amqp_long_value(19),
                                    b"x-opt-enqueued-time": amqp_timestamp_value(int(opened.timestamp() * 1000)),
                                    b"x-opt-message-state": amqp_int_value(0),
                                },
                            ))
                            reply_value = {"messages": [{"message": bytes(encoded)}]}
                    payload = bytearray()
                    encode_payload(payload, Message(
                        properties=Properties(correlation_id=message.properties.message_id),
                        application_properties=status, value=reply_value,
                    ))
                    await send(TransferFrame(handle=links[node, True], delivery_id=transfers,
                                             delivery_tag=bytes([transfers]), settled=True, payload=payload), channel)
                elif op == 0x18:
                    self.assertEqual(list(sequences), [])
                    await send(CloseFrame(None))
                    return ws
                else:
                    self.assertIn(op, (0x13, 0x15))

        credential = AsyncMock()
        credential.get_token.return_value = AccessToken(token, int(utc_now().timestamp()) + 3600)
        finish = opened + timedelta(seconds=10)
        reads = bus._BusPeek({"bus_host": self.host, "bus_ip": self.ip},
                             {"run_id": run_id, "sample_limit_s": 5}, opened - timedelta(seconds=1), finish, credential)
        async with self.local_service(peer) as (names, targets), asyncio.timeout(6):
            row = await reads.provider_peek(1, deadline=finish)
            empty = await reads.closed_peeks(deadline=finish)
        self.assertEqual((row["message_id"], row["sequence"], row["body_b64"]), (name, 19, bus.encoded(body)))
        self.assertEqual(empty["peek"], {"active": [], "dead_letter": []})
        self.assertEqual([call.args for call in credential.get_token.await_args_list],
                         [("https://servicebus.azure.net//.default",)] * 3)
        main, dlq, peek = b"outbox-a/$management", b"outbox-a/$DeadLetterQueue/$management", b"com.microsoft:peek-message"
        self.assertCountEqual(attached, [(node, mode) for node in (b"$cbs", main, b"$cbs", main, b"$cbs", dlq)
                                         for mode in (False, True)])
        cbs = (b"$cbs", b"put-token")
        self.assertEqual(requests, [cbs, (main, peek), (main, peek), cbs, (main, peek), cbs, (dlq, peek)])
        self.assertEqual(names, [self.host] * 3)
        self.assertEqual(targets, [(self.ip, 443)] * 3)
