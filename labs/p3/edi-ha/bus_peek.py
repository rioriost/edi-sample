"""Management-only Service Bus Peek for the isolated v2 Tenant A observer."""

import asyncio
from contextlib import AsyncExitStack, asynccontextmanager
import os
import ssl
import time

from azure_reads import SDK_TIMEOUT, UNSAFE_ENV, ReadError, _Budget, _data_bytes, encoded, pinned_connector, require, utc
from p2_evidence import Evidence, P2, fixture_key
from watch import MAX_ATTEMPTS, time_utc, utc_now, wall_text


_SDK_VERSION = "7.15.0"
_QUEUE = "outbox-a"
_DLQ = "/$DeadLetterQueue"
_PATH = "/$servicebus/websocket"
_OPERATION = "com.microsoft:peek-message"
_FRAME_LIMIT = 8192
_CONNECTION_READ_LIMIT = 8 * _FRAME_LIMIT
_MESSAGE_LIMIT = 4096
_LAST_SEQUENCE = 2**63 - 1


@asynccontextmanager
async def _transport(host, ip, remaining):
    import aiohttp
    from azure.servicebus._pyamqp.aio._sasl_async import SASLWithWebSocket
    from yarl import URL

    url = URL(f"wss://{host}{_PATH}")
    tls = ssl.create_default_context()
    tls.minimum_version = tls.maximum_version = ssl.TLSVersion.TLSv1_3
    connector = pinned_connector(host, ip, tls, reason="bus-peek-peer")
    sent = False

    async def fixed_upgrade(request, handler):
        nonlocal sent
        require(not sent and request.method == "GET" and request.url == url
                and request.ssl is tls and request.server_hostname == host and request.proxy is None
                and "Authorization" not in request.headers, "bus-peek-upgrade")
        sent = True
        response = await handler(request)
        if response.status != 101:
            response.close()
            raise ReadError("bus-peek-upgrade")
        return response

    async with AsyncExitStack() as stack:
        session = await stack.enter_async_context(aiohttp.ClientSession(
            connector=connector, cookie_jar=aiohttp.DummyCookieJar(), trust_env=False, auto_decompress=False,
            middlewares=(fixed_upgrade,), timeout=aiohttp.ClientTimeout(total=None, connect=remaining()),
        ))

        class Transport(SASLWithWebSocket):
            _read_left = _CONNECTION_READ_LIMIT

            async def connect(self):
                max_wait = remaining()
                self.sock = await stack.enter_async_context(session.ws_connect(
                    url, protocols=("AMQPWSB10",), ssl=tls, server_hostname=host,
                    timeout=aiohttp.ClientWSTimeout(ws_receive=max_wait, ws_close=max_wait),
                    max_msg_size=_FRAME_LIMIT, autoclose=False, compress=0,
                ))
                require(self.sock.protocol == "AMQPWSB10", "bus-peek-subprotocol")
                self.connected = True

            async def _read(self, toread, buffer=None, **options):
                require(0 <= toread <= min(self._read_left, _FRAME_LIMIT), "bus-peek-frame")
                self._read_left -= toread
                data = await super()._read(toread, buffer, **options)
                if options.get("initial") and data[:4] != b"AMQP":
                    size = int.from_bytes(data[:4], "big")
                    require(8 <= size <= _FRAME_LIMIT and 2 <= data[4] <= size // 4, "bus-peek-frame")
                return data

            async def close(self):
                if self.sock is not None:
                    await self.sock.close()
                self.connected = False

        yield Transport


@asynccontextmanager
async def _management(host, ip, entity, credential, remaining):
    from azure.servicebus import __version__
    from azure.servicebus._common.constants import JWT_TOKEN_SCOPE
    from azure.servicebus._pyamqp.aio import AMQPClientAsync, Connection
    from azure.servicebus._pyamqp.aio._authentication_async import JWTTokenAuthAsync
    from azure.servicebus._pyamqp.constants import TransportType

    require(__version__ == _SDK_VERSION and entity in (_QUEUE, _QUEUE + _DLQ), "bus-peek-sdk")
    audience = f"sb://{host}/{entity}"

    async def get_token():
        remaining()
        return await credential.get_token(JWT_TOKEN_SCOPE)

    auth = JWTTokenAuthAsync(audience, audience, get_token)
    options = dict(transport_type=TransportType.AmqpOverWebsocket, network_trace=False,
                   max_frame_size=_FRAME_LIMIT, socket_timeout=SDK_TIMEOUT)
    async with _transport(host, ip, remaining) as transport:
        # Replace the unopened connection's transport, not a module-global SDK factory.
        conn = Connection(f"amqps://{host}{_PATH}", sasl_credential=auth.sasl, **options)
        conn._transport = transport(host, auth.sasl, port=443, socket_timeout=SDK_TIMEOUT)
        client = AMQPClientAsync(host, auth=auth, keep_alive_interval=0, **options)
        await conn.open()
        try:
            await client.open_async(connection=conn)
            yield client
        finally:
            await conn.close()


async def _peek_one(client, entity, start, remaining):
    from azure.servicebus import ServiceBusReceivedMessage
    from azure.servicebus._common.constants import MGMT_REQUEST_OP_TYPE_ENTITY_MGMT
    from azure.servicebus._pyamqp.message import Message, Properties
    from azure.servicebus._pyamqp.utils import amqp_long_value, amqp_string_value, amqp_uint_value
    from azure.servicebus._transport._pyamqp_transport import PyamqpTransport

    require(entity in (_QUEUE, _QUEUE + _DLQ)
            and type(start) is int and 1 <= start <= _LAST_SEQUENCE, "bus-peek-selector")
    seconds = remaining()
    node = entity + "/$management"
    request = Message(
        value={"from-sequence-number": amqp_long_value(start), "message-count": 1},
        properties=Properties(reply_to=node),
        application_properties={b"com.microsoft:server-timeout": amqp_uint_value(max(1, int(seconds * 1000)))},
    )
    status, _, reply = await client.mgmt_request_async(
        request, operation=amqp_string_value(_OPERATION),
        operation_type=amqp_string_value(MGMT_REQUEST_OP_TYPE_ENTITY_MGMT),
        node=node.encode("ascii"), timeout=seconds,
    )
    require(type(status) is int and isinstance(reply, Message)
            and reply.data is None and reply.sequence is None, "bus-peek-response")
    if status == 204:
        require(reply.value is None, "bus-peek-response")
        return None
    value = reply.value
    require(status == 200 and type(value) is dict and value.keys() == {b"messages"}, "bus-peek-response")
    rows = value[b"messages"]
    require(type(rows) is list and len(rows) == 1 and type(rows[0]) is dict and rows[0].keys() == {b"message"}
            and type(rows[0][b"message"]) is bytes and 0 < len(rows[0][b"message"]) <= _MESSAGE_LIMIT,
            "bus-peek-response")
    found, = PyamqpTransport.parse_received_message(
        reply, message_type=ServiceBusReceivedMessage, receiver=None, is_peeked_message=True,
    )
    require(type(found.sequence_number) is int and start <= found.sequence_number <= _LAST_SEQUENCE,
            "bus-peek-sequence")
    return found


class _BusPeek:
    """Short-lived granted adapter. It implements neither a data link nor settlement."""

    def __init__(self, cfg, plan, start, finish, credential):
        self._host, self._ip = cfg["bus_host"], cfg["bus_ip"]
        self._run_id, self._limit = plan["run_id"], plan["sample_limit_s"]
        self._start, self._finish = start, finish
        self._credential = credential

    @asynccontextmanager
    async def _window(self, deadline):
        require(not UNSAFE_ENV.intersection(key.lower() for key in os.environ), "environment")
        budget = _Budget(utc_now, self._start, self._finish, deadline, self._limit)
        end = time.monotonic() + budget.seconds

        def remaining():
            wall = time_utc(budget.at())
            seconds = min(end - time.monotonic(), (budget.stop - wall).total_seconds(), SDK_TIMEOUT)
            require(seconds > 0, "bus-peek-deadline")
            return seconds

        async with asyncio.timeout(budget.seconds):
            yield budget, remaining
            remaining()

    async def provider_peek(self, ordinal, *, deadline):
        from azure.servicebus import ServiceBusMessageState
        from azure.servicebus.amqp import AmqpMessageBodyType

        require(type(ordinal) is int and 1 <= ordinal <= MAX_ATTEMPTS, "bus-peek-selector")
        message_id, expected = Evidence("a").broker_event(fixture_key(self._run_id, ordinal))
        async with self._window(deadline) as (budget, remaining):
            async with _management(self._host, self._ip, _QUEUE, self._credential, remaining) as client:
                found = await _peek_one(client, _QUEUE, 1, remaining)
                require(found is not None and found.message_id == message_id
                        and found.state is ServiceBusMessageState.ACTIVE
                        and found.body_type is AmqpMessageBodyType.DATA and found.sequence_number < _LAST_SEQUENCE,
                        "bus-peek-identity")
                body = _data_bytes(found, len(expected))
                enqueued = found.enqueued_time_utc
                now = time_utc(budget.at())
                require(body == expected and utc(enqueued) and self._start <= enqueued <= now
                        and (found.expires_at_utc is None or now < found.expires_at_utc), "bus-peek-message")
                require(await _peek_one(client, _QUEUE, found.sequence_number + 1, remaining) is None,
                        "bus-peek-extra")
                return {"message_id": message_id, "body_type": "DATA", "body_b64": encoded(body),
                        "sequence": found.sequence_number, "enqueued_at": wall_text(enqueued),
                        "peeked_at": budget.at()}

    async def closed_peeks(self, *, deadline):
        async with self._window(deadline) as (budget, remaining):
            for entity in (_QUEUE, _QUEUE + _DLQ):
                async with _management(self._host, self._ip, entity, self._credential, remaining) as client:
                    require(await _peek_one(client, entity, 1, remaining) is None, "bus-peek-not-empty")
            return {"at": budget.at(), "peek": {"active": [], "dead_letter": []}}
