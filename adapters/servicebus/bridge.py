"""Single-queue Service Bus adapter speaking newline JSON on stdin/stdout.

The P2 worker runs on a private Azure VM with IMDS and a user-assigned managed
identity. The worker clears the child environment; ACA identity is not supported.
An already invocation-bound Python caller can supply its own role-specific
credential factory instead; the command-line interface still uses IMDS.
"""

import asyncio
from contextlib import AsyncExitStack
from dataclasses import dataclass
import json
import logging
import os
import re
import ssl
import sys
from types import SimpleNamespace
import uuid
import warnings


MAX_FRAME = 2048
MAX_MESSAGE_ID = 128
MAX_BODY = 256
IO_SECONDS = 10
WAIT_SECONDS = 5
# The pinned Service Bus SDK uses this exact scope, including the double slash.
SERVICE_BUS_SCOPE = "https://servicebus.azure.net//.default"
_USE_MANAGED_IDENTITY = object()
BUS_HOST = re.compile(
    r"[a-z][a-z0-9-]{4,48}[a-z0-9]"
    r"\.(?:servicebus\.windows\.net|z[0-9]{1,62}\.servicebus\.azure\.net)"
)
IDENTITY_OVERRIDES = {
    "IDENTITY_ENDPOINT", "IDENTITY_HEADER", "IDENTITY_SERVER_THUMBPRINT",
    "IMDS_ENDPOINT", "MSI_ENDPOINT", "MSI_SECRET", "AZURE_AUTHORITY_HOST",
    "AZURE_POD_IDENTITY_AUTHORITY_HOST", "AZURE_FEDERATED_TOKEN_FILE",
}


class Failure(Exception):
    pass


@dataclass(frozen=True)
class Config:
    role: str
    queue: str
    host: str
    client_id: str


def configuration(argv, environ):
    try:
        role, tenant, host, client_id = argv
        if role not in ("publish", "consume") or tenant not in ("a", "b"):
            raise ValueError
        if not BUS_HOST.fullmatch(host) or IDENTITY_OVERRIDES.intersection(environ):
            raise ValueError
        identity = uuid.UUID(client_id)
        if not identity.int or str(identity) != client_id:
            raise ValueError
    except ValueError:
        raise Failure("config") from None
    return Config(role, f"outbox-{tenant}", host, client_id)


def load_sdk():
    from azure.core.pipeline.transport import AioHttpTransport
    from azure.identity.aio import ManagedIdentityCredential
    from azure.servicebus import ServiceBusMessage, ServiceBusReceiveMode, TransportType
    from azure.servicebus.aio import ServiceBusClient
    from azure.servicebus.amqp import AmqpMessageBodyType

    return SimpleNamespace(
        transport=AioHttpTransport,
        credential=ManagedIdentityCredential,
        client=ServiceBusClient,
        message=ServiceBusMessage,
        websocket=TransportType.AmqpOverWebsocket,
        peek_lock=ServiceBusReceiveMode.PEEK_LOCK,
        data=AmqpMessageBodyType.DATA,
    )


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def request_object(line):
    if len(line) > MAX_FRAME or not line.endswith(b"\n"):
        raise Failure("protocol")
    try:
        request = json.loads(line.decode("utf-8"), object_pairs_hook=unique_object)
        if not isinstance(request, dict):
            raise ValueError
    except (ValueError, RecursionError):
        raise Failure("protocol") from None
    return request


def utf8(text, limit, *, nonempty=False):
    if not isinstance(text, str) or (nonempty and not text):
        raise ValueError
    raw = text.encode("utf-8")
    if len(raw) > limit:
        raise ValueError
    return raw


def frame(status, **fields):
    raw = json.dumps(
        {"status": status, **fields}, ensure_ascii=False, separators=(",", ":"),
    ).encode("utf-8") + b"\n"
    if len(raw) > MAX_FRAME:
        raise ValueError
    return raw


def delivery_frame(message, data_type):
    try:
        if message.body_type != data_type:
            raise ValueError
        # Validate the SDK's public ID; pyamqp does not retain string vs. binary wire types here.
        message_id = message.message_id
        utf8(message_id, MAX_MESSAGE_ID, nonempty=True)
        body = message.body
        sections = (body,) if isinstance(body, bytes) else body
        payload = bytearray()
        has_section = False
        for section in sections:
            if not isinstance(section, bytes) or len(payload) + len(section) > MAX_BODY:
                raise ValueError
            payload.extend(section)
            has_section = True
        if not has_section:
            raise ValueError
        return frame("message", message_id=message_id, body=payload.decode("utf-8"))
    except (TypeError, ValueError):
        return frame("invalid")


class _ScopedCredential:
    def __init__(self, get_token, close):
        self._get_token = get_token
        self.close = close

    async def get_token(self, *scopes, **kwargs):
        if scopes != (SERVICE_BUS_SCOPE,):
            raise Failure("credential")
        try:
            return await self._get_token(*scopes, **kwargs)
        except Exception:
            # The SDK may log auth exceptions before the bridge maps them to a wire error.
            raise Failure("credential") from None


class Session:
    """Owns the client and credential for one publish or consume session.

    A trusted caller may pass a synchronous, non-blocking
    ``credential_factory(config, scope)`` returning a fresh async token
    credential (``get_token`` and ``close``) for the exact role, queue and host.
    The factory runs on the first valid request; ownership transfers on return,
    but the factory must clean up if it raises. Use ``async with session.resources``
    when driving a session directly. Explicit None is invalid, not a request for
    IMDS. The caller must enforce invocation and principal binding.
    """

    def __init__(self, config, sdk, *, credential_factory=_USE_MANAGED_IDENTITY):
        if config.role not in ("publish", "consume") or (
            credential_factory is not _USE_MANAGED_IDENTITY and not callable(credential_factory)
        ):
            raise Failure("config")
        self.config = config
        self.sdk = sdk
        self._credential_factory = credential_factory
        self.resources = AsyncExitStack()
        self.link = None
        self.pending = None

    def _new_credential(self):
        if self._credential_factory is not _USE_MANAGED_IDENTITY:
            try:
                credential = self._credential_factory(self.config, SERVICE_BUS_SCOPE)
                close = getattr(credential, "close", None)
                if not callable(close):
                    raise Failure("credential")
                self.resources.push_async_callback(close)
                get_token = getattr(credential, "get_token", None)
                if not callable(get_token):
                    raise Failure("credential")
                return _ScopedCredential(get_token, close)
            except Exception:
                raise Failure("credential") from None

        credential = self.sdk.credential(
            client_id=self.config.client_id,
            transport=self.sdk.transport(
                use_env_settings=False, connection_timeout=IO_SECONDS, read_timeout=IO_SECONDS,
            ),
            retry_total=0, permit_redirects=False, logging_enable=False,
        )
        self.resources.push_async_callback(credential.close)
        return credential

    def _new_client(self, credential):
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        return self.sdk.client(
            self.config.host, credential, transport_type=self.sdk.websocket,
            uamqp_transport=False, ssl_context=context, http_proxy=None,
            retry_total=0, try_timeout=IO_SECONDS, logging_enable=False,
        )

    def get_link(self):
        if self.link is not None:
            return self.link

        client = self._new_client(self._new_credential())
        self.resources.push_async_callback(client.close)
        options = dict(
            socket_timeout=IO_SECONDS, auth_timeout=IO_SECONDS, timeout=IO_SECONDS,
            auto_reconnect=False,
        )
        if self.config.role == "publish":
            self.link = client.get_queue_sender(self.config.queue, **options)
        else:
            # PEEK_LOCK with the pure Python transport waits for the broker's settlement outcome.
            self.link = client.get_queue_receiver(
                self.config.queue, receive_mode=self.sdk.peek_lock, prefetch_count=0,
                max_wait_time=WAIT_SECONDS, **options,
            )
        return self.link

    async def request(self, line):
        request = request_object(line)
        op = request.get("op")
        if self.config.role == "publish":
            if op != "send" or request.keys() != {"op", "message_id", "body"}:
                raise Failure("protocol")
            message_id = request["message_id"]
            try:
                utf8(message_id, MAX_MESSAGE_ID, nonempty=True)
                body = utf8(request["body"], MAX_BODY)
            except ValueError:
                raise Failure("protocol") from None
        elif (
            op not in ("receive", "complete", "dead_letter")
            or request.keys() != {"op"}
            or (op == "receive") != (self.pending is None)
        ):
            raise Failure("protocol")

        try:
            async with asyncio.timeout(IO_SECONDS):
                link = self.get_link()
                if op == "send":
                    message = self.sdk.message(body, message_id=message_id, content_type="application/json")
                    await link.send_messages(message, timeout=IO_SECONDS)
                elif op == "receive":
                    deliveries = await link.receive_messages(max_message_count=1, max_wait_time=WAIT_SECONDS)
                    if not deliveries:
                        return frame("empty")
                    (self.pending,) = deliveries
                    return delivery_frame(self.pending, self.sdk.data)
                else:
                    if op == "complete":
                        await link.complete_message(self.pending)
                    else:
                        await link.dead_letter_message(self.pending, reason="InvalidEdiEnvelope")
                    self.pending = None
        except Exception:
            raise Failure(op) from None
        return frame("ok")


def emit(output, raw):
    remaining = memoryview(raw)
    while remaining:
        written = output.write(remaining)
        if not written:
            raise OSError
        remaining = remaining[written:]
    output.flush()


async def run(argv, environ, source, output, *, credential_factory=_USE_MANAGED_IDENTITY, session_factory=None):
    """Run the same wire protocol and argv checks with optional explicit factories."""
    if environ.get("EDI_DEPLOYMENT_PROFILE") != "production-like":
        emit(output, frame("error", code="config"))
        return 1
    try:
        config = configuration(argv, environ)
        sdk = load_sdk()
        factory = Session if session_factory is None else session_factory
        session = factory(config, sdk, credential_factory=credential_factory)
    except Failure:
        emit(output, frame("error", code="config"))
        return 1
    except Exception:
        emit(output, frame("error", code="startup"))
        return 1

    emit(output, frame("ready"))
    result = 0
    try:
        while True:
            try:
                line = await asyncio.to_thread(source.readline, MAX_FRAME + 1)
                if not line:
                    break
                response = await session.request(line)
            except (Failure, OSError) as error:
                code = error.args[0] if isinstance(error, Failure) else "protocol"
                emit(output, frame("error", code=code))
                result = 1
                break
            emit(output, response)
    finally:
        try:
            async with asyncio.timeout(IO_SECONDS):
                await session.resources.aclose()
        except Exception:
            result = 1
    return result


if __name__ == "__main__":
    logging.disable(logging.CRITICAL)
    warnings.simplefilter("ignore")
    try:
        # Bypass stdout buffering so a disconnected pipe cannot log at interpreter shutdown.
        output = getattr(sys.stdout.buffer, "raw", sys.stdout.buffer)
        if sys.stdin.isatty() or sys.stdout.isatty():
            emit(output, frame("error", code="config"))
            exit_code = 1
        else:
            exit_code = asyncio.run(run(sys.argv[1:], os.environ, sys.stdin.buffer, output))
    except (OSError, KeyboardInterrupt):
        exit_code = 1
    raise SystemExit(exit_code)
