#!/usr/bin/env python3
"""Disposable P2 lab only; use a fresh --run-id for each VM invocation."""

from __future__ import annotations

import argparse
import asyncio
from contextlib import AsyncExitStack, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from ipaddress import IPv4Address, IPv4Network
import json
import logging
import os
import re
import socket
import ssl
import time
import uuid

try:
    from azure.core.pipeline.transport import AioHttpTransport
    from azure.identity.aio import ManagedIdentityCredential

    IDENTITY_SDK_AVAILABLE = True
except ImportError:
    IDENTITY_SDK_AVAILABLE = False

try:
    from azure.core.exceptions import HttpResponseError
    from azure.storage.blob.aio import BlobServiceClient

    BLOB_SDK_AVAILABLE = True
except ImportError:
    BLOB_SDK_AVAILABLE = False

try:
    from azure.servicebus import ServiceBusMessage, ServiceBusReceiveMode, TransportType
    from azure.servicebus.aio import ServiceBusClient
    from azure.servicebus.amqp import AmqpMessageBodyType
    from azure.servicebus.exceptions import ServiceBusAuthorizationError

    BUS_SDK_AVAILABLE = True
except ImportError:
    BUS_SDK_AVAILABLE = False


TENANTS = ("a", "b")
BLOB_ROLES = ("blob-writer", "blob-reader")
BUS_ROLES = ("bus-sender", "bus-receiver")
BLOB_CLIENT_KEYS = frozenset(f"{role}-{tenant}" for tenant in TENANTS for role in BLOB_ROLES)
BUS_CLIENT_KEYS = frozenset(f"{role}-{tenant}" for tenant in TENANTS for role in BUS_ROLES)
CLIENT_KEYS = BLOB_CLIENT_KEYS | BUS_CLIENT_KEYS
PE_NETWORK = IPv4Network("10.240.34.16/28")
BUS_ONLY_PE_NETWORK = IPv4Network("10.77.0.0/27")
BUS_ENDPOINT = re.compile(
    r"https://([a-z][a-z0-9-]{4,48}[a-z0-9]"
    r"\.(?:servicebus\.windows\.net|z[0-9]{1,62}\.servicebus\.azure\.net))(?::443)?/?"
)
UUID_PATTERN = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
IMDS_OVERRIDES = (
    "IDENTITY_ENDPOINT",
    "MSI_ENDPOINT",
    "IMDS_ENDPOINT",
    "AZURE_POD_IDENTITY_AUTHORITY_HOST",
    "AZURE_FEDERATED_TOKEN_FILE",
)
IO_SECONDS = 10
WAIT_SECONDS = 5
STAGE_SECONDS = 25
RUN_SECONDS = 420

BLOB_DENIALS = {(403, "AuthorizationPermissionMismatch")}
BLOB_CONFLICTS = {(409, "BlobAlreadyExists"), (412, "ConditionNotMet")}
SAFE_CODES = {
    "AuthenticationFailed", "AuthorizationFailure", "AuthorizationPermissionMismatch",
    "BlobAlreadyExists", "BlobNotFound", "ConditionNotMet", "ContainerNotFound",
    "InvalidAuthenticationInfo", "ResourceNotFound",
}
SAFE_STATUSES = {400, 401, 403, 404, 408, 409, 412, 429, 500, 502, 503, 504}
SAFE_CLASSES = {
    "ClientAuthenticationError", "CredentialUnavailableError", "HttpResponseError",
    "MessageLockLostError", "OperationTimeoutError", "ResourceExistsError",
    "ResourceModifiedError", "ResourceNotFoundError", "SSLCertVerificationError",
    "SSLError", "ServiceBusAuthenticationError", "ServiceBusAuthorizationError",
    "ServiceBusConnectionError", "ServiceBusError", "ServiceBusServerBusyError",
    "ServiceRequestError", "ServiceResponseError", "TimeoutError", "gaierror",
}


class GateFailure(Exception):
    def __init__(self, stage: str, reason: str, error: Exception | None = None):
        self.stage, self.reason, self.error = stage, reason, error
        super().__init__(stage, reason)


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise GateFailure("", reason)


@dataclass(frozen=True)
class PrivateEndpoint:
    host: str
    ip: str


@dataclass(frozen=True)
class Config:
    blob: PrivateEndpoint | None
    bus: PrivateEndpoint | None
    client_ids: dict[str, str]
    run_id: str
    trace_bus_operations: bool = False

    @property
    def marker(self) -> str:
        if self.blob is None:
            return "P2_SERVICE_BUS_ONLY"
        return "P2_BLOB_ONLY" if self.bus is None else "P2_MESSAGING"


class QuietParser(argparse.ArgumentParser):
    def error(self, message):
        raise GateFailure("input", "InvalidArguments")


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def client_ids(raw: str, expected: frozenset[str] = CLIENT_KEYS) -> dict[str, str]:
    try:
        if len(raw) > 2048:
            raise ValueError
        parsed = json.loads(raw, object_pairs_hook=unique_object)
        if not isinstance(parsed, dict) or parsed.keys() != expected:
            raise ValueError
        result = {}
        for key, value in parsed.items():
            if not isinstance(value, str) or not UUID_PATTERN.fullmatch(value):
                raise ValueError
            identity = uuid.UUID(value)
            if not identity.int:
                raise ValueError
            result[key] = str(identity)
        if len(set(result.values())) != len(expected):
            raise ValueError
        return result
    except (ValueError, RecursionError):
        raise GateFailure("input", "InvalidClientIds") from None


def pe_ip(value: str, network: IPv4Network = PE_NETWORK) -> str:
    try:
        ip = IPv4Address(value)
        if network.network_address + 4 <= ip < network.broadcast_address:
            return str(ip)
    except ValueError:
        pass
    raise GateFailure("input", "InvalidPrivateEndpointIp")


def parse_args(argv=None) -> Config:
    parser = QuietParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--blob-only", action="store_true", help="Run the Blob stages without Service Bus")
    mode.add_argument("--service-bus-only", action="store_true", help="Run the standalone Service Bus stages")
    parser.add_argument("--trace-bus-operations", action="store_true", help="Trace standalone Service Bus operations")
    parser.add_argument("--storage", metavar="ACCOUNT", help="Required unless --service-bus-only")
    parser.add_argument("--bus-endpoint", metavar="HTTPS_ARM_ENDPOINT", help="Required unless --blob-only")
    parser.add_argument("--blob-ip", metavar="IP", help="Required unless --service-bus-only")
    parser.add_argument("--bus-ip", metavar="IP", help="Required unless --blob-only")
    parser.add_argument("--client-ids-json", required=True, metavar="JSON_OBJECT")
    parser.add_argument("--run-id", required=True, metavar="HEX32")
    args = parser.parse_args(argv)
    if args.trace_bus_operations and not args.service_bus_only:
        raise GateFailure("input", "UnexpectedBusTrace")
    blob = None
    if args.service_bus_only:
        if args.storage is not None or args.blob_ip is not None:
            raise GateFailure("input", "UnexpectedBlobArguments")
    else:
        if args.storage is None or args.blob_ip is None:
            raise GateFailure("input", "InvalidArguments")
        if not re.fullmatch(r"[a-z0-9]{3,24}", args.storage):
            raise GateFailure("input", "InvalidStorageAccount")
        blob = PrivateEndpoint(f"{args.storage}.blob.core.windows.net", pe_ip(args.blob_ip))

    bus = None
    if args.blob_only:
        if args.bus_endpoint is not None or args.bus_ip is not None:
            raise GateFailure("input", "UnexpectedBusArguments")
    else:
        if args.bus_endpoint is None or args.bus_ip is None:
            raise GateFailure("input", "InvalidArguments")
        endpoint = BUS_ENDPOINT.fullmatch(args.bus_endpoint)
        if not endpoint:
            raise GateFailure("input", "InvalidBusEndpoint")
        host = endpoint[1]
        if args.service_bus_only and not re.fullmatch(r"sb-edidev-[a-z0-9]{13}", host.partition(".")[0]):
            raise GateFailure("input", "UnexpectedStandaloneNamespace")
        subnet = BUS_ONLY_PE_NETWORK if args.service_bus_only else PE_NETWORK
        bus = PrivateEndpoint(host, pe_ip(args.bus_ip, subnet))
    if not re.fullmatch(r"[0-9a-f]{32}", args.run_id):
        raise GateFailure("input", "InvalidRunId")
    if blob is not None and bus is not None and blob.ip == bus.ip:
        raise GateFailure("input", "DuplicatePrivateEndpointIp")
    expected = BLOB_CLIENT_KEYS if bus is None else BUS_CLIENT_KEYS if blob is None else CLIENT_KEYS
    return Config(blob, bus, client_ids(args.client_ids_json, expected), args.run_id, args.trace_bus_operations)


def blob_result(error: Exception) -> tuple[int | None, str | None]:
    if not isinstance(error, HttpResponseError):
        return None, None
    code = getattr(error, "error_code", None)
    if code is None and error.response is not None:
        code = error.response.headers.get("x-ms-error-code")
    if isinstance(code, Enum):
        code = code.value
    status = error.status_code
    return (
        status if type(status) is int and status in SAFE_STATUSES else None,
        code if isinstance(code, str) and code in SAFE_CODES else None,
    )


def blob_denied(error: Exception) -> bool:
    return blob_result(error) in BLOB_DENIALS


def blob_conflict(error: Exception) -> bool:
    return blob_result(error) in BLOB_CONFLICTS


def bus_denied(error: Exception) -> bool:
    return isinstance(error, ServiceBusAuthorizationError)


async def must_reject(operation, matches, reason: str) -> Exception:
    try:
        await operation()
    except Exception as error:
        if matches(error):
            return error
        raise
    raise GateFailure("", reason)


async def gate(config: Config, stage: str, operation, counts: str, seconds: int = STAGE_SECONDS) -> None:
    try:
        with bus_operation(stage if config.trace_bus_operations else None, "stage"):
            async with asyncio.timeout(seconds):
                result = await operation()
    except GateFailure as failure:
        raise GateFailure(stage, failure.reason, failure.error) from None
    except Exception as error:
        raise GateFailure(stage, "OperationFailed", error) from None
    evidence = f" {' '.join(error_fields(result))}" if isinstance(result, Exception) else ""
    print(f"{config.marker}_STAGE stage={stage} {counts}{evidence}", flush=True)


def verify_addresses(answers, expected_ip: str) -> None:
    require(
        bool(answers) and all(
            family == socket.AF_INET and address[0] == expected_ip for family, _, _, _, address in answers
        ),
        "DnsDoesNotMatchPrivateEndpoint",
    )


class PrivateDnsLoop(asyncio.SelectorEventLoop):
    """Recheck the system resolver's results when the SDKs open connections."""

    def __init__(self, config: Config):
        super().__init__()
        self.endpoints = {target.host: target.ip for target in (config.blob, config.bus) if target is not None}
        self.destinations = {(ip, 443) for ip in self.endpoints.values()} | {("169.254.169.254", 80)}

    async def getaddrinfo(self, host, port, **kwargs):
        expected_ip = self.endpoints.get(host)
        if expected_ip is None or port != 443:
            raise GateFailure("", "UnexpectedDnsLookup")
        async with asyncio.timeout(IO_SECONDS):
            answers = await super().getaddrinfo(host, port, **kwargs)
        verify_addresses(answers, expected_ip)
        return answers

    async def sock_connect(self, sock, address):
        require(sock.family == socket.AF_INET and address in self.destinations, "UnexpectedSocketDestination")
        await super().sock_connect(sock, address)


async def verify_network(host: str, expected_ip: str, context: ssl.SSLContext) -> None:
    loop = asyncio.get_running_loop()
    answers = await loop.getaddrinfo(host, 443, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
    verify_addresses(answers, expected_ip)
    _, writer = await asyncio.open_connection(
        expected_ip, 443, ssl=context, server_hostname=host, ssl_handshake_timeout=IO_SECONDS
    )
    try:
        tls = writer.get_extra_info("ssl_object")
        require(tls is not None and tls.version() in ("TLSv1.2", "TLSv1.3"), "UnexpectedTlsVersion")
    finally:
        # This handshake-only connection sends no application data; don't wait for peer close_notify.
        writer.transport.abort()


def transport() -> AioHttpTransport:
    return AioHttpTransport(
        use_env_settings=False, connection_timeout=IO_SECONDS, read_timeout=IO_SECONDS
    )


@dataclass
class BlobRequest:
    sent: bool = False


BLOB_REQUEST: ContextVar[BlobRequest | None] = ContextVar("blob_request", default=None)


if IDENTITY_SDK_AVAILABLE and BLOB_SDK_AVAILABLE:
    class BlobTransport(AioHttpTransport):
        async def send(self, request, **kwargs):
            # The Blob downloader can replay a failed body read even with retry_total=0.
            budget = BLOB_REQUEST.get()
            if budget is None or budget.sent:
                raise GateFailure("", "UnexpectedBlobRequestReplay")
            budget.sent = True
            return await super().send(request, **kwargs)


def make_credential(config: Config, role: str, tenant: str) -> ManagedIdentityCredential:
    return ManagedIdentityCredential(
        client_id=config.client_ids[f"{role}-{tenant}"],
        transport=transport(),
        retry_total=0,
        permit_redirects=False,
        logging_enable=False,
    )


def json_bytes(data: dict) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("ascii")


def envelope(tenant: str, key: str) -> dict[str, str]:
    return {"tenant": f"edi_tenant_{tenant}", "agreement": "order-v1", "message_key": key}


def blob_name(key: str) -> str:
    return f"p2-probe/{key}/order-v1.json"


def blob_client(service: BlobServiceClient, tenant: str, key: str):
    return service.get_blob_client(container=f"raw-{tenant}", blob=blob_name(key))


async def put(blob, raw: bytes) -> None:
    budget = BLOB_REQUEST.set(BlobRequest())
    try:
        async with asyncio.timeout(IO_SECONDS):
            await blob.upload_blob(raw, overwrite=False, timeout=IO_SECONDS)
    finally:
        BLOB_REQUEST.reset(budget)


async def read(blob, expected_size: int) -> bytes:
    budget = BLOB_REQUEST.set(BlobRequest())
    try:
        async with asyncio.timeout(IO_SECONDS):
            stream = await blob.download_blob(offset=0, length=expected_size + 1, timeout=IO_SECONDS)
            return await stream.readall()
    finally:
        BLOB_REQUEST.reset(budget)


async def prove_blob(writer, reader, body: bytes) -> None:
    await put(writer, body)
    await must_reject(lambda: put(writer, body), blob_conflict, "DuplicatePutAccepted")
    require(await read(writer, len(body)) == body, "ExistingBytesMismatch")
    await must_reject(lambda: put(writer, body + b"\n"), blob_conflict, "OverwriteAccepted")
    require(await read(reader, len(body)) == body, "ReaderBytesMismatch")


def bus_message(tenant: str, key: str) -> tuple[bytes, str]:
    data = envelope(tenant, key)
    return json_bytes(data), f"{data['tenant']}:{data['agreement']}:{key}"


def sender(client, tenant: str):
    return client.get_queue_sender(f"outbox-{tenant}", socket_timeout=IO_SECONDS)


def receiver(client, tenant: str):
    return client.get_queue_receiver(
        f"outbox-{tenant}",
        receive_mode=ServiceBusReceiveMode.PEEK_LOCK,
        prefetch_count=0,
        max_wait_time=WAIT_SECONDS,
        socket_timeout=IO_SECONDS,
    )


async def send(sender_link, body: bytes, message_id: str) -> None:
    await sender_link.send_messages(
        ServiceBusMessage(body, message_id=message_id, content_type="application/json"),
        timeout=IO_SECONDS,
    )


async def receive(receiver_link):
    return await receiver_link.receive_messages(max_message_count=1, max_wait_time=WAIT_SECONDS)


def verify_message(messages, body: bytes, message_id: str):
    require(len(messages) == 1, "ExpectedOneDelivery")
    message = messages[0]
    require(message.message_id == message_id, "UnexpectedMessageId")
    require(message.body_type == AmqpMessageBodyType.DATA, "UnexpectedMessageBodyType")
    data = message.body
    require((data if isinstance(data, bytes) else b"".join(data)) == body, "UnexpectedMessageBytes")
    require(
        type(message.sequence_number) is int and type(message.delivery_count) is int,
        "MissingDeliveryEvidence",
    )
    return message


@contextmanager
def bus_operation(stage: str | None, name: str):
    if stage is None:
        yield
        return
    prefix = f"P2_SERVICE_BUS_ONLY_OP stage={stage} op={name}"
    started = time.monotonic_ns()
    print(f"{prefix} phase=begin utc={datetime.now(UTC).isoformat(timespec='milliseconds')}", flush=True)
    yield
    elapsed_ms = (time.monotonic_ns() - started) // 1_000_000
    print(f"{prefix} phase=ok utc={datetime.now(UTC).isoformat(timespec='milliseconds')} "
          f"elapsed_ms={elapsed_ms}", flush=True)


class TracedBusLink:
    def __init__(self, link, stage: str, role: str):
        self.link, self.stage, self.role = link, stage, role

    async def __aenter__(self):
        with bus_operation(self.stage, f"{self.role}-open"):
            return await self.link.__aenter__()

    async def __aexit__(self, *exc):
        with bus_operation(self.stage, f"{self.role}-close"):
            return await self.link.__aexit__(*exc)


async def prove_bus(send_client, receive_client, tenant: str, key: str, *, trace_stage: str | None = None) -> None:
    body, message_id = bus_message(tenant, key)
    send_link = sender(send_client, tenant)
    async with (send_link if trace_stage is None else TracedBusLink(send_link, trace_stage, "sender")) as link:
        with bus_operation(trace_stage, "send"):
            await send(link, body, message_id)
        with bus_operation(trace_stage, "duplicate-send"):
            await send(link, body, message_id)

    receive_link = receiver(receive_client, tenant)
    async with (receive_link if trace_stage is None
                else TracedBusLink(receive_link, trace_stage, "receiver")) as link:
        with bus_operation(trace_stage, "receive"):
            first = verify_message(await receive(link), body, message_id)
        with bus_operation(trace_stage, "check-duplicate"):
            require(not await receive(link), "ConcurrentDuplicateDelivery")
        with bus_operation(trace_stage, "abandon"):
            async with asyncio.timeout(IO_SECONDS):
                await link.abandon_message(first)
        with bus_operation(trace_stage, "redelivery"):
            second = verify_message(await receive(link), body, message_id)
            require(
                second.sequence_number == first.sequence_number
                and second.delivery_count == first.delivery_count + 1,
                "RedeliveryEvidenceMismatch",
            )
        with bus_operation(trace_stage, "complete"):
            async with asyncio.timeout(IO_SECONDS):
                await link.complete_message(second)
        with bus_operation(trace_stage, "check-final-empty"):
            require(not await receive(link), "DeliveryAfterComplete")


async def denied_send(client, target: str, tenant: str, key: str) -> Exception:
    async def operation():
        async with sender(client, target) as link:
            await send(link, *bus_message(tenant, key))

    return await must_reject(operation, bus_denied, "UnexpectedSendAuthorization")


async def denied_receive(client, target: str) -> Exception:
    async def operation():
        # A successful receive-link attach is already unexpected authorization, even on an empty queue.
        async with receiver(client, target):
            pass

    return await must_reject(operation, bus_denied, "UnexpectedReceiveAuthorization")


async def probe(config: Config) -> None:
    if any(key in os.environ for key in IMDS_OVERRIDES):
        raise GateFailure("setup", "ManagedIdentityEndpointOverride")
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    blob, bus = config.blob, config.bus
    if blob is not None:
        await gate(config, "blob-network", lambda: verify_network(blob.host, blob.ip, context), "dns=1 tls=1")
    if bus is not None:
        await gate(config, "bus-network", lambda: verify_network(bus.host, bus.ip, context), "dns=1 tls=1")

    async with AsyncExitStack() as stack:
        blobs, buses = {}, {}
        for tenant in TENANTS:
            if blob is not None:
                for role in BLOB_ROLES:
                    credential = await stack.enter_async_context(make_credential(config, role, tenant))
                    blob_service = BlobServiceClient(
                        f"https://{blob.host}",
                        credential=credential,
                        transport=BlobTransport(
                            use_env_settings=False, connection_timeout=IO_SECONDS, read_timeout=IO_SECONDS
                        ),
                        retry_total=0, permit_redirects=False, logging_enable=False,
                    )
                    blobs[role, tenant] = await stack.enter_async_context(blob_service)
            if bus is not None:
                for role in BUS_ROLES:
                    credential = await stack.enter_async_context(make_credential(config, role, tenant))
                    client = ServiceBusClient(
                        bus.host, credential, transport_type=TransportType.AmqpOverWebsocket,
                        uamqp_transport=False, ssl_context=context, http_proxy=None,
                        retry_total=0, try_timeout=IO_SECONDS, logging_enable=False,
                    )
                    buses[role, tenant] = await stack.enter_async_context(client)

        key = config.run_id
        bodies = {tenant: json_bytes({**envelope(tenant, key), "amount": 42}) for tenant in TENANTS} if blob else {}
        if bus is not None:
            require(bus_message("a", key)[1] != bus_message("b", key)[1], "TenantMessageIdCollision")
        for tenant in TENANTS:
            if blob is not None:
                writer = blob_client(blobs["blob-writer", tenant], tenant, key)
                reader = blob_client(blobs["blob-reader", tenant], tenant, key)
                await gate(config, f"blob-{tenant}", lambda: prove_blob(writer, reader, bodies[tenant]),
                           "created=1 replay_rejected=1 exact=2 overwrite_rejected=1", seconds=70)
            if bus is not None:
                stage = f"bus-{tenant}"
                await gate(config, stage, lambda: prove_bus(
                    buses["bus-sender", tenant], buses["bus-receiver", tenant], tenant, key,
                    trace_stage=stage if config.trace_bus_operations else None,
                ), "accepted=2 unique=1 redelivered=1 completed=1 empty=2", seconds=75)

        for tenant, other in (("a", "b"), ("b", "a")):
            if blob is not None:
                blob_reader, blob_writer = blobs["blob-reader", tenant], blobs["blob-writer", tenant]
                await gate(config, f"blob-{tenant}-cross-read", lambda: must_reject(
                    lambda: read(blob_client(blob_reader, other, key), len(bodies[other])),
                    blob_denied, "UnexpectedCrossReadAuthorization"
                ), "denied=1")
                for client, target, label in ((blob_writer, other, "cross-write"), (blob_reader, tenant, "reader-write")):
                    negative_key = f"{key}-{tenant}-{label}"
                    negative_body = json_bytes({**envelope(tenant, negative_key), "amount": 42})
                    await gate(config, f"blob-{tenant}-{label}", lambda: must_reject(
                        lambda: put(blob_client(client, target, negative_key), negative_body),
                        blob_denied, "UnexpectedWriteAuthorization"
                    ), "denied=1")
            if bus is not None:
                bus_sender, bus_receiver = buses["bus-sender", tenant], buses["bus-receiver", tenant]
                await gate(config, f"bus-{tenant}-cross-send", lambda: denied_send(
                    bus_sender, other, tenant, f"{key}-{tenant}-cross-send"
                ), "denied=1")
                await gate(config, f"bus-{tenant}-cross-receive", lambda: denied_receive(bus_receiver, other),
                           "denied=1")
                await gate(config, f"bus-{tenant}-receiver-send", lambda: denied_send(
                    bus_receiver, tenant, tenant, f"{key}-{tenant}-receiver-send"
                ), "denied=1")
                await gate(config, f"bus-{tenant}-sender-receive", lambda: denied_receive(bus_sender, tenant),
                           "denied=1")


async def run(config: Config) -> None:
    async with asyncio.timeout(RUN_SECONDS):
        await probe(config)


def error_fields(error: Exception) -> list[str]:
    name = type(error).__name__
    fields = [f"error={name if name in SAFE_CLASSES else 'OtherError'}"]
    if BLOB_SDK_AVAILABLE:
        status, code = blob_result(error)
        if status is not None:
            fields.append(f"status={status}")
        if code is not None:
            fields.append(f"code={code}")
    return fields


def report_failure(failure: GateFailure, marker: str = "P2_MESSAGING") -> None:
    fields = [f"stage={failure.stage}", f"reason={failure.reason}"]
    if failure.error is not None:
        fields.extend(error_fields(failure.error))
    print(f"{marker}_NO_GO " + " ".join(fields), flush=True)


def main(argv=None) -> int:
    logging.disable(logging.CRITICAL)
    marker = "P2_MESSAGING"
    try:
        config = parse_args(argv)
        marker = config.marker
        if (not IDENTITY_SDK_AVAILABLE or (config.blob is not None and not BLOB_SDK_AVAILABLE)
                or (config.bus is not None and not BUS_SDK_AVAILABLE)):
            raise GateFailure("setup", "DependencyUnavailable")
        with asyncio.Runner(loop_factory=lambda: PrivateDnsLoop(config)) as runner:
            runner.run(run(config))
    except GateFailure as failure:
        report_failure(failure, marker)
        return 1
    except (Exception, KeyboardInterrupt) as error:
        report_failure(GateFailure("probe", "OperationFailed", error), marker)
        return 1
    print(f"{marker}_OK", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
