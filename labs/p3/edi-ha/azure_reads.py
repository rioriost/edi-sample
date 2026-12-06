"""Read-only guest suppliers for the dedicated EDI HA inventory.

Use the approved private runner with closed egress. DNS is checked before and
after SDK calls; the guest's private routing/egress policy is still required.
Capture provider_peek after confirmed publish and before starting the consumer.
ARM queue metrics are independently observed; this module never calls ARM.
"""

import asyncio
import base64
from contextlib import AsyncExitStack
from datetime import datetime, timedelta
import ipaddress
import os
import re
import socket
import ssl
from urllib.parse import parse_qsl, urlsplit

from arm_observer import ARM, PE_NET, SUBSCRIPTION
from inventory import ETAG
from p2_evidence import Evidence, P2, fixture_key
from watch import MAX_ATTEMPTS, SCOPE, plan_for, time_utc, utc_now, wall_text


PAGE_LIMIT = 8
PAGE_SIZE = MAX_ATTEMPTS + 1
SDK_TIMEOUT = 5
PLATFORM_CA_MAX_BYTES = 256 * 1024
QUEUE_API = "2024-01-01"
COUNTERS = {
    "active": "activeMessageCount",
    "dead_letter": "deadLetterMessageCount",
    "scheduled": "scheduledMessageCount",
    "transfer": "transferMessageCount",
    "transfer_dead_letter": "transferDeadLetterMessageCount",
}
UNSAFE_ENV = {key.lower() for key in P2.IDENTITY_OVERRIDES} | {
    "http_proxy", "https_proxy", "all_proxy", "ssl_cert_file", "ssl_cert_dir",
    "sslkeylogfile", "requests_ca_bundle", "curl_ca_bundle",
}


class ReadError(Exception):
    """Fixed, safe-to-report code only; never carries a provider response."""


def require(condition, code):
    if not condition:
        raise ReadError(code)


def utc(value):
    return isinstance(value, datetime) and value.utcoffset() == timedelta(0)


def encoded(value):
    return base64.b64encode(value).decode("ascii")


def validate_config(cfg):
    require(isinstance(cfg, dict) and cfg.keys() == P2.FIELDS
            and all(isinstance(value, str) for value in cfg.values()), "config")
    require(cfg["tenant"] in ("a", "b") and P2.DB_HOST.fullmatch(cfg["db_host"])
            and P2.BUS_HOST.fullmatch(cfg["bus_host"]), "config-host")
    ids = [cfg[key] for key in P2.FIELDS if key.endswith("_id")]
    require(all(map(P2.uuid_is_canonical, ids)) and len(ids) == len(set(ids)), "config-identity")
    peers = [ipaddress.IPv4Address(cfg[key]) for key in ("db_ip", "blob_ip", "bus_ip")]
    require(len(set(peers)) == 3 and all(
        PE_NET.network_address + 4 <= ip < PE_NET.broadcast_address for ip in peers
    ), "config-private-ip")


async def resolve(host, port):
    rows = await asyncio.get_running_loop().getaddrinfo(
        f"{host}.", port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP,
    )
    return {(row[0], row[4][0]) for row in rows}


def pinned_connector(host, ip, tls, *, reason):
    import aiohttp

    class Resolver(aiohttp.abc.AbstractResolver):
        async def resolve(self, name, port=0, family=socket.AF_INET):
            require((name, port, family) == (host, 443, socket.AF_INET), reason)
            return [{"hostname": host, "host": ip, "port": 443, "family": socket.AF_INET,
                     "proto": socket.IPPROTO_TCP, "flags": socket.AI_NUMERICHOST}]

        async def close(self):
            pass

    def exact_socket(info):
        family, kind, proto, _, addr = info
        require(family == socket.AF_INET and kind == socket.SOCK_STREAM and addr == (ip, 443), reason)
        return socket.socket(family, kind, proto)

    return aiohttp.TCPConnector(ssl=tls, family=socket.AF_INET, resolver=Resolver(),
                                use_dns_cache=False, socket_factory=exact_socket)


class _AzureSdk:
    def __init__(self, *, raw_reader=None, receiver=None):
        self._raw_reader, self._receiver = raw_reader, receiver

    async def container(self, stack, cfg, name):
        from azure.core.pipeline.transport import AioHttpTransport
        from azure.storage.blob.aio import ContainerClient

        identity = self._raw_reader
        if identity is None:
            identity = await P2.credential(stack, cfg["raw_reader_client_id"])
        return await stack.enter_async_context(ContainerClient(
            f"https://{cfg['storage_account']}.blob.core.windows.net", name, credential=identity,
            transport=AioHttpTransport(use_env_settings=False, connection_timeout=7, read_timeout=7),
            retry_total=0, permit_redirects=False, logging_enable=False,
        ))

    async def blob(self, stack, cfg, name, key):
        require(self._raw_reader is None, "sealed-list-only")
        return await P2.blob_client(stack, cfg, cfg["raw_reader_client_id"], name, key)

    async def bus(self, stack, cfg):
        if self._receiver is None:
            return await P2.bus_client(stack, cfg, "receiver_client_id")
        from azure.servicebus import TransportType
        from azure.servicebus.aio import ServiceBusClient

        tls = ssl.create_default_context()
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        return await stack.enter_async_context(ServiceBusClient(
            cfg["bus_host"], self._receiver, transport_type=TransportType.AmqpOverWebsocket,
            uamqp_transport=False, ssl_context=tls, http_proxy=None,
            retry_total=0, try_timeout=8, logging_enable=False,
        ))

    @staticmethod
    def if_match():
        from azure.core import MatchConditions

        return MatchConditions.IfNotModified

    @staticmethod
    def data_body():
        from azure.servicebus.amqp import AmqpMessageBodyType

        return AmqpMessageBodyType.DATA

    @staticmethod
    def dead_letter():
        from azure.servicebus import ServiceBusSubQueue

        return ServiceBusSubQueue.DEAD_LETTER


class _BoundBlobSdk:
    """Blob-only v2 SDK path. The endpoint and explicit grant have no fallbacks."""

    if_match = staticmethod(_AzureSdk.if_match)

    def __init__(self, credential):
        require(callable(getattr(credential, "get_token", None)), "blob-observer-credential")
        self._credential = credential

    async def _transport(self, stack, cfg, container, key=None):
        import aiohttp
        from azure.core.pipeline.transport import AioHttpTransport

        require(container == "raw-a" and (key is None or re.fullmatch(r"[a-f0-9]{64}", key)), "blob-observer-path")
        host = f"{cfg['storage_account']}.blob.core.windows.net"
        path = "/" + container if key is None else f"/{container}/{key}"

        class Transport(AioHttpTransport):
            remaining = 2 * PAGE_LIMIT if key is None else 1

            async def send(self, request, **options):
                target = urlsplit(request.url)
                require(self.remaining > 0 and request.method == "GET" and not request.data and not request.files
                        and (target.scheme, target.netloc, target.path, target.fragment) == ("https", host, path, "")
                        and not options.get("proxies") and not options.get("proxy")
                        and options.get("connection_verify", True) is True and not options.get("connection_cert")
                        and "ssl" not in options and "server_hostname" not in options, "blob-observer-request")
                params = parse_qsl(target.query, keep_blank_values=True, strict_parsing=True, max_num_fields=5)
                query = dict(params)
                require(len(params) == len(query), "blob-observer-request")
                if key is None:
                    marker = query.pop("marker", None)
                    require(query == {"restype": "container", "comp": "list", "maxresults": str(PAGE_SIZE),
                                      "timeout": str(SDK_TIMEOUT)}
                            and (marker is None or 0 < len(marker) <= 4096), "blob-observer-list")
                else:
                    require(query in ({}, {"timeout": str(SDK_TIMEOUT)})
                            and _header(request.headers, "if-match") is not None
                            and _header(request.headers, "x-ms-range") is not None, "blob-observer-range")
                self.remaining -= 1
                return await super().send(request, **options)

        tls = ssl.create_default_context()
        tls.minimum_version = ssl.TLSVersion.TLSv1_3
        connector = pinned_connector(host, cfg["blob_ip"], tls, reason="blob-observer-peer")
        session = await stack.enter_async_context(aiohttp.ClientSession(
            connector=connector, cookie_jar=aiohttp.DummyCookieJar(), trust_env=False, auto_decompress=False,
        ))
        return Transport(session=session, session_owner=False, use_env_settings=False,
                         connection_timeout=SDK_TIMEOUT, read_timeout=SDK_TIMEOUT)

    async def container(self, stack, cfg, name):
        from azure.storage.blob.aio import ContainerClient

        transport = await self._transport(stack, cfg, name)
        return await stack.enter_async_context(ContainerClient(
            f"https://{cfg['storage_account']}.blob.core.windows.net", name, credential=self._credential,
            transport=transport, retry_total=0, permit_redirects=False, logging_enable=False,
        ))

    async def blob(self, stack, cfg, name, key):
        from azure.storage.blob.aio import BlobClient

        transport = await self._transport(stack, cfg, name, key)
        return await stack.enter_async_context(BlobClient(
            f"https://{cfg['storage_account']}.blob.core.windows.net", name, key, credential=self._credential,
            transport=transport, retry_total=0, permit_redirects=False, logging_enable=False, max_single_get_size=4096,
        ))


class _Budget:
    def __init__(self, clock, start, finish, deadline, limit):
        self.clock = clock
        self.last = now = clock()
        require(utc(now) and utc(deadline) and start <= now < deadline <= finish, "deadline")
        self.stop = min(deadline, now + timedelta(seconds=limit))
        self.seconds = (self.stop - now).total_seconds()

    def at(self):
        now = self.clock()
        require(utc(now) and self.last <= now < self.stop, "deadline")
        self.last = now
        return wall_text(now)


def _header(headers, name):
    # Azure's real headers are case-insensitive; preserve that for simple
    # mappings as well, but never accept two conflicting wire observations.
    values = [value for key, value in headers.items() if key.lower() == name]
    return values[0] if len(values) == 1 else None


def _data_bytes(message, size):
    sections = (message.body,) if isinstance(message.body, bytes) else message.body
    body = bytearray()
    for number, chunk in enumerate(sections, 1):
        require(number <= 32 and isinstance(chunk, bytes) and len(body) + len(chunk) <= size, "bus-body")
        body.extend(chunk)
    return bytes(body)


class AzureReads:
    def __init__(self, plan_raw, cfg, *, sdk=None, resolver=resolve, clock=utc_now):
        """Only ``sdk``, ``resolver`` and ``clock`` are injectable; never override targets."""
        try:
            require(isinstance(plan_raw, bytes) and 0 < len(plan_raw) <= 8192, "plan")
            validate_config(cfg)
            self._cfg = cfg.copy()
            plan, (self._start, _, self._finish), _ = plan_for(plan_raw, self._cfg)
            require(plan["version"] == 1 or (sdk is not None and not isinstance(sdk, _AzureSdk)),
                    "legacy-azure-reads-plan")
            scope = SCOPE.fullmatch(plan["cluster_id"])
            require(scope[2] == SUBSCRIPTION, "subscription")
        except ReadError:
            raise
        except Exception:
            raise ReadError("plan-or-config") from None
        self._run_id = plan["run_id"]
        self._limit = plan["sample_limit_s"]
        self._p2 = Evidence(cfg["tenant"])
        self._container = f"raw-{cfg['tenant']}"
        self._queue = f"outbox-{cfg['tenant']}"
        self._blob_host = f"{cfg['storage_account']}.blob.core.windows.net"
        self._queue_id = (f"{scope[1]}/providers/Microsoft.ServiceBus/namespaces/"
                          f"{cfg['bus_host'].split('.')[0]}/queues/{self._queue}")
        self._sdk = _AzureSdk() if sdk is None else sdk
        self._live = isinstance(self._sdk, (_AzureSdk, _BoundBlobSdk))
        self._resolve = resolver
        self._clock = clock

    def _key(self, ordinal):
        require(type(ordinal) is int and 1 <= ordinal <= MAX_ATTEMPTS, "fixture-ordinal")
        return fixture_key(self._run_id, ordinal)

    async def _read(self, deadline, host, ip, operation):
        try:
            budget = _Budget(self._clock, self._start, self._finish, deadline, self._limit)
            require(not self._live or not UNSAFE_ENV.intersection(key.lower() for key in os.environ),
                    "environment")
            async with asyncio.timeout(budget.seconds):
                require(await self._resolve(host, 443) == {(socket.AF_INET, ip)}, "private-dns")
                async with AsyncExitStack() as stack:
                    result = await operation(stack, budget)
                require(await self._resolve(host, 443) == {(socket.AF_INET, ip)}, "private-dns")
                budget.at()
                return result
        except ReadError:
            raise
        except TimeoutError:
            raise ReadError("deadline") from None
        except Exception:
            raise ReadError("provider-read") from None

    async def blob_inventory(self, orders, *, deadline):
        """Return full unfiltered list/range-read/list supplier evidence."""
        require(type(orders) is int and 0 <= orders <= MAX_ATTEMPTS, "fixture-count")
        expected = {}
        for ordinal in range(1, orders + 1):
            body = P2.json_bytes(self._p2.order(self._key(ordinal)))
            expected[P2.digest(body)] = body

        async def collect(stack, budget):
            client = await self._sdk.container(stack, self._cfg.copy(), self._container)
            before = await self._list(client, expected, budget)
            reads = []
            for entry in before["items"]:
                # Close each object client before opening the next one.
                async with AsyncExitStack() as blob_stack:
                    blob = await self._sdk.blob(blob_stack, self._cfg.copy(), self._container, entry["name"])
                    reads.append(await self._range(blob, entry, expected[entry["name"]], budget))
            after = await self._list(client, expected, budget)
            require(before["items"] == after["items"], "blob-drift")
            return {"before": before, "reads": reads, "after": after}

        return await self._read(deadline, self._blob_host, self._cfg["blob_ip"], collect)

    @staticmethod
    async def _list(client, expected, budget):
        pages = client.list_blobs(
            results_per_page=PAGE_SIZE, timeout=SDK_TIMEOUT, permit_redirects=False,
        ).by_page()
        entries, tokens = {}, set()
        for _ in range(PAGE_LIMIT):
            page = await anext(pages, None)
            require(page is not None, "blob-incomplete")
            async for row in page:
                name, tag, size, kind = row.name, row.etag, row.size, row.blob_type
                require(isinstance(name, str) and name in expected and name not in entries
                        and isinstance(tag, str) and ETAG.fullmatch(tag)
                        and type(size) is int and size == len(expected[name]) and kind == "BlockBlob",
                        "blob-list")
                entries[name] = {"name": name, "etag": tag, "size": size, "kind": "BlockBlob"}
            token = pages.continuation_token
            if token is None or token == "":
                require(entries.keys() == expected.keys(), "blob-missing")
                return {"at": budget.at(), "next": None, "items": [entries[key] for key in sorted(entries)]}
            require(isinstance(token, str) and len(token) <= 4096 and token not in tokens, "blob-pagination")
            tokens.add(token)
            budget.at()
        raise ReadError("blob-page-bound")

    async def _range(self, blob, row, expected, budget):
        name, tag, size = row["name"], row["etag"], row["size"]
        observed = []
        sent = False

        def verify_request(request):
            target = urlsplit(request.url)
            requested_range = (_header(request.headers, "x-ms-range"), _header(request.headers, "range"))
            require(request.method == "GET" and target.scheme == "https"
                    and target.netloc == self._blob_host and target.path == f"/{self._container}/{name}"
                    and not target.fragment and target.query in ("", f"timeout={SDK_TIMEOUT}")
                    and _header(request.headers, "if-match") == tag
                    and [value for value in requested_range if value is not None] == [f"bytes=0-{size - 1}"],
                    "blob-range-request")

        def guard(pipeline):
            nonlocal sent
            require(not sent, "blob-range-repeated")
            verify_request(pipeline.http_request)
            sent = True

        def capture(response):
            verify_request(response.http_request)
            http = response.http_response
            headers = http.headers
            status, received = http.status_code, _header(headers, "etag")
            require(sent and not observed and type(status) is int and status == 206 and received == tag
                    and _header(headers, "content-range") == f"bytes 0-{size - 1}/{size}"
                    and _header(headers, "content-length") == str(size), "blob-range-response")
            observed.append({"http_status": status, "etag": received})

        downloader = await blob.download_blob(
            offset=0, length=size, etag=tag, match_condition=self._sdk.if_match(),
            max_concurrency=1, timeout=SDK_TIMEOUT, permit_redirects=False,
            raw_request_hook=guard, raw_response_hook=capture,
        )
        body = bytearray()
        async for chunk in downloader.chunks():
            require(isinstance(chunk, bytes) and 0 < len(chunk) <= size - len(body), "blob-range-body")
            body.extend(chunk)
        require(len(observed) == 1 and body == expected, "blob-range-body")
        return {"name": name, "if_match": tag, **observed[0], "body_b64": encoded(body), "at": budget.at()}

    async def provider_peek(self, ordinal, *, deadline):
        """Snapshot exact DATA from the main queue without acquiring a message lock."""
        message_id, expected = self._p2.broker_event(self._key(ordinal))

        async def collect(stack, budget):
            client = await self._sdk.bus(stack, self._cfg.copy())
            receiver = await stack.enter_async_context(
                client.get_queue_receiver(self._queue, prefetch_count=0, **P2.BUS_LINK),
            )
            messages = await receiver.peek_messages(max_message_count=2, sequence_number=1, timeout=SDK_TIMEOUT)
            require(isinstance(messages, list) and len(messages) == 1, "provider-peek")
            message = messages[0]
            sequence = message.sequence_number
            require(message.message_id == message_id and message.body_type == self._sdk.data_body()
                    and type(sequence) is int and 1 <= sequence < 2**63, "provider-identity")
            body = _data_bytes(message, len(expected))
            enqueued = message.enqueued_time_utc
            at = budget.at()
            require(body == expected, "provider-body")
            require(utc(enqueued) and self._start <= enqueued <= time_utc(at), "provider-time")
            return {"message_id": message.message_id, "body_type": "DATA", "body_b64": encoded(body),
                    "sequence": sequence, "enqueued_at": wall_text(enqueued), "peeked_at": at}

        return await self._read(deadline, self._cfg["bus_host"], self._cfg["bus_ip"], collect)

    async def closed_peeks(self, *, deadline):
        """Independently observe successful empty main and DLQ peeks, not counts."""
        async def collect(stack, budget):
            client = await self._sdk.bus(stack, self._cfg.copy())
            for options in ({}, {"sub_queue": self._sdk.dead_letter()}):
                receiver = await stack.enter_async_context(
                    client.get_queue_receiver(self._queue, prefetch_count=0, **P2.BUS_LINK, **options),
                )
                messages = await receiver.peek_messages(max_message_count=1, sequence_number=1, timeout=SDK_TIMEOUT)
                require(isinstance(messages, list) and not messages, "queue-peek-not-empty")
            return {"at": budget.at(), "peek": {"active": [], "dead_letter": []}}

        return await self._read(deadline, self._cfg["bus_host"], self._cfg["bus_ip"], collect)

    @property
    def queue_get_url(self):
        return f"{ARM}{self._queue_id}?api-version={QUEUE_API}"

    def project_queue_get(self, observation):
        """Pure projection of an independently captured exact ARM GET (no credentials or calls)."""
        try:
            require(isinstance(observation, dict)
                    and observation.keys() == {"method", "url", "http_status", "at", "body"}
                    and observation["method"] == "GET" and observation["url"] == self.queue_get_url
                    and type(observation["http_status"]) is int and observation["http_status"] == 200,
                    "arm-queue-get")
            at = time_utc(observation["at"])
            require(self._start <= at < self._finish, "arm-queue-time")
            body = observation["body"]
            require(body["id"].lower() == self._queue_id.lower() and body["name"] == self._queue
                    and body["type"].lower() == "microsoft.servicebus/namespaces/queues"
                    and body["properties"]["status"] == "Active", "arm-queue-resource")
            details = body["properties"]["countDetails"]
            metrics = {name: details[field] for name, field in COUNTERS.items()}
            require(all(type(value) is int and 0 <= value < 2**63 for value in metrics.values()),
                    "arm-queue-count")
            return {"at": observation["at"], "metrics": metrics}
        except ReadError:
            raise
        except Exception:
            raise ReadError("arm-queue-response") from None
