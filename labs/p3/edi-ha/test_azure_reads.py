"""Provider observation contracts exercised without network or Azure SDK imports."""

import asyncio
from contextlib import AsyncExitStack
from datetime import timedelta
import ipaddress
import os
import shutil
import socket
import ssl
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import azure_reads as azure
import inventory
from p2_evidence import P2, config_fingerprint
from test_private_progress import mutual_tls_fixtures
from test_watch import Fixture, START, uid, workspace
from watch import wall_text


RESOURCE = "Microsoft.ServiceBus/namespaces/queues"
TAG = '"0x8DE0A"'
NOW = START + timedelta(seconds=5)
END = START + timedelta(seconds=9)


async def items(rows):
    for row in rows:
        yield row


class Pages:
    def __init__(self, pages):
        self._pages = iter(pages)
        self.continuation_token = None

    def by_page(self):
        return self

    def __aiter__(self):
        return self

    async def __anext__(self):
        pair = next(self._pages, None)
        if pair is None:
            raise StopAsyncIteration
        rows, self.continuation_token = pair
        return items(rows)


class Receiver:
    def __init__(self, stub, sub_queue):
        self.stub = stub
        self.sub_queue = sub_queue

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        self.stub.calls.append(("receiver-closed", self.sub_queue))

    async def peek_messages(self, **kw):
        self.stub.calls.append(("peek", self.sub_queue, kw))
        value = self.stub.messages[self.sub_queue]
        if self.stub.block:
            await asyncio.Future()
        if isinstance(value, Exception):
            raise value
        return value


class Sdk:
    match, data, dlq = object(), object(), object()

    def __init__(self, cfg, p2, keys):
        self.calls = []
        self.cfg = cfg
        self.block = False
        self.bodies = {}
        self.messages = {None: [], self.dlq: []}
        self.request_patch = {}
        self.range_patch = {}
        self.body_patch = None
        self.hook = True
        self.repeat = False
        self.row = []
        for key in keys:
            body = P2.json_bytes(p2.order(key))
            name = P2.digest(body)
            self.bodies[name] = body
            self.row.append(SimpleNamespace(name=name, etag=TAG, size=len(body), blob_type="BlockBlob"))
        self.listings = iter([[(self.row, None)]] * 2)

    async def container(self, _stack, cfg, name):
        self.calls.append(("container", cfg["raw_reader_client_id"], name))
        return SimpleNamespace(list_blobs=self.list_blobs)

    def list_blobs(self, **kwargs):
        self.calls.append(("list", kwargs))
        return Pages(next(self.listings))

    async def blob(self, _stack, cfg, name, key):
        self.calls.append(("blob", cfg["raw_reader_client_id"], name, key))

        async def download(**kwargs):
            body = self.bodies[key]
            cb = kwargs.pop("raw_response_hook")
            guard = kwargs.pop("raw_request_hook")
            self.calls.append(("download", kwargs))
            length = len(body)
            response = SimpleNamespace(
                status_code=206,
                headers={"ETag": TAG, "content-Length": str(length), "content-range": f"bytes 0-{length-1}/{length}"},
            )
            request = SimpleNamespace(
                method="GET",
                url=f"https://{cfg['storage_account']}.blob.core.windows.net/{name}/{key}?timeout=5",
                headers={"If-Match": kwargs["etag"], "x-ms-range": f"bytes=0-{length-1}"},
            )
            request.__dict__.update(self.request_patch)
            guard(SimpleNamespace(http_request=request))
            if self.repeat:
                guard(SimpleNamespace(http_request=request))
            response.__dict__.update(self.range_patch)
            if self.hook:
                cb(SimpleNamespace(http_response=response, http_request=request))
            if self.body_patch is not None:
                body = self.body_patch
            return SimpleNamespace(chunks=lambda: items([body[:2], body[2:]]))

        return SimpleNamespace(download_blob=download)

    def if_match(self):
        return self.match

    async def bus(self, _stack, cfg):
        self.calls.append(("bus", cfg["receiver_client_id"], cfg["bus_host"]))
        return SimpleNamespace(get_queue_receiver=self.get_receiver)

    def get_receiver(self, queue, **kwargs):
        self.calls.append(("receiver", queue, kwargs))
        return Receiver(self, kwargs.get("sub_queue"))

    def data_body(self):
        return self.data

    def dead_letter(self):
        return self.dlq


class AzureReadTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.fixture = Fixture()
        cfg = self.fixture.cfg
        cluster = self.fixture.plan["cluster_id"]
        namespace = f"sb-edi-horizondb-p3-edi-ha-{azure.SUBSCRIPTION[:8]}"
        cfg.update(db_ip="10.66.0.68", blob_ip="10.66.0.69", bus_ip="10.66.0.70",
                   bus_host=f"{namespace}.z12.servicebus.azure.net")
        self.fixture.plan.update(cluster_id=cluster.replace(uid(702), azure.SUBSCRIPTION),
                                 config_sha256=config_fingerprint(cfg))
        self.dns_calls = []
        self.cfg = cfg
        self.keys = [self.fixture.key(ordinal) for ordinal in (1, 2)]

    async def dns(self, host, port):
        self.dns_calls.append((host, port))
        endpoint = self.cfg["bus_ip"] if host == self.cfg["bus_host"] else self.cfg["blob_ip"]
        return {(socket.AF_INET, endpoint)}

    def readers(self, orders=2, **kwargs):
        sdk = Sdk(self.cfg, self.fixture.p2, self.keys[:orders])
        options = {"resolver": self.dns, "clock": lambda: NOW, **kwargs}
        return sdk, azure.AzureReads(self.fixture.raw(), self.cfg, sdk=sdk, **options)

    async def test_complete_unfiltered_pagination_ranged_if_match_and_inventory_compatibility(self):
        sdk, reads = self.readers()
        a, b = sdk.row
        sdk.listings = iter([[([b], "marker-1"), ([a], None)], [([a, b], "")]])
        artifact = await reads.blob_inventory(2, deadline=END)
        self.assertEqual(inventory.blob_inventory(artifact, self.fixture.p2, self.keys, NOW, NOW),
                         [self.fixture.p2.raw_sha256(key) for key in self.keys])
        self.assertEqual(sdk.calls[0], ("container", self.cfg["raw_reader_client_id"], "raw-a"))
        self.assertEqual([call for call in sdk.calls if call[0] == "list"],
                         [("list", {"results_per_page": 33, "timeout": 5, "permit_redirects": False})] * 2)
        self.assertEqual(len([call for call in sdk.calls if call[0] == "download"]), 2)
        for _, identity, container, key in [call for call in sdk.calls if call[0] == "blob"]:
            self.assertEqual((identity, container), (self.cfg["raw_reader_client_id"], "raw-a"))
            self.assertIn(key, sdk.bodies)
        for _, kw in [call for call in sdk.calls if call[0] == "download"]:
            self.assertEqual((kw["offset"], kw["etag"], kw["match_condition"], kw["max_concurrency"]),
                             (0, TAG, sdk.match, 1))
        self.assertEqual(self.dns_calls, [(f"{self.cfg['storage_account']}.blob.core.windows.net", 443)] * 2)

    async def test_empty_blob_scope_is_observed_twice_not_assumed(self):
        sdk, reads = self.readers(orders=0)
        artifact = await reads.blob_inventory(0, deadline=END)
        self.assertEqual(artifact["reads"], [])
        self.assertEqual([call[0] for call in sdk.calls], ["container", "list", "list"])

    async def test_installed_blob_sdk_wire_contract_with_in_memory_transport(self):
        await self.blob_sdk_wire(bound=False)

    async def test_bound_blob_sdk_keeps_pinned_tls_and_rejects_mutation_before_transport(self):
        try:
            import aiohttp
            from azure.core.pipeline.transport import AioHttpTransport
        except (ModuleNotFoundError, ImportError):
            self.skipTest("requires the pinned Blob SDK and aiohttp transport")
        with patch.object(aiohttp, "TCPConnector", wraps=aiohttp.TCPConnector) as connector:
            await self.blob_sdk_wire(bound=True, transport=AioHttpTransport)
        host = f"{self.cfg['storage_account']}.blob.core.windows.net"
        self.assertEqual(connector.call_count, 3)
        for call in connector.call_args_list:
            options = call.kwargs
            self.assertEqual(options["ssl"].minimum_version, ssl.TLSVersion.TLSv1_3)
            self.assertTrue(options["ssl"].check_hostname)
            self.assertEqual(options["ssl"].verify_mode, ssl.CERT_REQUIRED)
            resolver = options["resolver"]
            answer, = await resolver.resolve(host, 443, socket.AF_INET)
            self.assertEqual(answer["host"], self.cfg["blob_ip"])
            with self.assertRaisesRegex(azure.ReadError, "^blob-observer-peer$"):
                await resolver.resolve("wrong.test", 443, socket.AF_INET)
            with self.assertRaisesRegex(azure.ReadError, "^blob-observer-peer$"):
                options["socket_factory"]((socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "",
                                           ("10.66.0.68", 443)))

    @unittest.skipUnless(shutil.which("openssl") and ssl.HAS_TLSv1_3, "requires local OpenSSL TLS 1.3")
    async def test_bound_blob_sdk_real_tls_authenticates_the_host_before_sending(self):
        try:
            from azure.core.credentials import AccessToken
            from azure.core.pipeline import transport
            from azure.storage.blob import aio
            if not (transport.AioHttpTransport and aio.ContainerClient):
                self.skipTest("requires the pinned Blob SDK and aiohttp transport")
        except (ModuleNotFoundError, ImportError):
            self.skipTest("requires the pinned Blob SDK and aiohttp transport")

        class FixtureCredential:
            async def get_token(self, *_args, **_kw):
                return AccessToken("fixture-only", 4102444800)

        self.cfg.update(blob_ip="127.0.0.4", db_ip="127.0.0.5", bus_ip="127.0.0.6")
        self.fixture.plan.update(version=2, config_sha256=config_fingerprint(self.cfg),
                                 sql_observer={"client_id": uid(704), "object_id": uid(705)})
        host = f"{self.cfg['storage_account']}.blob.core.windows.net"
        received, connect_targets, names, refusals = [], [], [], []

        async def service(reader, writer):
            try:
                message = await reader.readuntil(b"\r\n\r\n")
                received.append((message, writer.get_extra_info("ssl_object").version()))
                xml = b"<EnumerationResults><Blobs/><NextMarker/></EnumerationResults>"
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nConnection: close\r\n"
                             + f"Content-Length: {len(xml)}\r\n\r\n".encode("ascii") + xml)
                await writer.drain()
            finally:
                writer.close()

        loop = asyncio.get_running_loop()
        connect = loop.sock_connect
        handler = loop.get_exception_handler()
        self.addCleanup(loop.set_exception_handler, handler)

        def capture_refusal(_loop, context):
            exc = context.get("exception")
            if (context.get("message") == "Error on transport creation for incoming connection"
                    and isinstance(exc, ssl.SSLError) and exc.reason == "UNSUPPORTED_PROTOCOL"):
                refusals.append(exc.reason)
            elif handler is None:
                loop.default_exception_handler(context)
            else:
                handler(loop, context)

        loop.set_exception_handler(capture_refusal)
        with workspace() as files:
            mutual_tls_fixtures(files, "unused.test", host)
            for version, accepted in ((ssl.TLSVersion.TLSv1_3, True), (ssl.TLSVersion.TLSv1_2, False)):
                server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                server_context.minimum_version = server_context.maximum_version = version
                server_context.load_cert_chain(files / "observer.pem", files / "observer.key")
                server_context.set_servername_callback(lambda _, name, _ctx: names.append(name))
                client_context = ssl.create_default_context(cafile=files / "ca.pem")
                async with await asyncio.start_server(service, "127.0.0.1", 0, ssl=server_context, limit=8192) as server:
                    port = server.sockets[0].getsockname()[1]

                    async def mapped(sock, address):
                        connect_targets.append(address)
                        self.assertEqual(address, (self.cfg["blob_ip"], 443))
                        await connect(sock, ("127.0.0.1", port))

                    with (patch.object(azure, "PE_NET", ipaddress.IPv4Network("127.0.0.0/26")),
                          patch.object(loop, "sock_connect", mapped),
                          patch.object(ssl, "create_default_context", return_value=client_context)):
                        reads = azure.AzureReads(self.fixture.raw(), self.cfg, sdk=azure._BoundBlobSdk(
                            FixtureCredential(),
                        ), resolver=self.dns, clock=lambda: NOW)
                        if accepted:
                            self.assertEqual((await reads.blob_inventory(0, deadline=END))["reads"], [])
                        else:
                            with self.assertRaisesRegex(azure.ReadError, "^provider-read$"):
                                await reads.blob_inventory(0, deadline=END)
        self.assertEqual(len(connect_targets), 3)
        self.assertEqual(len(received), 2)
        self.assertEqual(refusals, ["UNSUPPORTED_PROTOCOL"])
        self.assertTrue(names and set(names) == {host})
        for request, version in received:
            self.assertTrue(request.startswith(b"GET /raw-a?"))
            self.assertIn(b"\r\nAuthorization: Bearer fixture-only\r\n", request)
            self.assertEqual(version, "TLSv1.3")

    async def blob_sdk_wire(self, *, bound, transport=None):
        try:
            from azure.core.credentials import AccessToken
            from azure.core.pipeline import transport as module
            from azure.core.pipeline.transport import AsyncHttpResponse, AsyncHttpTransport
            from azure.core.utils import CaseInsensitiveDict
            from azure.storage.blob.aio import ContainerClient
        except ModuleNotFoundError:
            self.skipTest("optional pinned Blob SDK is not installed")
        test = self
        payload = P2.json_bytes(self.fixture.p2.order(self.keys[0]))
        name, size = P2.digest(payload), len(payload)
        calls = []

        class FakeCredential:
            async def get_token(self, *_args, **_kw):
                return AccessToken("synthetic-only", 4102444800)

        class Stream:
            def __init__(self, response):
                self.response = response
                self.content_length = len(response.data)

            async def __aiter__(self):
                yield self.response.data

        class Response(AsyncHttpResponse):
            def __init__(self, request, status, body, headers):
                super().__init__(request, None)
                self.status_code, self.data = status, body
                self.headers = CaseInsensitiveDict({"Content-Length": str(len(body)), **headers})
                self.content_type = self.headers["Content-Type"]

            def body(self):
                return self.data

            def stream_download(self, *args, **kwargs):
                return Stream(self)

        class Transport(AsyncHttpTransport):
            def __init__(self, **_kw):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *_):
                pass

            async def open(self):
                pass

            async def close(self):
                pass

            async def send(self, request, **_options):
                target = urlsplit(request.url)
                test.assertEqual(request.method, "GET")
                test.assertEqual(request.headers["Authorization"], "Bearer synthetic-only")
                test.assertEqual(target.netloc, f"{test.cfg['storage_account']}.blob.core.windows.net")
                if target.path == "/raw-a":
                    test.assertEqual(parse_qs(target.query), {
                        "restype": ["container"], "comp": ["list"], "maxresults": ["33"], "timeout": ["5"],
                    })
                    calls.append("list")
                    raw = (f'<EnumerationResults ServiceEndpoint="https://{target.netloc}/" ContainerName="raw-a">'
                           f"<MaxResults>33</MaxResults><Blobs><Blob><Name>{name}</Name><Properties><Etag>{TAG}</Etag>"
                           f"<Content-Length>{size}</Content-Length><BlobType>BlockBlob</BlobType>"
                           "</Properties></Blob></Blobs><NextMarker/></EnumerationResults>").encode()
                    return Response(request, 200, raw, {"Content-Type": "application/xml"})
                test.assertEqual(target.path, f"/raw-a/{name}")
                test.assertEqual(request.headers["If-Match"], TAG)
                test.assertEqual(request.headers["x-ms-range"], f"bytes=0-{size - 1}")
                calls.append("read")
                return Response(request, 206, payload, {
                    "Content-Type": "application/json", "ETag": TAG, "x-ms-blob-type": "BlockBlob",
                    "Content-Range": f"bytes 0-{size - 1}/{size}",
                })

        async def credential(_stack, identity):
            self.assertEqual(identity, self.cfg["raw_reader_client_id"])
            return FakeCredential()

        async def ambient_forbidden(*_args):
            raise AssertionError("ambient credential requested")

        if bound:
            self.fixture.plan.update(version=2, sql_observer={"client_id": uid(704), "object_id": uid(705)})
            with self.assertRaisesRegex(azure.ReadError, "^legacy-azure-reads-plan$"):
                azure.AzureReads(self.fixture.raw(), self.cfg)
        sdk = azure._BoundBlobSdk(FakeCredential()) if bound else azure._AzureSdk()
        wire = patch.object(transport, "send", Transport.send) if bound else patch.dict(
            vars(module), {"AioHttpTransport": Transport},
        )
        with (
            wire,
            patch.object(P2, "credential", ambient_forbidden if bound else credential),
            patch.dict(P2.blob_client.__globals__, {"credential": ambient_forbidden if bound else credential}),
            patch.object(ContainerClient, "upload_blob", side_effect=AssertionError("unexpected mutation")),
        ):
            reads = azure.AzureReads(self.fixture.raw(), self.cfg, sdk=sdk, resolver=self.dns, clock=lambda: NOW)
            try:
                observation = await reads.blob_inventory(1, deadline=END)
            except azure.ReadError as e:
                raise e.__context__ or e
            if bound:
                async with AsyncExitStack() as stack:
                    client = await sdk.container(stack, self.cfg, "raw-a")
                    with self.assertRaisesRegex(azure.ReadError, "^blob-observer-request$"):
                        await client.delete_container()
        self.assertEqual(calls, ["list", "read", "list"])
        self.assertEqual(observation["reads"][0]["etag"], TAG)

    async def test_blob_rejects_truncation_repeated_markers_or_extra_objects_before_range_read(self):
        for case in ("truncated", "repeat", "limit", "foreign", "duplicate"):
            with self.subTest(case=case):
                sdk, reads = self.readers(orders=1)
                expected, = sdk.row
                pages = {
                    "truncated": [([expected], "unread-page")],
                    "repeat": [([], "token"), ([], "token")],
                    "limit": [([], str(i)) for i in range(azure.PAGE_LIMIT)],
                    "foreign": [([expected, SimpleNamespace(**{**vars(expected), "name": "a" * 64})], None)],
                    "duplicate": [([expected, expected], None)],
                }
                sdk.listings = iter([pages[case]])
                with self.assertRaises(azure.ReadError):
                    await reads.blob_inventory(1, deadline=END)
                self.assertEqual([call[0] for call in sdk.calls], ["container", "list"])

    async def test_blob_rejects_missing_actual_206_incorrect_bytes_and_etag_drift(self):
        for case in ("not-ranged", "missing-hook", "wrong-bytes", "too-many-bytes", "drift"):
            with self.subTest(case=case):
                sdk, reads = self.readers(orders=1)
                if case == "not-ranged":
                    sdk.range_patch = {"status_code": 200}
                elif case == "missing-hook":
                    sdk.hook = False
                elif case in ("wrong-bytes", "too-many-bytes"):
                    raw = next(iter(sdk.bodies.values()))
                    sdk.body_patch = b"!" + (raw[1:] if case == "wrong-bytes" else raw)
                else:
                    drift = SimpleNamespace(**{**vars(sdk.row[0]), "etag": '"0x8D01"'})
                    sdk.listings = iter([[(sdk.row, None)], [([drift], None)]])
                with self.assertRaises(azure.ReadError):
                    await reads.blob_inventory(1, deadline=END)

    async def test_ranged_read_guard_rejects_unscoped_or_repeated_wire_requests(self):
        for expected, patch_values, repeated in (
            ("blob-range-request", {"method": "PUT"}, False),
            ("blob-range-request", {"url": "https://elsewhere.invalid/"}, False),
            ("blob-range-request", {"headers": {"If-None-Match": TAG}}, False),
            ("blob-range-repeated", {}, True),
        ):
            with self.subTest(patch_values=patch_values, repeated=repeated):
                sdk, reads = self.readers(orders=1)
                sdk.request_patch = patch_values
                sdk.repeat = repeated
                with self.assertRaisesRegex(azure.ReadError, expected):
                    await reads.blob_inventory(1, deadline=END)

    def message(self, sdk):
        mid, body = self.fixture.p2.broker_event(self.keys[0])
        return SimpleNamespace(message_id=mid, body_type=sdk.data, sequence_number=17, body=[body[:2], body[2:]],
                               enqueued_time_utc=NOW - timedelta(seconds=1))

    async def test_provider_uses_exact_queue_and_data_and_preserves_wire_sequence(self):
        sdk, reads = self.readers()
        sdk.messages[None] = [self.message(sdk)]
        result = await reads.provider_peek(1, deadline=END)
        rows = inventory.broker_inventory([result], self.fixture.p2, self.keys[:1], START, NOW)
        self.assertEqual(rows[0]["sequence"], 17)
        self.assertEqual(sdk.calls, [
            ("bus", self.cfg["receiver_client_id"], self.cfg["bus_host"]),
            ("receiver", "outbox-a", {**P2.BUS_LINK, "prefetch_count": 0}),
            ("peek", None, {"max_message_count": 2, "sequence_number": 1, "timeout": 5}),
            ("receiver-closed", None),
        ])

    async def test_provider_rejects_wrong_scope_body_type_bytes_sequence_and_ambiguity(self):
        for options in (
            {"message_id": "edi_tenant_b:order-v1:wrong"},
            {"body_type": "value"},
            {"body": [b"{}", b"!"]},
            {"body": iter([b""] * 33)},
            {"sequence_number": True},
            {"enqueued_time_utc": NOW + timedelta(seconds=1)},
            {},
        ):
            with self.subTest(options=options):
                sdk, reads = self.readers()
                msg = self.message(sdk)
                msg.__dict__.update(options)
                sdk.messages[None] = [msg] if options else [msg, msg]
                with self.assertRaises(azure.ReadError):
                    await reads.provider_peek(1, deadline=END)

    async def test_closed_peek_demands_successful_empty_main_and_dlq(self):
        for dlq in ([], [object()], RuntimeError("never log private provider diagnostics")):
            with self.subTest(dlq=dlq):
                sdk, reads = self.readers()
                sdk.messages[sdk.dlq] = dlq
                if dlq:
                    with self.assertRaisesRegex(azure.ReadError, "^(provider-read|queue-peek-not-empty)$"):
                        await reads.closed_peeks(deadline=END)
                else:
                    self.assertEqual(await reads.closed_peeks(deadline=END), {
                        "at": wall_text(NOW), "peek": {"active": [], "dead_letter": []},
                    })
                self.assertEqual([c[1] for c in sdk.calls if c[0] == "peek"], [None, sdk.dlq])

    async def test_rejects_wrong_route_scope_credential_overrides_and_deadlines(self):
        for changes in ({"blob_ip": "8.8.8.8"}, {"db_ip": "10.66.0.67"}, {"bus_host": "foreign.servicebus.windows.net"},
                        {"receiver_client_id": self.cfg["sender_client_id"]}):
            with self.subTest(changes=changes):
                with self.assertRaises(azure.ReadError):
                    azure.AzureReads(self.fixture.raw(), {**self.cfg, **changes}, resolver=self.dns)

        async def mixed_dns(host, port):
            return (await self.dns(host, port)) | {(socket.AF_INET, "8.8.8.8")}

        sdk, reads = self.readers(resolver=mixed_dns)
        with self.assertRaisesRegex(azure.ReadError, "^private-dns$"):
            await reads.provider_peek(1, deadline=END)
        with self.assertRaisesRegex(azure.ReadError, "^deadline$"):
            await reads.provider_peek(1, deadline=NOW)
        self.assertFalse(sdk.calls)
        reads = azure.AzureReads(self.fixture.raw(), self.cfg, resolver=self.dns, clock=lambda: NOW)
        with patch.dict(os.environ, {"IDENTITY_ENDPOINT": "http://bad.example"}):
            with self.assertRaisesRegex(azure.ReadError, "^environment$"):
                await reads.provider_peek(1, deadline=END)

        sdk, reads = self.readers()
        sdk.block = True
        with self.assertRaisesRegex(azure.ReadError, "^deadline$"):
            await reads.provider_peek(1, deadline=NOW + timedelta(milliseconds=2))
        self.assertIn(("receiver-closed", None), sdk.calls)

    def test_exact_arm_get_projection_is_not_peek_counts_or_a_network_operation(self):
        sdk, reads = self.readers()
        url = reads.queue_get_url
        raw = {
            "method": "GET", "url": url, "http_status": 200, "at": wall_text(NOW),
            "body": {"id": url.removeprefix(azure.ARM).partition("?")[0],
                     "type": RESOURCE, "name": "outbox-a", "properties": {
                         "status": "Active", "countDetails": dict.fromkeys(azure.COUNTERS.values(), 0),
                     }},
        }
        counts = reads.project_queue_get(raw)
        self.assertEqual(counts, {"at": wall_text(NOW), "metrics": inventory.METRICS})
        raw["body"]["properties"]["countDetails"]["scheduledMessageCount"] = 1
        self.assertEqual(reads.project_queue_get(raw)["metrics"]["scheduled"], 1)
        for changed in (
            {**raw, "method": "POST"},
            {**raw, "url": url.replace("outbox-a", "outbox-b")},
            {**raw, "http_status": 403},
            {**raw, "at": wall_text(START - timedelta(seconds=1))},
            {**raw, "body": {**raw["body"], "id": "/unrelated"}},
            {**raw, "body": {**raw["body"], "properties": {"status": "Active", "messageCount": 0}}},
        ):
            with self.subTest(changed=changed), self.assertRaises(azure.ReadError):
                reads.project_queue_get(changed)
        self.assertFalse(sdk.calls or self.dns_calls)


if __name__ == "__main__":
    unittest.main()
