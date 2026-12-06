import asyncio
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import os
from pathlib import Path
import socket
import ssl
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from unittest.mock import AsyncMock, patch
from urllib.parse import parse_qs, urlsplit

from azure.servicebus._pyamqp.aio._client_async import SendClientAsync
from azure.servicebus._pyamqp.aio._transport_async import WebSocketTransportAsync
from azure.servicebus.exceptions import ServiceBusError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import probe
from sender_link_factors import Arm, run_case


HOST = "sb-edidev-factorfixture.servicebus.windows.net"
PE = ("10.77.0.4", 443)
IMDS = ("169.254.169.254", 80)
CLIENT = "00000000-0000-0000-0000-000000000001"
FIXTURE_TOKEN = "offline-test-token"
CONFIG = probe.Config(None, probe.PrivateEndpoint(HOST, PE[0]), {"bus-sender-a": CLIENT}, "a" * 32)


def token_body():
    return json.dumps({
        "access_token": FIXTURE_TOKEN, "expires_on": int(datetime.now(UTC).timestamp()) + 3600,
        "resource": "https://servicebus.azure.net/", "token_type": "Bearer",
    }).encode()


@contextmanager
def peer(response_status, body, context=None):
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def handle(self):
            try:
                super().handle()
            except ConnectionResetError:
                if context is None:
                    raise
                # The TLS preflight aborts immediately without an HTTP request.

        def do_GET(self):
            seen.append((self.path, self.headers.get("Metadata"), self.headers.get("Upgrade")))
            self.send_response(response_status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        if context is not None:
            server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
        thread.start()
        try:
            yield server.server_address, seen
        finally:
            server.shutdown()
            thread.join()


@contextmanager
def loopback(routes):
    connect = asyncio.SelectorEventLoop.sock_connect
    connections = []

    async def resolve(_loop, host, port, **_kwargs):
        if (host, port) == (HOST, 443):
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", PE)]
        raise AssertionError("unexpected DNS lookup in the closed fixture")

    async def route(loop, sock, address):
        connections.append(address)
        await connect(loop, sock, routes[address])

    with patch.dict(os.environ, {}, clear=True), \
            patch.object(asyncio.SelectorEventLoop, "getaddrinfo", resolve), \
            patch.object(asyncio.SelectorEventLoop, "sock_connect", route):
        yield connections


class SenderFactorsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = Path(cls.enterClassContext(TemporaryDirectory()))
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOST)])
        now = datetime.now(UTC)
        cert = (
            x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(minutes=10))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]), critical=False)
            .sign(key, hashes.SHA256())
        )
        cert_path, key_path = directory / "cert.pem", directory / "key.pem"
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ))
        cls.tls_peer = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.tls_peer.load_cert_chain(cert_path, key_path)
        cls.tls_client = ssl.create_default_context(cafile=str(cert_path))
        logging_disabled = logging.root.manager.disable
        cls.addClassCleanup(logging.disable, logging_disabled)
        logging.disable(logging.CRITICAL)

    def test_refused_websocket_is_reached_before_token_callback_in_every_arm(self):
        connect = WebSocketTransportAsync.connect

        async def connect_and_release_fixture_resources(transport):
            try:
                await connect(transport)
            finally:
                if not transport.connected and transport.session is not None:
                    await transport.session.close()

        with peer(503, b"{}", self.tls_peer) as (broker, requests), \
                patch.object(ssl, "create_default_context", return_value=self.tls_client), \
                patch.object(WebSocketTransportAsync, "connect", connect_and_release_fixture_resources):
            for arm in Arm:
                with self.subTest(arm=arm), loopback({PE: broker}) as sockets:
                    marks = []
                    with self.assertRaises(ServiceBusError):
                        run_case(CONFIG, arm, lambda *event: marks.append(event[:2]))
                    self.assertEqual(marks, [("network", "begin"), ("network", "ok"), ("sender-open", "begin")])
                    self.assertEqual(sockets, [PE, PE])
            self.assertEqual(len(requests), 4)
            self.assertTrue(all(path == "/$servicebus/websocket" and upgrade == "websocket"
                                for path, _, upgrade in requests))

    def test_both_http_configs_acquire_token_inside_sender_and_close_without_messages(self):
        async def broker_ready(client):
            # Substitute AMQP readiness, not the SDK callback or identity HTTP.
            self.assertEqual(isinstance(asyncio.get_running_loop(), probe.PrivateDnsLoop),
                             arm in (Arm.LEGACY_DNS, Arm.BOTH))
            self.assertEqual((await client._auth.get_token()).token, FIXTURE_TOKEN)
            client._link = type("ReadyLink", (), {"remote_max_message_size": 1024})()
            return True

        with peer(200, b"{}", self.tls_peer) as (broker, _), peer(200, token_body()) as (imds, requests), \
                patch.object(ssl, "create_default_context", return_value=self.tls_client), \
                patch.object(SendClientAsync, "open_async", new_callable=AsyncMock), \
                patch.object(SendClientAsync, "client_ready_async", broker_ready), \
                patch.object(SendClientAsync, "close_async", new_callable=AsyncMock) as close, \
                patch.object(probe, "transport", wraps=probe.transport) as legacy_transport, \
                patch.object(SendClientAsync, "send_message_async", side_effect=AssertionError("unexpected send")):
            for arm in Arm:
                with self.subTest(arm=arm), loopback({PE: broker, IMDS: imds}) as sockets:
                    marks = []
                    legacy_transport.reset_mock()
                    run_case(CONFIG, arm, lambda *event: marks.append(event[:2]))
                    self.assertEqual(legacy_transport.call_count, int(arm in (Arm.LEGACY_IDENTITY_HTTP, Arm.BOTH)))
                    self.assertEqual(marks, [
                        ("network", "begin"), ("network", "ok"), ("sender-open", "begin"),
                        ("token", "begin"), ("token", "ok"), ("sender-open", "ok"),
                        ("sender-close", "begin"), ("sender-close", "ok"),
                        ("client-close", "begin"), ("client-close", "ok"),
                    ])
                    self.assertEqual(sockets, [PE, IMDS])
            self.assertEqual(close.await_count, 4)
            self.assertEqual(len(requests), 4)
            for path, metadata, upgrade in requests:
                parts = urlsplit(path)
                self.assertEqual(parts.path, "/metadata/identity/oauth2/token")
                query = parse_qs(parts.query)
                self.assertEqual(query["client_id"], [CLIENT])
                self.assertEqual(query["resource"], ["https://servicebus.azure.net/"])
                self.assertEqual((metadata, upgrade), ("true", None))

    def test_token_denial_and_post_token_failure_have_distinct_incomplete_stages(self):
        async def broker_ready(client):
            await client._auth.get_token()
            raise ServiceBusError("fixture failed after token acquisition")

        with peer(200, b"{}", self.tls_peer) as (broker, _), \
                patch.object(ssl, "create_default_context", return_value=self.tls_client), \
                patch.object(SendClientAsync, "open_async", new_callable=AsyncMock), \
                patch.object(SendClientAsync, "client_ready_async", broker_ready), \
                patch.object(SendClientAsync, "close_async", new_callable=AsyncMock):
            for status, body, tail in ((400, b"{}", []), (200, token_body(), [("token", "ok")])):
                with self.subTest(status=status), peer(status, body) as (imds, requests), \
                        loopback({PE: broker, IMDS: imds}):
                    marks = []
                    with self.assertRaises(ServiceBusError):
                        run_case(CONFIG, Arm.BOTH, lambda *event: marks.append(event[:2]))
                    self.assertEqual(marks, [
                        ("network", "begin"), ("network", "ok"),
                        ("sender-open", "begin"), ("token", "begin"), *tail,
                    ])
                    self.assertEqual(len(requests), 1)
