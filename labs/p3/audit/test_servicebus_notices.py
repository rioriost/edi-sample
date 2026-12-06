from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
import socket
import sqlite3
import ssl
import tempfile
import unittest
from unittest.mock import Mock, patch

try:
    from azure.servicebus import ServiceBusClient, ServiceBusMessage, __version__
except ModuleNotFoundError as exc:
    if exc.name not in ("azure", "azure.servicebus"):
        raise
    raise unittest.SkipTest("requires the pinned Service Bus SDK") from None

from azure.core.credentials import AzureSasCredential
from azure.servicebus import ServiceBusReceiver, ServiceBusReceiveMode, ServiceBusSender, TransportType
from azure.servicebus._transport._pyamqp_transport import PyamqpTransport
from azure.servicebus.exceptions import MessageLockLostError, OperationTimeoutError

from evaluate_reconciliation import InvalidInput
from read_local_reconciliation_notices import read_notices
import servicebus_notices as adapter
from stage_local_reconciliation import record, state_path
from transfer_reconciliation_notices import INBOX_FILE


NAMESPACE = "fixture-audit.servicebus.windows.net"
NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)
PE_IP = "10.76.0.4"
PEER = (PE_IP, 5671)


def dns_record(peer=PEER, family=socket.AF_INET):
    return (family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", peer)


def received(link, message):
    amqp = PyamqpTransport.to_outgoing_amqp_message(message.raw_amqp_message)
    return link._build_received_message((None, amqp))


class ServiceBusNoticesTest(unittest.TestCase):
    def setUp(self):
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        root = Path(private.name)
        self.source, self.journal, self.inbox = (root / name for name in ("source", "journal", "inbox"))
        for directory in (self.source, self.journal, self.inbox):
            directory.mkdir(mode=0o700)
        record(state_path(self.source), "invalid", "collection_failed", NOW)
        self.ident = read_notices(self.source, None, NOW)["after"]
        self.sender_credential, self.receiver_credential = Mock(), Mock()
        for attr in ("connect", "connect_ex"):
            self.enterContext(patch.object(socket.socket, attr, side_effect=AssertionError("network denied")))
        self.lookup = self.enterContext(patch.object(socket, "getaddrinfo", side_effect=self.resolve))

    def resolve(self, host, port, **kwargs):
        self.assertEqual((host, port), (NAMESPACE, 5671))
        self.assertEqual(kwargs, {"type": socket.SOCK_STREAM, "proto": socket.IPPROTO_TCP})
        return [dns_record()]

    def publish(self):
        return adapter.publish_to_service_bus(self.source, self.journal, NAMESPACE, self.sender_credential,
                                             private_endpoint_ipv4=PE_IP, clock=lambda: NOW)

    def receive(self):
        return adapter.receive_from_service_bus(self.inbox, NAMESPACE, self.receiver_credential,
                                                private_endpoint_ipv4=PE_IP, clock=lambda: NOW)

    def assert_link(self, link, credential):
        self.assertEqual(link.fully_qualified_namespace, NAMESPACE)
        self.assertEqual(link._config.transport_type, TransportType.Amqp)
        self.assertEqual(link._config.retry_total, 0)
        self.assertEqual((link._config.auth_timeout, link._config.socket_timeout), (10, 10))
        self.assertFalse(link._config.auto_reconnect)
        self.assertIsNone(link._config.http_proxy)
        self.assertEqual((link._config.custom_endpoint_hostname, link._config.connection_port), PEER)
        self.assertIs(link._amqp_transport, PyamqpTransport)
        self.assertTrue(link._config.ssl_context.check_hostname)
        self.assertEqual(link._config.ssl_context.verify_mode, ssl.CERT_REQUIRED)
        self.assertEqual(link._config.ssl_context.minimum_version, ssl.TLSVersion.TLSv1_2)
        self.assertIs(link._credential.credential, credential)

    def test_pinned_sdk_uses_fixed_queue_and_preserves_receipt_on_lock_loss(self):
        self.assertEqual(__version__, "7.15.0")
        messages = []

        def send(link, message, *, timeout):
            self.assert_link(link, self.sender_credential)
            self.assertEqual(link.entity_name, "p3-audit-notices")
            self.assertEqual(timeout, 10)
            self.assertEqual((message.message_id, list(message.body), message.content_type),
                             (self.ident, [b"collector_unavailable"], "text/plain"))
            self.assertIsNone(message.application_properties)
            messages.append(message)
            if len(messages) == 1:
                raise OperationTimeoutError(message="untrusted SDK diagnostic")

        with patch.object(ServiceBusSender, "_open_with_retry"), \
             patch.object(ServiceBusSender, "send_messages", autospec=True, side_effect=send):
            with self.assertRaisesRegex(InvalidInput, "^notice_send_unconfirmed$"):
                self.publish()
            self.assertEqual(self.publish(), {"brokerAccepted": 1, "hasMore": False})
            self.assertEqual(self.publish(), {"brokerAccepted": 0, "hasMore": False})
        self.assertEqual(len(messages), 2)
        self.assertEqual(self.lookup.call_count, 2)

        def receive(link, *, max_message_count, max_wait_time):
            self.assert_link(link, self.receiver_credential)
            self.assertEqual(link._entity_name, "p3-audit-notices")
            self.assertEqual(link._receive_mode, ServiceBusReceiveMode.PEEK_LOCK)
            self.assertEqual(link._prefetch_count, 0)
            self.assertEqual((max_message_count, max_wait_time), (1, 5))
            return [received(link, messages[0])] if messages else []

        settlements = []

        def complete(link, message):
            self.assertIs(message._receiver, link)
            self.assertEqual(messages[0].message_id, message.message_id)
            path = self.inbox / INBOX_FILE
            with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
                self.assertEqual(db.execute("SELECT notification_id, reason FROM received").fetchall(),
                                 [(self.ident, "collector_unavailable")])
            settlements.append(message.message_id)
            if len(settlements) == 1:
                raise MessageLockLostError(message="untrusted SDK diagnostic")
            messages.pop(0)

        with patch.object(ServiceBusReceiver, "_open_with_retry"), \
             patch.object(ServiceBusReceiver, "receive_messages", autospec=True, side_effect=receive), \
             patch.object(ServiceBusReceiver, "complete_message", autospec=True, side_effect=complete):
            with self.assertRaisesRegex(InvalidInput, "^notice_settlement_unconfirmed$"):
                self.receive()
            self.assertEqual(self.receive(), "duplicate")
            self.assertEqual(self.receive(), "duplicate")
            self.assertEqual(self.receive(), "empty")
        self.assertEqual(settlements, [self.ident] * 3)

    def test_wrong_content_type_or_metadata_never_settles(self):
        with patch.object(ServiceBusReceiver, "_open_with_retry"), \
             patch.object(ServiceBusReceiver, "receive_messages", autospec=True) as receive, \
             patch.object(ServiceBusReceiver, "complete_message") as complete:
            for fields in ({"content_type": "application/json"},
                           {"content_type": "text/plain", "application_properties": {"raw": "fixture"}}):
                outgoing = ServiceBusMessage(b"collector_unavailable", message_id=self.ident, **fields)
                receive.side_effect = lambda link, **_: [received(link, outgoing)]
                with self.assertRaisesRegex(InvalidInput, "^invalid_broker_notice$"):
                    self.receive()
            complete.assert_not_called()
        self.assertFalse((self.inbox / INBOX_FILE).exists())

    def test_refuses_sas_credential_and_noncanonical_host(self):
        with patch.object(ServiceBusClient, "get_queue_sender") as link:
            with self.assertRaisesRegex(InvalidInput, "^notice_token_credential_required$"):
                adapter.publish_to_service_bus(self.source, self.journal, NAMESPACE,
                                               AzureSasCredential("synthetic"), private_endpoint_ipv4=PE_IP,
                                               clock=lambda: NOW)
            with self.assertRaisesRegex(InvalidInput, "^invalid_notice_namespace$"):
                adapter.publish_to_service_bus(self.source, self.journal, "https://" + NAMESPACE,
                                               self.sender_credential, private_endpoint_ipv4=PE_IP, clock=lambda: NOW)
            link.assert_not_called()
        self.lookup.assert_not_called()
        credential = adapter._NoticeCredential(self.sender_credential)
        with self.assertRaisesRegex(InvalidInput, "^invalid_notice_token_scope$"):
            credential.get_token("https://management.azure.com/.default")
        self.sender_credential.get_token.assert_not_called()
        credential.get_token("https://servicebus.azure.net//.default")
        self.sender_credential.get_token.assert_called_once_with("https://servicebus.azure.net//.default")

    def test_denies_invalid_endpoint_and_dns_before_constructing_sdk_client(self):
        with patch.object(adapter, "ServiceBusClient") as client:
            for ip in (None, "127.0.0.1", "203.0.113.8", "::ffff:10.76.0.4"):
                with self.subTest(ip=ip), self.assertRaisesRegex(InvalidInput, "^invalid_notice_private_ipv4$"):
                    adapter.receive_from_service_bus(self.inbox, NAMESPACE, self.receiver_credential,
                                                     private_endpoint_ipv4=ip, clock=lambda: NOW)
            self.lookup.assert_not_called()
            for records in (
                [],
                [dns_record(("10.76.0.5", 5671))],
                [dns_record(), dns_record(("203.0.113.8", 5671))],
                [dns_record(), dns_record(("::ffff:10.76.0.4", 5671, 0, 0), socket.AF_INET6)],
            ):
                with self.subTest(records=records):
                    self.lookup.side_effect = lambda *args, **kwargs: records
                    with self.assertRaisesRegex(InvalidInput, "^notice_dns_mismatch$"):
                        self.receive()
            self.lookup.side_effect = socket.gaierror("fixture")
            with self.assertRaisesRegex(InvalidInput, "^notice_dns_unavailable$"):
                self.publish()
            client.assert_not_called()
        self.assertFalse((self.inbox / INBOX_FILE).exists())
        self.sender_credential.get_token.assert_not_called()
        self.receiver_credential.get_token.assert_not_called()

    def test_sdk_dials_only_pinned_ip_and_tls_checks_peer_before_canonical_sni(self):
        for operation, credential, error in (
            (self.publish, self.sender_credential, "^notice_send_unconfirmed$"),
            (self.receive, self.receiver_credential, "^notice_receive_unconfirmed$"),
        ):
            for peer in (PEER, ("10.76.0.5", 5671), (PE_IP, 443)):
                with self.subTest(operation=operation.__name__, peer=peer), \
                     socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw, \
                     patch.object(socket, "create_connection", return_value=raw) as dial, \
                     patch.object(socket.socket, "getpeername", return_value=peer), \
                     patch.object(ssl.SSLContext, "wrap_socket", autospec=True,
                                  side_effect=ssl.SSLCertVerificationError("fixture")) as handshake:
                    with self.assertRaisesRegex(InvalidInput, error):
                        operation()
                    dial.assert_called_once()
                    self.assertEqual(dial.call_args.args[0], PEER)
                    if peer == PEER:
                        handshake.assert_called_once()
                        context, stream = handshake.call_args.args
                        self.assertIs(stream, raw)
                        self.assertTrue(context.check_hostname)
                        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
                        self.assertEqual(handshake.call_args.kwargs, {"server_hostname": NAMESPACE})
                    else:
                        handshake.assert_not_called()
                    credential.get_token.assert_not_called()
                    self.assertEqual(raw.fileno(), -1)
