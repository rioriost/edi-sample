"""One-shot adapter for a pre-authorized private Service Bus notice route."""

from datetime import datetime, timezone
from ipaddress import IPv4Address, IPv4Network
import socket
import ssl

from azure.core.exceptions import AzureError
from azure.servicebus import ServiceBusClient, ServiceBusMessage, ServiceBusReceiveMode, TransportType
from azure.servicebus.amqp import AmqpMessageBodyType

from evaluate_reconciliation import InvalidInput, require
from stage_local_reconciliation import notice_state_path
from transfer_reconciliation_notices import INBOX_FILE, MAX_REASON_BYTES, QUEUE, publish_once, queue_scope, settle_notice


CONTENT_TYPE = "text/plain"
TOKEN_SCOPE = "https://servicebus.azure.net//.default"
IO_SECONDS = 10
WAIT_SECONDS = 5
AMQPS_PORT = 5671
PRIVATE_IPV4 = tuple(IPv4Network(network) for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


class _NoticeCredential:
    def __init__(self, credential):
        require(callable(getattr(credential, "get_token", None)), "notice_token_credential_required")
        self.credential = credential

    def get_token(self, *scopes, **kwargs):
        require(scopes == (TOKEN_SCOPE,), "invalid_notice_token_scope")
        return self.credential.get_token(*scopes, **kwargs)


class _NoticeTLS(ssl.SSLContext):
    def __new__(cls, namespace, peer):
        context = super().__new__(cls, ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_default_certs()
        context._namespace = namespace
        context._peer = peer
        return context

    def wrap_socket(self, sock, *, server_hostname):
        # The SDK uses the dial IP for SNI with a custom endpoint. Keep the
        # numeric TCP destination, but verify the canonical Service Bus name.
        if server_hostname != self._peer[0] or sock.getpeername() != self._peer:
            raise ssl.SSLError("notice_tls_peer_mismatch")
        sock.settimeout(IO_SECONDS)
        return super().wrap_socket(sock, server_hostname=self._namespace)


def _client(namespace, credential, private_endpoint_ipv4):
    queue_scope(namespace)
    credential = _NoticeCredential(credential)
    require(type(private_endpoint_ipv4) is str, "invalid_notice_private_ipv4")
    try:
        address = IPv4Address(private_endpoint_ipv4)
    except ValueError:
        raise InvalidInput("invalid_notice_private_ipv4") from None
    require(any(address in network for network in PRIVATE_IPV4), "invalid_notice_private_ipv4")
    peer = (str(address), AMQPS_PORT)
    try:
        records = socket.getaddrinfo(namespace, AMQPS_PORT, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
    except OSError:
        raise InvalidInput("notice_dns_unavailable") from None
    require(records and all(family == socket.AF_INET and sockaddr == peer for family, _, _, _, sockaddr in records),
            "notice_dns_mismatch")
    return ServiceBusClient(
        namespace, credential, transport_type=TransportType.Amqp, uamqp_transport=False,
        custom_endpoint_address=f"sb://{peer[0]}:{peer[1]}", ssl_context=_NoticeTLS(namespace, peer), http_proxy=None,
        retry_total=0, logging_enable=False,
    )


def _link_options():
    return dict(auto_reconnect=False, socket_timeout=IO_SECONDS, auth_timeout=IO_SECONDS)


def _reason_body(message):
    require(message.body_type == AmqpMessageBodyType.DATA and message.content_type == CONTENT_TYPE
            and not message.application_properties, "invalid_broker_notice")
    try:
        body = message.body
        if type(body) is not bytes:
            parts = iter(body)
            body = next(parts)
            end = object()
            require(next(parts, end) is end, "invalid_broker_notice")
    except (StopIteration, TypeError, ValueError):
        raise InvalidInput("invalid_broker_notice") from None
    require(type(body) is bytes and 0 < len(body) <= MAX_REASON_BYTES, "invalid_broker_notice")
    return body


def _utc_now():
    return datetime.now(timezone.utc)


def publish_to_service_bus(source, journal, namespace, credential, *, private_endpoint_ipv4, clock=_utc_now):
    """Caller supplies an approved ARM route pin and a queue-scoped Sender credential."""
    try:
        def send(message_id, reason):
            with _client(namespace, credential, private_endpoint_ipv4) as client, \
                 client.get_queue_sender(QUEUE, **_link_options()) as sender:
                sender.send_messages(
                    ServiceBusMessage(reason, message_id=message_id, content_type=CONTENT_TYPE), timeout=IO_SECONDS,
                )

        return publish_once(source, journal, namespace, clock(), send)
    except (AzureError, OSError):
        raise InvalidInput("notice_send_unconfirmed") from None


def receive_from_service_bus(inbox, namespace, credential, *, private_endpoint_ipv4, clock=_utc_now):
    """Caller supplies an approved ARM route pin and a queue-scoped Receiver credential."""
    notice_state_path(inbox, INBOX_FILE)
    try:
        with _client(namespace, credential, private_endpoint_ipv4) as client, client.get_queue_receiver(
            QUEUE, receive_mode=ServiceBusReceiveMode.PEEK_LOCK, prefetch_count=0,
            max_wait_time=WAIT_SECONDS, **_link_options(),
        ) as receiver:
            messages = receiver.receive_messages(max_message_count=1, max_wait_time=WAIT_SECONDS)
            if not messages:
                return "empty"
            require(len(messages) == 1, "invalid_broker_delivery_count")
            message = messages[0]
            body = _reason_body(message)

            def complete():
                try:
                    receiver.complete_message(message)
                except (AzureError, OSError):
                    raise InvalidInput("notice_settlement_unconfirmed") from None

            return settle_notice(inbox, namespace, message.message_id, body, clock(), complete)
    except (AzureError, OSError):
        raise InvalidInput("notice_receive_unconfirmed") from None
