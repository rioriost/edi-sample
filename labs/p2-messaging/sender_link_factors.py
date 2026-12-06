"""Link-only worker for a separately approved, closed outbox-a diagnostic."""

import asyncio
from collections.abc import Callable
from contextlib import AsyncExitStack, contextmanager
from enum import Enum
from functools import partial
import os
import re
import ssl
import time
from typing import Any
from uuid import UUID

from azure.core.credentials import AccessToken
from azure.identity.aio import ManagedIdentityCredential
from azure.servicebus import TransportType
from azure.servicebus.aio import ServiceBusClient

import probe


class Arm(Enum):
    STANDARD = (False, False)
    LEGACY_DNS = (True, False)
    LEGACY_IDENTITY_HTTP = (False, True)
    BOTH = (True, True)


Mark = Callable[[str, str, int | None], None]


@contextmanager
def observe(mark: Mark, stage: str):
    mark(stage, "begin", None)
    start = time.monotonic_ns()
    yield
    mark(stage, "ok", (time.monotonic_ns() - start) // 1_000_000)


class _ObservedCredential(ManagedIdentityCredential):
    def __init__(self, client_id: str, legacy_http: bool, mark: Mark):
        self._mark = mark
        http = {"transport": probe.transport(), "permit_redirects": False} if legacy_http else {}
        super().__init__(client_id=client_id, retry_total=0, logging_enable=False, **http)

    async def get_token(self, *scopes: str, **kwargs: Any) -> AccessToken:
        # Observe the SDK's own callback without requesting a token in advance.
        with observe(self._mark, "token"):
            return await super().get_token(*scopes, **kwargs)


async def _open_close(bus: probe.PrivateEndpoint, client_id: str, legacy_http: bool, mark: Mark) -> None:
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    with observe(mark, "network"):
        await probe.verify_network(bus.host, bus.ip, context)

    async with AsyncExitStack() as stack:
        credential = await stack.enter_async_context(_ObservedCredential(client_id, legacy_http, mark))
        client = await stack.enter_async_context(ServiceBusClient(
            bus.host, credential, transport_type=TransportType.AmqpOverWebsocket,
            ssl_context=context, http_proxy=None, uamqp_transport=False,
            try_timeout=probe.IO_SECONDS, retry_total=0, logging_enable=False,
        ))
        async with AsyncExitStack() as sender:
            with observe(mark, "sender-open"):
                await sender.enter_async_context(client.get_queue_sender("outbox-a", socket_timeout=probe.IO_SECONDS))
            with observe(mark, "sender-close"):
                await sender.aclose()
        with observe(mark, "client-close"):
            await stack.aclose()


def run_case(config: probe.Config, arm: Arm, mark: Mark) -> None:
    """Run one arm; the caller owns the isolated process, deadline and durable terminal."""
    bus = config.bus
    if config.blob is not None or bus is None or config.client_ids.keys() != {"bus-sender-a"}:
        raise ValueError("the diagnostic requires only a broker and its outbox-a sender")
    endpoint = probe.BUS_ENDPOINT.fullmatch(f"https://{bus.host}/")
    if not endpoint or endpoint[1] != bus.host or not re.fullmatch(
        r"sb-edidev-[a-z0-9]{13}", bus.host.partition(".")[0]
    ):
        raise ValueError("a standalone Service Bus namespace is required")
    probe.pe_ip(bus.ip, probe.BUS_ONLY_PE_NETWORK)
    client_id = config.client_ids["bus-sender-a"]
    identity = UUID(client_id)
    if str(identity) != client_id or identity.int == 0:
        raise ValueError("a canonical, non-nil sender client ID is required")
    if any(key in os.environ for key in probe.IMDS_OVERRIDES):
        raise ValueError("managed identity endpoint override is not permitted")
    legacy_dns, legacy_http = arm.value
    loop_factory = partial(probe.PrivateDnsLoop, config) if legacy_dns else asyncio.SelectorEventLoop
    with asyncio.Runner(loop_factory=loop_factory) as runner:
        runner.run(_open_close(bus, client_id, legacy_http, mark))
