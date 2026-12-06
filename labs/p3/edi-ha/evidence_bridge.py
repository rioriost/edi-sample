#!/usr/bin/env python3
"""One bounded, journaled P3 synthetic publication or settlement."""

import asyncio
from contextlib import AsyncExitStack
import importlib.util
import ipaddress
import logging
import os
from pathlib import Path
import re
import select
import signal
import socket
import ssl
import stat
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from arm_observer import PE_NET, SUBSCRIPTION
from azure_reads import PLATFORM_CA_MAX_BYTES, UNSAFE_ENV
from guest_preflight import AUDIENCES
from observer_runtime import protected_runtime
from p2_evidence import Evidence, P2, fixture_key
from watch import MAX_ATTEMPTS, Rejected, SCOPE, check, decode, evidence_directory, load_sealed, object_fields, plan_for, utc_now
from writer_credential_channel import WriterCredentialRequest, _seconds, _validated_token
sys.path.pop(0)

SPEC = importlib.util.spec_from_file_location("edi_ha_servicebus_bridge", P2.BRIDGE)
bridge = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = bridge
SPEC.loader.exec_module(bridge)
_HELD_FLAG = "--p3-held-credentials-stdin"
_HELD_FRAME = 17408
_SECOND = 10**9
_BUS_PATH = "/$servicebus/websocket"
_BUS_PROTOCOL = "AMQPWSB10"
_BUS_FRAME = 32 * 1024


def instrument(base, action, message_id, body, sequence, record, clock=time.time):
    digest = P2.digest(body)
    counters = {"sent": 0, "received": 0, "completed": 0}
    fields = {"message_id": message_id, "sha256": digest}

    class ObservedSession(base):
        attempted = frozenset()

        async def request(self, line):
            request = bridge.request_object(line)
            op = request.get("op")
            if action == "publish":
                if (op != "send" or op in self.attempted or request.keys() != {"op", "message_id", "body"}
                        or request["message_id"] != message_id or request["body"] != body.decode("ascii")):
                    raise bridge.Failure("protocol")
                self.attempted |= {"send"}
                record({"stage": "send-started", **fields})
                response = await super().request(line)
                if response != bridge.frame("ok"):
                    raise bridge.Failure("send")
                record({"stage": "sent", **fields})
                counters["sent"] = 1
                return response
            if request.keys() != {"op"} or not isinstance(op, str) or op in self.attempted:
                raise bridge.Failure("protocol")
            if op == "receive" and not counters["received"]:
                self.attempted |= {"receive"}
                response = await super().request(line)
                expected = bridge.frame("message", message_id=message_id, body=body.decode("ascii"))
                if (response != expected or self.pending is None or self.pending.sequence_number != sequence
                        or type(self.pending.sequence_number) is not int or type(self.pending.delivery_count) is not int
                        or self.pending.delivery_count != 0 or self.pending.locked_until_utc is None):
                    raise bridge.Failure("receive")
                locked = self.pending.locked_until_utc.timestamp()
                if not 0 < locked - clock() <= 80:
                    raise bridge.Failure("receive")
                record({"stage": "received", **fields, "sequence": sequence, "count": 0, "locked_until": locked})
                counters["received"] = 1
                return response
            if op == "complete" and counters["received"] and not counters["completed"]:
                self.attempted |= {"complete"}
                response = await super().request(line)
                if response != bridge.frame("ok"):
                    raise bridge.Failure("complete")
                record({"stage": "completed"})
                counters["completed"] = 1
                return response
            raise bridge.Failure("protocol")

    return ObservedSession, counters


async def run(argv):
    if argv[:1] == [_HELD_FLAG]:
        return await run_held(argv[1:])
    work = Path.cwd()
    with evidence_directory(work) as root:
        raw = load_sealed("plan.json", dir_fd=root, limit=8192)
        config_raw = load_sealed("p2-config.json", dir_fd=root, limit=8192)
        cfg = P2.config(work / "p2-config.json")
        check(cfg == decode(config_raw), "bridge-config")
        plan, (start, _, finish), _ = plan_for(raw, cfg)
        check(plan["version"] == 1, "legacy-bridge-plan")
        attempt = decode(load_sealed("broker-attempt.json", dir_fd=root, limit=1024))
        object_fields(attempt, "action", "plan_sha256", "ordinal", "key", "sequence")
        action, sequence = attempt["action"], attempt["sequence"]
        wire = bridge.configuration(argv, os.environ)
        check(SCOPE.fullmatch(plan["cluster_id"])[2] == SUBSCRIPTION and attempt["plan_sha256"] == P2.digest(raw)
              and action in ("publish", "consume") and wire.role == action
              and wire.host == cfg["bus_host"] and wire.queue == f"outbox-{cfg['tenant']}"
              and wire.client_id == cfg["sender_client_id" if action == "publish" else "receiver_client_id"]
              and ipaddress.IPv4Address(cfg["bus_ip"]) in PE_NET and start <= utc_now() < finish,
              "bridge-scope")
        key = fixture_key(plan["run_id"], attempt["ordinal"])
        check(attempt["key"] == key and (
            sequence is None if action == "publish" else type(sequence) is int and 1 <= sequence < 2**63
        ), "bridge-attempt")
        P2.network(wire.host, cfg["bus_ip"], 443)
        expected = Evidence(cfg["tenant"]).broker_event(key)
        check(load_sealed("p2-config.json", dir_fd=root, limit=8192) == config_raw
              and load_sealed("plan.json", dir_fd=root, limit=8192) == raw, "bridge-changed-input")
        path = f"{key}-{action}.jsonl"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        opening = os.open(path, flags, 0o600, dir_fd=root)
        with os.fdopen(opening, "wb") as stream:
            def record(event):
                stream.write(P2.json_bytes(event) + b"\n")
                stream.flush()
                os.fsync(stream.fileno())

            base = bridge.Session
            bridge.Session, counters = instrument(base, action, *expected, sequence, record)
            try:
                remaining = (finish - utc_now()).total_seconds()
                check(0 < remaining <= 300, "bridge-cutoff")
                async with asyncio.timeout(min(30, remaining)):
                    result = await bridge.run(argv, os.environ, sys.stdin.buffer, sys.stdout.buffer)
            finally:
                bridge.Session = base
            target = {"sent": 1, "received": 0, "completed": 0} if action == "publish" else {
                "sent": 0, "received": 1, "completed": 1
            }
            return 0 if result == 0 and counters == target else 1


class _PipeLines:
    def __init__(self, fd):
        self.fd = fd
        self.pending = bytearray()
        self.remaining = None

    def readline(self, limit):
        check(callable(self.remaining), "held-bridge-deadline")
        while True:
            wait = self.remaining()
            newline = self.pending.find(b"\n")
            if newline != -1:
                check(newline + 1 <= limit, "held-bridge-frame")
                line = bytes(self.pending[:newline + 1])
                del self.pending[:newline + 1]
                return line
            check(len(self.pending) < limit, "held-bridge-frame")
            if select.select([self.fd], [], [], min(wait, 0.02))[0]:
                part = os.read(self.fd, min(4096, limit - len(self.pending)))
                if not part:
                    check(not self.pending, "held-bridge-frame")
                    return b""
                self.pending.extend(part)


def _pipe(fd):
    check(stat.S_ISFIFO(os.fstat(fd).st_mode)
          and re.fullmatch(r"pipe:\[[0-9]+\]", os.readlink(f"/proc/self/fd/{fd}")), "held-bridge-pipe")


def _remaining(mono, wall):
    ns = min(mono - time.monotonic_ns(), wall - time.time_ns())
    check(ns > 0, "held-bridge-deadline")
    return ns / _SECOND


def _held_grant(raw, attempt, plan, finish, wire, role):
    check(0 < len(raw) <= _HELD_FRAME and raw.endswith(b"\n"), "held-bridge-frame")
    frame = decode(raw)
    object_fields(frame, "version", "deadline_unix_ms", "deadline_monotonic_ns", "bus")
    cutoff, wall_ms = frame["deadline_monotonic_ns"], frame["deadline_unix_ms"]
    check(type(frame["version"]) is int and frame["version"] == 1
          and type(cutoff) is int and type(wall_ms) is int
          and 0 < cutoff - time.monotonic_ns() <= plan["sample_limit_s"] * _SECOND
          and 0 < wall_ms * 10**6 - time.time_ns() <= plan["sample_limit_s"] * _SECOND
          and wall_ms <= int(finish.timestamp() * 1000), "held-bridge-deadline")
    grant = frame["bus"]
    object_fields(grant, "token", "expires_on")
    request = WriterCredentialRequest(
        plan["run_id"], attempt["plan_sha256"], attempt["invocation_id"], attempt["tenant_id"],
        role, wire.client_id, attempt["bus_object_id"], AUDIENCES[role], _seconds(cutoff),
    )
    access = _validated_token(grant["token"], request)
    check(type(grant["expires_on"]) is int and grant["expires_on"] == access.expires_on, "held-bridge-grant")
    return access, cutoff, wall_ms * 10**6


class _HeldBusCredential:
    def __init__(self, access, remaining):
        self._access, self._remaining = access, remaining

    async def get_token(self, *scopes, **_):
        from azure.core.credentials import AccessToken

        access = self._access
        check(scopes == (bridge.SERVICE_BUS_SCOPE,) and access is not None
              and time.time() + self._remaining() < access.expires_on, "held-bridge-grant")
        self._access = None
        return AccessToken(access.token, access.expires_on)

    async def close(self):
        self._access = None


def _bus_ip(value):
    ip = ipaddress.IPv4Address(value)
    check(str(ip) == value and PE_NET.network_address + 4 <= ip < PE_NET.broadcast_address, "held-bus-ip")
    return value


def _bus_tls(raw, pin):
    pem = rb"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+?-----END CERTIFICATE-----"
    check(type(raw) is bytes and 0 < len(raw) <= PLATFORM_CA_MAX_BYTES and P2.digest(raw) == pin
          and re.search(pem, raw) and not re.sub(pem, b"", raw).strip(), "held-bus-ca")
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.minimum_version = tls.maximum_version = ssl.TLSVersion.TLSv1_3
    tls.hostname_checks_common_name = False
    tls.load_verify_locations(cadata=raw.decode("ascii"))
    stats = tls.cert_store_stats()
    check(stats["x509"] == stats["x509_ca"] > 0, "held-bus-ca")
    return tls


def _held_bus_client(session, credential, ip, tls, remaining):
    import aiohttp
    from azure.servicebus import __version__
    from azure.servicebus._pyamqp.aio import Connection
    from azure.servicebus._pyamqp.aio._sasl_async import SASLWithWebSocket
    from azure.servicebus.aio._transport._pyamqp_transport_async import PyamqpTransportAsync
    from yarl import URL

    check((__version__, aiohttp.__version__) == ("7.15.0", "3.14.5"), "held-bus-sdk")
    host, role = session.config.host, session.config.role
    queue = session.config.queue
    check(bridge.BUS_HOST.fullmatch(host) and queue == "outbox-a", "held-bus-scope")
    ip = _bus_ip(ip)
    url = URL(f"wss://{ip}{_BUS_PATH}")
    audience = f"sb://{host}/{queue}"
    data_address = f"amqps://{host}/{queue}"
    sockets = AsyncExitStack()
    session.resources.push_async_callback(sockets.aclose)
    conn = None
    dialed = upgraded = False

    def exact_socket(info):
        nonlocal dialed
        family, kind, proto, _, addr = info
        remaining()
        check(not dialed and (family, kind, addr) == (socket.AF_INET, socket.SOCK_STREAM, (ip, 443)),
              "held-bus-peer")
        dialed = True
        return socket.socket(family, kind, proto)

    async def fixed_upgrade(request, handler):
        nonlocal upgraded
        check(not upgraded and request.method == "GET" and request.url == url and request.ssl is tls
              and request.server_hostname == host and request.headers.getall("Host", []) == [host]
              and request.proxy is None and "Authorization" not in request.headers, "held-bus-upgrade")
        upgraded = True
        response = await handler(request)
        if response.status != 101:
            response.close()
            raise bridge.Failure("held-bus-upgrade")
        return response

    class Transport(SASLWithWebSocket):
        _read_left = 8 * _BUS_FRAME

        async def connect(self):
            seconds = min(bridge.IO_SECONDS, remaining())
            connector = aiohttp.TCPConnector(ssl=tls, family=socket.AF_INET, socket_factory=exact_socket)
            ws = await sockets.enter_async_context(aiohttp.ClientSession(
                connector=connector, cookie_jar=aiohttp.DummyCookieJar(), trust_env=False, auto_decompress=False,
                middlewares=(fixed_upgrade,), timeout=aiohttp.ClientTimeout(total=None, connect=seconds),
            ))
            async with asyncio.timeout(seconds):
                self.sock = await sockets.enter_async_context(ws.ws_connect(
                    url, headers={"Host": host}, protocols=(_BUS_PROTOCOL,), ssl=tls, server_hostname=host,
                    timeout=aiohttp.ClientWSTimeout(ws_receive=seconds, ws_close=seconds),
                    max_msg_size=_BUS_FRAME, autoclose=False, compress=0,
                ))
            check(self.sock.protocol == _BUS_PROTOCOL, "held-bus-subprotocol")
            self.connected = True

        async def _read(self, toread, buffer=None, **options):
            check(0 <= toread <= min(self._read_left, _BUS_FRAME), "held-bus-frame")
            async with asyncio.timeout(remaining()):
                data = await super()._read(toread, buffer, **options)
            self._read_left -= toread
            if options.get("initial") and data[:4] != b"AMQP":
                size = int.from_bytes(data[:4], "big")
                check(8 <= size <= _BUS_FRAME and 2 <= data[4] <= size // 4, "held-bus-frame")
            return data

        async def _write(self, data):
            async with asyncio.timeout(remaining()):
                await super()._write(data)

        async def close(self):
            if self.sock is not None:
                await self.sock.close()
            self.connected = False

    async def close_connection():
        if conn is not None and conn.state is not None:
            await conn.close()

    session.resources.push_async_callback(close_connection)

    def bind(handler):
        open_sdk = handler.open_async
        handler._keep_alive_interval = 0

        async def open_pinned(connection=None):
            nonlocal conn
            if handler._session is not None:
                return
            check(connection is None and conn is None and handler._auth.audience == audience, "held-bus-link")
            # Keep the SDK's entity-specific CBS and data link, but never let it open a second or ambient socket.
            auth = handler._auth.sasl
            conn = Connection(f"amqps://{host}{_BUS_PATH}", sasl_credential=auth,
                              transport_type=session.sdk.websocket, socket_timeout=bridge.IO_SECONDS,
                              max_frame_size=_BUS_FRAME, container_id=handler._name, properties=handler._properties)
            conn._transport = Transport(host, auth, port=443, socket_timeout=bridge.IO_SECONDS)
            await conn.open()
            await open_sdk(connection=conn)

        handler.open_async = open_pinned
        return handler

    class HeldTransport(PyamqpTransportAsync):
        @staticmethod
        def create_send_client_async(config, **options):
            check(role == "publish" and options.get("target") == data_address, "held-bus-link")
            return bind(PyamqpTransportAsync.create_send_client_async(config, **options))

        @staticmethod
        def create_receive_client_async(receiver, **options):
            check(role == "consume" and options.get("source") == data_address, "held-bus-link")
            return bind(PyamqpTransportAsync.create_receive_client_async(receiver, **options))

        @staticmethod
        async def settle_message_via_receiver_link_async(*args, **kwargs):
            try:
                await PyamqpTransportAsync.settle_message_via_receiver_link_async(*args, **kwargs)
            except RuntimeError:
                # The SDK uses RuntimeError to request management settlement on an unconfirmed outcome.
                raise bridge.Failure("held-bus-settlement-unconfirmed") from None

        @staticmethod
        async def mgmt_client_request_async(*args, **kwargs):
            raise bridge.Failure("held-bus-management")

    client = session.sdk.client(
        host, credential, entity_name=queue, transport_type=session.sdk.websocket, uamqp_transport=False,
        ssl_context=tls, http_proxy=None, retry_total=0, try_timeout=bridge.IO_SECONDS, logging_enable=False,
    )
    client._amqp_transport = HeldTransport
    return client


async def run_held(argv):
    """Use only the second protected pipe grant, sealed Bus trust, and numeric plan endpoint."""
    check(sys.platform == "linux", "held-bridge-linux")
    check(not UNSAFE_ENV.intersection(key.lower() for key in os.environ), "held-bridge-environment")
    _pipe(0)
    _pipe(1)
    work = Path.cwd()
    with evidence_directory(work) as root:
        raw = load_sealed("plan.json", dir_fd=root, limit=8192)
        config_raw = load_sealed("p2-config.json", dir_fd=root, limit=8192)
        cfg = P2.config(work / "p2-config.json")
        check(cfg == decode(config_raw), "held-bridge-config")
        plan, (start, _, finish), _ = plan_for(raw, cfg)
        attempt_raw = load_sealed("broker-attempt.json", dir_fd=root, limit=2048)
        attempt = decode(attempt_raw)
        object_fields(attempt, "action", "plan_sha256", "ordinal", "key", "sequence", "uid", "cgroup",
                      "invocation_id", "tenant_id", "bus_object_id", "bus_ca_sha256")
        wire = bridge.configuration(argv, os.environ)
        ip = _bus_ip(cfg["bus_ip"])
        action, sequence = attempt["action"], attempt["sequence"]
        role = "sender_client_id" if action == "publish" else "receiver_client_id"
        ordinal = attempt["ordinal"]
        check(plan["version"] == 2 and cfg["tenant"] == "a" and wire.queue == "outbox-a"
              and SCOPE.fullmatch(plan["cluster_id"])[2] == SUBSCRIPTION and attempt["plan_sha256"] == P2.digest(raw)
              and action == wire.role and wire.host == cfg["bus_host"] and wire.client_id == cfg[role]
              and type(ordinal) is int and 1 <= ordinal <= MAX_ATTEMPTS
              and (sequence is None if action == "publish" else type(sequence) is int and 1 <= sequence < 2**63)
              and P2.uuid_is_canonical(attempt["invocation_id"])
              and start <= utc_now() < finish,
              "held-bridge-scope")
        key = fixture_key(plan["run_id"], ordinal)
        ids = (*(cfg[name] for name in P2.FIELDS if name.endswith("_id")), *plan["sql_observer"].values(),
               attempt["tenant_id"], attempt["bus_object_id"])
        check(key == attempt["key"] and work.name == f"{key}-{action}"
              and all(P2.uuid_is_canonical(value) for value in ids) and len(set(ids)) == len(ids),
              "held-bridge-attempt")
        uid, cgroup = attempt["uid"], attempt["cgroup"]
        protected_runtime(uid, cgroup, seal=True)
        ca_raw = load_sealed("bus-ca.pem", dir_fd=root, limit=PLATFORM_CA_MAX_BYTES)
        tls = _bus_tls(ca_raw, attempt["bus_ca_sha256"])
        source = _PipeLines(0)
        output = getattr(sys.stdout.buffer, "raw", sys.stdout.buffer)
        startup = time.monotonic_ns() + 2 * _SECOND
        finish_ns = int(finish.timestamp() * _SECOND)
        source.remaining = lambda: _remaining(startup, finish_ns)
        bridge.emit(output, bridge.frame("credential-ready"))
        access, cutoff, wall = _held_grant(source.readline(_HELD_FRAME + 1), attempt, plan, finish, wire, role)
        source.remaining = lambda: _remaining(cutoff, wall)
        signal.setitimer(signal.ITIMER_REAL, source.remaining())
        try:
            source.remaining()
            protected_runtime(uid, cgroup)
            check(load_sealed("p2-config.json", dir_fd=root, limit=8192) == config_raw
                  and load_sealed("plan.json", dir_fd=root, limit=8192) == raw
                  and load_sealed("broker-attempt.json", dir_fd=root, limit=2048) == attempt_raw
                  and load_sealed("bus-ca.pem", dir_fd=root, limit=PLATFORM_CA_MAX_BYTES) == ca_raw,
                  "held-bridge-changed-input")
            return await _held_operation(root, action, key, sequence, wire, argv, source, output, access, ip, tls)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)


async def _held_operation(root, action, key, sequence, wire, argv, source, output, access, ip, tls):
    path = f"{key}-{action}.jsonl"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags, 0o600, dir_fd=root), "wb") as stream:
        def record(event):
            source.remaining()
            stream.write(P2.json_bytes(event) + b"\n")
            stream.flush()
            os.fsync(stream.fileno())
            source.remaining()

        class GuardedSession(bridge.Session):
            def _new_client(self, credential):
                return _held_bus_client(self, credential, ip, tls, source.remaining)

            async def request(self, line):
                source.remaining()
                reply = await super().request(line)
                source.remaining()
                return reply

        expected = Evidence("a").broker_event(key)
        observed, counters = instrument(GuardedSession, action, *expected, sequence, record)

        def credential(config, scope):
            source.remaining()
            check(config == wire and scope == bridge.SERVICE_BUS_SCOPE, "held-bridge-scope")
            return _HeldBusCredential(access, source.remaining)

        async with asyncio.timeout(source.remaining()):
            result = await bridge.run(argv, os.environ, source, output,
                                      credential_factory=credential, session_factory=observed)
        source.remaining()
        target = {"sent": 1, "received": 0, "completed": 0} if action == "publish" else {
            "sent": 0, "received": 1, "completed": 1,
        }
        return 0 if result == 0 and counters == target else 1


if __name__ == "__main__":
    os.umask(0o077)
    logging.disable(logging.CRITICAL)
    if os.environ.get(P2.PROFILE_ENV) != P2.PRODUCTION_LIKE:
        sys.exit(f"P3 EDI HA bridge requires {P2.PROFILE_ENV}={P2.PRODUCTION_LIKE}.")
    try:
        status = asyncio.run(run(sys.argv[1:]))
    except (OSError, ValueError, TypeError, KeyError, Rejected, P2.Failure, bridge.Failure, RecursionError):
        print("P3 EDI HA bridge stopped; reconcile before any further operation", file=sys.stderr)
        status = 1
    sys.exit(status)
