#!/usr/bin/env python3
"""Bounded guest-only P2 data-plane test. Never forwards tool or SDK output."""

import asyncio
from contextlib import AsyncExitStack, contextmanager
from enum import Enum
import hashlib
import http.client
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import secrets
import select
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import time
import urllib.parse
import uuid
import warnings


ROOT = Path(__file__).resolve().parents[3]
SCRIPTS = Path(__file__).resolve().parent
BRIDGE = ROOT / "adapters/servicebus/bridge.py"
PARTNER = ROOT / "labs/p2-delivery/partner.py"
DB_RESOURCE = "https://ossrdbms-aad.database.windows.net"
FIELDS = {
    "tenant", "db_host", "db_ip", "db_client_id", "storage_account", "blob_ip",
    "raw_writer_client_id", "raw_reader_client_id", "bus_host", "bus_ip",
    "sender_client_id", "receiver_client_id", "other_db_client_id",
}
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
DB_HOST = re.compile(rf"{LABEL}\.rw\.{LABEL}\.japaneast\.horizondb\.azure\.com")
BUS_HOST = re.compile(
    r"[a-z][a-z0-9-]{4,48}[a-z0-9]"
    r"\.(?:servicebus\.windows\.net|z[0-9]{1,62}\.servicebus\.azure\.net)"
)
PE_RANGES = tuple(ipaddress.ip_network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
DB_CA_PINS = {
    "c741f70f4b2a8d88bf2e71c14122ef53ef10eba0cfa5e64cfa20f418853073e0",
    "cb3ccbb76031e5e0138f8dd39a23f9de47ffc35e43c1144cea27d46a5ab1cb5f",
}
INITIAL = ("p2e2e-confirm-v1", "p2e2e-drop-v1", "p2e2e-stop-v1")
FRESH = "p2e2e-fresh-v1"
TABLES = (
    "inbox", "dedup_conflict", "orders", "effect_ledger", "outbox", "audit",
    "consumer_ledger", "delivery", "delivery_attempt", "ack",
)
CLEAN_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "RES_OPTIONS": "timeout:2 attempts:2"}
PROFILE_ENV = "EDI_DEPLOYMENT_PROFILE"
PRODUCTION_LIKE = "production-like"
IDENTITY_OVERRIDES = {
    "IDENTITY_ENDPOINT", "IDENTITY_HEADER", "IDENTITY_SERVER_THUMBPRINT", "IMDS_ENDPOINT",
    "MSI_ENDPOINT", "MSI_SECRET", "AZURE_AUTHORITY_HOST", "AZURE_POD_IDENTITY_AUTHORITY_HOST",
    "AZURE_FEDERATED_TOKEN_FILE", "AZURE_TOKEN_CREDENTIALS",
}


class Failure(Exception):
    pass


def require(condition):
    if not condition:
        raise Failure


def edi_child_env():
    profile = os.environ.get(PROFILE_ENV)
    return CLEAN_ENV.copy() if profile is None else {**CLEAN_ENV, PROFILE_ENV: profile}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def json_bytes(value):
    return json.dumps(value, separators=(",", ":"), allow_nan=False).encode("ascii")


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique_fields)


def limited_read(path, limit, private=False):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size <= limit)
        if private:
            require(info.st_uid == os.geteuid() and info.st_mode & 0o077 == 0)
        raw = source.read(limit + 1)
        require(len(raw) <= limit)
        return raw


def private_write(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as target:
        target.write(raw)
        target.flush()
        os.fsync(target.fileno())


def uuid_is_canonical(value):
    if not isinstance(value, str):
        return False
    try:
        parsed = uuid.UUID(value)
        return bool(parsed.int) and str(parsed) == value
    except ValueError:
        return False


def config(path):
    values = decode(limited_read(path, 8192))
    require(isinstance(values, dict) and values.keys() == FIELDS)
    require(all(isinstance(value, str) for value in values.values()))
    require(values["tenant"] in ("a", "b"))
    require(DB_HOST.fullmatch(values["db_host"]) and BUS_HOST.fullmatch(values["bus_host"]))
    require(re.fullmatch(r"[a-z0-9]{3,24}", values["storage_account"]))
    ids = [values[key] for key in FIELDS if key.endswith("_id")]
    require(all(map(uuid_is_canonical, ids)) and len(set(ids)) == len(ids))
    ips = [ipaddress.IPv4Address(values[key]) for key in ("db_ip", "blob_ip", "bus_ip")]
    require(len(set(ips)) == 3 and all(any(ip in net for net in PE_RANGES) for ip in ips))
    return values


def verify_ca(path):
    require(path.is_absolute())
    raw = limited_read(path, 16384)
    cert = rb"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+?-----END CERTIFICATE-----"
    parts = re.findall(cert, raw)
    require(len(parts) == 2 and not re.sub(cert, b"", raw).strip())
    require({digest(ssl.PEM_cert_to_DER_cert(part.decode("ascii"))) for part in parts} == DB_CA_PINS)


def network(host, ip, port, tls=False):
    results = socket.getaddrinfo(f"{host}.", port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
    require(results and all(result[0] == socket.AF_INET and result[4][0] == ip for result in results))
    if tls:
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        with socket.create_connection((ip, port), timeout=8) as raw:
            with context.wrap_socket(raw, server_hostname=host) as conn:
                require(conn.version() in ("TLSv1.2", "TLSv1.3"))


def imds(client_id, *, denied=False):
    params = urllib.parse.urlencode({
        "api-version": "2018-02-01", "client_id": client_id, "resource": DB_RESOURCE,
    })
    conn = http.client.HTTPConnection("169.254.169.254", 80, timeout=8)
    try:
        conn.request("GET", f"/metadata/identity/oauth2/token?{params}", headers={"Metadata": "true"})
        response = conn.getresponse()
        require(response.status == (400 if denied else 200))
        raw = response.read(32769)
        require(len(raw) <= 32768)
        result = decode(raw)
        require(isinstance(result, dict))
        if denied:
            require(
                result.get("error") == "invalid_request"
                and result.get("error_description") == "Identity not found"
                and "access_token" not in result
            )
            return None
        token = result.get("access_token")
        require(isinstance(token, str) and re.fullmatch(r"[A-Za-z0-9_.-]+", token))
        return token
    finally:
        conn.close()


@contextmanager
def child(args, *, work, env=CLEAN_ENV, stdin=None):
    with subprocess.Popen(
        [str(arg) for arg in args], cwd=work, env=env, start_new_session=True,
        stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    ) as proc:
        try:
            yield proc
        finally:
            # The broker can still have a live adapter after the worker has been killed.
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except PermissionError:
                # macOS can return EPERM for an already-exited group's zombie.
                if proc.poll() is None:
                    raise
            proc.wait(timeout=5)


def command(args, work, *, stdin=None, env=CLEAN_ENV, timeout=55):
    with child(args, work=work, env=env, stdin=stdin) as proc:
        out, err = proc.communicate(stdin, timeout=timeout)
        require(len(out) <= 65536 and len(err) <= 65536)
        return proc.returncode, out, err


@contextmanager
def listener(args, work, suffix="", *, env=CLEAN_ENV):
    with child(args, work=work, env=env) as proc:
        deadline = time.monotonic() + 10
        line = b""
        while not line.endswith(b"\n"):
            remaining = deadline - time.monotonic()
            require(remaining > 0 and len(line) < 128 and select.select([proc.stdout], [], [], remaining)[0])
            chunk = os.read(proc.stdout.fileno(), 128)
            require(chunk)
            line += chunk
        match = re.fullmatch(rb"https://127\.0\.0\.1:([1-9][0-9]{0,4})" + suffix.encode() + rb"\n", line)
        require(match and int(match[1]) <= 65535 and proc.poll() is None)
        yield line[:-1].decode("ascii")


def wait_for(read, seconds, proc=None):
    deadline = time.monotonic() + seconds
    while True:
        result = read()
        if result is not None:
            return result
        require((proc is None or proc.poll() is None) and time.monotonic() < deadline)
        time.sleep(0.05)


def records(path):
    try:
        data = limited_read(path, 8192, private=True)
    except FileNotFoundError:
        return []
    # A running child may have appended a partial line: never treat it as evidence.
    return [decode(line) for line in data.splitlines(keepends=True) if line.endswith(b"\n")]


class Sql:
    def __init__(self, cfg, ca, work, token):
        self.work = work
        self.role = f"edi_tenant_{cfg['tenant']}"
        self.other = f"edi_tenant_{'b' if cfg['tenant'] == 'a' else 'a'}"
        self.psql = shutil.which("psql", path=CLEAN_ENV["PATH"])
        require(self.psql)
        self.env = {
            **CLEAN_ENV, "PGHOST": cfg["db_host"], "PGHOSTADDR": cfg["db_ip"], "PGPORT": "5432",
            "PGDATABASE": "edi_p2", "PGUSER": self.role, "PGPASSWORD": token,
            "PGPASSFILE": "/dev/null", "PGSSLMODE": "verify-full", "PGSSLROOTCERT": str(ca),
            "PGSSLMINPROTOCOLVERSION": "TLSv1.2", "PGGSSENCMODE": "disable",
            "PGSSLCERT": str(work / "no-client-cert"), "PGSSLKEY": str(work / "no-client-key"),
            "PGCONNECT_TIMEOUT": "8", "PGAPPNAME": "edi-p2-e2e",
            "PGOPTIONS": "-c search_path=pg_catalog -c statement_timeout=10000 -c lock_timeout=4000",
        }

    def run(self, sql):
        code, out, _ = command(
            [self.psql, "-XwqAt", "-v", "ON_ERROR_STOP=1", "-f", "-"], self.work,
            stdin=sql.encode("ascii"), env=self.env, timeout=20,
        )
        require(code == 0)
        return decode(out)

    def query(self, sql, scope=True):
        set_scope = f"SET LOCAL edi.tenant_id = '{self.role}';" if scope else ""
        return self.run(f"BEGIN READ ONLY; {set_scope} {sql}; ROLLBACK;")

    def rls(self, key):
        require(key in INITIAL)
        active = " AND ".join(f"row_security_active('edi.{table}'::regclass)" for table in TABLES)
        counts = ", ".join(
            f"(SELECT count(*) FROM edi.{table} WHERE agreement_id='order-v1' AND message_key='{key}')"
            for table in TABLES
        )
        identity = f"""SELECT json_build_array(
            current_database()='edi_p2', current_user=session_user AND session_user='{self.role}',
            current_setting('server_version_num')::integer / 10000 = 17,
            NOT pg_has_role(session_user, '{self.other}', 'MEMBER'),
            has_table_privilege(session_user, 'edi.inbox', 'INSERT'), {active})"""
        require(self.query(identity) == [True] * 6)
        count_query = f"SELECT json_build_array({counts})"
        require(self.query(count_query) == [1, 0, 1, 1, 1, 2, 1, 1, 1, 2])
        zeros = [0] * len(TABLES)
        require(self.query(count_query, scope=False) == zeros)
        require(
            self.run(f"BEGIN READ ONLY; SET LOCAL edi.tenant_id='{self.other}'; {count_query}; ROLLBACK;")
            == zeros
        )
        # A savepoint exception must have this SQLSTATE; a successful insert aborts
        # the test (and the outer transaction is always rolled back).
        self.run(f"""BEGIN; SET LOCAL edi.tenant_id='{self.other}';
            DO $gate$ BEGIN
                BEGIN
                    INSERT INTO edi.inbox (tenant_id, agreement_id, message_key, raw_hash)
                    VALUES ('{self.other}', 'order-v1', 'p2e2e-rls-denied-v1', repeat('0',64));
                    RAISE EXCEPTION 'cross-tenant insert unexpectedly permitted';
                EXCEPTION WHEN insufficient_privilege THEN
                    NULL;
                END;
            END $gate$;
            SELECT 'true'; ROLLBACK;""")

    def snapshot(self, key):
        require(key in (*INITIAL, FRESH))
        ctes = ", ".join(
            f"{table} AS (SELECT * FROM edi.{table} WHERE agreement_id='order-v1' AND message_key='{key}')"
            for table in TABLES
        )
        return self.query(f"""WITH {ctes} SELECT json_build_object(
            'inbox', (SELECT json_build_array(tenant_id,state,raw_hash,fence,lease_until IS NULL) FROM inbox),
            'conflicts', (SELECT count(*) FROM dedup_conflict),
            'order', (SELECT json_build_array(tenant_id,order_id,quantity,unit_price_minor,total_minor,currency)
                      FROM orders),
            'effects', (SELECT coalesce(json_agg(json_build_array(tenant_id,effect_type,business_key)),'[]')
                        FROM effect_ledger),
            'outbox', (SELECT json_build_array(tenant_id,published,encode(sha256(payload),'hex')) FROM outbox),
            'audit', (SELECT coalesce(json_agg(event ORDER BY event),'[]') FROM audit),
            'consumers', (SELECT coalesce(json_agg(json_build_array(tenant_id,consumer)),'[]') FROM consumer_ledger),
            'delivery', (SELECT json_build_array(tenant_id,state) FROM delivery),
            'attempt', (SELECT json_build_array(tenant_id,delivery_id::text) FROM delivery_attempt),
            'acks', (SELECT coalesce(json_object_agg(kind,accepted),'{{}}') FROM ack))""")


async def bounded(coro):
    async with asyncio.timeout(22):
        return await coro


async def credential(stack, identity):
    from azure.core.pipeline.transport import AioHttpTransport
    from azure.identity.aio import ManagedIdentityCredential

    return await stack.enter_async_context(ManagedIdentityCredential(
        client_id=identity, transport=AioHttpTransport(
            use_env_settings=False, connection_timeout=7, read_timeout=7,
        ),
        retry_total=0, permit_redirects=False, logging_enable=False,
    ))


async def blob_client(stack, cfg, identity, container, name):
    from azure.core.pipeline.transport import AioHttpTransport
    from azure.storage.blob.aio import BlobClient

    return await stack.enter_async_context(BlobClient(
        f"https://{cfg['storage_account']}.blob.core.windows.net", container, name,
        credential=await credential(stack, identity),
        transport=AioHttpTransport(use_env_settings=False, connection_timeout=7, read_timeout=7),
        retry_total=0, logging_enable=False, max_single_get_size=4096,
    ))


async def assert_blob(cfg, raw, other=None):
    from azure.core import MatchConditions
    from azure.core.exceptions import HttpResponseError

    async with AsyncExitStack() as stack:
        reader = await blob_client(stack, cfg, cfg["raw_reader_client_id"], f"raw-{cfg['tenant']}", digest(raw))
        properties = await reader.get_blob_properties()
        require(properties.size == len(raw))
        download = await reader.download_blob(
            offset=0, length=len(raw), etag=properties.etag,
            match_condition=MatchConditions.IfNotModified,
        )
        require(await download.readall() == raw)
        if other is None:
            return

        async def reject(operation):
            try:
                await operation
            except HttpResponseError as error:
                code = getattr(error, "error_code", None)
                if code is None and error.response is not None:
                    code = error.response.headers.get("x-ms-error-code")
                if isinstance(code, Enum):
                    code = code.value
                require(error.status_code == 403 and code == "AuthorizationPermissionMismatch")
            else:
                raise Failure

        cross = await blob_client(stack, cfg, cfg["raw_reader_client_id"], f"raw-{other}", digest(raw))
        await reject(cross.get_blob_properties())
        cross = await blob_client(stack, cfg, cfg["raw_writer_client_id"], f"raw-{other}", digest(raw))
        await reject(cross.upload_blob(raw, overwrite=False, length=len(raw)))


async def bus_client(stack, cfg, id_key):
    from azure.servicebus import TransportType
    from azure.servicebus.aio import ServiceBusClient

    tls = ssl.create_default_context()
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    return await stack.enter_async_context(ServiceBusClient(
        cfg["bus_host"], await credential(stack, cfg[id_key]),
        transport_type=TransportType.AmqpOverWebsocket, uamqp_transport=False,
        ssl_context=tls, http_proxy=None, retry_total=0, try_timeout=8, logging_enable=False,
    ))


BUS_LINK = dict(socket_timeout=8, auth_timeout=8, timeout=8, auto_reconnect=False)


async def peek(cfg, expected=None):
    from azure.servicebus import ServiceBusSubQueue
    from azure.servicebus.amqp import AmqpMessageBodyType

    async with AsyncExitStack() as stack:
        client = await bus_client(stack, cfg, "receiver_client_id")
        name = f"outbox-{cfg['tenant']}"
        receiver = await stack.enter_async_context(client.get_queue_receiver(name, **BUS_LINK))
        messages = await receiver.peek_messages(max_message_count=2, sequence_number=1, timeout=8)
        if expected is None:
            require(not messages)
        else:
            require(len(messages) == 1)
            msg = messages[0]
            require(msg.message_id == expected[0] and msg.body_type == AmqpMessageBodyType.DATA)
            sections = (msg.body,) if isinstance(msg.body, bytes) else msg.body
            raw = bytearray()
            for section in sections:
                require(isinstance(section, bytes) and len(raw) + len(section) <= 256)
                raw.extend(section)
            require(bytes(raw) == expected[1] and type(msg.sequence_number) is int)
            return msg.sequence_number
        dlq = await stack.enter_async_context(
            client.get_queue_receiver(name, sub_queue=ServiceBusSubQueue.DEAD_LETTER, **BUS_LINK),
        )
        require(not await dlq.peek_messages(max_message_count=1, sequence_number=1, timeout=8))


async def cross_bus(cfg, other):
    from azure.servicebus import ServiceBusMessage
    from azure.servicebus.exceptions import ServiceBusAuthorizationError

    async def reject(operation):
        try:
            await operation
        except ServiceBusAuthorizationError:
            return
        raise Failure

    async with AsyncExitStack() as stack:
        client = await bus_client(stack, cfg, "sender_client_id")
        link = client.get_queue_sender(f"outbox-{other}", **BUS_LINK)
        stack.push_async_callback(link.close)
        await reject(link.send_messages(
            ServiceBusMessage(b"{}", message_id=f"p2e2e-cross-denied-{cfg['tenant']}"), timeout=8,
        ))
        client = await bus_client(stack, cfg, "receiver_client_id")
        link = client.get_queue_receiver(f"outbox-{other}", **BUS_LINK)
        stack.push_async_callback(link.close)
        await reject(link.peek_messages(max_message_count=1, sequence_number=1, timeout=8))


def https_post(url, ca, path, token, body, expected):
    port = int(url.rpartition(":")[2])
    context = ssl.create_default_context(cafile=str(ca))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=context, timeout=30)
    try:
        conn.request("POST", path, body, {"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
        response = conn.getresponse()
        require(response.status == expected and response.read(1) == b"")
        if expected == 401:
            require(response.headers.get_all("WWW-Authenticate") == ["Bearer"])
    finally:
        conn.close()


class Flow:
    def __init__(self, cfg, ca, work, state):
        self.cfg = cfg
        self.work = work
        self.state = state
        self.tenant = cfg["tenant"]
        self.other = "b" if self.tenant == "a" else "a"
        self.role = f"edi_tenant_{self.tenant}"
        self.db = [self.tenant, cfg["db_host"], ca, cfg["db_client_id"]]
        self.account = cfg["storage_account"]
        self.edi_env = edi_child_env()
        self.bin = Path(os.environ.get("EDI_P2_BIN_DIR", ROOT / "target/debug")).resolve()
        self.python = Path(sys.executable).absolute()  # A venv executable may itself be a symlink.
        self.trust = work / "tls-ca.pem"
        self.certificate = work / "tls.pem"
        self.tls_key = work / "tls-key.pem"
        self.credentials = work / "credentials.json"
        self.tokens = {f"{kind}_{tenant}": secrets.token_hex(32) for kind in ("tenant", "partner") for tenant in ("a", "b")}
        self.trace = work / "fault-result.jsonl"
        self.fault_input = work / "fault-input.json"

    def setup(self):
        for name in ("edi-local-gateway", "edi-p2-apply", "edi-p2-broker", "edi-p2-dispatch"):
            require((self.bin / name).is_file() and os.access(self.bin / name, os.X_OK))
        require(self.python.is_file() and BRIDGE.is_file() and PARTNER.is_file())
        self.create_fixture()

    def create_fixture(self):
        ca_key, csr, extensions = (self.work / name for name in ("ca-key.pem", "request", "extensions.cnf"))
        private_write(extensions, b"""basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=IP:127.0.0.1
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
""")
        keygen = ["-new", "-sha256", "-newkey", "rsa:2048", "-nodes"]
        openssl = self.bin_command("openssl")
        for args in (
            ["req", *keygen, "-x509", "-days", "1", "-subj", "/CN=p2-e2e-root",
             "-addext", "basicConstraints=critical,CA:TRUE",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash",
             "-keyout", ca_key, "-out", self.trust],
            ["req", *keygen, "-subj", "/CN=p2-e2e-loopback", "-keyout", self.tls_key, "-out", csr],
            ["x509", "-req", "-sha256", "-in", csr, "-CA", self.trust, "-CAkey", ca_key,
             "-set_serial", "1", "-days", "1", "-extfile", extensions, "-out", self.certificate],
        ):
            require(command([openssl, *args], self.work, timeout=10)[0] == 0)
        ca_key.unlink()
        private_write(self.credentials, json_bytes(self.tokens))

    @staticmethod
    def bin_command(name):
        executable = shutil.which(name, path=CLEAN_ENV["PATH"])
        require(executable)
        return executable

    def preflight(self):
        network(self.cfg["db_host"], self.cfg["db_ip"], 5432)
        network(f"{self.account}.blob.core.windows.net", self.cfg["blob_ip"], 443, tls=True)
        network(self.cfg["bus_host"], self.cfg["bus_ip"], 443, tls=True)
        token = imds(self.cfg["db_client_id"])
        imds(self.cfg["other_db_client_id"], denied=True)
        self.sql = Sql(self.cfg, self.db[2], self.work, token)
        require(self.sql.query(f"""SELECT json_build_array(
            current_database()='edi_p2', current_user=session_user AND session_user='{self.role}',
            current_setting('server_version_num')::integer / 10000 = 17)""") == [True] * 3)

    def gateway(self):
        return listener([
            self.bin / "edi-local-gateway", "--azure-p2", *self.db,
            self.account, self.cfg["raw_writer_client_id"], self.certificate, self.tls_key, self.credentials,
        ], self.work, env=self.edi_env)

    def partner(self, mode, journal):
        args = [self.python, "-I", "-B"]
        if mode == "stop":
            args += [SCRIPTS / "fault-partner.py", self.certificate, self.tls_key, journal]
        else:
            args += [PARTNER, self.certificate, self.tls_key, journal, mode]
        return listener(args, self.work, suffix="/deliveries")

    def order(self, key):
        return {
            "message_key": key, "order_id": key, "quantity": 2 if self.tenant == "a" else 3,
            "unit_price_minor": 125, "currency": "JPY",
        }

    def outbox_hash(self, key):
        order = self.order(key)
        currency = order.pop("currency")
        order["total_minor"] = order["quantity"] * order["unit_price_minor"]
        order["currency"] = currency
        return digest(json_bytes(order))

    def broker_event(self, key):
        return f"{self.role}:order-v1:{key}", json_bytes({
            "tenant": self.role, "agreement": "order-v1", "message_key": key,
        })

    def verify_snapshot(self, key, *, state=None, published=None, delivery=None, attempt=None, acks=None):
        got = self.sql.snapshot(key)
        order = self.order(key)
        applied = state == "applied"
        require(got == {
            "inbox": [self.role, state, digest(json_bytes(order)), int(applied), True] if state else None,
            "conflicts": 0,
            "order": [
                self.role, key, order["quantity"], order["unit_price_minor"],
                order["quantity"] * order["unit_price_minor"], order["currency"],
            ] if applied else None,
            "effects": [[self.role, "create_order", key]] if applied else [],
            "outbox": [self.role, published, self.outbox_hash(key)] if applied else None,
            "audit": ["applied", "received"] if applied else ["received"] if state else [],
            "consumers": [[self.role, "delivery"]] if delivery else [],
            "delivery": [self.role, delivery] if delivery else None,
            "attempt": [self.role, attempt] if attempt else None,
            "acks": acks or {},
        })
        return got

    def verify_completed(self, key, mode):
        snapshot = self.sql.snapshot(key)
        require(isinstance(snapshot["attempt"], list) and len(snapshot["attempt"]) == 2)
        delivery_id = snapshot["attempt"][1]
        require(uuid_is_canonical(delivery_id))
        return self.verify_snapshot(
            key, state="applied", published=True,
            delivery="transport_confirmed" if mode == "confirm" else "unknown",
            attempt=delivery_id, acks={"transport": True, "functional": True} if mode == "confirm" else {"functional": True},
        )

    def http_order(self, gateway, key, status, other=False):
        token = self.tokens[f"tenant_{self.other if other else self.tenant}"]
        https_post(gateway, self.trust, "/orders", token, json_bytes(self.order(key)), status)

    def http_ack(self, gateway, delivery_id, status, token_kind="partner", other=False):
        token = self.tokens[f"{token_kind}_{self.other if other else self.tenant}"]
        body = json_bytes({"delivery_id": delivery_id, "kind": "functional", "accepted": True})
        https_post(gateway, self.trust, "/acks", token, body, status)

    def exact(self, args, expected, code=0):
        status, out, _ = command(args, self.work, env=self.edi_env)
        require(status == code and out == f"{expected}\n".encode("ascii"))

    def apply(self, key, expected="applied"):
        self.exact([
            self.bin / "edi-p2-apply", *self.db, self.account, self.cfg["raw_reader_client_id"], key,
        ], f"apply={expected}")

    def worker(self, action, mode=None, key=None):
        bridge = BRIDGE
        if mode:
            message_id, body = self.broker_event(key) if key else ("", b"")
            self.trace.unlink(missing_ok=True)
            self.fault_input.unlink(missing_ok=True)
            private_write(self.fault_input, json_bytes([mode, message_id, digest(body)]))
            bridge = SCRIPTS / "fault-bridge.py"
        identity = self.cfg["sender_client_id" if action == "publish" else "receiver_client_id"]
        return [
            self.bin / "edi-p2-broker", action, "--horizondb", *self.db, self.cfg["bus_host"],
            identity, self.python, bridge,
        ]

    def dispatch(self, key, partner=None):
        args = [self.bin / "edi-p2-dispatch", "--horizondb", *self.db, key]
        return args + (
            ["--send", partner, self.trust] if partner else ["--mark-interrupted-after-stop"]
        )

    def trace_for(self, *stages):
        events = records(self.trace)
        require([entry["stage"] for entry in events] == list(stages))
        return events

    def lost_reply(self, args):
        code, out, err = command(args, self.work, env=self.edi_env)
        require(code == 1 and not out and b"edi-p2-broker: bridge I/O failed\n" in err.splitlines(keepends=True))

    def expect_no_publish(self):
        self.exact(self.worker("publish", "no-send"), "published=0")
        self.trace_for()

    def publish(self, key, lose_reply):
        expected = self.broker_event(key)
        sent = {"stage": "sent", "message_id": expected[0], "sha256": digest(expected[1])}
        if lose_reply:
            self.lost_reply(self.worker("publish", "after-send", key))
            require(self.trace_for("sent") == [sent])
            self.verify_snapshot(key, state="applied", published=False)
            accepted_sequence = asyncio.run(bounded(peek(self.cfg, expected)))

        self.exact(self.worker("publish", "observe-send", key), "published=1")
        require(self.trace_for("sent") == [sent])
        self.verify_snapshot(key, state="applied", published=True)
        sequence = asyncio.run(bounded(peek(self.cfg, expected)))
        if lose_reply:
            # The worker submitted identical bytes/ID twice; only the original
            # accepted message remains in the queue's duplicate-detection window.
            require(accepted_sequence == sequence)
        return sequence

    def receipt_evidence(self, entry, key, sequence):
        expected_id, expected_body = self.broker_event(key)
        require(entry.keys() == {"stage", "message_id", "sha256", "sequence", "count", "locked_until"})
        require(
            entry["message_id"] == expected_id and entry["sha256"] == digest(expected_body)
            and entry["sequence"] == sequence and type(entry["count"]) is int and entry["count"] >= 0
            and type(entry["locked_until"]) in (int, float)
        )

    def consume(self, key, sequence, fault, report):
        if fault == "before-complete":
            args = self.worker("consume", fault, key)
            with child(args, work=self.work) as proc:
                wait_for(
                    lambda: next((True for event in records(self.trace) if event["stage"] == fault), None),
                    35, proc,
                )
                original, stopped = self.trace_for("received", "before-complete")
                require(stopped == {"stage": "before-complete"})
                self.receipt_evidence(original, key, sequence)
                require(proc.poll() is None and time.time() < original["locked_until"])
                proc.kill()
                require(proc.wait(timeout=5) == -signal.SIGKILL)
                self.verify_snapshot(key, state="applied", published=True, delivery="queued")
                wait_for(
                    lambda: next((True for event in records(self.trace) if event["stage"] == "lock-aged"), None),
                    85,
                )
                self.trace_for("received", "before-complete", "lock-aged")
                require(time.time() > original["locked_until"])
            self.exact(self.worker("consume", "observe-complete", key), "broker=duplicate")
            observed, complete = self.trace_for("received", "completed")
            require(observed["count"] == original["count"] + 1)
        elif fault == "after-complete":
            self.lost_reply(self.worker("consume", fault, key))
            observed, complete = self.trace_for("received", "completed")
        else:
            self.exact(self.worker("consume", "observe-complete", key), "broker=created")
            observed, complete = self.trace_for("received", "completed")
        self.receipt_evidence(observed, key, sequence)
        require(complete == {"stage": "completed"})
        self.verify_snapshot(key, state="applied", published=True, delivery="queued")
        asyncio.run(bounded(peek(self.cfg)))
        if fault:
            report(fault)

    def deliver(self, gateway, key, mode):
        journal = self.work / f"{key}.jsonl"
        with self.partner(mode, journal) as url:
            args = self.dispatch(key, url)
            if mode == "stop":
                with child(args, work=self.work) as proc:
                    wait_for(lambda: records(journal) or None, 35, proc)
                    require(proc.poll() is None)
                    proc.kill()
                    out, _ = proc.communicate(timeout=5)
                    require(proc.returncode == -signal.SIGKILL and not out)
                snap = self.sql.snapshot(key)
                require(isinstance(snap["attempt"], list) and len(snap["attempt"]) == 2)
                delivery_id = snap["attempt"][1]
                require(uuid_is_canonical(delivery_id))
                self.verify_snapshot(key, state="applied", published=True, delivery="sending", attempt=delivery_id)
                self.exact(self.dispatch(key), "dispatch=unknown")
                self.exact(self.dispatch(key), "dispatch=not-sending")
            else:
                expected = "confirmed" if mode == "confirm" else "unknown"
                self.exact(args, f"dispatch={expected}", int(mode == "drop"))
                snap = self.sql.snapshot(key)
                require(isinstance(snap["attempt"], list) and len(snap["attempt"]) == 2)
                delivery_id = snap["attempt"][1]
                require(uuid_is_canonical(delivery_id))

            expected = [{"delivery_id": delivery_id, "sha256": self.outbox_hash(key)}]
            require(records(journal) == expected)
            state = "transport_confirmed" if mode == "confirm" else "unknown"
            transport_ack = {"transport": True} if mode == "confirm" else {}
            self.verify_snapshot(key, state="applied", published=True, delivery=state, attempt=delivery_id, acks=transport_ack)
            self.http_ack(gateway, delivery_id, 401, other=True)
            self.http_ack(gateway, delivery_id, 401, token_kind="tenant")
            self.verify_snapshot(key, state="applied", published=True, delivery=state, attempt=delivery_id, acks=transport_ack)
            self.http_ack(gateway, delivery_id, 204)
            self.http_ack(gateway, delivery_id, 204)
            self.http_order(gateway, key, 200)
            self.apply(key, "not-claimed")
            self.expect_no_publish()
            if mode == "stop":
                retry_journal = self.work / "stop-retry.jsonl"
                with self.partner("confirm", retry_journal) as retry_url:
                    self.exact(self.dispatch(key, retry_url), "dispatch=not-authorized")
                    require(records(retry_journal) == [])
            else:
                self.exact(args, "dispatch=not-authorized")
            snapshot = self.verify_completed(key, mode)
            require(snapshot["attempt"][1] == delivery_id and records(journal) == expected)
        return snapshot

    def transaction(self, gateway, key, mode, report, *, send_loss=False, settlement=None,
                    cross=False, resume_pending=False):
        raw = json_bytes(self.order(key))
        if not resume_pending:
            self.verify_snapshot(key)
            if cross:
                self.http_order(gateway, key, 401, other=True)
                self.verify_snapshot(key)
            self.http_order(gateway, key, 201)
            self.verify_snapshot(key, state="pending")
            self.http_order(gateway, key, 200)
        self.verify_snapshot(key, state="pending")
        asyncio.run(bounded(assert_blob(self.cfg, raw)))
        if resume_pending:
            report("verified-pending-resume")
        self.apply(key)
        self.verify_snapshot(key, state="applied", published=False)
        sequence = self.publish(key, send_loss)
        if send_loss:
            report("publish-response-loss")
        self.consume(key, sequence, settlement, report)
        return self.deliver(gateway, key, mode)

    def checkpoint_id(self):
        return digest(json_bytes(sorted(self.cfg.items())))

    def initial(self, gateway, report, *, resume_pending=False):
        require(not os.path.lexists(self.state))
        for key in (*INITIAL, FRESH):
            self.verify_snapshot(key, state="pending" if resume_pending and key == INITIAL[0] else None)
        values = {}
        values[INITIAL[0]] = self.transaction(
            gateway, INITIAL[0], "confirm", report, send_loss=True, cross=True, resume_pending=resume_pending,
        )
        report("confirm")
        self.sql.rls(INITIAL[0])
        asyncio.run(bounded(assert_blob(self.cfg, json_bytes(self.order(INITIAL[0])), self.other)))
        asyncio.run(bounded(cross_bus(self.cfg, self.other)))
        report("tenant-authorization")
        values[INITIAL[1]] = self.transaction(gateway, INITIAL[1], "drop", report, settlement="before-complete")
        report("drop-no-resend")
        values[INITIAL[2]] = self.transaction(gateway, INITIAL[2], "stop", report, settlement="after-complete")
        report("stop-no-resend")
        asyncio.run(bounded(peek(self.cfg)))
        private_write(self.state, json_bytes({"config": self.checkpoint_id(), "transactions": values}))

    def reapply(self, gateway, report):
        checkpoint = decode(limited_read(self.state, 8192, private=True))
        require(checkpoint.keys() == {"config", "transactions"} and checkpoint["config"] == self.checkpoint_id())
        values = checkpoint["transactions"]
        require(values.keys() == set(INITIAL))
        # Both tenants' initial runs must have passed before reapply.
        self.sql.rls(INITIAL[0])
        self.verify_snapshot(FRESH)
        journal = self.work / "replay.jsonl"
        with self.partner("confirm", journal) as url:
            for key, mode in zip(INITIAL, ("confirm", "drop", "stop"), strict=True):
                require(self.verify_completed(key, mode) == values[key])
                self.http_order(gateway, key, 200)
                asyncio.run(bounded(assert_blob(self.cfg, json_bytes(self.order(key)))))
                self.apply(key, "not-claimed")
                self.exact(self.dispatch(key, url), "dispatch=not-authorized")
                self.http_ack(gateway, values[key]["attempt"][1], 204)
                require(self.verify_completed(key, mode) == values[key])
            require(records(journal) == [])
        self.expect_no_publish()
        asyncio.run(bounded(peek(self.cfg)))
        report("reapply-replay")
        self.transaction(gateway, FRESH, "confirm", report)
        asyncio.run(bounded(peek(self.cfg)))
        report("reapply-fresh")


def interrupt(*_):
    raise KeyboardInterrupt


def main(argv):
    tenant = phase = "unknown"
    stage = "config"

    def record(label, result):
        print(f"P2-E2E tenant={tenant} phase={phase} check={label} result={result}", flush=True)

    def report(label):
        record(label, "pass")

    try:
        require(len(argv) == 2 and argv[1] in ("initial", "resume-pending", "reapply"))
        phase = argv[1]
        if os.environ.get(PROFILE_ENV) != PRODUCTION_LIKE:
            print(f"P2 E2E requires {PROFILE_ENV}={PRODUCTION_LIKE}.", file=sys.stderr)
            stage = "deployment-profile"
            raise Failure
        cfg_path = Path(argv[0]).absolute()
        cfg = config(cfg_path)
        tenant = cfg["tenant"]
        require(not IDENTITY_OVERRIDES.intersection(os.environ))
        for key in (
            "http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY",
            "SSL_CERT_FILE", "SSL_CERT_DIR", "SSLKEYLOGFILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
        ):
            os.environ.pop(key, None)
        ca = Path(os.environ["EDI_P2_DB_CA"])
        verify_ca(ca)
        state = Path(os.environ.get("EDI_P2_TENANT_STATE", cfg_path.parent / f"tenant-flow-state-{tenant}.json"))
        require(state.is_absolute() and state.parent.is_dir())
        require(os.path.lexists(state) == (phase == "reapply"))

        stage = "setup"
        work = ROOT / f"tenant-flow-work-{secrets.token_hex(12)}"
        work.mkdir(mode=0o700)
        try:
            flow = Flow(cfg, ca, work, state)
            flow.setup()
            stage = "private-endpoints-and-imds"
            flow.preflight()
            report(stage)
            stage = "broker-baseline"
            asyncio.run(bounded(peek(cfg)))
            stage = "gateway"
            with flow.gateway() as gateway:
                stage = f"{phase}-flow"

                def progress(label):
                    nonlocal stage
                    report(label)
                    stage = "after-" + label

                if phase == "reapply":
                    flow.reapply(gateway, progress)
                else:
                    flow.initial(gateway, progress, resume_pending=phase == "resume-pending")
        finally:
            shutil.rmtree(work)
    except (Exception, KeyboardInterrupt):
        record(stage, "fail")
        return 1
    finally:
        signal.alarm(0)
    report("tenant-flow")
    return 0


if __name__ == "__main__":
    os.umask(0o077)
    logging.disable(logging.CRITICAL)
    warnings.simplefilter("ignore")
    signal.signal(signal.SIGTERM, interrupt)
    signal.signal(signal.SIGALRM, interrupt)
    signal.alarm(480)
    raise SystemExit(main(sys.argv[1:]))
