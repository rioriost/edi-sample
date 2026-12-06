#!/usr/bin/env python3
"""One-shot private Key Vault rotation drill for a fresh, dedicated lab vault."""

import hmac
import http.client
import ipaddress
import json
import re
import resource
import secrets
import signal
import socket
import ssl
import struct
import sys
import time
from contextlib import contextmanager
from enum import StrEnum, auto
from urllib.parse import urlencode

AZURE_DNS = "168.63.129.16"
IMDS = "169.254.169.254"
AUDIENCE = "https://vault.azure.net"
SECRET_PATH = "/secrets/edi-p3-rotation-fixture"
API_QUERY = "?api-version=7.4"
BODY_LIMIT = 32_768
DNS_LIMIT = 512
IO_TIMEOUT = 4
REQUEST_TIMEOUT = 12
PRIVATE_NETWORKS = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
CLIENT_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
VERSION = re.compile(r"[0-9a-f]{32}")
BEARER = re.compile(r"[A-Za-z0-9._~+/-]{1,16000}={0,2}")
VALUE = re.compile(r"[A-Za-z0-9_-]{43}")


class Failure(Exception):
    pass


class Stage(StrEnum):
    INVALID_ARGUMENTS = auto()
    PRIVATE_DNS = auto()
    TLS_CONTEXT = auto()
    WRITER_IMDS = auto()
    READER_IMDS = auto()
    IDENTITIES_NOT_DISTINCT = auto()
    OLD_WRITE_UNCONFIRMED = auto()
    BASELINE_READ = auto()
    BASELINE_AUTH = auto()
    READER_SET_DENIAL_UNCONFIRMED = auto()
    NEW_WRITE_UNCONFIRMED = auto()
    VERSIONS_NOT_DISTINCT = auto()
    CANARY_READ = auto()
    CANARY_AUTH = auto()
    ROLLBACK_READ = auto()
    ROLLBACK_AUTH = auto()
    RETURN_READ = auto()
    RETURN_AUTH = auto()
    OLD_BEFORE_DISABLE_READ = auto()
    RECEIVER_REVOCATION = auto()
    NEW_AFTER_REVOCATION_AUTH = auto()
    DISABLE_WRITE_UNCONFIRMED = auto()
    DISABLED_READ_DENIAL_UNCONFIRMED = auto()
    FINAL_READ = auto()
    FINAL_AUTH = auto()
    PROBE_FAILED = auto()


def require(condition):
    if not condition:
        raise Failure()


def checked(stage, action, *args):
    try:
        return action(*args)
    except Exception:
        raise Failure(stage) from None


def arguments(argv):
    require(len(argv) == 4)
    vault, private_ip, writer, reader = argv
    require(re.fullmatch(r"[a-z][a-z0-9-]{1,22}[a-z0-9]", vault) and "--" not in vault)
    writer, reader = writer.lower(), reader.lower()
    require(writer != reader and all(
        CLIENT_ID.fullmatch(identity) and identity != "00000000-0000-0000-0000-000000000000"
        for identity in (writer, reader)
    ))
    ip = ipaddress.IPv4Address(private_ip)
    require(any(ip in network for network in PRIVATE_NETWORKS))
    return f"{vault}.vault.azure.net", str(ip), writer, reader


def dns_name(packet, cursor):
    labels, end, size = [], None, 1
    for _ in range(128):
        require(cursor < len(packet))
        length = packet[cursor]
        if length == 0:
            return b".".join(labels).decode("ascii"), end if end is not None else cursor + 1
        if length & 0xC0 == 0xC0:
            require(cursor + 1 < len(packet))
            pointer = ((length & 0x3F) << 8) | packet[cursor + 1]
            require(12 <= pointer < cursor)
            end = cursor + 2 if end is None else end
            cursor = pointer
        else:
            size += length + 1
            require(length <= 63 and size <= 255 and cursor + 1 + length <= len(packet))
            label = packet[cursor + 1:cursor + 1 + length].lower()
            require(re.fullmatch(rb"[a-z0-9-]+", label))
            labels.append(label)
            cursor += 1 + length
    raise Failure()


def verify_dns(packet, xid, host, private_ip):
    require(12 <= len(packet) <= DNS_LIMIT)
    response_id, flags, questions, answers, authority, additional = struct.unpack_from("!6H", packet)
    require(response_id == xid and flags & 0x8180 == 0x8180 and not flags & 0x7A4F
            and questions == 1 and 0 < answers <= 8 and answers + authority + additional <= 24)
    name, cursor = dns_name(packet, 12)
    require(name == host and packet[cursor:cursor + 4] == b"\x00\x01\x00\x01")
    cursor += 4
    records = {}
    for index in range(answers + authority + additional):
        owner, cursor = dns_name(packet, cursor)
        require(cursor + 10 <= len(packet))
        kind, rrclass, _, length = struct.unpack_from("!HHIH", packet, cursor)
        cursor += 10
        end = cursor + length
        require(end <= len(packet))
        if index < answers:
            require(rrclass == 1 and owner and owner not in records)
            if kind == 1:
                require(length == 4)
                records[owner] = kind, str(ipaddress.IPv4Address(packet[cursor:end]))
            elif kind == 5:
                alias, consumed = dns_name(packet, cursor)
                require(alias and consumed == end)
                records[owner] = kind, alias
            else:
                raise Failure()
        cursor = end
    require(cursor == len(packet))
    while host in records:
        kind, value = records.pop(host)
        if kind == 1:
            require(not records and value == private_ip)
            return
        host = value
    raise Failure()


def resolve_private(host, private_ip):
    xid = secrets.randbits(16)
    name = b"".join(bytes([len(label)]) + label.encode("ascii") for label in host.split("."))
    query = struct.pack("!6H", xid, 0x0100, 1, 0, 0, 0) + name + b"\x00\x00\x01\x00\x01"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(IO_TIMEOUT)
        sock.connect((AZURE_DNS, 53))
        require(sock.send(query) == len(query))
        verify_dns(sock.recv(DNS_LIMIT + 1), xid, host, private_ip)


def tls_context():
    # Unlike create_default_context(), this does not enable SSLKEYLOGFILE.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_default_certs(ssl.Purpose.SERVER_AUTH)
    return context


class DirectConnection(http.client.HTTPConnection):
    def __init__(self, host, ip, port, context=None):
        super().__init__(host, port, timeout=IO_TIMEOUT)
        self.ip, self.context = ip, context
        self.set_debuglevel(0)

    def connect(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout)
            sock.connect((self.ip, self.port))
            require(sock.getpeername() == (self.ip, self.port))
            self.sock = sock if self.context is None else self.context.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise


def unique_json(fields):
    values = dict(fields)
    require(len(values) == len(fields))
    return values


def response_json(raw, expected_status):
    def header(name):
        values = raw.headers.get_all(name, [])
        require(len(values) <= 1)
        return values[0] if values else None

    if isinstance(expected_status, tuple):
        require(raw.status in expected_status)
    else:
        require(raw.status == expected_status)
    require((header("Content-Type") or "").split(";", 1)[0].strip().lower() == "application/json")
    require(header("Content-Encoding") in (None, "identity") and header("Content-Range") is None)
    length, transfer = header("Content-Length"), header("Transfer-Encoding")
    require(transfer is None or (transfer.lower() == "chunked" and length is None))
    if length is not None:
        require(re.fullmatch(r"[0-9]{1,8}", length))
        length = int(length)
        require(length <= BODY_LIMIT)
    body = raw.read(BODY_LIMIT + 1)
    require(len(body) <= BODY_LIMIT and (length is None or length == len(body)))
    result = json.loads(body.decode("utf-8"), object_pairs_hook=unique_json)
    require(isinstance(result, dict))
    return result


def deadline(_signum, _frame):
    raise TimeoutError()


@contextmanager
def wall_deadline(seconds):
    remaining, interval = signal.getitimer(signal.ITIMER_REAL)
    started = time.monotonic()
    previous = signal.signal(signal.SIGALRM, deadline)
    try:
        signal.setitimer(signal.ITIMER_REAL, min(seconds, remaining) if remaining else seconds)
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
        if remaining:
            signal.setitimer(signal.ITIMER_REAL, max(0.000001, remaining - (time.monotonic() - started)), interval)


def exchange(conn, method, path, status, headers, body=None):
    # A wall-clock deadline caps even a peer that trickles headers or chunks.
    try:
        with wall_deadline(REQUEST_TIMEOUT):
            conn.request(method, path, body=body, headers={
                "Host": conn.host, "Connection": "close", "Accept": "application/json",
                "Accept-Encoding": "identity", **headers,
            })
            with conn.getresponse() as raw:
                result = response_json(raw, status)
                return (raw.status, result) if isinstance(status, tuple) else result
    finally:
        conn.close()


def imds_token(client_id):
    query = urlencode({"api-version": "2018-02-01", "resource": AUDIENCE, "client_id": client_id})
    result = exchange(DirectConnection(IMDS, IMDS, 80), "GET",
                      "/metadata/identity/oauth2/token?" + query, 200, {"Metadata": "true"})
    token = result.get("access_token")
    require(result.get("resource") == AUDIENCE and result.get("token_type") == "Bearer"
            and result.get("client_id", client_id) == client_id
            and isinstance(token, str) and BEARER.fullmatch(token))
    return token


def expect_forbidden(result, inner_code):
    error = result.get("error")
    require("value" not in result and isinstance(error, dict) and error.get("code") == "Forbidden")
    inner = error.get("innererror")
    require(isinstance(inner, dict) and inner.get("code") == inner_code)


class Vault:
    def __init__(self, host, ip):
        self.host, self.ip = host, ip
        self.context = tls_context()

    def request(self, token, method, status, version=None, payload=None):
        require(version is None or VERSION.fullmatch(version))
        path = SECRET_PATH if version is None else f"{SECRET_PATH}/{version}"
        headers = {"Authorization": f"Bearer {token}"}
        body = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload).encode("ascii")
        return exchange(DirectConnection(self.host, self.ip, 443, self.context),
                        method, path + API_QUERY, status, headers, body)

    def version(self, result, enabled):
        prefix = f"https://{self.host}{SECRET_PATH}/"
        identifier, attributes = result.get("id"), result.get("attributes")
        require("error" not in result and isinstance(identifier, str) and identifier.startswith(prefix)
                and isinstance(attributes, dict) and attributes.get("enabled") is enabled)
        version = identifier[len(prefix):]
        require(VERSION.fullmatch(version))
        return version

    def value(self, result, expected):
        value = result.get("value")
        require(isinstance(value, str) and VALUE.fullmatch(value) and hmac.compare_digest(value, expected))
        return value

    def set(self, token, value):
        result = self.request(token, "PUT", 200, payload={"value": value, "attributes": {"enabled": True}})
        version = self.version(result, True)
        self.value(result, value)
        return version

    def reader_denied(self, token, value):
        result = self.request(token, "PUT", 403, payload={"value": value, "attributes": {"enabled": True}})
        expect_forbidden(result, "ForbiddenByRbac")

    def get(self, token, version, expected):
        require(VERSION.fullmatch(version))
        result = self.request(token, "GET", 200, version)
        require(self.version(result, True) == version)
        return self.value(result, expected)

    def disable(self, token, version):
        require(VERSION.fullmatch(version))
        result = self.request(token, "PATCH", 200, version, {"attributes": {"enabled": False}})
        require(self.version(result, False) == version)

    def disabled_read_denied(self, token, version):
        require(VERSION.fullmatch(version))
        result = self.request(token, "GET", 403, version)
        expect_forbidden(result, "SecretDisabled")


class Receiver:
    def __init__(self, old):
        self._accepted = {"old": self.authorization(old)}

    @staticmethod
    def authorization(value):
        return b"Bearer " + value.encode("ascii")

    def add_new(self, new):
        self._accepted["new"] = self.authorization(new)

    def revoke_old(self):
        del self._accepted["old"]

    def request(self, authorization):
        if not isinstance(authorization, bytes):
            return False
        accepted = False
        for credential in self._accepted.values():
            accepted |= hmac.compare_digest(credential, authorization)
        return accepted


def drill(vault, writer, reader):
    old, new = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    require(not hmac.compare_digest(old, new))
    receiver = Receiver(old)
    accepts, rejects = 0, 0

    def send(stage, value, expected=True):
        nonlocal accepts, rejects
        if receiver.request(Receiver.authorization(value)) is not expected:
            raise Failure(stage)
        accepts += int(expected)
        rejects += int(not expected)

    def read(stage, version, expected):
        return checked(stage, vault.get, reader, version, expected)

    old_version = checked(Stage.OLD_WRITE_UNCONFIRMED, vault.set, writer, old)
    send(Stage.BASELINE_AUTH, read(Stage.BASELINE_READ, old_version, old))
    checked(Stage.READER_SET_DENIAL_UNCONFIRMED, vault.reader_denied, reader, old)
    receiver.add_new(new)
    new_version = checked(Stage.NEW_WRITE_UNCONFIRMED, vault.set, writer, new)
    if old_version == new_version:
        raise Failure(Stage.VERSIONS_NOT_DISTINCT)
    send(Stage.CANARY_AUTH, read(Stage.CANARY_READ, new_version, new))
    send(Stage.ROLLBACK_AUTH, read(Stage.ROLLBACK_READ, old_version, old))
    current = read(Stage.RETURN_READ, new_version, new)
    send(Stage.RETURN_AUTH, current)

    receiver.revoke_old()
    # The receiver must deny a freshly retrieved, still-enabled old value.
    send(Stage.RECEIVER_REVOCATION, read(Stage.OLD_BEFORE_DISABLE_READ, old_version, old), False)
    send(Stage.NEW_AFTER_REVOCATION_AUTH, current)
    checked(Stage.DISABLE_WRITE_UNCONFIRMED, vault.disable, writer, old_version)
    checked(Stage.DISABLED_READ_DENIAL_UNCONFIRMED, vault.disabled_read_denied, reader, old_version)
    send(Stage.FINAL_AUTH, read(Stage.FINAL_READ, new_version, new))

    return {"versions_created": 2, "versions_disabled": 1, "reader_set_denials": 1,
            "disabled_read_denials": 1, "receiver_accepts": accepts, "receiver_denials": rejects}


def run(host, ip, writer_id, reader_id):
    checked(Stage.PRIVATE_DNS, resolve_private, host, ip)
    vault = checked(Stage.TLS_CONTEXT, Vault, host, ip)
    writer = checked(Stage.WRITER_IMDS, imds_token, writer_id)
    reader = checked(Stage.READER_IMDS, imds_token, reader_id)
    if hmac.compare_digest(writer, reader):
        raise Failure(Stage.IDENTITIES_NOT_DISTINCT)
    return drill(vault, writer, reader)


def main(argv):
    try:
        args = checked(Stage.INVALID_ARGUMENTS, arguments, argv)
        proof = run(*args)
    except (Exception, KeyboardInterrupt) as failure:
        detail = failure.args[0] if isinstance(failure, Failure) and failure.args else None
        stage = detail if isinstance(detail, Stage) else Stage.PROBE_FAILED
        print(f"P3_SECRET_ROTATION_FAILED {stage}", file=sys.stderr)
        return 1
    print("P3_SECRET_ROTATION_OK " + json.dumps(proof, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    sys.exit(main(sys.argv[1:]))
