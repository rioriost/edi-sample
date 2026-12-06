#!/usr/bin/env python3
"""Loopback HTTPS delivery fixture with a durable, payload-free journal."""

import hashlib
import json
import os
import re
import socket
import ssl
import stat
import sys
import time
from contextlib import contextmanager


MAX_CONNECTIONS = 16
MAX_HEADERS = 8 * 1024
MAX_BODY = 20 * 1024
REQUEST_SECONDS = 5
HEADER_NAME = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
HEADER_CONTROL = re.compile(rb"[\x00-\x08\x0a-\x1f\x7f]")
DELIVERY_ID = re.compile(rb"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")
FRAMING_HEADERS = {
    b"content-length", b"content-type", b"transfer-encoding", b"x-edi-delivery-id", b"host"
}


class BadRequest(Exception):
    def __init__(self, status=b"400 Bad Request", headers=b""):
        self.status = status
        self.headers = headers


def receive(conn, length, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError
    conn.settimeout(remaining)
    chunk = conn.recv(length)
    if not chunk:
        raise BadRequest()
    return chunk


def reject_non_json_constant(_):
    raise ValueError


def read_delivery(conn, deadline):
    data = bytearray()
    while b"\r\n\r\n" not in data:
        if len(data) == MAX_HEADERS:
            raise BadRequest()
        data.extend(receive(conn, min(4096, MAX_HEADERS - len(data)), deadline))
    head, _, body = data.partition(b"\r\n\r\n")
    request, *lines = bytes(head).split(b"\r\n")
    parts = request.split(b" ")
    if len(parts) != 3 or parts[2] not in (b"HTTP/1.0", b"HTTP/1.1"):
        raise BadRequest()
    if parts[1] != b"/deliveries":
        raise BadRequest(b"404 Not Found")
    if parts[0] != b"POST":
        raise BadRequest(b"405 Method Not Allowed", b"Allow: POST\r\n")

    headers = {}
    for line in lines:
        name, colon, value = line.partition(b":")
        if not colon or not HEADER_NAME.fullmatch(name) or HEADER_CONTROL.search(value):
            raise BadRequest()
        name = name.lower()
        if name in FRAMING_HEADERS:
            if name in headers:
                raise BadRequest()
            headers[name] = value.strip(b" \t")

    delivery_id = headers.get(b"x-edi-delivery-id", b"")
    size = headers.get(b"content-length", b"")
    if (
        not DELIVERY_ID.fullmatch(delivery_id)
        or b"transfer-encoding" in headers
        or headers.get(b"content-type") != b"application/json"
        or not size.isdigit()
    ):
        raise BadRequest()
    size = size.lstrip(b"0")
    if not size or len(size) > len(str(MAX_BODY)):
        raise BadRequest()
    length = int(size)
    if length > MAX_BODY or len(body) > length:
        raise BadRequest()
    while len(body) < length:
        body.extend(receive(conn, length - len(body), deadline))
    try:
        json.loads(
            body.decode("utf-8"),
            parse_int=str,
            parse_float=str,
            parse_constant=reject_non_json_constant,
        )
    except (ValueError, RecursionError):
        raise BadRequest() from None
    return delivery_id, body


@contextmanager
def private_journal(path):
    parent, name = os.path.split(path)
    directory = os.open(parent or ".", os.O_RDONLY | os.O_DIRECTORY)
    try:
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        fd = os.open(name, flags, 0o600, dir_fd=directory)
        with os.fdopen(fd, "ab") as journal:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError
            os.fchmod(fd, 0o600)
            os.fsync(fd)
            os.fsync(directory)
            yield journal
    finally:
        os.close(directory)


def report_io_error():
    print("partner I/O failed", file=sys.stderr)


def respond(conn, status, headers):
    try:
        conn.settimeout(1)
        conn.sendall(b"HTTP/1.1 " + status + b"\r\nConnection: close\r\n" + headers + b"\r\n")
    except OSError:
        report_io_error()


def handle_connection(raw, tls, journal, mode):
    deadline = time.monotonic() + REQUEST_SECONDS
    raw.settimeout(REQUEST_SECONDS)
    try:
        conn = tls.wrap_socket(raw, server_side=True)
    except OSError:
        report_io_error()
        return
    with conn:
        try:
            delivery_id, body = read_delivery(conn, deadline)
        except BadRequest as error:
            respond(conn, error.status, b"Content-Length: 0\r\n" + error.headers)
            return
        except OSError:
            report_io_error()
            return

        record = {
            "delivery_id": delivery_id.decode("ascii"),
            "sha256": hashlib.sha256(body).hexdigest(),
        }
        journal.write(json.dumps(record, separators=(",", ":")).encode("ascii") + b"\n")
        journal.flush()
        os.fsync(journal.fileno())
        if mode == "confirm":
            respond(conn, b"204 No Content", b"X-EDI-Delivery-ID: " + delivery_id + b"\r\n")


def main(argv):
    if len(argv) != 5 or argv[4] not in ("confirm", "drop"):
        print("partner startup failed", file=sys.stderr)
        return 1
    _, cert, key, path, mode = argv
    ready = False
    try:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain(cert, key, password=b"")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(4)
            with private_journal(path) as journal:
                print(f"https://127.0.0.1:{listener.getsockname()[1]}/deliveries", flush=True)
                ready = True
                for _ in range(MAX_CONNECTIONS):
                    raw, _ = listener.accept()
                    with raw:
                        handle_connection(raw, tls, journal, mode)
    except OSError:
        if ready:
            report_io_error()
        else:
            print("partner startup failed", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
