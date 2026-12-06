#!/usr/bin/env python3
"""Verify the approved Blob Private Endpoint using OS resolution and TLS only."""

from datetime import datetime, timezone
from ipaddress import IPv4Address
import json
import os
import socket
import ssl
import subprocess
import sys
from time import monotonic

from check_blob_scope import ENDPOINT_RANGE, parse_notice_scope
from check_namespace import CheckFailed, require


PORT = 443
DEADLINE_SECONDS = 10
RESOLVE = """
import json
import socket
import sys
rows = socket.getaddrinfo(sys.argv[1], 443, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
print(json.dumps(sorted({row[4][0] for row in rows})))
"""


def resolve(host, timeout):
    # Bound the platform resolver even if getaddrinfo stops responding.
    try:
        process = subprocess.run(
            [sys.executable, "-I", "-B", "-c", RESOLVE, f"{host}."], check=True, timeout=timeout,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
        require(len(process.stdout) <= 4096, "notice_transport_dns_failed")
        return json.loads(process.stdout)
    except (OSError, subprocess.SubprocessError, ValueError, RecursionError):
        raise CheckFailed("notice_transport_dns_failed") from None


def tls_context():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_default_certs(ssl.Purpose.SERVER_AUTH)
    return context


def tls_version(raw, host, context):
    try:
        with context.wrap_socket(raw, server_hostname=host) as stream:
            version = stream.version()
    except ssl.SSLCertVerificationError:
        raise CheckFailed("notice_transport_certificate_failed") from None
    require(version in ("TLSv1.2", "TLSv1.3"), "notice_transport_tls_mismatch")
    return version


def check(account_id, private_ip, expiry_text, clock):
    _, _, account, expiry = parse_notice_scope(account_id, expiry_text)
    try:
        address = IPv4Address(private_ip)
    except ValueError:
        raise CheckFailed("invalid_notice_transport_ip") from None
    require(str(address) == private_ip and ENDPOINT_RANGE.network_address + 4 <= address < ENDPOINT_RANGE.broadcast_address,
            "invalid_notice_transport_ip")
    require(not any(key in os.environ for key in ("SSL_CERT_FILE", "SSL_CERT_DIR")), "notice_transport_custom_trust")

    host = f"{account}.blob.core.windows.net"
    deadline = monotonic() + DEADLINE_SECONDS

    def remaining():
        lifetime = (expiry - clock()).total_seconds()
        require(lifetime > 0, "notice_scope_expired")
        seconds = min(lifetime, deadline - monotonic())
        require(seconds > 0, "notice_transport_deadline")
        return seconds

    require(resolve(host, remaining()) == [private_ip], "notice_transport_dns_mismatch")
    try:
        context = tls_context()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP) as raw:
            raw.settimeout(remaining())
            raw.connect((private_ip, PORT))
            require(raw.getpeername() == (private_ip, PORT), "notice_transport_peer_mismatch")
            raw.settimeout(remaining())
            version = tls_version(raw, host, context)
    except OSError:
        raise CheckFailed("notice_transport_tls_failed") from None

    remaining()
    return {"status": "verified", "blobHost": host, "privateIp": private_ip, "tlsVersion": version}


def main(argv):
    try:
        require(len(argv) == 3, "invalid_arguments")
        result = check(*argv, lambda: datetime.now(timezone.utc))
    except CheckFailed as exc:
        print(f"P3 notice transport: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
