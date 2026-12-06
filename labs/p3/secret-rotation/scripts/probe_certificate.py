#!/usr/bin/env python3
"""One-shot certificate drill for the dedicated private lab vault.

Stage this file and probe.py together with verified source hashes. Run once
as the unprivileged guest user; no fixture or key files are delivered:
    /usr/bin/python3 -I -B /path/to/probe_certificate.py VAULT PE_IPV4 WRITER_ID READER_ID
The sibling transport is loaded by file because -I excludes the script directory.
"""

import base64
import hashlib
import hmac
import importlib.util
import json
import os
import re
import resource
import secrets
import socket
import ssl
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from enum import StrEnum, auto
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "p3_rotation_transport", Path(__file__).resolve().with_name("probe.py")
)
probe = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(probe)

NAME = "edi-p3-rotation-client"
CERT_PATH, KEY_PATH, SECRET_PATH = (f"/{kind}/{NAME}" for kind in ("certificates", "keys", "secrets"))
API_QUERY = "?api-version=2025-07-01"
CONTENT_TYPE = "application/x-pkcs12"
LOOPBACK = "127.0.0.1"
SERVER_NAME = "receiver.p3-rotation.invalid"
OPENSSL = "/usr/bin/openssl"
CRYPTO_TIMEOUT = 8
TURN_TIMEOUT = 120


class Stage(StrEnum):
    INVALID_ARGUMENTS = auto()
    CORE_LIMIT = auto()
    PRIVATE_DNS = auto()
    TLS_CONTEXT = auto()
    WRITER_IMDS = auto()
    READER_IMDS = auto()
    IDENTITIES_NOT_DISTINCT = auto()
    FIXTURE_GENERATION = auto()
    RECEIVER_SETUP = auto()
    OLD_IMPORT_UNCONFIRMED = auto()
    BASELINE_READ = auto()
    BASELINE_MTLS = auto()
    READER_PATCH_DENIAL_UNCONFIRMED = auto()
    READER_IMPORT_DENIAL_UNCONFIRMED = auto()
    NEW_IMPORT_UNCONFIRMED = auto()
    VERSIONS_NOT_DISTINCT = auto()
    CANARY_READ = auto()
    CANARY_MTLS = auto()
    ROLLBACK_READ = auto()
    ROLLBACK_MTLS = auto()
    SWITCH_READ = auto()
    SWITCH_MTLS = auto()
    OLD_BEFORE_DISABLE_READ = auto()
    RECEIVER_REVOCATION = auto()
    NEW_AFTER_REVOCATION_MTLS = auto()
    CERT_DISABLE_UNCONFIRMED = auto()
    BACKING_SECRET_DENIAL_UNCONFIRMED = auto()
    BACKING_SECRET_STILL_READABLE = auto()
    FINAL_READ = auto()
    FINAL_MTLS = auto()
    PROBE_FAILED = auto()


def decode(value):
    probe.require(isinstance(value, str) and 0 < len(value) <= probe.BODY_LIMIT)
    return base64.b64decode(value, validate=True)


@contextmanager
def anonymous_file(data):
    fd = os.memfd_create("p3-tls", flags=os.MFD_CLOEXEC)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb", closefd=False) as handle:
            handle.write(data)
        os.lseek(fd, 0, os.SEEK_SET)
        yield f"/proc/self/fd/{fd}", fd
    finally:
        os.close(fd)


def openssl(*args, data=b"", fds=()):
    result = subprocess.run(
        [OPENSSL, *args], input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        check=True, timeout=CRYPTO_TIMEOUT, pass_fds=fds,
        env={"LC_ALL": "C", "OPENSSL_CONF": "/dev/null"},
    ).stdout
    probe.require(0 < len(result) <= probe.BODY_LIMIT)
    return result


def new_key():
    return openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048")


def public_key(key):
    return openssl("pkey", "-pubout", "-outform", "DER", data=key)


def serial():
    return "0x" + secrets.token_hex(16)


@dataclass(frozen=True, repr=False)
class Identity:
    pem: bytes
    key: bytes

    def install(self, context):
        with anonymous_file(self.pem) as (cert_path, _), anonymous_file(self.key) as (key_path, _):
            context.load_cert_chain(cert_path, key_path)


@dataclass(frozen=True, repr=False)
class Fixture:
    der: bytes
    spki: bytes
    pfx: bytes

    @property
    def fingerprint(self):
        return hashlib.sha256(self.der).digest()


def leaf(ca, cn, *, server=False, days=2):
    key = new_key()
    with ExitStack() as stack:
        def file(data):
            return stack.enter_context(anonymous_file(data))

        key_path, key_fd = file(key)
        csr = openssl("req", "-new", "-key", key_path, "-subj", f"/CN={cn}",
                      "-config", "/dev/null", fds=(key_fd,))
        ca_path, ca_fd = file(ca.pem)
        signing_path, signing_fd = file(ca.key)
        extensions = (b"basicConstraints=critical,CA:FALSE\n"
                      b"subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n")
        if server:
            extensions += (b"keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
                           + f"subjectAltName=DNS:{SERVER_NAME}\n".encode("ascii"))
        else:
            extensions += b"keyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n"
        ext_path, ext_fd = file(extensions)
        pem = openssl("x509", "-req", "-CA", ca_path, "-CAkey", signing_path, "-set_serial", serial(),
                      "-days", str(days), "-sha256", "-extfile", ext_path,
                      data=csr, fds=(ca_fd, signing_fd, ext_fd))
    return Identity(pem, key)


def package(identity, ca_pem):
    with (anonymous_file(identity.pem) as (cert, cert_fd),
          anonymous_file(identity.key) as (key, key_fd),
          anonymous_file(ca_pem) as (ca, ca_fd)):
        pfx = openssl("pkcs12", "-export", "-in", cert, "-inkey", key, "-certfile", ca,
                      "-passout", "pass:", fds=(cert_fd, key_fd, ca_fd))
    return Fixture(ssl.PEM_cert_to_DER_cert(identity.pem.decode("ascii")), public_key(identity.key), pfx)


def fixture_ca():
    key = new_key()
    with anonymous_file(key) as (path, fd):
        ca_pem = openssl("req", "-new", "-x509", "-key", path, "-subj", "/CN=EDI-P3-Synthetic-CA",
                         "-config", "/dev/null", "-days", "3", "-sha256", "-set_serial", serial(),
                         "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                         "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                         "-addext", "subjectKeyIdentifier=hash", fds=(fd,))
    return Identity(ca_pem, key)


def fixtures():
    ca = fixture_ca()
    server = leaf(ca, "EDI-P3-Synthetic-Receiver", server=True)
    old = package(leaf(ca, "EDI-P3-Synthetic-Old"), ca.pem)
    new = package(leaf(ca, "EDI-P3-Synthetic-New"), ca.pem)
    probe.require(old.spki != new.spki and old.der != new.der)
    return ca.pem, server, old, new


def extract_identity(pfx, ca_der, expected):
    # Key Vault can repackage a PFX, including with a legacy PKCS#12 cipher.
    pem = openssl("pkcs12", "-legacy", "-passin", "pass:", "-noenc", data=pfx)
    certs = re.findall(rb"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----", pem)
    keys = re.findall(rb"-----BEGIN PRIVATE KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END PRIVATE KEY-----", pem)
    probe.require(len(keys) == 1 and len(certs) in (1, 2) and pem.count(b"-----BEGIN ") == len(certs) + 1)
    by_der = {ssl.PEM_cert_to_DER_cert(cert.decode("ascii")): cert for cert in certs}
    probe.require(len(by_der) == len(certs) and expected.der in by_der and by_der.keys() <= {expected.der, ca_der})
    key = keys[0] + b"\n"
    probe.require(hmac.compare_digest(public_key(key), expected.spki))
    return Identity(by_der[expected.der] + b"\n", key)


class CertificateVault:
    def __init__(self, host, ip):
        self.host, self.ip = host, ip
        self.context = probe.tls_context()

    def request(self, token, method, path, status, payload=None):
        headers = {"Authorization": f"Bearer {token}"}
        body = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload, separators=(",", ":")).encode("ascii")
        return probe.exchange(probe.DirectConnection(self.host, self.ip, 443, self.context),
                              method, path + API_QUERY, status, headers, body)

    def identifier(self, path, version):
        return f"https://{self.host}{path}/{version}"

    @staticmethod
    def path(path, version):
        probe.require(probe.VERSION.fullmatch(version))
        return f"{path}/{version}"

    @staticmethod
    def attributes(result, enabled):
        attrs = result.get("attributes")
        probe.require("error" not in result and isinstance(attrs, dict)
                      and isinstance(attrs.get("enabled"), bool)
                      and (enabled is None or attrs["enabled"] is enabled))

    def certificate_version(self, result, fixture, enabled):
        self.attributes(result, enabled)
        prefix = self.identifier(CERT_PATH, "")
        identifier = result.get("id")
        probe.require(isinstance(identifier, str) and identifier.startswith(prefix))
        version = identifier[len(prefix):]
        probe.require(probe.VERSION.fullmatch(version)
                      and result.get("kid") == self.identifier(KEY_PATH, version)
                      and result.get("sid") == self.identifier(SECRET_PATH, version)
                      and hmac.compare_digest(decode(result.get("cer")), fixture.der))
        return version

    @staticmethod
    def import_payload(fixture):
        return {"value": base64.b64encode(fixture.pfx).decode("ascii"),
                "attributes": {"enabled": True},
                "policy": {"key_props": {"exportable": True, "reuse_key": False, "kty": "RSA", "key_size": 2048},
                           "secret_props": {"contentType": CONTENT_TYPE}}}

    def import_certificate(self, token, fixture):
        result = self.request(token, "POST", CERT_PATH + "/import", 200, self.import_payload(fixture))
        return self.certificate_version(result, fixture, True)

    def reader_import_denied(self, token, fixture):
        result = self.request(token, "POST", CERT_PATH + "/import", 403, self.import_payload(fixture))
        probe.expect_forbidden(result, "ForbiddenByRbac")

    def reader_patch_denied(self, token, version):
        # If access is over-granted, this would only reassert the current state.
        result = self.request(token, "PATCH", self.path(CERT_PATH, version), 403, {"attributes": {"enabled": True}})
        probe.expect_forbidden(result, "ForbiddenByRbac")

    def read_identity(self, result, version, ca_der, fixture, enabled=True):
        self.attributes(result, enabled)
        probe.require(result.get("id") == self.identifier(SECRET_PATH, version)
                      and result.get("kid") == self.identifier(KEY_PATH, version)
                      and result.get("managed") is True and result.get("contentType") == CONTENT_TYPE)
        return extract_identity(decode(result.get("value")), ca_der, fixture)

    def get(self, token, version, ca_der, fixture):
        result = self.request(token, "GET", self.path(SECRET_PATH, version), 200)
        return self.read_identity(result, version, ca_der, fixture)

    def disable(self, token, version, fixture):
        result = self.request(token, "PATCH", self.path(CERT_PATH, version), 200, {"attributes": {"enabled": False}})
        probe.require(self.certificate_version(result, fixture, False) == version)

    def disabled_secret(self, token, version, ca_der, fixture):
        status, result = self.request(token, "GET", self.path(SECRET_PATH, version), (403, 200))
        if status == 403:
            probe.expect_forbidden(result, "SecretDisabled")
            return True
        # Certificate update and backing-secret denial are separate observations.
        self.read_identity(result, version, ca_der, fixture, enabled=None)
        return False


class Receiver:
    def __init__(self, ca_pem, server, old):
        self.ca_pem = ca_pem.decode("ascii")
        self.accepted = {old.fingerprint}
        self.server = self.context(ssl.PROTOCOL_TLS_SERVER)
        self.server.verify_mode = ssl.CERT_REQUIRED
        self.server.num_tickets = 0
        server.install(self.server)

    def context(self, protocol):
        context = ssl.SSLContext(protocol)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.options |= ssl.OP_NO_TICKET
        context.verify_flags |= ssl.VERIFY_X509_STRICT
        context.load_verify_locations(cadata=self.ca_pem)
        return context

    @staticmethod
    @contextmanager
    def listener():
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind((LOOPBACK, 0))
            listener.listen(1)
            yield listener

    def receive(self, listener, remaining):
        listener.settimeout(remaining())
        connection, peer = listener.accept()
        with connection:
            probe.require(peer[0] == LOOPBACK)
            connection.settimeout(remaining())
            with self.server.wrap_socket(connection, server_side=True) as tls:
                leaf_der = tls.getpeercert(binary_form=True)
                tls.settimeout(remaining())
                probe.require(leaf_der and tls.recv(1) == b"P")
                accepted = hashlib.sha256(leaf_der).digest() in self.accepted
                tls.settimeout(remaining())
                tls.sendall(b"A" if accepted else b"D")
                return accepted

    def exchange(self, listener, identity, *, timeout, verify_server=None):
        address = listener.getsockname()
        probe.require(listener.family == socket.AF_INET and address[0] == LOOPBACK and address[1] > 0)
        client = self.context(ssl.PROTOCOL_TLS_CLIENT)
        client.hostname_checks_common_name = False
        identity.install(client)
        deadline = time.monotonic() + timeout

        def remaining():
            seconds = deadline - time.monotonic()
            if seconds <= 0:
                raise TimeoutError()
            return seconds

        with ThreadPoolExecutor(max_workers=1) as pool:
            result = pool.submit(self.receive, listener, remaining)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
                connection.settimeout(remaining())
                connection.connect(address)
                probe.require(connection.getpeername() == address)
                connection.settimeout(remaining())
                with client.wrap_socket(connection, server_hostname=SERVER_NAME) as tls:
                    if verify_server is not None:
                        verify_server(tls.getpeercert(binary_form=True))
                    tls.settimeout(remaining())
                    tls.sendall(b"P")
                    tls.settimeout(remaining())
                    verdict = tls.recv(1)
            accepted = result.result(timeout=remaining())
            probe.require(verdict == (b"A" if accepted else b"D"))
            return accepted

    def request(self, identity):
        with self.listener() as listener:
            return self.exchange(listener, identity, timeout=probe.IO_TIMEOUT)


def drill(vault, writer, reader):
    checked = probe.checked
    ca_pem, server, old, new = checked(Stage.FIXTURE_GENERATION, fixtures)
    ca_der = ssl.PEM_cert_to_DER_cert(ca_pem.decode("ascii"))
    receiver = checked(Stage.RECEIVER_SETUP, Receiver, ca_pem, server, old)
    accepts, denials = 0, 0

    def read(stage, version, fixture):
        return checked(stage, vault.get, reader, version, ca_der, fixture)

    def send(stage, identity, expected=True):
        nonlocal accepts, denials
        if checked(stage, receiver.request, identity) is not expected:
            raise probe.Failure(stage)
        accepts += int(expected)
        denials += int(not expected)

    old_version = checked(Stage.OLD_IMPORT_UNCONFIRMED, vault.import_certificate, writer, old)
    send(Stage.BASELINE_MTLS, read(Stage.BASELINE_READ, old_version, old))
    checked(Stage.READER_PATCH_DENIAL_UNCONFIRMED, vault.reader_patch_denied, reader, old_version)
    checked(Stage.READER_IMPORT_DENIAL_UNCONFIRMED, vault.reader_import_denied, reader, new)
    new_version = checked(Stage.NEW_IMPORT_UNCONFIRMED, vault.import_certificate, writer, new)
    if old_version == new_version:
        raise probe.Failure(Stage.VERSIONS_NOT_DISTINCT)
    receiver.accepted.add(new.fingerprint)
    send(Stage.CANARY_MTLS, read(Stage.CANARY_READ, new_version, new))
    send(Stage.ROLLBACK_MTLS, read(Stage.ROLLBACK_READ, old_version, old))
    current = read(Stage.SWITCH_READ, new_version, new)
    send(Stage.SWITCH_MTLS, current)

    receiver.accepted.remove(old.fingerprint)
    send(Stage.RECEIVER_REVOCATION, read(Stage.OLD_BEFORE_DISABLE_READ, old_version, old), False)
    send(Stage.NEW_AFTER_REVOCATION_MTLS, current)
    checked(Stage.CERT_DISABLE_UNCONFIRMED, vault.disable, writer, old_version, old)
    if not checked(Stage.BACKING_SECRET_DENIAL_UNCONFIRMED, vault.disabled_secret, reader, old_version, ca_der, old):
        raise probe.Failure(Stage.BACKING_SECRET_STILL_READABLE)
    send(Stage.FINAL_MTLS, read(Stage.FINAL_READ, new_version, new))
    return {"versions_imported": 2, "certificate_versions_disabled": 1, "reader_patch_denials": 1,
            "reader_import_denials": 1, "disabled_secret_read_denials": 1, "receiver_accepts": accepts,
            "receiver_denials": denials}


def run(host, ip, writer_id, reader_id):
    checked = probe.checked
    checked(Stage.PRIVATE_DNS, probe.resolve_private, host, ip)
    vault = checked(Stage.TLS_CONTEXT, CertificateVault, host, ip)
    writer = checked(Stage.WRITER_IMDS, probe.imds_token, writer_id)
    reader = checked(Stage.READER_IMDS, probe.imds_token, reader_id)
    if hmac.compare_digest(writer, reader):
        raise probe.Failure(Stage.IDENTITIES_NOT_DISTINCT)
    return drill(vault, writer, reader)


def arguments(argv):
    host, ip, writer, reader = probe.arguments(argv)
    probe.require(re.fullmatch(r"kvp3crt[a-z0-9]{13}\.vault\.azure\.net", host)
                  and ip == "10.64.0.68")
    return host, ip, writer, reader


def main(argv):
    try:
        args = probe.checked(Stage.INVALID_ARGUMENTS, arguments, argv)
        probe.checked(Stage.CORE_LIMIT, resource.setrlimit, resource.RLIMIT_CORE, (0, 0))
        with probe.wall_deadline(TURN_TIMEOUT):
            proof = run(*args)
    except (Exception, KeyboardInterrupt) as failure:
        detail = failure.args[0] if isinstance(failure, probe.Failure) and failure.args else None
        stage = detail if isinstance(detail, Stage) else Stage.PROBE_FAILED
        print(f"P3_CERTIFICATE_ROTATION_FAILED {stage}", file=sys.stderr)
        return 1
    print("P3_CERTIFICATE_ROTATION_OK " + json.dumps(proof, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
