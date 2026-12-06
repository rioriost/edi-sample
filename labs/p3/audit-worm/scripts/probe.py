#!/usr/bin/env python3
"""Verify synthetic audit WORM data through the attested Azure private endpoint.

Locked and expiry cleanup require WORM_EXPECTED_ETAG from the proof.
Expiry cleanup also requires WORM_EXPECTED_CREATION_TIME from that proof.
Exit 0 only for a complete proof; stdout is one sanitized JSON object.
"""

import hashlib
import http.client
import ipaddress
import json
import os
import re
import secrets
import signal
import socket
import ssl
import struct
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime, formatdate, parsedate_to_datetime
from urllib.parse import urlencode

AZURE_DNS = "168.63.129.16"
IMDS = "169.254.169.254"
STORAGE_AUDIENCE = "https://storage.azure.com/"
PE_SUBNET = ipaddress.IPv4Network("10.62.0.64/26")
REST_VERSION = "2023-11-03"
WORM, CONTROL = "audit-worm", "audit-control"
MODES = ("empty", "unlocked", "verify-retained", "locked", "cleanup-expired")
BODY_LIMIT, DNS_LIMIT = 16_384, 512
REQUEST_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.I | re.ASCII)
ETAG = re.compile(r'"0x[0-9a-fA-F]{1,32}"')
DNS_LABEL = re.compile(rb"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
IMMUTABLE = (409, "BlobImmutableDueToPolicy")
CONDITIONAL = ((412, "ConditionNotMet"), (409, "BlobAlreadyExists"))
DENIED = (403, "AuthorizationPermissionMismatch")
MISSING = (404, "BlobNotFound")
KNOWN_CODES = {code for _, code in (*CONDITIONAL, IMMUTABLE, DENIED, MISSING)}
LIST_QUERY = urlencode({"restype": "container", "comp": "list", "maxresults": 2,
                        "include": "snapshots,versions,deleted,uncommittedblobs"})

# Compact, key-sorted ASCII JSON; there is no final newline or run-specific data.
PROOF = (
    b'{"records":[{"event":"audit_committed","sequence":1,"tenant_id":"a1a26991-b239-4e66-952f-eba21def239d"},'
    b'{"event":"audit_committed","sequence":2,"tenant_id":"deba21ec-e6f8-426f-922b-09424dbe2fc8"}],'
    b'"schema":"p3-audit-worm-v1","synthetic":true}'
)
DIFFERENT_PROOF = PROOF.replace(b'"audit_committed"', b'"audit_replaced"', 1)
CONTROL_FIRST, CONTROL_SECOND = b'{"control":1}', b'{"control":2}'


class Failure(Exception):
    pass


def require(condition, reason="malformed_response"):
    if not condition:
        raise Failure(reason)


def arguments(argv, expected_etag, expected_creation):
    require(len(argv) == 6, "invalid_arguments")
    mode, account, writer, reader, private_ip, run_id = argv
    require(
        mode in MODES
        and re.fullmatch(r"[a-z0-9]{3,24}", account)
        and all(REQUEST_ID.fullmatch(identity) and identity == identity.lower()
                and identity != "00000000-0000-0000-0000-000000000000" for identity in (writer, reader))
        and writer != reader
        and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", run_id),
        "invalid_arguments",
    )
    try:
        address = ipaddress.IPv4Address(private_ip)
    except ValueError:
        raise Failure("invalid_arguments") from None
    require(PE_SUBNET.network_address + 4 <= address < PE_SUBNET.broadcast_address, "invalid_arguments")
    if mode in ("verify-retained", "locked", "cleanup-expired"):
        require(expected_etag is not None and ETAG.fullmatch(expected_etag), "missing_or_invalid_baseline")
    if mode == "cleanup-expired":
        require(expected_creation and utc_header(expected_creation), "missing_or_invalid_baseline")
    return mode, f"{account}.blob.core.windows.net", writer, reader, str(address), run_id


def dns_name(packet, cursor):
    labels, end, size = [], None, 1
    for _ in range(128):
        require(cursor < len(packet), "private_dns_invalid")
        first = packet[cursor]
        if first == 0:
            return b".".join(labels).decode("ascii"), end if end is not None else cursor + 1
        if first & 0xC0 == 0xC0:
            require(cursor + 1 < len(packet), "private_dns_invalid")
            pointer = ((first & 0x3F) << 8) | packet[cursor + 1]
            require(12 <= pointer < cursor, "private_dns_invalid")
            if end is None:
                end = cursor + 2
            cursor = pointer
        else:
            size += first + 1
            require(first <= 63 and size <= 255 and cursor + 1 + first <= len(packet), "private_dns_invalid")
            label = packet[cursor + 1:cursor + 1 + first].lower()
            require(DNS_LABEL.fullmatch(label), "private_dns_invalid")
            labels.append(label)
            cursor += 1 + first
    raise Failure("private_dns_invalid")


def verify_dns(packet, xid, host, private_ip):
    require(12 <= len(packet) <= DNS_LIMIT, "private_dns_invalid")
    response_id, flags, questions, answers, authority, additional = struct.unpack_from("!6H", packet)
    require(response_id == xid and flags & 0x8180 == 0x8180 and not flags & 0x7A4F
            and questions == 1 and 0 < answers <= 8 and answers + authority + additional <= 24,
            "private_dns_invalid")
    name, cursor = dns_name(packet, 12)
    require(name == host and packet[cursor:cursor + 4] == b"\x00\x01\x00\x01", "private_dns_invalid")
    cursor += 4
    records = {}
    for index in range(answers + authority + additional):
        owner, cursor = dns_name(packet, cursor)
        require(cursor + 10 <= len(packet), "private_dns_invalid")
        kind, rrclass, _, length = struct.unpack_from("!HHIH", packet, cursor)
        cursor += 10
        end = cursor + length
        require(end <= len(packet), "private_dns_invalid")
        if index < answers:
            require(rrclass == 1 and owner and owner not in records, "private_dns_invalid")
            if kind == 1:
                require(length == 4, "private_dns_invalid")
                value = str(ipaddress.IPv4Address(packet[cursor:end]))
            elif kind == 5:
                value, after = dns_name(packet, cursor)
                require(value and after == end, "private_dns_invalid")
            else:
                raise Failure("private_dns_invalid")
            records[owner] = kind, value
        cursor = end
    require(cursor == len(packet), "private_dns_invalid")
    while host in records:
        kind, value = records.pop(host)
        if kind == 1:
            require(not records and value == private_ip, "private_dns_mismatch")
            return
        host = value
    raise Failure("private_dns_mismatch")


def resolve_private(host, private_ip):
    xid = secrets.randbits(16)
    question = b"".join(bytes([len(label)]) + label.encode("ascii") for label in host.split("."))
    packet = struct.pack("!6H", xid, 0x0100, 1, 0, 0, 0) + question + b"\x00\x00\x01\x00\x01"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(3)
        sock.connect((AZURE_DNS, 53))
        require(sock.send(packet) == len(packet), "private_dns_invalid")
        verify_dns(sock.recv(DNS_LIMIT + 1), xid, host, private_ip)


class DirectConnection(http.client.HTTPConnection):
    def __init__(self, host, ipv4, port, context=None):
        super().__init__(host, port, timeout=8)
        self.ipv4, self.context = ipv4, context

    def connect(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout)
            sock.connect((self.ipv4, self.port))
            require(sock.getpeername() == (self.ipv4, self.port), "unexpected_peer")
            self.sock = sock if self.context is None else self.context.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise


@dataclass
class Response:
    status: int
    headers: http.client.HTTPMessage
    body: bytes

    def header(self, name):
        values = self.headers.get_all(name, [])
        require(len(values) <= 1)
        return values[0] if values else None


def read_response(raw):
    response = Response(raw.status, raw.headers, b"")
    length = response.header("Content-Length")
    transfer = response.header("Transfer-Encoding")
    require(100 <= raw.status <= 599 and response.header("Content-Encoding") in (None, "identity")
            and response.header("Content-Range") is None)
    if length is not None:
        require(transfer is None and re.fullmatch(r"[0-9]{1,8}", length))
        length = int(length)
        require(length <= BODY_LIMIT, "response_too_large")
    elif transfer is not None:
        require(transfer.lower() == "chunked")
    else:
        require(raw.status in (201, 202))
        length = 0
    response.body = raw.read(BODY_LIMIT + 1)
    require(len(response.body) <= BODY_LIMIT, "response_too_large")
    require(length is None or length == len(response.body))
    return response


def exchange(connection, method, path, headers, body=None):
    try:
        connection.request(method, path, body=body, headers={"Connection": "close", **headers})
        with connection.getresponse() as raw:
            return read_response(raw)
    finally:
        connection.close()


def unique_json(fields):
    result = dict(fields)
    require(len(fields) == len(result), "invalid_imds_token")
    return result


def media_type(response):
    return (response.header("Content-Type") or "").split(";", 1)[0].strip().lower()


def token(client_id):
    query = urlencode({"api-version": "2018-02-01", "resource": STORAGE_AUDIENCE, "client_id": client_id})
    response = exchange(DirectConnection(IMDS, IMDS, 80), "GET",
                        "/metadata/identity/oauth2/token?" + query, {"Metadata": "true"})
    require(response.status == 200 and media_type(response) == "application/json", "imds_rejected")
    value = json.loads(response.body.decode("utf-8"), object_pairs_hook=unique_json)
    require(isinstance(value, dict) and value.get("resource") == STORAGE_AUDIENCE
            and value.get("token_type") == "Bearer" and value.get("client_id", client_id) == client_id
            and isinstance(value.get("access_token"), str)
            and re.fullmatch(r"[A-Za-z0-9._~+/-]{1,12000}={0,2}", value["access_token"]), "invalid_imds_token")
    return value["access_token"]


def xml(response, tag):
    require(media_type(response) in ("application/xml", "text/xml"))
    value = response.body.decode("utf-8")
    require("<!" not in value)
    root = ET.fromstring(value)
    require(root.tag == tag)
    return root


def element(parent, name):
    elements = parent.findall(name)
    require(len(elements) == 1)
    return elements[0]


def text(parent, name):
    node = element(parent, name)
    require(not node.attrib and len(node) == 0)
    return node.text or ""


def child_tags(node):
    require(not (node.text or "").strip() and all(not (child.tail or "").strip() for child in node))
    return {child.tag for child in node}


def utc_header(value):
    require(len(value) == 29)
    parsed = parsedate_to_datetime(value)
    require(format_datetime(parsed, usegmt=True) == value)
    return parsed


def retention_elapsed(created):
    return datetime.now(timezone.utc) >= utc_header(created) + timedelta(days=1, minutes=10)


def blob_properties(response):
    etag, last_modified = response.header("ETag"), response.header("Last-Modified")
    require(etag is not None and ETAG.fullmatch(etag) and last_modified is not None)
    utc_header(last_modified)
    return etag, last_modified


class Storage:
    def __init__(self, host, private_ip, writer, reader):
        self.host, self.ip = host, private_ip
        self.tokens = {"writer": writer, "reader": reader}
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.context.load_default_certs()

    def request(self, identity, method, path, body=None, create=False, if_match=None):
        headers = {"Host": self.host, "Authorization": "Bearer " + self.tokens[identity],
                   "x-ms-version": REST_VERSION, "x-ms-date": formatdate(usegmt=True)}
        if method == "PUT":
            headers.update({"x-ms-blob-type": "BlockBlob", "Content-Type": "application/json"})
            if create:
                headers["If-None-Match"] = "*"
        if if_match is not None:
            require(method == "DELETE" and ETAG.fullmatch(if_match))
            headers["If-Match"] = if_match
        if method == "GET" and "?" in path:
            headers["Accept"] = "application/xml"
        return exchange(DirectConnection(self.host, self.ip, 443, self.context),
                        method, path + ("&" if "?" in path else "?") + "timeout=5", headers, body)


class Probe:
    def __init__(self, output):
        self.output = output
        self.step = "arguments"

    def request(self, step, identity, method, path, *expected, body=None, create=False, if_match=None):
        self.step = step
        response = self.storage.request(identity, method, path, body, create, if_match)
        observed = self.output["checks"][step] = {"status": response.status}
        request_id = response.header("x-ms-request-id")
        require(request_id is not None and REQUEST_ID.fullmatch(request_id)
                and response.header("x-ms-version") == REST_VERSION)
        code = response.header("x-ms-error-code")
        if response.status >= 400:
            observed["error_code"] = code if code in KNOWN_CODES else "unrecognized"
            require((response.status, code) in expected, "unexpected_status_or_code")
            root = xml(response, "Error")
            require(not root.attrib and text(root, "Code") == code and text(root, "Message"))
        else:
            require((response.status, None) in expected, "unexpected_status_or_code")
            require(code is None)
        return response

    def put(self, step, path, body, create=False):
        response = self.request(step, "writer", "PUT", path, (201, None), body=body, create=create)
        require(not response.body)
        return blob_properties(response)

    def get(self, step, identity, path, body, expected=None):
        response = self.request(step, identity, "GET", path, (200, None))
        require(response.header("x-ms-blob-type") == "BlockBlob" and media_type(response) == "application/json")
        require(response.body == body, "content_mismatch")
        properties = blob_properties(response)
        require(expected is None or properties == expected, "properties_changed")
        if identity == "reader":
            created = response.header("x-ms-creation-time")
            require(created == properties[1], "unexpected_creation_time")
            self.output.update(sha256=hashlib.sha256(response.body).hexdigest(),
                               worm_etag=properties[0], last_modified=properties[1], created=created)
        return properties

    def inventory(self, step, container, identity, key=None, properties=None):
        response = self.request(step, identity, "GET", f"/{container}?{LIST_QUERY}", (200, None))
        listing = xml(response, "EnumerationResults")
        require(set(listing.attrib) == {"ServiceEndpoint", "ContainerName"}
                and listing.attrib["ServiceEndpoint"] in (f"https://{self.storage.host}/",
                                                          f"https://{self.storage.host}")
                and child_tags(listing) == {"Blobs", "NextMarker", "MaxResults"}
                and listing.attrib.get("ContainerName") == container and text(listing, "MaxResults") == "2")
        require(text(listing, "NextMarker") == "", "inventory_truncated")
        blobs = element(listing, "Blobs")
        require(not blobs.attrib and child_tags(blobs) <= {"Blob"} and len(blobs) == int(key is not None),
                "unexpected_inventory")
        if key is not None:
            blob = blobs[0]
            tags = child_tags(blob)
            require(not blob.attrib and tags in ({"Name", "Properties"}, {"Name", "Properties", "OrMetadata"})
                    and text(blob, "Name") == key, "unexpected_inventory")
            if "OrMetadata" in tags:
                require(text(blob, "OrMetadata") == "", "unexpected_replication_metadata")
            info = element(blob, "Properties")
            require(not info.attrib)
            child_tags(info)
            etag = text(info, "Etag")
            if not etag.startswith('"'):
                etag = f'"{etag}"'
            require((etag, text(info, "Last-Modified")) == properties
                    and text(info, "Creation-Time") == self.output["created"]
                    and text(info, "BlobType") == "BlockBlob" and text(info, "Content-Length") == str(len(PROOF)),
                    "properties_changed")
        self.output["checks"][step]["count"] = len(blobs)

    def control(self, path):
        original = self.put("control_create", path, CONTROL_FIRST, create=True)
        self.get("control_original", "writer", path, CONTROL_FIRST, original)
        self.request("reader_control_denied", "reader", "GET", path, DENIED)
        overwritten = self.put("control_overwrite", path, CONTROL_SECOND)
        require(overwritten[0] != original[0], "properties_unchanged")
        self.get("control_changed", "writer", path, CONTROL_SECOND, overwritten)
        response = self.request("control_delete", "writer", "DELETE", path, (202, None))
        require(not response.body and response.header("x-ms-delete-type-permanent") in (None, "true"))
        self.request("control_missing", "writer", "GET", path, MISSING)
        self.inventory("control_final", CONTROL, "writer")

    def run(self, args, expected_etag, expected_creation):
        mode, host, writer_id, reader_id, private_ip, run_id = args
        key = f"{run_id}/proof.json"
        worm, control = f"/{WORM}/{key}", f"/{CONTROL}/{run_id}/control.json"
        self.output["blob_key"] = key
        self.step = "private_dns"
        resolve_private(host, private_ip)
        self.output["checks"][self.step] = True
        self.step = "writer_identity"
        writer = token(writer_id)
        self.output["checks"][self.step] = True
        self.step = "reader_identity"
        reader = token(reader_id)
        require(writer != reader, "identities_not_distinct")
        self.output["checks"][self.step] = True
        self.step = "tls_context"
        self.storage = Storage(host, private_ip, writer, reader)
        self.inventory("control_initial", CONTROL, "writer")
        if mode == "empty":
            self.inventory("worm_initial", WORM, "reader")
            return
        if mode == "unlocked":
            self.inventory("worm_initial", WORM, "reader")
            self.control(control)
            baseline = self.put("worm_create", worm, PROOF, create=True)
            self.request("worm_replay", "writer", "PUT", worm, *CONDITIONAL, body=PROOF, create=True)
            self.get("worm_replay_read", "reader", worm, PROOF, baseline)
            self.request("worm_different", "writer", "PUT", worm, *CONDITIONAL, body=DIFFERENT_PROOF, create=True)
        else:
            baseline = self.get("worm_initial_read", "reader", worm, PROOF)
            require(baseline[0] == expected_etag, "baseline_etag_mismatch")
            self.inventory("worm_initial", WORM, "reader", key, baseline)
            if mode == "verify-retained":
                return
            if mode == "cleanup-expired":
                self.step = "retention_expiry"
                created = self.output["created"]
                require(created == expected_creation, "baseline_creation_mismatch")
                require(retention_elapsed(created), "retention_not_elapsed")
                response = self.request("worm_expired_delete", "writer", "DELETE", worm, (202, None),
                                        if_match=expected_etag)
                require(not response.body and response.header("x-ms-delete-type-permanent") in (None, "true"))
                self.request("worm_missing", "reader", "GET", worm, MISSING)
                self.inventory("worm_final", WORM, "reader")
                return
            self.control(control)
            self.get("worm_before_overwrite", "reader", worm, PROOF, baseline)
        self.request("worm_overwrite", "writer", "PUT", worm, IMMUTABLE, body=DIFFERENT_PROOF)
        if mode == "locked":
            self.request("worm_delete", "writer", "DELETE", worm, IMMUTABLE)
        self.get("worm_final_read", "reader", worm, PROOF, baseline)
        self.inventory("worm_final", WORM, "reader", key, baseline)


def main(argv):
    output = {"mode": argv[0] if argv and argv[0] in MODES else None, "ok": False,
              "blob_key": None, "sha256": None, "worm_etag": None, "last_modified": None, "created": None, "checks": {}}
    probe = Probe(output)
    expected_etag = os.environ.get("WORM_EXPECTED_ETAG")
    expected_creation = os.environ.get("WORM_EXPECTED_CREATION_TIME")
    try:
        probe.run(arguments(argv, expected_etag, expected_creation), expected_etag, expected_creation)
        output["ok"] = True
    except Failure as err:
        output.update(failed_step=probe.step, error=err.args[0])
    except TimeoutError:
        output.update(failed_step=probe.step, error="timeout")
    except (OSError, http.client.HTTPException):
        output.update(failed_step=probe.step, error="transport_failure")
    except (ValueError, ET.ParseError, RecursionError):
        output.update(failed_step=probe.step, error="malformed_response")
    print(json.dumps(output, separators=(",", ":"), sort_keys=True))
    return 0 if output["ok"] else 1


if __name__ == "__main__":
    def deadline(_signal, _frame):
        raise TimeoutError

    signal.signal(signal.SIGALRM, deadline)
    signal.alarm(120)
    try:
        sys.exit(main(sys.argv[1:]))
    finally:
        signal.alarm(0)
