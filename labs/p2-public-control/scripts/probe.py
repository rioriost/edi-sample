#!/usr/bin/env python3
"""Bounded IPv4 public-path experiment; no SQL, credentials, or fallback targets."""

import errno
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import struct
import sys
import time
from datetime import datetime, timedelta, timezone

CONFIG = Path("/opt/edi-p2-public-control/config.json")
PORT, AZURE_DNS = 5432, "168.63.129.16"
MAGIC = b"EDI-P2-CONTROL/1\x00"
A, NS, CNAME, SOA = 1, 2, 5, 6
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
WRITER = re.compile(rf"azhdp2e2e[a-z0-9]{{13}}\.rw\.{LABEL}\.japaneast\.horizondb\.azure\.com")
PRIVATE = {"source": "10.240.36.4", "target": "10.240.36.20"}


class Invalid(ValueError):
    pass


def require(condition):
    if not condition:
        raise Invalid("unattested or malformed evidence")


def hostname(name):
    return isinstance(name, str) and len(name) <= 253 and all(
        re.fullmatch(LABEL, label) for label in name.split(".")
    )


def inside(name, zone):
    return name == zone or name.endswith("." + zone)


def public_ipv4(value):
    require(isinstance(value, str))
    address = ipaddress.IPv4Address(value)
    require(address.is_global and not address.is_multicast and value != AZURE_DNS)
    return str(address)


def cutoff(config):
    value = config["expires"]
    require(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", value))
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc) - timedelta(hours=1)


def remaining(config):
    return (cutoff(config) - datetime.now(timezone.utc)).total_seconds()


def validate(config):
    require(set(config) == {"role", "local_ip", "source", "target", "writer", "writer_ip", "authority_zone",
                             "authority_name", "authority_ip", "expires"})
    require(config.get("role") in PRIVATE and config["local_ip"] == PRIVATE[config["role"]])
    require(WRITER.fullmatch(config["writer"]) and remaining(config) > 0)
    ips = [public_ipv4(config[key]) for key in ("source", "target", "writer_ip", "authority_ip") if config[key]]
    require(config["source"] and config["target"] and len(ips) == len(set(ips)))
    authority = [config[key] for key in ("authority_zone", "authority_name", "authority_ip")]
    require((not any(authority)) or (all(authority) and not config["writer_ip"] and
            hostname(authority[0]) and inside(authority[0], "horizondb.azure.com") and hostname(authority[1])))


def wire_name(name):
    require(hostname(name))
    return b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split(".")) + b"\x00"


def read_name(packet, cursor):
    parts, seen, end, size = [], set(), None, 0
    while True:
        require(cursor < len(packet) and cursor not in seen and len(seen) < 128)
        seen.add(cursor)
        length = packet[cursor]
        if length == 0:
            return ".".join(parts), end if end is not None else cursor + 1
        if length & 0xC0 == 0xC0:
            require(cursor + 1 < len(packet))
            offset = ((length & 0x3F) << 8) | packet[cursor + 1]
            require(offset < cursor)
            end = cursor + 2 if end is None else end
            cursor = offset
            continue
        size += length + 1
        require(length <= 63 and size <= 253 and cursor + 1 + length <= len(packet))
        parts.append(packet[cursor + 1:cursor + 1 + length].decode("ascii").lower())
        require(re.fullmatch(LABEL, parts[-1]))
        cursor += 1 + length


def parse_response(packet, xid, name, kind, recursive):
    require(12 <= len(packet) <= 4096)
    identifier, flags, questions, answers, authority, extra = struct.unpack_from("!6H", packet)
    code = flags & 0xF
    require(identifier == xid and flags & 0x8000 and not flags & 0x7A00 and questions == 1
            and bool(flags & 0x0100) == recursive and (not recursive or flags & 0x0080)
            and code in (0, 3) and answers + authority + extra <= 64)
    question, cursor = read_name(packet, 12)
    require(question == name and cursor + 4 <= len(packet)
            and struct.unpack_from("!HH", packet, cursor) == (kind, 1))
    cursor += 4
    sections = []
    for count in (answers, authority, extra):
        records = []
        for _ in range(count):
            owner, cursor = read_name(packet, cursor)
            require(cursor + 10 <= len(packet))
            rr, rrclass, _, length = struct.unpack_from("!HHIH", packet, cursor)
            cursor += 10
            end = cursor + length
            require(end <= len(packet))
            if rrclass == 1 and rr in (A, CNAME, NS, SOA):
                if rr == A:
                    require(length == 4)
                    value = str(ipaddress.IPv4Address(packet[cursor:end]))
                else:
                    value, next_at = read_name(packet, cursor)
                    if rr == SOA:
                        mailbox, next_at = read_name(packet, next_at)
                        require(hostname(mailbox) and next_at + 20 == end)
                    else:
                        require(next_at == end)
                    require(hostname(value))
                records.append((owner, rr, value))
            cursor = end
        sections.append(records)
    require(cursor == len(packet))
    return code, bool(flags & 0x0400), sections[0], sections[1]


def query(config, server, name, kind, recursive=True):
    xid = secrets.randbits(16)
    message = struct.pack("!6H", xid, 0x0100 if recursive else 0, 1, 0, 0, 0)
    message += wire_name(name) + struct.pack("!HH", kind, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        sock.bind((config["local_ip"], 0))
        sock.connect((server, 53))
        sock.send(message)
        packet = sock.recv(4097)
    return parse_response(packet, xid, name, kind, recursive)


def writer_dns(config):
    name = config["writer"]
    code, _, answers, authority = query(config, AZURE_DNS, name, A)
    chain = [name]
    while True:
        cnames = {value for owner, rr, value in answers if owner == name and rr == CNAME}
        addresses = sorted({value for owner, rr, value in answers if owner == name and rr == A})
        require(len(cnames) <= 1 and not (addresses and cnames))
        if not cnames:
            break
        name = cnames.pop()
        require(name not in chain and len(chain) < 8)
        chain.append(name)
    if addresses:
        require(code == 0)
        return {"dns": "addresses", "addresses": addresses, "alias_depth": len(chain) - 1}
    require(any(rr == SOA and inside(name, owner) for owner, rr, _ in authority))
    status = "nxdomain" if code == 3 else "nodata-a"
    zone, server, ip = (config[key] for key in ("authority_zone", "authority_name", "authority_ip"))
    if zone and inside(name, zone):
        ns_code, _, names, _ = query(config, AZURE_DNS, zone, NS)
        a_code, _, server_addresses, _ = query(config, AZURE_DNS, server, A)
        require(ns_code == a_code == 0 and (zone, NS, server) in names and (server, A, ip) in server_addresses)
        authority_code, authoritative, direct_answers, direct_soa = query(config, ip, name, A, recursive=False)
        require(authoritative and authority_code == code and not direct_answers
                and any(owner == zone and rr == SOA for owner, rr, _ in direct_soa))
        status = "authoritative-" + status
    return {"dns": status, "addresses": [], "alias_depth": len(chain) - 1}


def receive(sock, size, deadline):
    result = bytearray()
    while len(result) < size:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError
        sock.settimeout(left)
        data = sock.recv(size - len(result))
        if not data:
            raise Invalid("short synthetic frame")
        result.extend(data)
    return bytes(result)


def open_tcp(config, address):
    require(remaining(config) > 0)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(4)
        sock.bind((config["local_ip"], 0))
        sock.connect((address, PORT))
        return sock
    except (OSError, Invalid):
        sock.close()
        raise


def positive(config):
    nonce = secrets.token_bytes(32)
    try:
        with open_tcp(config, config["target"]) as sock:
            deadline = time.monotonic() + 4
            sock.sendall(MAGIC + nonce)
            expected = MAGIC + socket.inet_aton(config["source"]) + nonce
            return receive(sock, len(expected), deadline) == expected
    except (Invalid, OSError):
        return False


def negative(config):
    try:
        result = writer_dns(config)
    except (ValueError, OSError, struct.error):
        return {"dns": "error", "tcp": "not-attempted", "addresses": []}
    result["tcp"] = "not-attempted"
    if not config["writer_ip"] or result["addresses"] != [config["writer_ip"]]:
        return result
    try:
        with open_tcp(config, config["writer_ip"]):
            result["tcp"] = "connected"
    except TimeoutError:
        result["tcp"] = "timeout"
    except OSError as error:
        result["tcp"] = ("refused" if error.errno == errno.ECONNREFUSED else
                         "timeout" if error.errno == errno.ETIMEDOUT else "error")
    except Invalid:
        result["tcp"] = "error"
    return result


def trial(config):
    result = {"source": config["source"], "target": config["target"], "writer": config["writer"],
              "before": positive(config), "after": False, "status": "inconclusive"}
    if not result["before"]:
        return result
    try:
        observation = negative(config)
    finally:
        result["after"] = positive(config)
    result.update(observation)
    if result["tcp"] == "connected":
        result["status"] = "unexpected-tcp-connect"
    elif result["after"] and result["tcp"] == "refused":
        result["status"] = "observed-tcp-refusal"
    elif result["after"] and not config["writer_ip"] and result["dns"] in (
        "authoritative-nxdomain", "authoritative-nodata-a"
    ):
        result["status"] = "authoritative-ipv4-absence"
    return result


def notify_ready():
    if address := os.environ.get("NOTIFY_SOCKET"):
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.sendto(b"READY=1", "\x00" + address[1:] if address.startswith("@") else address)


def serve(config):
    finish = time.monotonic() + min(180, remaining(config))
    served = 0
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind((config["local_ip"], PORT))
        listener.listen(2)
        notify_ready()
        for _ in range(8):
            left = finish - time.monotonic()
            if left <= 0 or served == 2:
                break
            listener.settimeout(left)
            try:
                client, (peer, _) = listener.accept()
            except TimeoutError:
                break
            with client:
                if peer != config["source"]:
                    continue
                try:
                    deadline = min(finish, time.monotonic() + 2)
                    request = receive(client, len(MAGIC) + 32, deadline)
                    if not request.startswith(MAGIC) or time.monotonic() >= deadline:
                        continue
                    client.settimeout(deadline - time.monotonic())
                    client.sendall(MAGIC + socket.inet_aton(peer) + request[len(MAGIC):])
                    served += 1
                    print(f"synthetic response {served}/2; verified public peer {peer}", flush=True)
                except (Invalid, OSError):
                    continue
    return 0 if served == 2 else 1


def expire(_signal, _frame):
    print('{"status":"inconclusive","reason":"guest deadline"}', flush=True)
    raise SystemExit(1)


def main(argv):
    if argv not in (["serve"], ["trial"]):
        return 2
    config = json.loads(CONFIG.read_text())
    validate(config)
    require((argv == ["serve"]) == (config["role"] == "target"))
    signal.signal(signal.SIGALRM, expire)
    signal.alarm(min(181 if argv == ["serve"] else 30, max(1, int(remaining(config)))))
    if argv == ["serve"]:
        return serve(config)
    result = trial(config)
    print(json.dumps(result, sort_keys=True), flush=True)
    return 0 if result["status"] in ("observed-tcp-refusal", "authoritative-ipv4-absence") else 1


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, ValueError, KeyError, TypeError):
        sys.exit('{"status":"inconclusive","reason":"invalid guest configuration or service error"}')
