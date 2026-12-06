"""Bounded host-only age transport for one inventory envelope and its signature."""

import os
import re
import stat
import subprocess

from inventory_source import SOURCE_LIMIT
from watch import P2, Rejected, check, load_sealed


SIGNATURE_LIMIT = 2048
PACKET_LIMIT = SOURCE_LIMIT + SIGNATURE_LIMIT + 4096
AGE_RECIPIENT = re.compile(r"age1[023456789acdefghjklmnpqrstuvwxyz]{58}")
_AGE_IDENTITY = re.compile(rb"AGE-SECRET-KEY-1[023456789ACDEFGHJKLMNPQRSTUVWXYZ]{58}")
_AGE_B64 = rb"[A-Za-z0-9+/]{43}"
_AGE_HEADER = re.compile(rb"age-encryption\.org/v1\n-> X25519 " + _AGE_B64
                         + rb"\n" + _AGE_B64 + rb"\n--- " + _AGE_B64 + rb"\n")
_MAGIC = b"edi-p3-transport-v1\0"


def private_key_stamp(path, step):
    uid = os.geteuid()
    check(path.is_absolute() and ".." not in path.parts, f"{step}-key-path")
    for parent in reversed(path.parents):
        info = parent.lstat()
        check(stat.S_ISDIR(info.st_mode) and info.st_uid in (0, uid) and not info.st_mode & 0o022,
              f"{step}-key-path")
    directory = path.parent.lstat()
    info = path.lstat()
    check(directory.st_uid == uid and stat.S_IMODE(directory.st_mode) == 0o700
          and stat.S_ISREG(info.st_mode) and info.st_uid == uid and stat.S_IMODE(info.st_mode) == 0o400
          and info.st_nlink == 1 and 0 < info.st_size <= 8192, f"{step}-private-key")
    return directory.st_dev, directory.st_ino, info.st_dev, info.st_ino, info.st_size, info.st_ctime_ns


def _age(tools, executable, args, data, step, *, pass_fds=()):
    check(tools.is_absolute() and ".." not in tools.parts, "inventory-transport-tool-path")
    try:
        result = subprocess.run(
            [tools / executable, *args], input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            cwd="/", env=P2.CLEAN_ENV, start_new_session=True, timeout=5, pass_fds=pass_fds,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise Rejected("inventory-transport-unavailable") from None
    check(result.returncode == 0, f"inventory-transport-{step}")
    return result.stdout


def load_identity(path, recipient, tools):
    step = "inventory-transport"
    stamp = private_key_stamp(path, step)
    raw = load_sealed(path, limit=8192)
    check(private_key_stamp(path, step) == stamp, "inventory-transport-key-changed")
    lines = [line for line in raw.split(b"\n") if line and not line.startswith(b"# ")]
    check(len(lines) == 1 and _AGE_IDENTITY.fullmatch(lines[0]), "inventory-transport-identity")
    native = lines[0] + b"\n"
    public = _age(tools, "age-keygen", ["-y"], native, "identity")
    check(public == recipient.encode("ascii") + b"\n", "inventory-transport-recipient")
    return native


def encrypt(raw, signature, custody_sha256, recipient, tools):
    check(0 < len(raw) <= SOURCE_LIMIT and 0 < len(signature) <= SIGNATURE_LIMIT,
          "inventory-transport-frame")
    frame = _MAGIC + bytes.fromhex(custody_sha256) + len(signature).to_bytes(2, "big") + signature + raw
    packet = _age(tools, "age", ["--encrypt", "--recipient", recipient], frame, "encrypt")
    check(len(packet) <= PACKET_LIMIT and _AGE_HEADER.match(packet), "inventory-transport-packet")
    return packet


def decrypt(packet, custody_sha256, identity, tools):
    # This profile allows exactly one native X25519 stanza, not arbitrary age recipients.
    check(len(packet) <= PACKET_LIMIT and _AGE_HEADER.match(packet), "inventory-transport-packet")
    read_fd, write_fd = os.pipe()
    try:
        with os.fdopen(write_fd, "wb") as stream:
            stream.write(identity)
        frame = _age(tools, "age", ["--decrypt", "--identity", f"/dev/fd/{read_fd}"],
                     packet, "decrypt", pass_fds=(read_fd,))
    finally:
        os.close(read_fd)
    prefix = _MAGIC + bytes.fromhex(custody_sha256)
    check(frame.startswith(prefix), "inventory-transport-custody")
    offset = len(prefix) + 2
    length = int.from_bytes(frame[len(prefix):offset], "big")
    signature, raw = frame[offset:offset + length], frame[offset + length:]
    check(0 < length == len(signature) <= SIGNATURE_LIMIT and 0 < len(raw) <= SOURCE_LIMIT,
          "inventory-transport-frame")
    return raw, signature
