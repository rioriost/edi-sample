"""Bind loopback credentials from an independently released service."""

from contextlib import contextmanager
from dataclasses import dataclass, field
import os
from pathlib import Path
import re
import ssl
import stat
import struct
import sys

from arm_observer import SUBSCRIPTION
from azure_reads import ReadError, validate_config
from guest_driver import HeldPreflight, _systemd_invocation
from sdk_runtime import MANIFEST as SDK_MANIFEST, MANIFEST_MAX_BYTES
from watch import P2, SCOPE, Rejected, check, decode, evidence_directory, object_fields, plan_for


_UNIT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.@-]{0,119}\.service")
_SHA = re.compile(r"[0-9a-f]{64}")
_TOKEN = re.compile(r"[0-9a-f]{64}")
_STORE = Path("/run/credentials")
_GATEWAY_RUNTIME = Path("/run/edi-gateway-private")
_PARTNER_RUNTIME = Path("/run/edi-partner-private")
_PARTNER_TRUST = "partner-ca.pem"
_PARTNER_IDENTITY = "partner-client.pem"
_PARTNER_LIMIT = 8192
_MANIFEST = "loopback-manifest.json"
_LIMITS = {"tls-ca.pem": 8192, "tls.pem": 8192, "tls-key.pem": 8192, "credentials.json": 1024}
_CREDENTIAL_FILES = {*_LIMITS, _MANIFEST, SDK_MANIFEST}
_PARTNER_FILES = _CREDENTIAL_FILES | {_PARTNER_TRUST, _PARTNER_IDENTITY}
_MOUNT_FLAGS = {b"nosuid", b"nodev", b"noexec"}
_MOUNTINFO_LIMIT = 256 * 1024
_STAGE_LIMIT = 1024 * 1024


@dataclass(frozen=True)
class LoopbackCredentials:
    trust: Path
    certificate: Path
    key: Path
    credentials: Path
    tenant_token: str = field(repr=False)
    partner_token: str = field(repr=False)
    _credentials_sha256: str = field(repr=False)
    _binding: tuple[str, str, str] = field(repr=False)

    def matches(self, preflight):
        return (isinstance(preflight, HeldPreflight) and self._binding
                == (preflight.run_id, preflight.plan_sha256, preflight.invocation_id))


def _mount(raw, path, device, *, read_only=True):
    matching = []
    for line in raw.splitlines():
        left, sep, right = line.partition(b" - ")
        fields = left.split()
        if len(fields) >= 5 and fields[4] == os.fsencode(path):
            superblock = right.split()
            non_swapping = len(superblock) == 3 and (
                (read_only and superblock[0] == b"ramfs")
                or superblock[0] == b"tmpfs" and b"noswap" in superblock[2].split(b",")
            )
            mount_flags = set(fields[5].split(b",")) if len(fields) >= 6 else set()
            matching.append(bool(sep and len(fields) >= 6 and fields[2] == device and fields[3] == b"/"
                                 and _MOUNT_FLAGS <= mount_flags and non_swapping
                                 and mount_flags & {b"ro", b"rw"} == {b"ro" if read_only else b"rw"}))
    check(matching == [True], "held-credential-mount")


def _verify_mount(fd, path, *, read_only=True):
    with open("/proc/self/mountinfo", "rb") as source:
        raw = source.read(_MOUNTINFO_LIMIT + 1)
    check(len(raw) <= _MOUNTINFO_LIMIT, "held-credential-mount")
    dev = os.fstat(fd).st_dev
    vfs = os.fstatvfs(fd)
    check(bool(vfs.f_flag & os.ST_RDONLY) == read_only
          and (read_only or 0 < vfs.f_frsize * vfs.f_blocks <= _STAGE_LIMIT), "held-credential-mount")
    _mount(raw, path, f"{os.major(dev)}:{os.minor(dev)}".encode("ascii"), read_only=read_only)
    return dev


@contextmanager
def _credential_file(fd, name, limit, uid, device):
    with os.fdopen(os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=fd), "rb") as stream:
        info = os.fstat(stream.fileno())
        check(stat.S_ISREG(info.st_mode) and info.st_dev == device and 0 < info.st_size <= limit,
              "held-credential-file")
        mode = stat.S_IMODE(info.st_mode)
        if info.st_uid == 0 and mode == 0o440:
            # Linux POSIX ACL xattr v2: owner and precisely this UID read, group/other have no access.
            no_id = 0xFFFFFFFF
            expected = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *entry) for entry in (
                (1, 4, no_id), (2, 4, uid), (4, 0, no_id), (16, 4, no_id), (32, 0, no_id),
            ))
            check(os.getxattr(stream.fileno(), "system.posix_acl_access") == expected, "held-credential-acl")
        else:
            check(info.st_uid == uid and mode == 0o400, "held-credential-file")
        raw = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        check(len(raw) == info.st_size == after.st_size and after.st_mtime_ns == info.st_mtime_ns
              and after.st_ctime_ns == info.st_ctime_ns, "held-credential-changed")
        stream.seek(0)
        yield stream, raw


def _read(fd, name, limit, uid, device):
    with _credential_file(fd, name, limit, uid, device) as (_, raw):
        return raw


def _manifest(raw, plan_raw, cfg_raw, plan, unit):
    data = decode(raw)
    object_fields(data, "version", "run_id", "unit", "plan_sha256", "config_sha256", "files")
    check(type(data["version"]) is int and data["version"] == 1
          and data["run_id"] == plan["run_id"] and data["unit"] == unit
          and data["plan_sha256"] == P2.digest(plan_raw) and data["config_sha256"] == P2.digest(cfg_raw),
          "held-credential-binding")
    object_fields(data["files"], *_LIMITS)
    check(all(isinstance(pin, str) and _SHA.fullmatch(pin) for pin in data["files"].values()),
          "held-credential-pin")
    return data["files"]


def _tokens(raw):
    tokens = decode(raw)
    object_fields(tokens, "tenant_a", "tenant_b", "partner_a", "partner_b")
    check(all(isinstance(token, str) and _TOKEN.fullmatch(token) for token in tokens.values())
          and len(set(tokens.values())) == 4, "held-credential-token")
    return tokens


@contextmanager
def _credential_store(unit, uid, invocation_id, *, files=_CREDENTIAL_FILES):
    check(sys.platform == "linux" and type(uid) is int and 0 < uid < 2**32 - 1
          and os.getresuid() == (uid, uid, uid), "held-credential-runtime")
    check(isinstance(unit, str) and _UNIT.fullmatch(unit) and P2.uuid_is_canonical(invocation_id)
          and invocation_id == _systemd_invocation(), "held-credential-invocation")
    path = _STORE / unit
    check(os.environ.get("CREDENTIALS_DIRECTORY") == str(path), "held-credential-path")
    try:
        check(path.resolve(strict=True) == path, "held-credential-path")
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            device = _verify_mount(fd, path)
            check(set(os.listdir(fd)) == files, "held-credential-files")
            yield path, fd, device
        finally:
            os.close(fd)
    except OSError:
        raise Rejected("held-credential-read") from None


def _writer_files(independent_partner):
    return _PARTNER_FILES if independent_partner else _CREDENTIAL_FILES


def read_sdk_manifest(*, unit, uid, invocation_id, independent_partner=False):
    """Return bounded bytes from this invocation's store, not an approval pin."""
    with _credential_store(unit, uid, invocation_id, files=_writer_files(independent_partner)) as (_, fd, device):
        return _read(fd, SDK_MANIFEST, MANIFEST_MAX_BYTES, uid, device)


def bind_loopback(plan_raw, cfg_raw, *, manifest_sha256, unit, uid, invocation_id, independent_partner=False):
    """Use after the original held release and independent no-write baseline.

    The supervisor supplies `unit`, `uid`, `invocation_id` and the manifest pin
    independently of the files and worker environment. The caller must enforce
    the dedicated UID and mount namespace, trusted ExecStart/unit properties,
    no runtime privilege, and exclusive root/manager control. This routine
    verifies only the pinned local synthetic TLS files and loopback credentials;
    it never obtains Azure tokens, starts a process, or permits EDI writes.
    """
    check(isinstance(manifest_sha256, str) and _SHA.fullmatch(manifest_sha256)
          and type(plan_raw) is bytes and 0 < len(plan_raw) <= 8192
          and type(cfg_raw) is bytes and 0 < len(cfg_raw) <= 8192, "held-credential-input")
    try:
        cfg = decode(cfg_raw)
        validate_config(cfg)
        plan, _, _ = plan_for(plan_raw, cfg)
        check(cfg["tenant"] == "a" and SCOPE.fullmatch(plan["cluster_id"])[2] == SUBSCRIPTION,
              "held-credential-scope")
        with _credential_store(unit, uid, invocation_id, files=_writer_files(independent_partner)) as (path, fd, device):
            raw = _read(fd, _MANIFEST, 2048, uid, device)
            check(P2.digest(raw) == manifest_sha256, "held-credential-manifest")
            pins = _manifest(raw, plan_raw, cfg_raw, plan, unit)
            payloads = {name: _read(fd, name, limit, uid, device) for name, limit in _LIMITS.items()}
            check(all(P2.digest(raw) == pins[name] for name, raw in payloads.items()), "held-credential-asset")
            tokens = _tokens(payloads["credentials.json"])
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain(path / "tls.pem", path / "tls-key.pem", password=lambda: b"")
            client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            client.load_verify_locations(cadata=payloads["tls-ca.pem"].decode("ascii"))
    except (OSError, ReadError, P2.Failure, ValueError, RecursionError):
        raise Rejected("held-credential-read") from None
    return LoopbackCredentials(path / "tls-ca.pem", path / "tls.pem", path / "tls-key.pem",
                               path / "credentials.json", tokens["tenant_a"], tokens["partner_a"],
                               pins["credentials.json"], (plan["run_id"], P2.digest(plan_raw), invocation_id))


@contextmanager
def _empty_stage(path, *, label):
    check(path.resolve(strict=True) == path, f"{label}-path")
    with evidence_directory(path) as sink:
        _verify_mount(sink, path, read_only=False)
        check(not os.listdir(sink), f"{label}-occupied")
        yield sink


@contextmanager
def _stage(path, name, raw, *, label):
    with _empty_stage(path, label=label) as sink:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        fd = os.open(name, flags, 0o400, dir_fd=sink)
        try:
            with os.fdopen(fd, "wb") as stream:
                check(stat.S_IMODE(os.fstat(stream.fileno()).st_mode) == 0o400, f"{label}-permissions")
                stream.write(raw)
            yield path / name
        finally:
            os.unlink(name, dir_fd=sink)


@contextmanager
def gateway_credentials(material):
    """Present unchanged bytes to the legacy 0400 gateway file interface.

    The supervisor provisions an invocation-private, bounded `tmpfs,noswap`
    at the dedicated path. Keep this context open until the child and all
    uses of the file have ended. A killed worker relies on verified unit and
    mount-namespace teardown; the private store is not a permanent secret.
    """
    uid = os.geteuid()
    check(sys.platform == "linux" and uid > 0 and isinstance(material, LoopbackCredentials),
          "gateway-credential-runtime")
    src = material.credentials.parent
    source = os.open(src, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    name = "credentials.json"
    try:
        device = _verify_mount(source, src)
        raw = _read(source, name, _LIMITS[name], uid, device)
        check(P2.digest(raw) == material._credentials_sha256, "held-credential-asset")
    finally:
        os.close(source)
    with _stage(_GATEWAY_RUNTIME, name, raw, label="gateway-credential") as path:
        yield path


def _partner_material(endpoint, *, unit, uid, invocation_id):
    with _credential_store(unit, uid, invocation_id, files=_PARTNER_FILES) as (path, fd, device):
        check((endpoint.trust, endpoint.client_identity) == (path / _PARTNER_TRUST, path / _PARTNER_IDENTITY),
              "partner-credential-path")
        ca = _read(fd, _PARTNER_TRUST, _PARTNER_LIMIT, uid, device)
        raw = _read(fd, _PARTNER_IDENTITY, _PARTNER_LIMIT, uid, device)
        check(P2.digest(ca) == endpoint.trust_sha256 and P2.digest(raw) == endpoint.client_sha256,
              "partner-credential-pin")
        return raw


def verify_partner_credentials(endpoint, *, unit, uid, invocation_id):
    """Validate the separately pinned store before the attempt can request grants."""
    _partner_material(endpoint, unit=unit, uid=uid, invocation_id=invocation_id)
    with _empty_stage(_PARTNER_RUNTIME, label="partner-credential"):
        pass


@contextmanager
def stage_partner_credentials(endpoint, *, unit, uid, invocation_id):
    """Pass only the exact owner-0400 client PEM to the native dispatch leaf."""
    raw = _partner_material(endpoint, unit=unit, uid=uid, invocation_id=invocation_id)
    with _stage(_PARTNER_RUNTIME, _PARTNER_IDENTITY, raw, label="partner-credential") as path:
        yield path
