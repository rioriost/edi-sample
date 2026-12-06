#!/usr/bin/env python3
"""Publish an approved offline native-runtime bundle without starting a workload."""

import argparse
from contextlib import contextmanager, nullcontext
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile


ROOT = Path("/opt/edi/held-native")
MANIFEST = "native-runtime.json"
WRITER_BINARIES = ("edi-local-gateway", "edi-p2-apply", "edi-p2-broker", "edi-p2-dispatch")
PROFILES = {
    "writer": (*WRITER_BINARIES, "horizondb.pem", "platform-ca.pem"),
    "sql-observer": ("edi-p3-sql-observer", "horizondb.pem"),
}
MAX_ELF = 64 * 1024**2
MAX_CA = 256 * 1024
SHA = re.compile(r"[a-f0-9]{64}")
UNSAFE_XATTRS = {"system.posix_acl_access", "system.posix_acl_default", "security.capability"}


class Rejected(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise Rejected(reason)


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")


def identity(info):
    return (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode, info.st_size,
            info.st_ctime_ns, info.st_mtime_ns)


def _pin(value):
    return isinstance(value, str) and SHA.fullmatch(value) and value != "0" * 64


def _manifest(raw, pin, profile, gid):
    require(type(raw) is bytes and 0 < len(raw) <= 4096 and _pin(pin)
            and sha256(raw).hexdigest() == pin and profile in PROFILES
            and type(gid) is int and 0 < gid < 2**31, "manifest-pin")
    data = json.loads(raw)
    require(isinstance(data, dict) and isinstance(data.get("files"), dict), "manifest")
    files = data["files"]
    require(set(files) == set(PROFILES[profile]), "asset-set")
    for name, row in files.items():
        limit = MAX_CA if name.endswith(".pem") else MAX_ELF
        require(isinstance(row, dict) and set(row) == {"bytes", "sha256"} and _pin(row["sha256"])
                and type(row["bytes"]) is int and 0 < row["bytes"] <= limit, "asset-pin")
    require(raw == canonical({"version": 1, "profile": profile, "worker_gid": gid, "files": files}), "manifest")
    return files


def _trusted_directory(path, *, traversable=False):
    require(path.is_absolute() and ".." not in path.parts, "directory-path")
    for ancestor in (*reversed(path.parents), path):
        info = ancestor.lstat()
        permissions = stat.S_IMODE(info.st_mode)
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not permissions & 0o7022,
                "directory")
        require(not (UNSAFE_XATTRS & set(os.listxattr(ancestor, follow_symlinks=False))), "extended-access")
        if traversable and ancestor != path:
            require(permissions & 0o001, "directory-ancestor")
    return info


@contextmanager
def _open_file(path, maximum, file_mode, gid):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and (info.st_uid, info.st_gid) == (0, gid)
                and stat.S_IMODE(info.st_mode) == file_mode and 0 < info.st_size <= maximum, "asset-file")
        require(not (UNSAFE_XATTRS & set(os.listxattr(fd))), "extended-access")
        yield stream, info.st_size
        require(identity(os.fstat(fd)) == identity(info), "asset-changed")


def _read_manifest(folder):
    with _open_file(folder / MANIFEST, 4096, 0o400, 0) as (stream, size):
        raw = stream.read(size + 1)
        require(len(raw) == size, "manifest-size")
        return raw


def _published_mode(name):
    return 0o440 if name.endswith(".pem") else 0o550


def _asset(source, name, pin, gid, *, published=False, destination=None):
    pem = name.endswith(".pem")
    digest = sha256()
    file_mode = _published_mode(name) if published else 0o400
    with _open_file(source / name, pin["bytes"], file_mode, gid if published else 0) as (stream, remaining):
        require(remaining == pin["bytes"], "asset-size")
        output = nullcontext() if destination is None else (destination / name).open("xb")
        with output as sink:
            while remaining:
                block = stream.read(min(remaining, 1024**2))
                require(bool(block), "asset-read")
                if remaining == pin["bytes"] and not pem:
                    require(block.startswith(b"\x7fELF\x02\x01\x01")
                            and block[16:20] in (b"\x02\x00\x3e\x00", b"\x03\x00\x3e\x00"), "asset-elf")
                digest.update(block)
                if sink is not None:
                    sink.write(block)
                remaining -= len(block)
            require(not stream.read(1) and digest.hexdigest() == pin["sha256"], "asset-digest")
            if sink is not None:
                sink.flush()
                os.fchown(sink.fileno(), 0, gid)
                os.fchmod(sink.fileno(), _published_mode(name))
                os.fsync(sink.fileno())


def _released(stage, raw, files, gid):
    info = _trusted_directory(stage, traversable=True)
    require((stat.S_IMODE(info.st_mode), info.st_gid) == (0o550, gid)
            and {entry.name for entry in stage.iterdir()} == set(files) | {MANIFEST}, "release-tree")
    require(_read_manifest(stage) == raw, "release-manifest")
    for name, pin in files.items():
        _asset(stage, name, pin, gid, published=True)


def publish(source, pin, profile, gid):
    """Only materialize the exact approved profile; an identical reapply is read-only."""
    info = _trusted_directory(source)
    require((stat.S_IMODE(info.st_mode), info.st_gid) == (0o700, 0), "source-directory")
    raw = _read_manifest(source)
    files = _manifest(raw, pin, profile, gid)
    require({entry.name for entry in source.iterdir()} == set(files) | {MANIFEST}, "source-assets")
    info = _trusted_directory(ROOT, traversable=True)
    require((stat.S_IMODE(info.st_mode), info.st_gid) == (0o755, 0), "release-root")
    stage = ROOT / pin
    lock = os.open(ROOT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        require(identity(os.fstat(lock)) == identity(info), "release-root")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if os.path.lexists(stage):
            for name, value in files.items():
                _asset(source, name, value, gid)
            _released(stage, raw, files, gid)
            return stage
        with tempfile.TemporaryDirectory(prefix=".prepare-", dir=ROOT) as temp:
            candidate = Path(temp) / "bundle"
            candidate.mkdir(mode=0o700)
            os.chown(candidate, 0, gid)
            for name, value in files.items():
                _asset(source, name, value, gid, destination=candidate)
            with (candidate / MANIFEST).open("xb") as manifest:
                manifest.write(raw)
                manifest.flush()
                os.fchmod(manifest.fileno(), 0o400)
                os.fsync(manifest.fileno())
            fd = os.open(candidate, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fchmod(fd, 0o550)
                os.fsync(fd)
                candidate.rename(stage)
                os.fsync(lock)
            finally:
                os.close(fd)
    finally:
        os.close(lock)
    return stage


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("manifest_sha256")
    parser.add_argument("profile", choices=PROFILES)
    parser.add_argument("worker_gid", type=int)
    args = parser.parse_args(argv)
    require(sys.platform == "linux" and os.uname().machine == "x86_64" and os.getresuid() == (0, 0, 0)
            and os.getresgid() == (0, 0, 0) and sys.flags.isolated and sys.dont_write_bytecode, "root-isolated-python")
    os.umask(0o077)
    stage = publish(args.source, args.manifest_sha256, args.profile, args.worker_gid)
    print(f"P3_NATIVE_RUNTIME_PUBLISHED profile={args.profile} manifest_sha256={stage.name}")


if __name__ == "__main__":
    try:
        main()
    except Rejected as error:
        sys.exit(f"P3_NATIVE_RUNTIME_REJECTED step={error}")
    except (OSError, ValueError, RecursionError):
        sys.exit("P3_NATIVE_RUNTIME_REJECTED step=filesystem-or-metadata")
