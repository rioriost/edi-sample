#!/usr/bin/env python3
"""Seal or publish an offline held SDK venv in place; never start a workload."""

import argparse
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import stat
import sys


ROOT = Path("/opt/edi/held-sdk")
MANIFEST = "sdk-runtime.json"
MANIFEST_MAX_BYTES = 4096
SHA = re.compile(r"[a-f0-9]{64}")
MAX_FILES = 8192
MAX_BYTES = 192 * 1024**2
UNSAFE_XATTRS = {"system.posix_acl_access", "system.posix_acl_default", "security.capability"}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def mode(info):
    return stat.S_IMODE(info.st_mode)


def identity(info):
    return (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode, info.st_size,
            info.st_ctime_ns, info.st_mtime_ns)


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")


def directory(path):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not mode(info) & 0o7022, "directory")
    return info


def no_extra_access(path):
    require(not (UNSAFE_XATTRS & set(os.listxattr(path, follow_symlinks=False))), "extended-access")


def stage_info(stage):
    require(stage.parent == ROOT and SHA.fullmatch(stage.name) and stage.name != "0" * 64, "stage-path")
    for path in reversed(stage.parents):
        require(mode(directory(path)) & 0o005 == 0o005, "stage-ancestor")
    info = directory(stage)
    no_extra_access(stage)
    return info


def small_file(path, expected_mode, maximum):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0 and info.st_nlink == 1
                and mode(info) == expected_mode and 0 < info.st_size <= maximum, "metadata-file")
        raw = stream.read(maximum + 1)
        require(len(raw) == info.st_size, "metadata-file")
        return raw


def runtime_tree(venv, device, *, freeze=False):
    rows = []
    size = 0

    def visit(path, depth):
        nonlocal size
        rel = path.relative_to(venv).as_posix()
        info = path.lstat()
        require(depth <= 32 and 0 < len(rel) <= 1024 and len(rows) < MAX_FILES
                and info.st_uid == info.st_gid == 0 and info.st_dev == device, "tree-boundary")
        no_extra_access(path)
        if stat.S_ISLNK(info.st_mode):
            require(rel == "lib64" and os.readlink(path) == "lib" and info.st_nlink == 1, "tree-link")
            rows.append((rel, "link", "lib"))
        elif stat.S_ISDIR(info.st_mode):
            require(not mode(info) & 0o7022, "tree-permissions")
            if freeze:
                path.chmod(0o555)
            else:
                require(mode(info) == 0o555, "tree-permissions")
            rows.append((rel, "directory", 0o555))
            for entry in sorted(path.iterdir()):
                visit(entry, depth + 1)
        else:
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and not mode(info) & 0o7022,
                    "tree-file")
            size += info.st_size
            require(size <= MAX_BYTES, "tree-size")
            fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
            with os.fdopen(fd, "rb") as stream:
                require(identity(os.fstat(fd)) == identity(info), "tree-changed")
                digest = file_digest(stream, "sha256").hexdigest()
                after = os.fstat(fd)
                require((after.st_mtime_ns, after.st_ctime_ns, after.st_size)
                        == (info.st_mtime_ns, info.st_ctime_ns, info.st_size), "tree-changed")
                target = 0o555 if mode(info) & stat.S_IXUSR else 0o444
                if freeze:
                    os.fchmod(fd, target)
                else:
                    require(mode(info) == target, "tree-permissions")
            rows.append((rel, "file", target, info.st_size, digest))

    visit(venv, 0)
    observed = {row[0]: row[1:3] for row in rows}
    require(observed.get("lib") == ("directory", 0o555)
            and observed.get("bin/python") == ("file", 0o555)
            and observed.get("pyvenv.cfg") == ("file", 0o444), "venv-layout")
    return sha256(canonical(rows)).hexdigest()


def profile(stage, lock_sha256, gid):
    value = manifest_profile(stage, lock_sha256, gid)
    private = directory(stage / "tmp")
    no_extra_access(stage / "tmp")
    require(mode(private) == 0o700 and private.st_gid == 0 and small_file(
        stage / "tmp" / "sdk-prepared.sha256", 0o600, 65,
    ) == (lock_sha256 + "\n").encode("ascii"), "prepare-receipt")
    return value


def manifest_profile(stage, lock_sha256, gid):
    require(isinstance(lock_sha256, str) and SHA.fullmatch(lock_sha256) and lock_sha256 != "0" * 64
            and type(gid) is int and 0 < gid < 2**31, "profile")
    return {"version": 1, "stage": str(stage), "lock_sha256": lock_sha256, "worker_gid": gid}


def parse_manifest(raw, pin):
    require(type(raw) is bytes and 0 < len(raw) <= MANIFEST_MAX_BYTES and isinstance(pin, str) and SHA.fullmatch(pin)
            and sha256(raw).hexdigest() == pin, "manifest-pin")
    value = json.loads(raw)
    require(isinstance(value, dict) and set(value) == {
        "version", "stage", "lock_sha256", "worker_gid", "tree_sha256",
    } and isinstance(value["stage"], str) and isinstance(value["tree_sha256"], str)
        and SHA.fullmatch(value["tree_sha256"]), "manifest-profile")
    stage = Path(value["stage"])
    expected = manifest_profile(stage, value["lock_sha256"], value["worker_gid"])
    require(raw == canonical({**expected, "tree_sha256": value["tree_sha256"]}), "manifest-profile")
    return stage, value


def verify_worker(raw, pin, *, uid):
    """Return the verified interpreter for the independently pinned manifest."""
    stage, value = parse_manifest(raw, pin)
    gid = value["worker_gid"]
    require(sys.platform == "linux" and type(uid) is int and 0 < uid < 2**32 - 1
            and os.getresuid() == (uid,) * 3 and os.getresgid() == (gid,) * 3
            and set(os.getgroups()) <= {gid}, "worker-identity")
    info = stage_info(stage)
    require((mode(info), info.st_gid) == (0o550, gid), "publication-mode")
    require(runtime_tree(stage / "venv", info.st_dev) == value["tree_sha256"], "manifest-drift")
    return stage / "venv/bin/python"


def seal(stage, lock_sha256, gid):
    info = stage_info(stage)
    require((mode(info), info.st_gid) == (0o700, 0)
            and {entry.name for entry in stage.iterdir()} == {"venv", "tmp"}, "unsealed-stage")
    value = profile(stage, lock_sha256, gid)
    value["tree_sha256"] = runtime_tree(stage / "venv", info.st_dev, freeze=True)
    raw = canonical(value)
    fd = os.open(stage / MANIFEST, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(fd)
    return sha256(raw).hexdigest()


def publish(stage, pin):
    info = stage_info(stage)
    require({entry.name for entry in stage.iterdir()} == {"venv", "tmp", MANIFEST}, "sealed-stage")
    raw = small_file(stage / MANIFEST, 0o400, MANIFEST_MAX_BYTES)
    pinned_stage, value = parse_manifest(raw, pin)
    require(pinned_stage == stage, "manifest-profile")
    gid = value["worker_gid"]
    expected = profile(stage, value["lock_sha256"], gid)
    expected["tree_sha256"] = runtime_tree(stage / "venv", info.st_dev)
    require(raw == canonical(expected), "manifest-drift")
    if (mode(info), info.st_gid) == (0o550, gid):
        return
    require(mode(info) == 0o700 and info.st_gid in (0, gid), "publication-mode")
    fd = os.open(stage, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        require(identity(os.fstat(fd)) == identity(info), "publication-drift")
        os.fchown(fd, 0, gid)
        os.fchmod(fd, 0o550)
        os.fsync(fd)
    finally:
        os.close(fd)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    seal_args = commands.add_parser("seal")
    seal_args.add_argument("stage", type=Path)
    seal_args.add_argument("lock_sha256")
    seal_args.add_argument("worker_gid", type=int)
    publish_args = commands.add_parser("publish")
    publish_args.add_argument("stage", type=Path)
    publish_args.add_argument("manifest_sha256")
    args = parser.parse_args(argv)
    require(sys.platform == "linux" and os.geteuid() == 0 and sys.flags.isolated
            and sys.dont_write_bytecode, "root-isolated-python")
    os.umask(0o077)
    if args.action == "seal":
        pin = seal(args.stage, args.lock_sha256, args.worker_gid)
        print(f"P3_SDK_RUNTIME_SEALED manifest_sha256={pin}")
    else:
        publish(args.stage, args.manifest_sha256)
        print(f"P3_SDK_RUNTIME_PUBLISHED manifest_sha256={args.manifest_sha256}")


if __name__ == "__main__":
    try:
        main()
    except OSError:
        sys.exit("P3_SDK_RUNTIME_REJECTED step=filesystem")
    except ValueError as error:
        reason = error.args[0]
        if not isinstance(reason, str) or not re.fullmatch(r"[a-z-]+", reason):
            reason = "invalid-metadata"
        sys.exit(f"P3_SDK_RUNTIME_REJECTED step={reason}")
