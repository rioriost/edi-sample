#!/usr/bin/env python3
"""Build a private, local P2 source bundle. This command never contacts Azure."""

import argparse
import base64
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shlex
import stat
import tarfile


ROOT = Path(__file__).resolve().parents[3]
GUEST_ROOT = Path("/var/lib/edi-p2-e2e")
CHUNK_BYTES = 8 * 1024
MAX_ARCHIVE_BYTES = 64 * CHUNK_BYTES
MAX_SCRIPT_BYTES = 16 * 1024
MAX_FILE_BYTES = 512 * 1024
MAX_TAR_BYTES = 2 * 1024 * 1024
MANIFEST = "bundle-manifest.json"

# Enumerate files even in a checkout without Git. Do not glob source, lab, or
# adapter directories: they can contain credentials, test fixtures, and caches.
SOURCE_FILES = tuple(sorted((
    "Cargo.lock",
    "Cargo.toml",
    "adapters/servicebus/bridge.py",
    "adapters/servicebus/requirements.txt",
    "db/migrations/0001_p2_edi.sql",
    "db/migrations/_0001_edi_schema.sql",
    "labs/p2-delivery/partner.py",
    "labs/p2-e2e/scripts/bootstrap-guest.sh",
    "labs/p2-e2e/scripts/bootstrap-migrate.sql",
    "labs/p2-e2e/scripts/bootstrap-register.sql",
    "labs/p2-e2e/scripts/bootstrap-tenants.sql",
    "labs/p2-e2e/scripts/fault-bridge.py",
    "labs/p2-e2e/scripts/fault-partner.py",
    "labs/p2-e2e/scripts/prepare-guest.sh",
    "labs/p2-e2e/scripts/tenant-flow.py",
    "src/azure_blob.rs",
    "src/bin/edi-local-gateway.rs",
    "src/bin/edi-p2-apply.rs",
    "src/bin/edi-p2-broker.rs",
    "src/bin/edi-p2-dispatch.rs",
    "src/bin/edi_p2_apply/held_credentials.rs",
    "src/broker.rs",
    "src/deployment_profile.rs",
    "src/domain.rs",
    "src/horizondb.rs",
    "src/horizondb/p3_edi_ha.rs",
    "src/lib.rs",
    "src/pipeline.rs",
    "src/raw.rs",
)))


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def json_bytes(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def read_source(root, name):
    try:
        # Walk via descriptors so neither the leaf nor an ancestor can be replaced
        # with a symlink during the read.
        directory = os.open(root, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
        try:
            return read_relative(directory, Path(name).parts)
        finally:
            os.close(directory)
    except (OSError, ValueError):
        raise ValueError(f"missing, oversized or non-regular allowlisted file: {name}") from None


def read_relative(parent, parts):
    if len(parts) != 1:
        child = os.open(parts[0], os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY, dir_fd=parent)
        try:
            return read_relative(child, parts[1:])
        finally:
            os.close(child)
    fd = os.open(parts[0], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    with os.fdopen(fd, "rb") as source:
        status = os.fstat(source.fileno())
        if not stat.S_ISREG(status.st_mode) or status.st_nlink != 1 or status.st_size > MAX_FILE_BYTES:
            raise ValueError("invalid source")
        data = source.read(MAX_FILE_BYTES + 1)
        if len(data) > MAX_FILE_BYTES or len(data) != status.st_size:
            raise ValueError("invalid size")
        return data


def archive_source(root, source_files=SOURCE_FILES):
    source = {name: read_source(root, name) for name in source_files}
    manifest = {
        "version": 1,
        "files": {name: {"bytes": len(data), "sha256": sha256(data)} for name, data in source.items()},
    }
    if sum(map(len, source.values())) > MAX_TAR_BYTES:
        raise ValueError("source exceeds bundle limits")
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, data in sorted({**source, MANIFEST: json_bytes(manifest)}.items()):
            member = tarfile.TarInfo(name)
            member.size, member.mode = len(data), 0o600
            tar.addfile(member, io.BytesIO(data))
    compressed = io.BytesIO()
    with gzip.GzipFile(filename="", fileobj=compressed, mode="wb", compresslevel=9, mtime=0) as stream:
        stream.write(raw.getvalue())
    archive = compressed.getvalue()
    if raw.tell() > MAX_TAR_BYTES or len(archive) > MAX_ARCHIVE_BYTES:
        raise ValueError("source exceeds bundle limits")
    return archive, manifest


GUEST_COMMON = r"""
import base64
import fcntl
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import tarfile

def require(condition):
    if not condition:
        raise ValueError("invalid bundle state")

def digest(data):
    return hashlib.sha256(data).hexdigest()

def private_directory(path, create=False):
    if create:
        path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o700)

def private_file(path, limit):
    fd = os.open(path, os.O_NOFOLLOW | os.O_RDONLY | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
                and info.st_size <= limit)
        data = stream.read(limit + 1)
        require(len(data) == info.st_size)
        return data

def exclusive_write(path, data):
    with path.open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())

def exists(path):
    return os.path.lexists(path)

def stage_context():
    private_directory(root, create=True)
    stage = root / archive_sha
    private_directory(stage, create=True)
    lock = stage / "lock"
    try:
        exclusive_write(lock, b"")
    except FileExistsError:
        pass
    private_file(lock, 0)
    fd = os.open(lock, os.O_RDONLY | os.O_NOFOLLOW)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    chunks = stage / "chunks"
    private_directory(chunks, create=True)
    return fd, stage, chunks
"""

GUEST_CHUNK = r"""
def run():
    lock, stage, chunks = stage_context()
    try:
        data = base64.b64decode(encoded, validate=True)
        require(len(data) == size and digest(data) == chunk_sha)
        if index > 1:
            previous = private_file(chunks / f"{index-1:04d}.bin", chunk_limit)
            require(digest(previous) == previous_sha)
        dest = chunks / f"{index:04d}.bin"
        partial = chunks / f".{index:04d}.part"
        if exists(dest):
            require(private_file(dest, size) == data)
            require(not exists(partial))
        else:
            if exists(partial):
                private_file(partial, size)
                partial.unlink()
            exclusive_write(partial, data)
            partial.rename(dest)
        print(f"P2_BUNDLE_CHUNK_OK index={index} total={total}")
    finally:
        os.close(lock)
"""

GUEST_ASSEMBLE = r"""
def checked_contents(archive):
    with gzip.GzipFile(fileobj=io.BytesIO(archive)) as compressed:
        raw = compressed.read(tar_limit + 1)
    require(len(raw) <= tar_limit)
    data = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tar:
        end = 0
        for member in tar:
            require(member.name in allowed and member.name not in data
                    and member.type == tarfile.REGTYPE and member.linkname == ""
                    and member.mode == 0o600 and not member.pax_headers
                    and member.offset == end and member.offset_data == end + 512
                    and 0 <= member.size <= file_limit)
            data[member.name] = tar.extractfile(member).read()
            end = member.offset_data + ((member.size + 511) // 512) * 512
        require(len(raw) - end >= 1024 and not any(raw[end:]))
    require(set(data) == set(allowed))
    manifest = {"version": 1, "files": {
        name: {"bytes": len(content), "sha256": digest(content)}
        for name, content in data.items() if name != manifest_name
    }}
    expected = (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode()
    require(data[manifest_name] == expected)
    return data

def entry(workspace, name, create=False):
    parts = Path(name).parts
    for part in parts[:-1]:
        workspace /= part
        private_directory(workspace, create=create)
    return workspace / parts[-1]

def run():
    lock, stage, chunks = stage_context()
    try:
        names = [f"{i:04d}.bin" for i in range(1, len(chunk_sizes) + 1)]
        require({path.name for path in chunks.iterdir()} == set(names))
        parts = [private_file(chunks / name, size) for name, size in zip(names, chunk_sizes)]
        require([len(part) for part in parts] == chunk_sizes)
        archive = b"".join(parts)
        require(len(archive) == archive_size and digest(archive) == archive_sha)
        data = checked_contents(archive)
        workspace = stage / "workspace"
        partial = stage / ".assembling"
        if exists(workspace):
            private_directory(workspace)
            require(not exists(partial))
            for name, content in data.items():
                require(private_file(entry(workspace, name), file_limit) == content)
        else:
            if exists(partial):
                private_directory(partial)
                shutil.rmtree(partial)
            private_directory(partial, create=True)
            for name, content in data.items():
                exclusive_write(entry(partial, name, create=True), content)
            partial.rename(workspace)
        print(f"P2_BUNDLE_ASSEMBLY_OK workspace={workspace} sha256={archive_sha}")
    finally:
        os.close(lock)
"""


def shell_script(settings, operation, label):
    bindings = "\n".join(f"{key} = {value!r}" for key, value in settings.items())
    code = (
        f"{GUEST_COMMON}\n{bindings}\nroot = Path(root)\n{operation}\n"
        f"try:\n    run()\nexcept (OSError, ValueError, EOFError, tarfile.TarError):\n"
        f"    raise SystemExit('P2_BUNDLE_FAIL step={label}') from None\n"
    )
    script = (
        "#!/bin/bash\nset +x +v\nset -eu\numask 077\n"
        "if [ \"$#\" -ne 0 ]; then exit 2; fi\n"
        f"exec /usr/bin/python3 -I -B -c {shlex.quote(code)}\n"
    ).encode()
    if len(script) > MAX_SCRIPT_BYTES:
        raise ValueError("generated script exceeds size limit")
    return script


def render_scripts(archive, guest_root=GUEST_ROOT, *, source_files=SOURCE_FILES):
    if not 0 < len(archive) <= MAX_ARCHIVE_BYTES:
        raise ValueError("invalid archive size")
    chunks = [archive[i:i + CHUNK_BYTES] for i in range(0, len(archive), CHUNK_BYTES)]
    common = {"archive_sha": sha256(archive), "root": str(guest_root)}
    previous_sha = ""
    scripts = {}
    for index, chunk in enumerate(chunks, 1):
        chunk_sha = sha256(chunk)
        scripts[f"{index:04d}-chunk.sh"] = shell_script({
            **common, "index": index, "total": len(chunks), "size": len(chunk),
            "chunk_sha": chunk_sha, "previous_sha": previous_sha, "chunk_limit": CHUNK_BYTES,
            "encoded": base64.b64encode(chunk).decode("ascii"),
        }, GUEST_CHUNK, f"chunk-{index:04d}")
        previous_sha = chunk_sha
    scripts[f"{len(chunks)+1:04d}-assemble.sh"] = shell_script({
        **common, "chunk_sizes": list(map(len, chunks)), "archive_size": len(archive),
        "allowed": (*source_files, MANIFEST), "manifest_name": MANIFEST,
        "tar_limit": MAX_TAR_BYTES, "file_limit": MAX_FILE_BYTES,
    }, GUEST_ASSEMBLE, "assemble")
    return scripts


def build(root, output, *, guest_root=GUEST_ROOT, source_files=SOURCE_FILES):
    archive, manifest = archive_source(root, source_files)
    scripts = render_scripts(archive, guest_root, source_files=source_files)
    archive_sha = sha256(archive)
    plan = {
        "version": 1,
        "archive": {"name": "bundle.tar.gz", "bytes": len(archive), "sha256": archive_sha},
        "workspace": str(guest_root / archive_sha / "workspace"),
        "scripts": [
            {"name": name, "bytes": len(data), "sha256": sha256(data)}
            for name, data in scripts.items()
        ],
        "manifest": manifest,
    }
    output.mkdir(mode=0o700)
    for name, data in {"bundle.tar.gz": archive, "plan.json": json_bytes(plan), **scripts}.items():
        fd = os.open(output / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
    return plan


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("command", choices=["build"])
    cli.add_argument("--output", type=Path, required=True, metavar="NEW_DIRECTORY")
    args = cli.parse_args()
    os.umask(0o077)
    try:
        plan = build(ROOT, args.output)
    except ValueError as error:
        cli.exit(1, f"bundle: {error}\n")
    except OSError:
        cli.exit(1, "bundle: cannot create or write a new private output directory\n")
    print(f"bundle sha256={plan['archive']['sha256']} scripts={len(plan['scripts'])}")


if __name__ == "__main__":
    main()
