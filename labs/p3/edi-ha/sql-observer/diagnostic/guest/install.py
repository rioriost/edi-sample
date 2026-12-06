"""Embedded guest installer; the host renderer supplies the reviewed inputs."""

import base64
import hashlib
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import zlib


HOST = "vm-edi-horizondb-p3-sql-diagnostic"
MIRROR = "azure.archive.ubuntu.com"
ROOT = Path("/opt/edi")
DEST = ROOT / "sql-diagnostic"
UNIT = Path("/etc/systemd/system/edi-sql-diagnostic.service")
ATTEMPT = Path("/var/lib/edi-sql-diagnostic/attempted")
LOADER = "/lib64/ld-linux-x86-64.so.2"
ENV = {"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}
CLIENT = "client"
ASSET_MODES = {"guest.py": 0o444, "ca.pem": 0o444, "capability.sql": 0o444,
               "scope.json": 0o600, "launch.env": 0o600}


class Rejected(Exception):
    pass


def command(*args, timeout=30, check=True):
    return subprocess.run(args, env=ENV, capture_output=True, timeout=timeout, check=check)


def exists(path):
    return os.path.lexists(path)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def check_directory(path):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise Rejected("publication")


def check_file(path, raw, mode):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != mode or info.st_size != len(raw) or path.read_bytes() != raw):
        raise Rejected("publication")


def write_file(path, raw, mode):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        os.fchmod(stream.fileno(), mode)
        stream.flush()
        os.fsync(stream.fileno())


def decode_assets(encoded):
    assets = {name: base64.b64decode(raw, validate=True) for name, raw in encoded.items()}
    if set(assets) != set(ASSET_MODES):
        raise Rejected("inputs")
    # Bound the expansion of the guest source before publishing or executing it.
    unpack = zlib.decompressobj()
    guest = unpack.decompress(assets["guest.py"], 64 * 1024 + 1)
    if not 0 < len(guest) <= 64 * 1024 or not unpack.eof or unpack.unused_data:
        raise Rejected("inputs")
    assets["guest.py"] = guest
    return assets


def download(row, destination, address):
    reply = command("/usr/bin/curl", "-q", "--fail", "--silent", "--show-error", "--noproxy", "*",
                    "--proto", "=https", "--resolve", f"{MIRROR}:443:{address}", "--connect-timeout", "6",
                    "--max-time", "25", "--max-filesize", str(row["bytes"]), "--output", str(destination),
                    "--write-out", "%{http_code}", f"https://{MIRROR}/ubuntu/{row['path']}", timeout=28)
    if reply.stdout != b"200" or reply.stderr:
        raise Rejected("package-download")


def verify_package(row, path):
    if path.stat().st_size != row["bytes"] or digest(path.read_bytes()) != row["sha256"]:
        raise Rejected("package-digest")
    control = command("/usr/bin/dpkg-deb", "--field", str(path), "Package", "Version", "Architecture").stdout
    expected = f"Package: {row['name']}\nVersion: {row['version']}\nArchitecture: {row['architecture']}\n"
    if control != expected.encode("ascii"):
        raise Rejected("package-profile")


def client_bytes(path, expected, *, published=False):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size != expected["bytes"]
            or (published and (info.st_uid != 0 or stat.S_IMODE(info.st_mode) != int(expected["mode"], 8)))):
        raise Rejected("client-integrity")
    raw = path.read_bytes()
    if len(raw) != expected["bytes"] or digest(raw) != expected["sha256"]:
        raise Rejected("client-integrity")
    return raw


def extract_client(directory, rows, address):
    directory.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix="edi-sqldiag-pkg-", dir="/run") as tmp:
        work = Path(tmp)
        packages = []
        for row in rows:
            path = work / Path(row["path"]).name
            download(row, path, address)
            verify_package(row, path)
            packages.append(path)
        # Extract verified data only; never run package scripts or update the guest dpkg database.
        for row, package in zip(rows, packages, strict=True):
            unpacked = work / row["name"]
            command("/usr/bin/dpkg-deb", "--extract", str(package), str(unpacked))
            entry = row["runtime"]
            raw = client_bytes(unpacked / entry["path"].lstrip("/"), entry)
            write_file(directory / entry["name"], raw, int(entry["mode"], 8))


def check_client(directory, rows):
    check_directory(directory)
    if set(os.listdir(directory)) != {"psql", "libpq.so.5"}:
        raise Rejected("client-integrity")
    for row in rows:
        entry = row["runtime"]
        client_bytes(directory / entry["name"], entry, published=True)
    loader = (LOADER, "--library-path", str(directory))
    binary = str(directory / "psql")
    linked = command(*loader, "--list", binary, check=False)
    libpq = [line.split()[:3] for line in linked.stdout.splitlines() if line.split()[:1] == [b"libpq.so.5"]]
    if (linked.returncode != 0 or linked.stderr or b"not found" in linked.stdout
            or libpq != [[b"libpq.so.5", b"=>", os.fsencode(directory / "libpq.so.5")]]):
        raise Rejected("client-loader")
    release = next(row["version"] for row in rows if row["name"] == "postgresql-client-16")
    expected = f"psql (PostgreSQL) {release.split('-')[0]} (Ubuntu {release})\n".encode("ascii")
    probe = command(*loader, binary, "--version", check=False)
    if probe.returncode != 0 or probe.stdout != expected or probe.stderr:
        raise Rejected("client-version")


def check_assets(path, pins):
    args = []
    for option, name in (("scope", "scope.json"), ("ca", "ca.pem"), ("sql", "capability.sql")):
        args.extend(("--" + option, str(path / name), "--" + option + "-sha256", pins[option]))
    checked = command("/usr/bin/python3", "-IB", str(path / "guest.py"), "--check-install-assets", *args)
    if checked.stdout != b"p3-sqldiag-assets-verified\n" or checked.stderr:
        raise Rejected("assets")


def install(payload, assets, unit, pins):
    if exists(UNIT):
        check_file(UNIT, unit, 0o444)
    if exists(DEST):
        check_directory(DEST)
        if set(os.listdir(DEST)) != set(ASSET_MODES) | {CLIENT}:
            raise Rejected("publication")
        for name, mode in ASSET_MODES.items():
            check_file(DEST / name, assets[name], mode)
        check_assets(DEST, pins)
        check_client(DEST / CLIENT, payload["packages"])
    else:
        with tempfile.TemporaryDirectory(prefix=".sqldiag-", dir=ROOT) as temp:
            staged = Path(temp) / "runtime"
            staged.mkdir(mode=0o700)
            for name, mode in ASSET_MODES.items():
                write_file(staged / name, assets[name], mode)
            check_assets(staged, pins)
            extract_client(staged / CLIENT, payload["packages"], payload["mirror_ipv4"])
            check_client(staged / CLIENT, payload["packages"])
            staged.rename(DEST)
    if not exists(UNIT):
        write_file(UNIT, unit, 0o444)
    command("/usr/bin/systemd-analyze", "verify", str(UNIT))
    enabled = command("/usr/bin/systemctl", "is-enabled", str(UNIT.name), check=False)
    if enabled.stdout == b"disabled\n" and enabled.returncode == 1:
        command("/usr/bin/systemctl", "enable", str(UNIT.name))
    elif enabled.stdout != b"enabled\n" or enabled.returncode != 0 or enabled.stderr:
        raise Rejected("unit-state")
    if command("/usr/bin/systemctl", "is-enabled", str(UNIT.name)).stdout != b"enabled\n" or exists(ATTEMPT):
        raise Rejected("unit-state")


def main(payload):
    os.umask(0o077)
    stage = "environment"
    try:
        uname = os.uname()
        info = Path("/etc/os-release").read_text(encoding="utf-8").splitlines()
        if (os.getresuid() != (0, 0, 0) or uname.nodename != HOST or uname.machine != "x86_64"
                or "ID=ubuntu" not in info or 'VERSION_ID="24.04"' not in info or exists(ATTEMPT)):
            raise Rejected(stage)
        check_directory(ROOT.parent)
        if not exists(ROOT):
            ROOT.mkdir(mode=0o755)
        check_directory(ROOT)
        stage = "inputs"
        assets = decode_assets(payload["assets"])
        unit = base64.b64decode(payload["unit"], validate=True)
        pins = payload["pins"]
        if any(digest(assets[name]) != pins[key]
               for name, key in (("scope.json", "scope"), ("ca.pem", "ca"), ("capability.sql", "sql"))):
            raise Rejected(stage)
        stage = "install"
        install(payload, assets, unit, pins)
    except Rejected as ex:
        print(f"p3-sqldiag-install-rejected stage={ex}")
        return 1
    except (OSError, ValueError, subprocess.SubprocessError, zlib.error):
        print(f"p3-sqldiag-install-rejected stage={stage}")
        return 1
    print(f"p3-sqldiag-install-ok challenge={payload['challenge']}")
    return 0
