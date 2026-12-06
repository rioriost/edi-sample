"""Embedded installer for the identity-free held boot receipt."""

from datetime import datetime, timezone
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys


_HOST = Path("/opt/edi/held-host")
_SYSTEM = Path("/etc/systemd/system")
_GUARD = "edi-held-imds.service"
_RECEIPT = "edi-held-boot-receipt.service"
_FILES = {
    "host_imds_firewall.py": _HOST / "host_imds_firewall.py",
    "held_boot_receipt.py": _HOST / "held_boot_receipt.py",
    f"systemd/{_GUARD}": _SYSTEM / _GUARD,
    f"systemd/{_RECEIPT}": _SYSTEM / _RECEIPT,
    f"systemd/{_RECEIPT}.d/50-edi-held-imds-probe.conf":
        _SYSTEM / f"{_RECEIPT}.d/50-edi-held-imds-probe.conf",
    "systemd/systemd-networkd.service.d/10-edi-held-imds.conf":
        _SYSTEM / "systemd-networkd.service.d/10-edi-held-imds.conf",
}
_LINK = _SYSTEM / "multi-user.target.wants" / _RECEIPT
_SYSTEMCTL = ("/usr/bin/systemctl", "--system", "--no-pager", "--no-ask-password")
_ENV = {"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin"}


class InstallError(RuntimeError):
    pass


def _require(condition, reason):
    if not condition:
        raise InstallError(reason)


def _run(*args, timeout=10):
    result = subprocess.run(args, cwd="/", env=_ENV, stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=timeout, check=False)
    _require(result.returncode == 0, "system-tool-failed")
    return result.stdout


def _parents(path, *, create=False):
    for parent in reversed(path.parents):
        if create:
            parent.mkdir(mode=0o755, exist_ok=True)
        try:
            info = parent.lstat()
        except FileNotFoundError:
            return False
        _require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
                 and not info.st_mode & 0o022, "untrusted-directory")
    return True


def _check_file(path, data, mode):
    if not _parents(path) or not os.path.lexists(path):
        return False
    info = path.lstat()
    _require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0 and info.st_nlink == 1
             and stat.S_IMODE(info.st_mode) == mode and info.st_size == len(data), "existing-file-drift")
    _require(path.read_bytes() == data, "existing-file-drift")
    return True


def _install_file(path, data, mode):
    _parents(path, create=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        os.fchmod(stream.fileno(), mode)
        stream.flush()
        os.fsync(stream.fileno())
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _enabled():
    if not _parents(_LINK) or not os.path.lexists(_LINK):
        return False
    info = _LINK.lstat()
    _require(stat.S_ISLNK(info.st_mode) and info.st_uid == info.st_gid == 0
             and os.readlink(_LINK) == str(_SYSTEM / _RECEIPT), "enablement-drift")
    return True


def _install(host, not_before, challenge, assets):
    _require(sys.platform == "linux" and os.getresuid() == os.getresgid() == (0, 0, 0), "linux-root-required")
    _require(socket.gethostname() == host, "unexpected-host")
    _require(datetime.now(timezone.utc) < datetime.fromisoformat(not_before[:-1] + "+00:00"), "install-window-ended")
    _require(re.fullmatch(r"[a-f0-9]{32}", challenge) and challenge != "0" * 32 and assets.keys() == _FILES.keys(),
             "invalid-media")

    # Never configure a live or previously failed guard/receipt invocation.
    for unit in (_GUARD, _RECEIPT):
        _require(_run(*_SYSTEMCTL, "show", "--property=ActiveState", "--value", "--", unit) == b"inactive\n",
                 "unit-not-inactive")
    _require(_run("/usr/sbin/nft", "--version").startswith(b"nftables v"), "nft-not-available")

    env = _HOST / "boot-receipt.env"
    files = [(_FILES[name], assets[name], 0o644) for name in _FILES]
    files.insert(0, (env, f"CLOSURE_CHALLENGE={challenge}\n".encode("ascii"), 0o400))
    missing = [item for item in files if not _check_file(*item)]
    enabled = _enabled()
    _require(not (enabled and missing), "enabled-with-missing-assets")
    for path, data, mode in missing:
        _install_file(path, data, mode)
    _run("/usr/bin/systemd-analyze", "verify", str(_SYSTEM / _GUARD), str(_SYSTEM / _RECEIPT), timeout=20)
    if not enabled:
        _run(*_SYSTEMCTL, "--no-reload", "enable", "--", _RECEIPT)
    _require(_enabled() and all(_check_file(*item) for item in files), "incomplete-install")


def install_main(host, not_before, challenge, scope_pin, assets):
    try:
        _install(host, not_before, challenge, assets)
    except InstallError as exc:
        print(f"p3-held-boot-install-rejected reason={exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, subprocess.SubprocessError):
        print("p3-held-boot-install-rejected reason=local-io-or-tool-error", file=sys.stderr)
        return 1
    print(f"p3-held-boot-install-ok host={host} challenge={challenge} scope_sha256={scope_pin}")
    return 0
