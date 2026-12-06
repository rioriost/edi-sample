#!/bin/bash
set -uo pipefail
export PATH=/usr/bin:/bin LC_ALL=C
umask 077

probe() {
    /usr/bin/timeout --kill-after=2s 90s /usr/bin/python3 -I -B - "$1" 2>/dev/null <<'PY'
import base64
from contextlib import contextmanager
import ctypes
import errno
import hashlib
import json
import os
import re
import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import zlib


PYTHON = "/usr/bin/python3"
SYSTEMCTL = ["/usr/bin/systemctl", "--system", "--no-pager", "--no-ask-password"]
COMMAND_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
CHECKS = (
    "peer_pidfd", "pidfd_reap", "cgroup_v2_handle", "tracefs_abi",
    "credential_mount", "private_noswap_stage",
)


class ProbeError(Exception):
    pass


class TraceFormatMismatch(ProbeError):
    def __init__(self, event, raw):
        super().__init__("tracefs-event")
        self.event = event
        self.raw = raw

    def evidence(self, kernel):
        # This is static event metadata, not data from a trace buffer.
        if not all(byte in (9, 10) or 32 <= byte <= 126 for byte in self.raw):
            return None
        packed = base64.b64encode(zlib.compress(self.raw)).decode("ascii")
        if len(packed) > 512:
            return None
        return {"event": self.event, "format_sha256": hashlib.sha256(self.raw).hexdigest(),
                "format_zlib_b64": packed, "kernel_package_version": kernel_package_version(kernel)}


def require(condition, reason):
    if not condition:
        raise ProbeError(reason)


def read(path, limit):
    with open(path, "rb") as stream:
        raw = stream.read(limit + 1)
    require(len(raw) <= limit, "read-limit")
    return raw


def mount_at(path):
    found = []
    for line in read("/proc/self/mountinfo", 512 * 1024).splitlines():
        left, sep, right = line.partition(b" - ")
        fields = left.split()
        if len(fields) >= 5 and fields[4] == os.fsencode(path):
            fs = right.split()
            require(sep and len(fields) >= 6 and len(fs) == 3, "mountinfo-layout")
            found.append((fields, fs))
    require(len(found) <= 1, "mountinfo-ambiguous")
    return found[0] if found else None


def command(args, seconds, capture=False):
    return subprocess.run(
        args, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, env=COMMAND_ENV, timeout=seconds,
    )


def kernel_package_version(kernel):
    if not re.fullmatch(r"[0-9][A-Za-z0-9._+-]{0,95}", kernel, re.ASCII):
        return "unknown"
    try:
        result = command(["/usr/bin/dpkg-query", "--show", "--showformat=${Status}\\t${Version}\\n",
                          "linux-image-" + kernel], 3, capture=True)
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    version = re.fullmatch(rb"install ok installed\t([0-9][A-Za-z0-9.+~:-]{0,95})\n", result.stdout)
    return version[1].decode("ascii") if result.returncode == 0 and version else "unknown"


@contextmanager
def child(body):
    pid = os.fork()
    if pid == 0:
        try:
            body()
        except BaseException:
            os._exit(1)
        os._exit(0)
    try:
        yield pid
    finally:
        try:
            pending, _ = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            pass
        else:
            if pending == 0:
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                os.waitpid(pid, 0)


def before_deadline(observe, seconds, reason):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        result = observe()
        if result:
            return result
        time.sleep(0.01)
    raise ProbeError(reason)


def pidfd_pid(fd):
    raw = read(f"/proc/self/fdinfo/{fd}", 4096)
    values = re.findall(rb"^Pid:[ \t]+(-1|[1-9][0-9]*)$", raw, re.MULTILINE)
    require(len(values) == 1, "pidfd-fdinfo")
    return int(values[0])


def poll_mask(fd):
    poll = select.poll()
    poll.register(fd, select.POLLIN)
    events = poll.poll(0)
    if not events:
        return 0
    require(len(events) == 1 and events[0][0] == fd, "pidfd-poll")
    return events[0][1]


def peer_pidfd():
    # Connect after fork: a pre-fork socketpair records the creator instead.
    address = b"\0p3-edi-runtime-" + os.urandom(8).hex().encode("ascii")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(address)
        listener.listen(1)
        listener.settimeout(3)

        def connect():
            listener.close()
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
                peer.settimeout(5)
                peer.connect(address)
                peer.recv(1)

        with child(connect) as pid:
            peer, _ = listener.accept()
            with peer:
                ucred = struct.Struct("=iII")
                cred_pid, _, _ = ucred.unpack(peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, ucred.size))
                require(cred_pid == pid, "peer-credentials")
                try:
                    raw = peer.getsockopt(socket.SOL_SOCKET, 77, 4)  # SO_PEERPIDFD
                except OSError as exc:
                    if exc.errno in (errno.ENOPROTOOPT, errno.EINVAL, errno.EOPNOTSUPP):
                        raise ProbeError("peer-pidfd-unavailable") from None
                    raise
                (fd,) = struct.unpack("=i", raw)
                require(fd >= 0, "peer-pidfd-invalid")
                try:
                    require(pidfd_pid(fd) == pid and poll_mask(fd) == 0, "peer-pidfd-binding")
                finally:
                    os.close(fd)


def pidfd_reap():
    require(hasattr(os, "pidfd_open"), "pidfd-open-unavailable")
    parent, worker = socket.socketpair(socket.AF_UNIX)
    with parent, worker:
        def exit_on_signal():
            parent.close()
            worker.settimeout(5)
            require(worker.recv(1) == b"x", "child-release")

        with child(exit_on_signal) as pid:
            worker.close()
            fd = os.pidfd_open(pid, 0)
            try:
                require(pidfd_pid(fd) == pid and poll_mask(fd) == 0, "pidfd-live")
                parent.settimeout(2)
                parent.sendall(b"x")
                waited = before_deadline(
                    lambda: os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT | os.WNOHANG),
                    3, "pidfd-waitid-timeout",
                )
                require(waited.si_pid == pid and waited.si_code == os.CLD_EXITED and waited.si_status == 0
                        and pidfd_pid(fd) == pid and poll_mask(fd) == select.POLLIN, "pidfd-zombie")
                reaped, status = os.waitpid(pid, 0)
                require(reaped == pid and os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0
                        and poll_mask(fd) == (select.POLLIN | select.POLLHUP)
                        and pidfd_pid(fd) == -1, "pidfd-reaped")
            finally:
                os.close(fd)


class Handle(ctypes.Structure):
    _fields_ = [("size", ctypes.c_uint), ("kind", ctypes.c_int), ("value", ctypes.c_uint64)]


def cgroup_v2_handle():
    path = "/sys/fs/cgroup"
    mount = mount_at(path)
    require(mount and mount[0][3] == b"/" and mount[1][0] == b"cgroup2", "cgroup-v2-mount")
    match = re.fullmatch(rb"0::(/(?:[A-Za-z0-9_.@-]+(?:/[A-Za-z0-9_.@-]+)*)?)\n",
                         read("/proc/self/cgroup", 4096))
    require(match is not None, "cgroup-v2-membership")
    components = match[1][1:].split(b"/") if match[1] != b"/" else []
    require(not any(piece in (b".", b"..") for piece in components), "cgroup-v2-membership")
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(path, flags)
    try:
        for component in components:
            next_fd = os.open(component, flags, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        name_to_handle_at = ctypes.CDLL(None, use_errno=True).name_to_handle_at
        name_to_handle_at.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.POINTER(Handle),
                                      ctypes.POINTER(ctypes.c_int), ctypes.c_int]
        name_to_handle_at.restype = ctypes.c_int
        data, mount_id = Handle(size=8), ctypes.c_int()
        require(name_to_handle_at(fd, b"", ctypes.byref(data), ctypes.byref(mount_id), 0x1000) == 0,
                "cgroup-name-to-handle")
        require(data.kind == 0xFE and data.size == 8 and data.value > 0
                and mount_id.value == int(mount[0][0]) and os.fstat(fd).st_nlink > 0, "cgroup-kernfs-handle")
    finally:
        os.close(fd)


def field(declaration, offset, size, signed):
    return (rb"\tfield:" + declaration + rb";\toffset:" + str(offset).encode("ascii")
            + rb";\tsize:" + str(size).encode("ascii") + rb";\tsigned:" + signed + rb";\n")


def trace_layout(path):
    mount = mount_at(path)
    require(mount and mount[0][3] == b"/" and mount[1][0] == b"tracefs", "tracefs-mount")
    require(sys.byteorder == "little" and struct.calcsize("@l") == 8
            and os.sysconf("SC_PAGE_SIZE") == 4096, "tracefs-platform")
    events = path + "/events/"
    page = re.fullmatch(
        field(b" u64 timestamp", 0, 8, b"0") + field(b" local_t commit", 8, 8, b"1")
        + field(b" int overwrite", 8, 1, b"1") + field(b" char data", 16, 4080, b"([01])"),
        read(events + "header_page", 512),
    )
    require(page is not None, "tracefs-page")
    require(read(events + "header_event", 512) == (
        b"# compressed entry header\n"
        b"\ttype_len    :    5 bits\n\ttime_delta  :   27 bits\n\tarray       :   32 bits\n\n"
        b"\tpadding     : type == 29\n\ttime_extend : type == 30\n\ttime_stamp : type == 31\n"
        b"\tdata max type_len  == 28\n"
    ), "tracefs-entry")
    common = (
        field(b"unsigned short common_type", 0, 2, b"0")
        + field(b"unsigned char common_flags", 2, 1, b"0")
        + field(b"unsigned char common_preempt_count", 3, 1, b"0")
        + field(b"int common_pid", 4, 4, b"1")
    )
    fork = (
        field(rb"char parent_comm\[16\]", 8, 16, page[1]) + field(b"pid_t parent_pid", 24, 4, b"1")
        + field(rb"char child_comm\[16\]", 28, 16, page[1]) + field(b"pid_t child_pid", 44, 4, b"1")
    )
    cgroup = (
        field(b"int root", 8, 4, b"1") + field(b"int level", 12, 4, b"1")
        + field(b"u64 id", 16, 8, b"0") + field(rb"__data_loc char\[\] path", 24, 4, page[1])
    )
    ids = set()
    for group, name, layout in (
        ("sched", "sched_process_fork", fork),
        ("cgroup", "cgroup_mkdir", cgroup),
        ("cgroup", "cgroup_rmdir", cgroup),
    ):
        raw = read(events + group + "/" + name + "/format", 2048)
        event = re.fullmatch(
            rb"name: " + name.encode("ascii") + rb"\nID: ([1-9][0-9]{0,4})\nformat:\n"
            + common + rb"\n" + layout + rb"\nprint fmt: [ -~]+\n",
            raw,
        )
        if event is None or int(event[1]) > 65535 or event[1] in ids:
            raise TraceFormatMismatch(name, raw)
        ids.add(event[1])


def tracefs_abi():
    for path in ("/sys/kernel/tracing", "/sys/kernel/debug/tracing"):
        mount = mount_at(path)
        if mount and mount[1][0] == b"tracefs":
            trace_layout(path)
            return
    with tempfile.TemporaryDirectory(prefix="p3-runtime-trace-", dir="/run") as path:
        def scratch():
            CLONE_NEWNS = 0x00020000
            MS_RDONLY, MS_NOSUID, MS_NODEV, MS_NOEXEC = 1, 2, 4, 8
            MS_REC, MS_PRIVATE = 1 << 14, 1 << 18
            libc = ctypes.CDLL(None, use_errno=True)
            libc.unshare.argtypes = [ctypes.c_int]
            libc.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
                                   ctypes.c_ulong, ctypes.c_char_p]
            # Make propagation private before the read-only tracefs mount.
            require(libc.unshare(CLONE_NEWNS) == 0
                    and libc.mount(None, b"/", None, MS_REC | MS_PRIVATE, None) == 0, "tracefs-private")
            require(libc.mount(b"tracefs", os.fsencode(path), b"tracefs",
                               MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, None) == 0, "tracefs-mount")
            trace_layout(path)

        with child(scratch) as pid:
            _, status = before_deadline(
                lambda: (result if (result := os.waitpid(pid, os.WNOHANG))[0] else None),
                6, "tracefs-mount-timeout",
            )
            require(os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, "tracefs-private-layout")


UNIT_SOURCE = r'''
import os
import stat
import struct
import sys

UID = 65534
PAYLOAD = b"p3-edi-runtime-synthetic-v1\n"
READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK


def require(condition):
    if not condition:
        sys.exit(1)


def check_uid():
    require(os.getresuid() == (UID,) * 3 and os.getresgid() == (UID,) * 3)


def mount_device(fd, path, read_only):
    info = os.fstat(fd)
    vfs = os.fstatvfs(fd)
    require(bool(vfs.f_flag & os.ST_RDONLY) == read_only)
    device = f"{os.major(info.st_dev)}:{os.minor(info.st_dev)}".encode("ascii")
    with open("/proc/self/mountinfo", "rb") as stream:
        raw = stream.read(512 * 1024 + 1)
    require(len(raw) <= 512 * 1024)
    entries = []
    for line in raw.splitlines():
        left, sep, right = line.partition(b" - ")
        fields = left.split()
        if len(fields) >= 5 and fields[4] == os.fsencode(path):
            fs = right.split()
            require(sep and len(fields) >= 6 and len(fs) == 3 and fields[2:4] == [device, b"/"])
            flags = set(fields[5].split(b","))
            require({b"nosuid", b"nodev", b"noexec"} <= flags
                    and flags & {b"ro", b"rw"} == {b"ro" if read_only else b"rw"})
            require((read_only and fs[0] == b"ramfs")
                    or (fs[0] == b"tmpfs" and b"noswap" in fs[2].split(b",")))
            entries.append(True)
    require(entries == [True])
    if not read_only:
        require(0 < vfs.f_frsize * vfs.f_blocks <= 1024 * 1024
                and info.st_uid == UID and stat.S_IMODE(info.st_mode) == 0o700)
    return info.st_dev


def read_payload(directory, device, allow_acl):
    fd = os.open("payload", READ_FLAGS, dir_fd=directory)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_dev == device
                and info.st_size == len(PAYLOAD) and info.st_nlink == 1)
        mode = stat.S_IMODE(info.st_mode)
        if allow_acl and info.st_uid == 0 and mode == 0o440:
            # Named worker UID is the only non-owner reader in the POSIX ACL.
            none = 0xFFFFFFFF
            expected = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *entry) for entry in (
                (1, 4, none), (2, 4, UID), (4, 0, none), (16, 4, none), (32, 0, none),
            ))
            require(os.getxattr(fd, "system.posix_acl_access") == expected)
        else:
            require(info.st_uid == UID and mode == 0o400)
        require(os.read(fd, len(PAYLOAD) + 1) == PAYLOAD)
    finally:
        os.close(fd)


def credential():
    check_uid()
    path = sys.argv[1]
    require(os.environ.get("CREDENTIALS_DIRECTORY") == path and os.path.realpath(path) == path)
    directory = os.open(path, READ_FLAGS | os.O_DIRECTORY)
    try:
        device = mount_device(directory, path, read_only=True)
        read_payload(directory, device, allow_acl=True)
    finally:
        os.close(directory)


def stage():
    check_uid()
    path, host_namespace = sys.argv[1:]
    require(str(os.stat("/proc/self/ns/mnt").st_ino) != host_namespace and os.path.realpath(path) == path)
    directory = os.open(path, READ_FLAGS | os.O_DIRECTORY)
    try:
        device = mount_device(directory, path, read_only=False)
        require(not os.listdir(directory))
        fd = os.open("payload", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400, dir_fd=directory)
        try:
            require(os.write(fd, PAYLOAD) == len(PAYLOAD))
        finally:
            os.close(fd)
        read_payload(directory, device, allow_acl=False)
        # Deliberately leave the synthetic file in the unit's private mount.
    finally:
        os.close(directory)
'''


def run_unit(unit, property_arg, source, args):
    options = [
        "User=65534", "Group=65534", "PrivateMounts=yes", "NoNewPrivileges=yes",
        "KillMode=control-group", "TimeoutStartSec=10s", "RuntimeMaxSec=12s", "TimeoutStopSec=3s",
        "StandardOutput=null", "StandardError=null", "UMask=0077", property_arg,
    ]
    try:
        result = command(
            ["/usr/bin/systemd-run", "--system", "--quiet", "--wait", "--collect",
             "--service-type=exec", "--unit=" + unit, *("--property=" + option for option in options),
             "--", PYTHON, "-I", "-B", "-c", UNIT_SOURCE + source, *args], 24,
        )
        require(result.returncode == 0, "transient-unit-failed")
    except (OSError, ProbeError, subprocess.SubprocessError):
        try:
            command(SYSTEMCTL + ["stop", "--", unit], 4)
        except (OSError, subprocess.SubprocessError):
            pass
        raise


def credential_mount():
    unit = "p3-runtime-credential-" + os.urandom(8).hex() + ".service"
    credentials = "/run/credentials/" + unit
    with tempfile.TemporaryDirectory(prefix="p3-runtime-source-", dir="/run") as source:
        path = source + "/constant"
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o400)
        with os.fdopen(fd, "wb") as stream:
            stream.write(b"p3-edi-runtime-synthetic-v1\n")
        run_unit(unit, "LoadCredential=payload:" + path, "\ncredential()\n", [credentials])
        before_deadline(lambda: mount_at(credentials) is None and not os.path.lexists(credentials + "/payload"),
                        2, "credential-host-after")


def private_noswap_stage():
    unit = "p3-runtime-stage-" + os.urandom(8).hex() + ".service"
    with tempfile.TemporaryDirectory(prefix="p3-runtime-stage-", dir="/run") as path:
        host_namespace = str(os.stat("/proc/self/ns/mnt").st_ino)
        before = os.stat(path, follow_symlinks=False)
        require(mount_at(path) is None and not os.listdir(path), "stage-host-before")
        options = "rw,nosuid,nodev,noexec,noswap,size=1M,mode=0700,uid=65534,gid=65534"
        run_unit(unit, "TemporaryFileSystem=" + path + ":" + options, "\nstage()\n", [path, host_namespace])
        after = os.stat(path, follow_symlinks=False)
        require(mount_at(path) is None and (before.st_dev, before.st_ino) == (after.st_dev, after.st_ino)
                and not os.listdir(path), "stage-host-after")


def main():
    report = {
        "run_id": sys.argv[1], "kernel": "unknown", "machine": "unknown", "systemd": "unknown",
        "schema": 1, "checks": dict.fromkeys(CHECKS, False),
    }
    reasons = {}
    trace_format = None
    if sys.platform != "linux" or os.geteuid() != 0:
        reasons["setup"] = "linux-root-required"
    else:
        uname = os.uname()
        for key, value in (("kernel", uname.release), ("machine", uname.machine)):
            if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,95}", value, re.ASCII):
                report[key] = value
            else:
                reasons["setup"] = "uname-invalid"
        try:
            version = command(SYSTEMCTL + ["show", "--property=Version", "--value"], 4, capture=True)
            version_token = rb"(v?[0-9][A-Za-z0-9._+~:-]{0,94})"
            match = re.fullmatch(rb"(?:systemd )?" + version_token + rb"(?: \(" + version_token + rb"\))?\n",
                                 version.stdout)
            require(version.returncode == 0 and match is not None, "systemd-version")
            report["systemd"] = (match[2] or match[1]).decode("ascii")
        except (OSError, ProbeError, subprocess.SubprocessError):
            reasons["setup"] = "systemd-version"
        for probe in (peer_pidfd, pidfd_reap, cgroup_v2_handle, tracefs_abi, credential_mount, private_noswap_stage):
            try:
                probe()
            except ProbeError as exc:
                reasons[probe.__name__] = exc.args[0]
                if isinstance(exc, TraceFormatMismatch):
                    trace_format = exc.evidence(report["kernel"])
            except (TimeoutError, subprocess.TimeoutExpired):
                reasons[probe.__name__] = "check-timeout"
            except Exception:
                reasons[probe.__name__] = "check-error"
            else:
                report["checks"][probe.__name__] = True
    if reasons:
        report["reasons"] = reasons
    encoded = json.dumps(report, ensure_ascii=True, separators=(",", ":"))
    if trace_format is not None:
        detail = json.dumps({**report, "trace_format": trace_format}, ensure_ascii=True, separators=(",", ":"))
        if len(detail) <= 1024:
            encoded = detail
    print(encoded)
    if "setup" in reasons:
        return 2
    return 0 if all(report["checks"].values()) else 1


def terminate(_signal, _frame):
    raise SystemExit(2)


signal.signal(signal.SIGTERM, terminate)
sys.exit(main())
PY
}

run_id=invalid
reason=invalid-run-id
status=2
report=
if decoded=$(/usr/bin/timeout --kill-after=1s 3s /usr/bin/python3 -I -B -c '
import base64
import re
import sys

encoded = sys.argv[1]
if len(encoded) != 36:
    sys.exit(1)
raw = base64.b64decode(encoded, validate=True)
if base64.b64encode(raw).decode("ascii") != encoded or not re.fullmatch(rb"p3-runtime-[0-9]{8}t[0-9]{4}z", raw):
    sys.exit(1)
print(raw.decode("ascii"))
' '__P3_RUNTIME_RUN_ID_B64__' 2>/dev/null); then
    run_id=$decoded
    reason=probe-setup
    status=0
    report=$(probe "$run_id") || status=$?
    if [[ $status == 124 || $status == 137 ]]; then
        reason=probe-timeout
    fi
fi

if [[ $report != \{*\} || $report == *[![:print:]]* || ${#report} -gt 1024 || $status -gt 2 ]]; then
    printf -v report '{"run_id":"%s","kernel":"unknown","machine":"unknown","systemd":"unknown","schema":1,"checks":{"peer_pidfd":false,"pidfd_reap":false,"cgroup_v2_handle":false,"tracefs_abi":false,"credential_mount":false,"private_noswap_stage":false},"reasons":{"setup":"%s"}}' "$run_id" "$reason"
    status=2
fi

printf '\nP3_EDI_RUNTIME %s\n' "$report" | /usr/bin/timeout --kill-after=1s 5s /usr/bin/tee /dev/ttyS0 >/dev/null || exit 2
exit "$status"
