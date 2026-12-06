"""Read a live cgroup-v2 kernel object ID on a trusted Linux supervisor."""

from contextlib import ExitStack, contextmanager
import ctypes
import os
import re
import sys

from watch import P2, check


_MOUNT = "/sys/fs/cgroup"
_CGROUP = re.compile(r"(?:/[A-Za-z0-9_][A-Za-z0-9_.@-]*)+")
_MOUNTINFO_LIMIT = 512 * 1024
_AT_EMPTY_PATH = 0x1000
_FILEID_KERNFS = 0xFE


class _Handle(ctypes.Structure):
    _fields_ = [("size", ctypes.c_uint), ("kind", ctypes.c_int), ("value", ctypes.c_uint64)]


def _mount_id(mountinfo):
    check(len(mountinfo) <= _MOUNTINFO_LIMIT, "cgroup-mountinfo-size")
    matches = []
    for line in mountinfo.splitlines():
        left, separator, right = line.partition(b" - ")
        fields = left.split()
        if len(fields) >= 5 and fields[4] == _MOUNT.encode("ascii"):
            fs = right.split()
            check(separator and fields[3] == b"/" and len(fs) >= 3 and fs[0] == b"cgroup2"
                  and re.fullmatch(rb"[1-9][0-9]{0,9}", fields[0]), "cgroup-v2-mount")
            matches.append(int(fields[0]))
    check(len(matches) == 1, "cgroup-v2-mount")
    return matches[0]


def _handle(fd):
    # Upstream kernfs stores the full native-endian u64 object ID, not st_ino.
    get_handle = ctypes.CDLL(None, use_errno=True).name_to_handle_at
    get_handle.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.POINTER(_Handle),
                           ctypes.POINTER(ctypes.c_int), ctypes.c_int]
    get_handle.restype = ctypes.c_int
    data = _Handle(size=ctypes.sizeof(ctypes.c_uint64))
    mount = ctypes.c_int()
    if get_handle(fd, b"", ctypes.byref(data), ctypes.byref(mount), _AT_EMPTY_PATH) != 0:
        errno = ctypes.get_errno()
        raise OSError(errno, os.strerror(errno))
    check(data.kind == _FILEID_KERNFS and data.size == ctypes.sizeof(ctypes.c_uint64)
          and data.value > 0, "cgroup-kernfs-handle")
    return mount.value, data.value


def read_kernel_id(cgroup, *, boot_id):
    """Return one live object's ID, not its invocation, ownership or removal proof.

    The supervisor supplies its approved boot and exact unit path. The
    caller must be in the trusted host mount/cgroup namespaces and already
    have exclusive control of unit attachment, migration and recreation.
    """
    with open_cgroup(cgroup, boot_id=boot_id) as (_, kernel_id):
        return kernel_id


def cgroup_absent(cgroup, *, boot_id):
    """Check current absence on the pinned boot, not historical removal."""
    with open_cgroup(cgroup, boot_id=boot_id, allow_absent=True) as (_, kernel_id):
        return kernel_id is None


@contextmanager
def open_cgroup(cgroup, *, boot_id, allow_absent=False):
    """Keep the live path and its kernel handle bound to the same directory FD."""
    check(sys.platform == "linux", "cgroup-linux")
    check(isinstance(cgroup, str) and len(cgroup) <= 512 and _CGROUP.fullmatch(cgroup)
          and P2.uuid_is_canonical(boot_id), "cgroup-identity-input")
    with open("/proc/sys/kernel/random/boot_id", "rb") as stream:
        check(stream.read(38) == boot_id.encode("ascii") + b"\n", "cgroup-boot")
    with open("/proc/self/mountinfo", "rb") as stream:
        mount = _mount_id(stream.read(_MOUNTINFO_LIMIT + 1))

    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW
    with ExitStack() as stack:
        fd = os.open(_MOUNT, flags)
        stack.callback(os.close, fd)
        # Both path resolution and extraction use the opened object. Do not
        # derive identity by looking up a possibly reused name afterward.
        for component in cgroup[1:].split("/"):
            try:
                fd = os.open(component, flags, dir_fd=fd)
            except FileNotFoundError:
                if allow_absent:
                    check(_handle(fd)[0] == mount and os.fstat(fd).st_nlink > 0, "cgroup-live-object")
                    yield None, None
                    return
                raise
            stack.callback(os.close, fd)
        handle_mount, kernel_id = _handle(fd)
        check(handle_mount == mount and os.fstat(fd).st_nlink > 0, "cgroup-live-object")
        yield fd, kernel_id
