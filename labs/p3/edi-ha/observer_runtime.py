"""Linux prerequisites for a credential-bearing observer, not a fence."""

import ctypes
import os
from pathlib import Path
import re
import resource
import sys

from watch import Rejected, check


_CGROUP_MOUNT = Path("/sys/fs/cgroup")
_CGROUP = re.compile(r"(?:/[A-Za-z0-9_][A-Za-z0-9_.@-]*)+")
_PR_GET_DUMPABLE, _PR_SET_DUMPABLE = 3, 4
_PR_GET_NO_NEW_PRIVS = 39
_CAPS = {b"CapInh", b"CapPrm", b"CapEff", b"CapBnd", b"CapAmb"}


def _read(path, limit):
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    check(0 < len(raw) <= limit, "observer-runtime-kernel-file")
    return raw


def _prctl(option):
    call = ctypes.CDLL(None, use_errno=True).prctl
    call.argtypes = [ctypes.c_int, *(ctypes.c_ulong,) * 4]
    call.restype = ctypes.c_int
    value = call(option, 0, 0, 0, 0)
    check(value >= 0, "observer-runtime-prctl")
    return value


def verify_unit_cgroup(cgroup):
    check(isinstance(cgroup, str) and len(cgroup) <= 512 and _CGROUP.fullmatch(cgroup)
          and cgroup.endswith(".service"), "observer-runtime-cgroup-pin")
    member = b"0::" + cgroup.encode("ascii") + b"\n"
    membership = Path("/proc/self/cgroup")
    check(_read(membership, 1024) == member, "observer-runtime-cgroup")
    mounts = []
    for row in _read(Path("/proc/self/mountinfo"), 512 * 1024).splitlines():
        left, separator, right = row.partition(b" - ")
        fields = left.split()
        if len(fields) >= 6 and fields[4] == b"/sys/fs/cgroup":
            fs = right.split()
            check(separator and fields[3] == b"/" and b"ro" in fields[5].split(b",")
                  and len(fs) >= 3 and fs[0] == b"cgroup2", "observer-runtime-cgroup-mount")
            mounts.append(fields[0])
    check(len(mounts) == 1, "observer-runtime-cgroup-mount")

    unit = _CGROUP_MOUNT / cgroup[1:]
    check(_read(unit / "memory.swap.max", 32) == b"0\n"
          and _read(unit / "memory.swap.current", 32) == b"0\n"
          and _read(membership, 1024) == member, "observer-runtime-swap")


def protected_runtime(uid, cgroup, *, seal=False):
    """Check current protections; install the two process-local dump controls once.

    The supervisor must pin the non-delegated unit path, configure the
    swap limit before ExecStart, and retain exclusive control of the
    mount, cgroup and all processes that may handle the bearer.
    """
    try:
        check(sys.platform == "linux" and type(uid) is int and 0 < uid < 2**32 - 1
              and os.getresuid() == (uid, uid, uid), "observer-runtime-uid")
        status = _read(Path("/proc/self/status"), 8192)
        caps = re.findall(rb"^(Cap[A-Za-z]{3}):\t([a-f0-9]{16})$", status, re.MULTILINE)
        check(len(caps) == len(_CAPS) and {name for name, _ in caps} == _CAPS
              and all(bits == b"0" * 16 for _, bits in caps)
              and _prctl(_PR_GET_NO_NEW_PRIVS) == 1, "observer-runtime-privileges")
        verify_unit_cgroup(cgroup)
        if seal:
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            check(_prctl(_PR_SET_DUMPABLE) == 0, "observer-runtime-dump")
        check(resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)
              and _prctl(_PR_GET_DUMPABLE) == 0, "observer-runtime-dump")
    except (OSError, ValueError):
        raise Rejected("observer-runtime-unavailable") from None
