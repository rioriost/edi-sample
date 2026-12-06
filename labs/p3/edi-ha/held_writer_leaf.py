"""Start one pinned Rust leaf under the original held writer's lease."""

from contextlib import contextmanager
from dataclasses import dataclass
import os
from pathlib import Path
import re
import stat
import subprocess
import time

from azure_reads import ReadError, validate_config
from guest_driver import _systemd_invocation
from guest_preflight import binary_hash, root_directory
from ingest_apply import _Capture
from observer_runtime import protected_runtime
from p2_evidence import fixture_key
from watch import MAX_ATTEMPTS, P2, Rejected, check, evidence_directory, plan_for, utc_now
from writer_credential_channel import (
    WriterAccessToken, WriterCredentialScope, WriterCredentialUnavailable, _nanoseconds, _seconds, _validated_token,
)


_ARG = "--p3-held-credentials-stdin"
_READY = b"held-credentials-ready\n"
_SHA = re.compile(r"[a-f0-9]{64}")


def _immutable_file(path):
    with root_directory(path.parent):
        info = path.stat(follow_symlinks=False)
        check(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022, "held-leaf-file")


def _verified_assets(work, binary, binary_sha256, ca, name):
    check(work.is_absolute() and binary.name == name and isinstance(binary_sha256, str)
          and _SHA.fullmatch(binary_sha256), "held-leaf-assets")
    with evidence_directory(work):
        pass
    with root_directory(binary.parent) as fd:
        check(binary_hash(fd, binary.name) == binary_sha256, "held-leaf-binary")
    _immutable_file(ca)
    P2.verify_ca(ca)


@dataclass(frozen=True)
class _Lease:
    until: float
    cutoff: int
    wall_cutoff: int
    reason: str

    def check(self):
        check(time.monotonic_ns() < self.cutoff and time.time_ns() < self.wall_cutoff, self.reason)

    def frame(self, grants):
        wall, mono = time.time_ns(), time.monotonic_ns()
        remaining_ns = self.cutoff - mono
        wall_ms = min(wall + remaining_ns, self.wall_cutoff) // 10**6
        check(0 < remaining_ns <= 45 * 10**9 and wall < wall_ms * 10**6, self.reason)
        limit = _seconds(min(self.cutoff, mono + wall_ms * 10**6 - wall))
        return P2.json_bytes({
            "version": 1, "deadline_unix_ms": wall_ms, "deadline_monotonic_ns": self.cutoff, **grants,
        }), limit, wall_ms


class HeldWriterLeaf:
    def __init__(self, plan_raw, cfg, *, kind, name, scope, preflight,
                 acquire_writer, uid, cgroup, binary, binary_sha256, ca, work, enroll_leaf=None):
        self._tag = f"held-{kind}"
        check(isinstance(scope, WriterCredentialScope) and scope.matches(preflight)
              and _systemd_invocation() == preflight.invocation_id
              and type(plan_raw) is bytes and 0 < len(plan_raw) <= 8192
              and P2.digest(plan_raw) == preflight.plan_sha256 and callable(acquire_writer)
              and (enroll_leaf is None or callable(enroll_leaf)), self._tag + "-scope")
        try:
            validate_config(cfg)
            plan, (self._start, _, self._finish), _ = plan_for(plan_raw, cfg)
            self._work, binary, ca = map(Path, (work, binary, ca))
            _verified_assets(self._work, binary, binary_sha256, ca, name)
            _nanoseconds(preflight.deadline_monotonic)
        except (OSError, ReadError, P2.Failure, ValueError, TypeError, RecursionError):
            raise Rejected(self._tag + "-config") from None
        protected_runtime(uid, cgroup, seal=True)
        self._owner = os.getpid()
        self._scope, self._preflight, self._uid, self._cgroup = scope, preflight, uid, cgroup
        self._acquire_writer = acquire_writer
        self._enroll_leaf = enroll_leaf
        self._limit = plan["sample_limit_s"]
        self._keys = frozenset(fixture_key(plan["run_id"], i) for i in range(1, MAX_ATTEMPTS + 1))
        self._base_args = (binary, _ARG, "a", cfg["db_host"], cfg["db_ip"], ca, cfg["db_client_id"])
        self._env = {**P2.edi_child_env(), "EDI_P3_HA_RUN_ID": plan["run_id"]}

    def _lease(self, key, deadline):
        check(isinstance(key, str) and key in self._keys, self._tag + "-key")
        check(os.getpid() == self._owner and _systemd_invocation() == self._preflight.invocation_id,
              self._tag + "-scope")
        _nanoseconds(deadline)
        now = utc_now()
        check(self._start <= now < self._finish, self._tag + "-window")
        wall, mono = time.time_ns(), time.monotonic_ns()
        budget = min(self._limit, (self._finish - now).total_seconds())
        until = min(deadline, self._preflight.deadline_monotonic, mono / 10**9 + budget)
        cutoff = _nanoseconds(until)
        wall_cutoff = min(wall + cutoff - mono, int(self._finish.timestamp() * 10**9))
        lease = _Lease(until, cutoff, wall_cutoff, self._tag + "-deadline")
        lease.check()
        protected_runtime(self._uid, self._cgroup)
        return lease

    def _grant(self, lease, request, acquire):
        lease.check()
        try:
            access = acquire()
        except WriterCredentialUnavailable:
            raise Rejected(self._tag + "-credential") from None
        check(isinstance(access, WriterAccessToken) and type(access.expires_on) is int
              and _validated_token(access.token, request) == access, self._tag + "-credential")
        protected_runtime(self._uid, self._cgroup)
        lease.check()
        return {"token": access.token, "expires_on": access.expires_on}

    def _writer_grant(self, role, lease):
        request = self._scope.request(role, lease.until)
        return self._grant(lease, request, lambda: self._acquire_writer(
            role, preflight=self._preflight, deadline=lease.until,
        ))

    @contextmanager
    def _piped(self, args, work, lease, grants, *, max_frame, env=None, prefix=()):
        envelope, limit, wall_ms = lease.frame(grants)
        check(len(envelope) <= max_frame, self._tag + "-frame")
        check(time.monotonic() < limit and time.time_ns() // 10**6 < wall_ms, lease.reason)
        unknown = self._tag + "-outcome-unknown"
        try:
            command = (self._base_args[0], *prefix, *self._base_args[1:], *args)
            with P2.child(command, work=work, stdin=True,
                          env=self._env if env is None else env) as proc:
                capture = _Capture(proc)
                capture.expect_line(_READY, limit)
                if self._enroll_leaf is not None:
                    self._enroll_leaf(proc.pid, deadline=limit)
                check(time.monotonic() < limit and time.time_ns() // 10**6 < wall_ms, lease.reason)
                capture.send_input(envelope, limit)
                del envelope
                yield proc, capture, limit
        except (OSError, Rejected, subprocess.SubprocessError):
            raise Rejected(unknown) from None
        check(time.monotonic() < limit and time.time_ns() // 10**6 < wall_ms, unknown)
