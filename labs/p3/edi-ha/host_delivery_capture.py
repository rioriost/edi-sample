"""Freeze native held-delivery journals outside both service accounts."""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
import os
from pathlib import Path
import socket
import stat
import sys

from arm_observer import SUBSCRIPTION
from cgroup_identity import cgroup_absent
from child_reap import ChildState, _pid, _state
from delivery_inventory import _RECORD_LIMIT, _SUFFIX, project
from guest_driver import FenceProof
from guest_preflight import root_directory
from inventory import DIGEST, fence_window, string_matches
from observer_result_wire import ResultClock
from private_calibration import Rejected as ClockRejected
from systemd_binding import ServiceBinding, _peer_pidfd, _process, _SO_COOKIE, _U64
from watch import (MAX_ATTEMPTS, P2, SCOPE, Rejected, check, evidence_directory, fixture_key,
                   object_fields, plan_for, seal_record, time_utc, wall_text)


_KINDS = ("dispatch", "partner")
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_READ = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW


@dataclass(frozen=True)
class DeliverySubject:
    directory: Path
    uid: int
    observer_id: str


def _pin(value):
    return string_matches(DIGEST, value) and value != "0" * 64


def _directory(info, uid):
    check(stat.S_ISDIR(info.st_mode) and info.st_uid == uid and stat.S_IMODE(info.st_mode) == 0o700,
          "delivery-native-directory")
    return info.st_dev, info.st_ino


def _names(fd, required, optional=()):
    remaining = set(required)
    with os.scandir(fd) as entries:
        for entry in entries:
            check(entry.name in remaining or entry.name in optional, "delivery-native-coverage")
            remaining.discard(entry.name)
    check(not remaining, "delivery-native-coverage")


def _original(fd, name, uid, device):
    def fingerprint(info):
        check(stat.S_ISREG(info.st_mode) and info.st_dev == device and info.st_uid == uid
              and stat.S_IMODE(info.st_mode) == 0o400 and info.st_nlink == 1
              and 0 < info.st_size <= _RECORD_LIMIT, "delivery-native-file")
        return info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns

    with os.fdopen(os.open(name, _READ, dir_fd=fd), "rb") as stream:
        before = fingerprint(os.fstat(stream.fileno()))
        raw = stream.read(_RECORD_LIMIT + 1)
        check(len(raw) == before[1] and fingerprint(os.fstat(stream.fileno())) == before
              and fingerprint(os.stat(name, dir_fd=fd, follow_symlinks=False)) == before,
              "delivery-native-changed")
    return raw


def _publish(parent, sample):
    sample()
    os.rename("pending", "verified", src_dir_fd=parent, dst_dir_fd=parent)
    try:
        os.fsync(parent)
        sample()
    except (OSError, Rejected, ClockRejected):
        os.rename("verified", "pending", src_dir_fd=parent, dst_dir_fd=parent)
        os.fsync(parent)
        raise


class _Capture:
    def __init__(self, plan_raw, cfg, plan, times, boot_id, sources, stack):
        self._raw, self._cfg, self._plan, self._times = plan_raw, cfg, plan, times
        self._pin, self._boot, self._stack = P2.digest(plan_raw), boot_id, stack
        self._sources, self._peers = sources, {}
        self._owner, self._closed = os.getpid(), False
        self._ready_epoch, self._final_spent = None, False

    def _active(self):
        check(not self._closed and os.getpid() == self._owner and os.geteuid() == 0, "delivery-capture-owner")

    def retain_peer(self, kind, binding, peer):
        """Retain the pidfd from the independently bound original pre-release socket."""
        self._active()
        check(self._ready_epoch is not None and not self._final_spent and kind in _KINDS
              and kind not in self._peers and isinstance(binding, ServiceBinding)
              and binding.worker_uid == self._sources[kind][0].uid and binding.boot_id == self._boot
              and peer.family == socket.AF_UNIX and peer.type == socket.SOCK_SEQPACKET
              and P2.uuid_is_canonical(binding.invocation_id)
              and all((binding.pid != other.pid and binding.cgroup != other.cgroup
                       and binding.kernel_id != other.kernel_id and binding.invocation_id != other.invocation_id)
                      for other, _ in self._peers.values()), "delivery-capture-binding")
        try:
            with ExitStack() as pending:
                pidfd = _peer_pidfd(peer)
                pending.callback(os.close, pidfd)
                check(not os.get_inheritable(pidfd) and _pid(pidfd) == binding.pid
                      and _state(pidfd) == ChildState.LIVE
                      and peer.getsockopt(socket.SOL_SOCKET, _SO_COOKIE, _U64.size) == _U64.pack(binding.socket_cookie)
                      and _process(binding.pid, binding.cgroup) == binding.start_ticks
                      and _state(pidfd) == ChildState.LIVE, "delivery-capture-peer")
                self._stack.enter_context(pending.pop_all())
                self._peers[kind] = binding, pidfd
        except OSError:
            raise Rejected("delivery-capture-peer") from None

    def _terminal(self):
        check(self._peers.keys() == set(_KINDS), "delivery-capture-binding")
        for binding, pidfd in self._peers.values():
            check(_state(pidfd) == ChildState.REAPED and cgroup_absent(binding.cgroup, boot_id=self._boot),
                  "delivery-capture-not-terminal")

    def _read(self, orders, sample):
        keys = [fixture_key(self._plan["run_id"], i) for i in range(1, orders + 1)]
        result = {}
        for kind, (source, parent, fd, identity) in self._sources.items():
            check(_directory(os.fstat(fd), source.uid) == identity
                  and _directory(os.stat(source.directory.name, dir_fd=parent, follow_symlinks=False),
                                 source.uid) == identity, "delivery-native-changed")
            native = [f"{i:02d}.{_SUFFIX[kind]}" for i in range(1, orders + 1)]
            if kind == "partner":
                _names(fd, native)
                result[kind] = {name: _original(fd, name, source.uid, identity[0]) for name in native}
            else:
                reservations = [f"{key}-dispatch" for key in keys]
                _names(fd, reservations, {f"{key}-{action}" for key in keys for action in ("publish", "consume")})
                result[kind] = {}
                for directory, name in zip(reservations, native, strict=True):
                    sample()
                    dispatch = os.open(directory, _DIR, dir_fd=fd)
                    try:
                        check(_directory(os.fstat(dispatch), source.uid)[0] == identity[0],
                              "delivery-native-directory")
                        result[kind][name] = _original(dispatch, _SUFFIX[kind], source.uid, identity[0])
                    finally:
                        os.close(dispatch)
            sample()
        return result

    def _freeze(self, phase, fence, orders, output, *, opened, closed):
        clock = ResultClock()

        def sample():
            wall, mono = clock.sample(closed)
            check(opened <= wall < closed and clock.monotonic_at(opened) <= mono < clock.monotonic_at(closed),
                  "delivery-capture-window")
            return wall

        try:
            sample()
            if phase == "final":
                self._terminal()
            records = self._read(orders, sample)
            at = wall_text(sample())
            with root_directory(output.parent) as base:
                os.mkdir(output.name, mode=0o700, dir_fd=base)
                os.fsync(base)
                pending = output / "pending"
                pending.mkdir(mode=0o700)
                captures, envelopes = {}, {}
                with evidence_directory(output) as parent, evidence_directory(pending) as bundle:
                    for kind, originals in records.items():
                        snapshot = pending / kind
                        snapshot.mkdir(mode=0o700)
                        capture = P2.json_bytes({
                            "version": 1, "plan_sha256": self._pin, "kind": kind, "phase": phase,
                            "fence": fence, "captured_at": at, "observer_id": self._sources[kind][0].observer_id,
                            "record_sha256": [P2.digest(raw) for raw in originals.values()],
                        })
                        captures[kind] = P2.digest(capture)
                        with evidence_directory(snapshot) as fd:
                            for name, raw in originals.items():
                                seal_record(fd, name, raw)
                            _, envelope = project(self._raw, self._cfg, capture, captures[kind], fd)
                        seal_record(bundle, f"{kind}.capture.json", capture)
                        seal_record(bundle, f"{kind}.source.json", envelope)
                        envelopes[kind] = P2.digest(envelope)
                    check(records == self._read(orders, sample), "delivery-native-changed")
                    if phase == "final":
                        self._terminal()
                    _publish(parent, sample)
        except ClockRejected:
            raise Rejected("delivery-capture-window") from None
        except (OSError, ValueError, P2.Failure, RecursionError):
            raise Rejected("delivery-capture-io") from None
        return {"version": 1, "status": "delivery-capture-published", "phase": phase, "plan_sha256": self._pin,
                "fence_epoch": fence["epoch"], "captured_at": at, "capture_sha256": captures, "source_sha256": envelopes}

    def ready(self, fence, output):
        """Capture the empty native roots before either held service is launched."""
        self._active()
        check(self._ready_epoch is None and not self._peers, "delivery-capture-ready")
        opened, closed = fence_window(fence, "ready", self._times, self._plan["sample_limit_s"])
        receipt = self._freeze("ready", fence, 0, output, opened=opened, closed=closed)
        self._ready_epoch = fence["epoch"]
        return receipt

    def final(self, fence, output, *, orders, proof, ack_sha256):
        """Use the independent supervisor's fence, never a worker stop packet or queued stop."""
        self._active()
        opened, closed = fence_window(fence, "final", self._times, self._plan["sample_limit_s"])
        check(self._ready_epoch is not None and not self._final_spent and fence["epoch"] != self._ready_epoch
              and type(orders) is int and 3 <= orders <= MAX_ATTEMPTS and _pin(ack_sha256)
              and isinstance(proof, FenceProof) and (proof.run_id, proof.plan_sha256, proof.guest_head_sha256, proof.epoch)
              == (self._plan["run_id"], self._pin, ack_sha256, fence["epoch"])
              and isinstance(proof.at, datetime) and proof.at.utcoffset() == timedelta(0)
              and self._times[0] <= proof.at <= opened < closed < self._times[2],
              "delivery-capture-final")
        self._final_spent = True
        return self._freeze("final", fence, orders, output, opened=opened, closed=closed)


@contextmanager
def bind_delivery_capture(plan_raw, cfg, *, plan_sha256, boot_id, dispatch: DeliverySubject, partner: DeliverySubject):
    """Bind the approved roots before either process can write; single root supervisor only.

    The supervisor owns all launch paths and the approved directory names,
    dedicated UIDs and host namespaces. This read-only acquisition does not
    stop units, attest external drain or replace all-host fence verification.
    """
    with ExitStack() as stack:
        try:
            check(sys.platform == "linux" and os.geteuid() == 0 and P2.uuid_is_canonical(boot_id)
                  and type(plan_raw) is bytes and 0 < len(plan_raw) <= 8192
                  and _pin(plan_sha256) and P2.digest(plan_raw) == plan_sha256, "delivery-capture-scope")
            plan, times, _ = plan_for(plan_raw, cfg)
            check(plan["version"] == 2 and cfg["tenant"] == "a" and "data_observers" in plan
                  and SCOPE.fullmatch(plan["cluster_id"])[2] == SUBSCRIPTION, "delivery-capture-scope")
            check(all(isinstance(item, DeliverySubject) and isinstance(item.directory, Path)
                      and item.directory.is_absolute() and item.directory != Path("/")
                      and type(item.uid) is int and 0 < item.uid < 2**32 - 1
                      and P2.uuid_is_canonical(item.observer_id) for item in (dispatch, partner))
                  and dispatch.uid != partner.uid and dispatch.observer_id != partner.observer_id,
                  "delivery-capture-subjects")
            sources = {}
            for kind, subject in zip(_KINDS, (dispatch, partner), strict=True):
                parent = stack.enter_context(root_directory(subject.directory.parent))
                fd = os.open(subject.directory.name, _DIR, dir_fd=parent)
                stack.callback(os.close, fd)
                sources[kind] = subject, parent, fd, _directory(os.fstat(fd), subject.uid)
        except (OSError, ValueError, TypeError, RecursionError, P2.Failure):
            raise Rejected("delivery-capture-input") from None
        capture = _Capture(plan_raw, cfg, plan, times, boot_id, sources, stack)
        try:
            yield capture
        finally:
            capture._closed = True
