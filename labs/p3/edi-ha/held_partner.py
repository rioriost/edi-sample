"""Receive native delivery evidence in a separately held loopback service."""

from contextlib import ExitStack, contextmanager
from datetime import timedelta
import hmac
import math
import os
from pathlib import Path
import runpy
import socket
import stat
from threading import Lock

from arm_observer import SUBSCRIPTION
from azure_reads import ReadError, validate_config
from inventory import DIGEST, string_matches
from observer_result_wire import ResultClock, cutoff
from observer_runtime import protected_runtime
from p2_evidence import Evidence, P2, fixture_key
from private_calibration import MAX_PEM, Rejected as TlsRejected, fixture as tls_fixture, tls_context
from watch import (MAX_ATTEMPTS, MAX_START_DELAY, MAX_WINDOW, SCOPE, Rejected, check,
                   evidence_directory, load_sealed, plan_for, seal_record)


_LOOPBACK = "127.0.0.1"
_NATIVE = runpy.run_path(str(Path(P2.PARTNER)))
_RECORD_LIMIT = 256


def _archive_ready(path, fd, uid, records):
    info, named = os.fstat(fd), path.lstat()
    check(stat.S_ISDIR(info.st_mode) and info.st_uid == uid
          and stat.S_IMODE(info.st_mode) == 0o700
          and (info.st_dev, info.st_ino) == (named.st_dev, named.st_ino), "held-partner-archive")
    remaining = set(records)
    with os.scandir(fd) as entries:
        for entry in entries:
            check(entry.name in remaining, "held-partner-archive")
            remaining.remove(entry.name)
    check(not remaining, "held-partner-archive")
    for name, record in records.items():
        check(load_sealed(name, dir_fd=fd, limit=_RECORD_LIMIT) == record, "held-partner-archive")


def _deadline(clock, end, seconds):
    wall, mono = clock.sample(end)
    anchored = clock.wall + timedelta(microseconds=math.floor((mono - clock.mono) * 1_000_000))
    return min(end, min(wall, anchored) + timedelta(seconds=seconds))


@contextmanager
def accept_held_partner(plan_raw, cfg, *, invocation_id, uid, writer_uid, cgroup, lease_deadline,
                        archive, ca, cert, key, writer_leaf_sha256, open_fixture=tls_fixture):
    """Yield the local URL and synchronous ``accept_one()`` inside the released service.

    The caller owns authenticated release, the exclusive service/archive, the
    exact plan, and fresh enrollment (including a server leaf for 127.0.0.1).
    Schedule calls serially inside the context. A successful call only means the
    receiver sent its echo; reconcile a missing writer confirmation without
    retrying. Any receiver failure is terminal and does not erase originals.
    """
    check(all(type(value) is int and 0 < value < 2**32 - 1 for value in (uid, writer_uid))
          and uid != writer_uid, "held-partner-uid")
    check(P2.uuid_is_canonical(invocation_id), "held-partner-invocation")
    owner = os.getpid()

    def runtime(*, seal=False):
        check(os.getpid() == owner and os.environ.get("INVOCATION_ID") == invocation_id.replace("-", ""),
              "held-partner-invocation")
        protected_runtime(uid, cgroup, seal=seal)

    runtime(seal=True)
    clock = ResultClock()
    check(type(lease_deadline) in (float, int) and clock.mono < lease_deadline <= clock.mono + MAX_WINDOW,
          "held-partner-lease")
    records, seen = {}, set()
    with ExitStack() as stack:
        try:
            check(type(plan_raw) is bytes and 0 < len(plan_raw) <= 8192, "held-partner-plan")
            validate_config(cfg)
            plan, (start, _, finish), _ = plan_for(plan_raw, cfg)
            check(plan["version"] == 2 and cfg["tenant"] == "a" and "data_observers" in plan
                  and SCOPE.fullmatch(plan["cluster_id"])[2] == SUBSCRIPTION, "held-partner-plan")
            check(start - timedelta(seconds=MAX_START_DELAY) <= clock.wall, "held-partner-deadline")
            end = cutoff(clock, finish, lease_deadline, label="held-partner")
            check(start < end, "held-partner-deadline")
            check(string_matches(DIGEST, writer_leaf_sha256) and writer_leaf_sha256 != "0" * 64,
                  "held-partner-peer-pin")
            path = Path(archive).absolute()
            fd = stack.enter_context(evidence_directory(path))
            _archive_ready(path, fd, uid, records)
            ctx = tls_context(True, ca, cert, key, writer_leaf_sha256, open_fixture=open_fixture)
            clock.sample(end)
            listener = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            listener.bind((_LOOPBACK, 0))
            listener.listen(1)
            url = f"https://{_LOOPBACK}:{listener.getsockname()[1]}/deliveries"
        except (OSError, ReadError, P2.Failure, TlsRejected, ValueError, TypeError, RecursionError):
            raise Rejected("held-partner-setup") from None

        fixture = Evidence("a")
        lock = Lock()
        healthy = True

        def accept_one():
            nonlocal healthy
            check(lock.acquire(blocking=False), "held-partner-in-progress")
            try:
                ordinal = len(records) + 1
                check(healthy and listener.fileno() >= 0 and ordinal <= MAX_ATTEMPTS, "held-partner-session")
                healthy = False
                runtime()
                wall, mono = clock.sample(end)
                if wall < start or mono < clock.monotonic_at(start):
                    clock.wait(start, clock.monotonic_at(start))
                sample = _deadline(clock, end, plan["sample_limit_s"])
                clock.bound(listener, sample)
                raw, peer = listener.accept()
                with raw:
                    wall, mono = clock.sample(sample)
                    check(peer[0] == _LOOPBACK and start <= wall and clock.monotonic_at(start) <= mono,
                          "held-partner-peer")
                    request = _deadline(clock, sample, _NATIVE["REQUEST_SECONDS"])
                    with ctx.wrap_socket(raw, server_side=True, do_handshake_on_connect=False,
                                         suppress_ragged_eofs=False) as tls:
                        clock.bound(tls, request)
                        tls.do_handshake()
                        wall, mono = clock.sample(request)
                        leaf = tls.getpeercert(binary_form=True)
                        check(tls.version() == "TLSv1.3" and not tls.session_reused and leaf
                              and len(leaf) <= MAX_PEM and hmac.compare_digest(P2.digest(leaf), writer_leaf_sha256),
                              "held-partner-peer")
                        deadline = min(clock.monotonic_at(request), mono + (request - wall).total_seconds())
                        delivery, body = _NATIVE["read_delivery"](tls, deadline)
                        delivery_id, sha256 = delivery.decode("ascii"), P2.digest(body)
                        check(P2.uuid_is_canonical(delivery_id) and delivery_id not in seen and tls.pending() == 0
                              and sha256 == fixture.outbox_hash(fixture_key(plan["run_id"], ordinal)),
                              "held-partner-delivery")
                        name = f"{ordinal:02d}.partner.jsonl"
                        record = P2.json_bytes({"delivery_id": delivery_id, "sha256": sha256}) + b"\n"
                        runtime()
                        _archive_ready(path, fd, uid, records)
                        clock.sample(request)
                        seal_record(fd, name, record)
                        records[name] = record
                        _archive_ready(path, fd, uid, records)
                        clock.bound(tls, request)
                        tls.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n"
                                    b"X-EDI-Delivery-ID: " + delivery + b"\r\n\r\n")
                        clock.sample(request)
                seen.add(delivery_id)
                healthy = ordinal < MAX_ATTEMPTS
            except _NATIVE["BadRequest"]:
                raise Rejected("held-partner-request") from None
            except (OSError, TlsRejected):
                raise Rejected("held-partner-exchange") from None
            finally:
                if not healthy:
                    listener.close()
                lock.release()

        yield url, accept_one
