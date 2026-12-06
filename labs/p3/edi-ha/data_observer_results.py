"""Transfer checked Blob or Bus evidence across a fixed, invocation-bound mTLS route."""

import asyncio
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
import os
import socket
from threading import Event, Lock
import time
from uuid import uuid4

from azure_reads import utc
from inventory import DIGEST, string_matches
import observer_result_wire as wire
from p2_evidence import Evidence, P2
from private_calibration import Rejected as TlsRejected, close_tls, handshake
from watch import MAX_START_DELAY, Rejected, check, object_fields, same, time_utc, utc_now, wall_text


@dataclass(frozen=True)
class DataResultRoute:
    label: str
    writer_ip: str
    writer_name: str
    observer_ip: str
    observer_name: str
    port: int
    selector: str
    max_request: int
    max_result: int
    max_observations: int


@dataclass(frozen=True)
class _Scope:
    start: datetime
    finish: datetime
    request: dict
    limit: int
    p2: Evidence


def _setup(route, plan_raw, cfg, binding, identity_sha256, lease, ca, cert, key, peer, *, server):
    check(string_matches(DIGEST, identity_sha256) and identity_sha256 != "0" * 64, f"{route.label}-identity")
    plan, (start, _, finish), _, ctx = wire.setup(
        plan_raw, cfg, binding, lease, ca, cert, key, peer, server=server, label=route.label,
    )
    return _Scope(
        start, finish, {"version": 1, "run_id": plan["run_id"], "plan_sha256": binding.plan_sha256,
                        "identity_sha256": identity_sha256, "writer_invocation": binding.writer_invocation,
                        "observer_invocation": binding.observer_invocation},
        plan["sample_limit_s"], Evidence(cfg["tenant"]),
    ), ctx


class DataResultReads:
    def __init__(self, plan_raw, cfg, *, route, select, validate, binding, identity_sha256, lease_deadline,
                 ca, cert, key, peer_sha256):
        self._scope, self._ctx = _setup(
            route, plan_raw, cfg, binding, identity_sha256, lease_deadline, ca, cert, key, peer_sha256, server=False,
        )
        self._route, self._select, self._validate = route, select, validate
        self._lease, self._peer, self._pid = lease_deadline, peer_sha256, os.getpid()
        self._lock, self._spent, self._healthy = Lock(), 0, True
        self._cancelled = Event()

    async def _read_observation(self, selection, deadline):
        try:
            return await asyncio.to_thread(self._exchange, selection, deadline)
        except asyncio.CancelledError:
            self._cancelled.set()
            raise

    def _exchange(self, selection, deadline):
        route, scope = self._route, self._scope
        label = route.label
        check(self._lock.acquire(blocking=False), f"{label}-in-progress")
        try:
            clock = wire.ResultClock()
            check(self._pid == os.getpid() and self._healthy and not self._cancelled.is_set()
                  and self._spent < route.max_observations, f"{label}-session")
            self._healthy = False
            selected = self._select(scope, selection)
            check(utc(deadline) and scope.start <= clock.wall < deadline <= scope.finish, f"{label}-deadline")
            end = min(deadline, wire.cutoff(clock, scope.finish, self._lease, limit=scope.limit, label=label))
            request = {**scope.request, route.selector: selection, "nonce": str(uuid4()), "not_after_utc": wall_text(end)}
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as conn:
                conn.bind((route.writer_ip, 0))
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                clock.bound(conn, end)
                conn.connect((route.observer_ip, route.port))
                with self._ctx.wrap_socket(conn, server_hostname=route.observer_name, do_handshake_on_connect=False,
                                           suppress_ragged_eofs=False) as tls:
                    handshake(tls, clock, end, route.observer_name, self._peer)
                    check(not self._cancelled.is_set(), f"{label}-session")
                    wire.send(tls, clock, end, route.max_request, request, label=label)
                    reply = wire.read(tls, clock, end, route.max_result, label=label)
                    object_fields(reply, "request", "observation")
                    check(same(reply["request"], request), f"{label}-binding")
                    observed = reply["observation"]
                    self._validate(observed, scope, selected, clock.wall, clock.sample(end)[0])
                    clock.bound(tls, end)
                    check(tls.recv(1) == b"", f"{label}-extra-frame")
                    close_tls(tls, clock, end)
            check(time.monotonic() < self._lease and utc_now() < end, f"{label}-deadline")
            check(not self._cancelled.is_set(), f"{label}-session")
            self._spent += 1
            self._healthy = True
            return observed
        except (TlsRejected, P2.Failure, OSError, ValueError, TypeError, RecursionError):
            raise Rejected(f"{label}-client") from None
        finally:
            self._lock.release()


@contextmanager
def accept_data_results(plan_raw, cfg, *, route, select, observe, validate, binding, identity_sha256, reader,
                        ca, cert, key, peer_sha256):
    lease, label = reader.lease_deadline, route.label
    scope, ctx = _setup(
        route, plan_raw, cfg, binding, identity_sha256, lease, ca, cert, key, peer_sha256, server=True,
    )
    check((reader.plan_sha256, reader.identity_sha256, reader.invocation_id)
          == (binding.plan_sha256, identity_sha256, binding.observer_invocation), f"{label}-reader")
    check(scope.start - timedelta(seconds=MAX_START_DELAY) <= utc_now() < scope.finish, f"{label}-deadline")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        try:
            listener.bind((route.observer_ip, route.port))
            listener.listen(1)
        except OSError:
            raise Rejected(f"{label}-listener") from None
        seen, lock, healthy, owner = set(), Lock(), True, os.getpid()

        def accept_one():
            nonlocal healthy
            check(lock.acquire(blocking=False), f"{label}-in-progress")
            try:
                check(owner == os.getpid() and healthy and len(seen) < route.max_observations, f"{label}-session")
                healthy = False
                clock = wire.ResultClock()
                finish = wire.cutoff(clock, scope.finish, lease, label=label)
                clock.bound(listener, finish)
                conn, peer = listener.accept()
                with conn:
                    at, _ = clock.sample(finish)
                    check(peer[0] == route.writer_ip and scope.start <= at, f"{label}-peer")
                    end = min(finish, at + timedelta(seconds=scope.limit))
                    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    with ctx.wrap_socket(conn, server_side=True, do_handshake_on_connect=False,
                                         suppress_ragged_eofs=False) as tls:
                        handshake(tls, clock, end, route.writer_name, peer_sha256)
                        request = wire.read(tls, clock, end, route.max_request, label=label)
                        object_fields(request, *scope.request, route.selector, "nonce", "not_after_utc")
                        check(all(same(request[key], value) for key, value in scope.request.items())
                              and P2.uuid_is_canonical(request["nonce"]), f"{label}-binding")
                        check(request["nonce"] not in seen, f"{label}-replay")
                        check(tls.pending() == 0, f"{label}-extra-frame")
                        selected = select(scope, request[route.selector])
                        requested = time_utc(request["not_after_utc"])
                        check(scope.start < requested <= scope.finish, f"{label}-deadline")
                        end = min(end, requested)
                        opened, _ = clock.sample(end)
                        seen.add(request["nonce"])
                        observed = observe(reader, scope, selected, opened, end, clock)
                        validate(observed, scope, selected, opened, clock.sample(end)[0])
                        wire.send(tls, clock, end, route.max_result, {"request": request, "observation": observed},
                                  label=label)
                        close_tls(tls, clock, end)
                check(time.monotonic() < lease, f"{label}-lease")
                healthy = True
            except (TlsRejected, P2.Failure, OSError, ValueError, TypeError, RecursionError):
                raise Rejected(f"{label}-server") from None
            finally:
                lock.release()

        yield accept_one
