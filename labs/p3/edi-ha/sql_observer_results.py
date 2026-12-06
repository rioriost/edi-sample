"""Transfer checked synthetic SQL inventory, never observer credentials."""

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import partial
import math
import socket
from threading import Lock
import time
from uuid import uuid4

from inventory import sql_inventory
import observer_result_wire as wire
from observer_result_wire import ResultChannelBinding, ResultClock as _Clock
from p2_evidence import Evidence, P2, fixture_key
from private_calibration import (
    Rejected as TlsRejected, close_tls, handshake,
)
from watch import (
    MAX_ATTEMPTS, MAX_INPUT, MAX_START_DELAY, Rejected, check, object_fields, same, time_utc, utc_now, wall_text,
)


WRITER_IP = "10.66.0.4"
OBSERVER_IP = "10.66.0.8"
PORT = 8444
WRITER_NAME = "writer.sql-results.test"
OBSERVER_NAME = "observer.sql-results.test"
MAX_REQUEST = 1024
MAX_OBSERVATIONS = 5 * MAX_ATTEMPTS
REQUEST_FIELDS = (
    "version", "run_id", "plan_sha256", "writer_invocation", "observer_invocation",
    "nonce", "orders", "state", "not_after_utc",
)


_cutoff = partial(wire.cutoff, label="sql-results")
_read = partial(wire.read, label="sql-results")
_send = partial(wire.send, label="sql-results")


@dataclass(frozen=True)
class _Scope:
    run_id: str
    start: datetime
    finish: datetime
    limit: int
    writer: dict
    p2: Evidence
    observer: dict


def _setup(plan_raw, cfg, binding, lease_deadline, ca, cert, key, peer_sha256, *, server):
    plan, (start, _, finish), writer, ctx = wire.setup(
        plan_raw, cfg, binding, lease_deadline, ca, cert, key, peer_sha256, server=server, label="sql-results",
    )
    return _Scope(plan["run_id"], start, finish, plan["sample_limit_s"], writer,
                  Evidence(cfg["tenant"]), plan["sql_observer"]), ctx


def _selector(run_id, orders, state):
    check(type(orders) is int and isinstance(state, str), "sql-results-selector")
    if state == "absent":
        check(0 <= orders < MAX_ATTEMPTS, "sql-results-selector")
        return fixture_key(run_id, orders + 1), state
    check(1 <= orders <= MAX_ATTEMPTS and state in ("pending", "applied", "completed"), "sql-results-selector")
    return None if state == "completed" else (fixture_key(run_id, orders), state)


def _check_artifact(scope, artifact, orders, current):
    object_fields(artifact, "writer", "db_tls", "result")
    check(same(artifact["writer"], scope.writer) and artifact["db_tls"] == "TLSv1.3", "sql-results-route")
    rows = sql_inventory(artifact["result"], scope.p2, scope.run_id, current=current, observer=True)
    check(len(rows) == orders, "sql-results-count")
    return rows


class SqlResultReads:
    """Writer-side SQL adapter. Holds only its own mTLS credentials, not DB access."""

    def __init__(self, plan_raw, cfg, *, binding: ResultChannelBinding, lease_deadline, ca, cert, key, peer_sha256):
        self._scope, self._ctx = _setup(plan_raw, cfg, binding, lease_deadline, ca, cert, key, peer_sha256, server=False)
        self._binding, self._lease = binding, lease_deadline
        self._peer = peer_sha256
        self._lock = Lock()
        self._spent = 0
        self._healthy = True
        self.run_id, self.p2 = self._scope.run_id, self._scope.p2
        self.start, self.finish, self.limit = self._scope.start, self._scope.finish, self._scope.limit
        self.writer, self.observer = self._scope.writer.copy(), self._scope.observer.copy()

    def observe(self, orders, *, current=None, deadline):
        check(self._lock.acquire(blocking=False), "sql-results-in-progress")
        try:
            check(self._healthy and self._spent < MAX_OBSERVATIONS, "sql-results-session")
            self._healthy = False
            check(current is None or (type(current) is tuple and len(current) == 2), "sql-results-selector")
            state = "completed" if current is None else current[1]
            check(current == _selector(self.run_id, orders, state), "sql-results-selector")
            check(type(deadline) in (int, float) and math.isfinite(deadline), "sql-results-deadline")
            clock = _Clock()
            check(self.start <= clock.wall, "sql-results-deadline")
            until = min(deadline, self._lease)
            cutoff = _cutoff(clock, self.finish, until, limit=self.limit)
            request = {
                "version": 1, "run_id": self.run_id, "plan_sha256": self._binding.plan_sha256,
                "writer_invocation": self._binding.writer_invocation,
                "observer_invocation": self._binding.observer_invocation,
                "nonce": str(uuid4()), "orders": orders, "state": state, "not_after_utc": wall_text(cutoff),
            }
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as conn:
                conn.bind((WRITER_IP, 0))
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                clock.bound(conn, cutoff)
                conn.connect((OBSERVER_IP, PORT))
                with self._ctx.wrap_socket(conn, server_hostname=OBSERVER_NAME, do_handshake_on_connect=False,
                                           suppress_ragged_eofs=False) as tls:
                    handshake(tls, clock, cutoff, OBSERVER_NAME, self._peer)
                    _send(tls, clock, cutoff, MAX_REQUEST, request)
                    reply = _read(tls, clock, cutoff, MAX_INPUT)
                    object_fields(reply, "request", "observation")
                    check(same(reply["request"], request), "sql-results-binding")
                    rows = _check_artifact(self._scope, reply["observation"], orders, current)
                    clock.bound(tls, cutoff)
                    check(tls.recv(1) == b"", "sql-results-extra-frame")
                    close_tls(tls, clock, cutoff)
            check(time.monotonic() < until and utc_now() < cutoff, "sql-results-deadline")
            self._spent += 1
            self._healthy = True
            return reply["observation"], rows
        except (TlsRejected, P2.Failure, OSError, ValueError, TypeError, RecursionError):
            raise Rejected("sql-results-client") from None
        finally:
            self._lock.release()


@contextmanager
def accept_sql_results(plan_raw, cfg, *, reader, binding: ResultChannelBinding, ca, cert, key, peer_sha256):
    """Bind the independent observer to its private address and yield one-exchange handling.

    The supervisor owns this listener and deliberately schedules each call.
    Stop after any failed exchange; no reconnect/retry after rejection.
    Ready/final captures are independent and are not requested here.
    """
    lease = reader.lease_deadline
    scope, ctx = _setup(plan_raw, cfg, binding, lease, ca, cert, key, peer_sha256, server=True)
    check(reader.plan_sha256 == binding.plan_sha256 and reader.invocation_id == binding.observer_invocation,
          "sql-results-reader")
    check(scope.start - timedelta(seconds=MAX_START_DELAY) <= utc_now() < scope.finish, "sql-results-deadline")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        try:
            listener.bind((OBSERVER_IP, PORT))
            listener.listen(1)
        except OSError:
            raise Rejected("sql-results-listener") from None
        seen = set()
        lock = Lock()
        healthy = True

        def accept_one():
            nonlocal healthy
            check(lock.acquire(blocking=False), "sql-results-in-progress")
            try:
                check(healthy and len(seen) < MAX_OBSERVATIONS, "sql-results-session")
                healthy = False
                clock = _Clock()
                finish = _cutoff(clock, scope.finish, lease)
                clock.bound(listener, finish)
                conn, peer = listener.accept()
                with conn:
                    at, _ = clock.sample(finish)
                    check(peer[0] == WRITER_IP and scope.start <= at, "sql-results-peer")
                    initial = min(finish, at + timedelta(seconds=scope.limit))
                    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    with ctx.wrap_socket(conn, server_side=True, do_handshake_on_connect=False,
                                         suppress_ragged_eofs=False) as tls:
                        handshake(tls, clock, initial, WRITER_NAME, peer_sha256)
                        request = _read(tls, clock, initial, MAX_REQUEST)
                        object_fields(request, *REQUEST_FIELDS)
                        check(type(request["version"]) is int and request["version"] == 1
                              and (request["run_id"], request["plan_sha256"], request["writer_invocation"],
                                   request["observer_invocation"]) == (scope.run_id, binding.plan_sha256,
                                   binding.writer_invocation, binding.observer_invocation)
                              and P2.uuid_is_canonical(request["nonce"]), "sql-results-binding")
                        check(request["nonce"] not in seen, "sql-results-replay")
                        check(tls.pending() == 0, "sql-results-extra-frame")
                        orders, state = request["orders"], request["state"]
                        current = _selector(scope.run_id, orders, state)
                        deadline = time_utc(request["not_after_utc"])
                        check(scope.start < deadline <= scope.finish, "sql-results-deadline")
                        cutoff = min(initial, deadline)
                        clock.bound(tls, cutoff)
                        seen.add(request["nonce"])
                        artifact, _ = reader.observe(orders, current=current, deadline=clock.monotonic_at(cutoff))
                        _check_artifact(scope, artifact, orders, current)
                        _send(tls, clock, cutoff, MAX_INPUT, {"request": request, "observation": artifact})
                        close_tls(tls, clock, cutoff)
                check(time.monotonic() < lease, "sql-results-lease")
                healthy = True
            except (TlsRejected, P2.Failure, OSError, ValueError, TypeError, RecursionError):
                raise Rejected("sql-results-server") from None
            finally:
                lock.release()

        yield accept_one
