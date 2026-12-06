"""One-shot guest ingress/apply adapter; no CLI, preflight, retries or readback."""

from dataclasses import dataclass
from enum import Enum
import http.client
import math
import os
from pathlib import Path
import re
import select
import signal
import socket
import ssl
import subprocess
from threading import Timer
import time

from p2_evidence import Evidence, P2, fixture_key
from watch import MAX_ATTEMPTS, TRANSIENT, Rejected, check, decode, evidence_directory, load_sealed, plan_for, utc_now


_READY = re.compile(rb"https://127\.0\.0\.1:([1-9][0-9]{0,4})\n")
_GATEWAY_ERROR = b"edi-local-gateway: order processing failed\n"
_APPLY_ERRORS = (
    b"edi-p2-apply: HorizonDB connection failed\n",
    b"edi-p2-apply: PostgreSQL operation failed\n",
)
_FAILED = (OSError, ValueError, subprocess.SubprocessError, http.client.HTTPException, Rejected)


class Outcome(Enum):
    REPORTED_SUCCESS = "reported-success"
    TYPED_ERROR = "typed-error"
    UNCLASSIFIED = "unclassified"


@dataclass(frozen=True)
class Result:
    """Only sanitized observations. Even reported success is not a readback."""

    at_stage: str
    key: str
    outcome: Outcome = Outcome.UNCLASSIFIED
    http_status: int | None = None
    sqlstate: str | None = None


def _require_root():
    check(os.geteuid() == 0, "root-required")


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    check(remaining > 0, "deadline")
    return remaining


class _Capture:
    """Bound anonymous pipes before retaining bytes; never save or echo them."""

    def __init__(self, proc):
        self.proc = proc
        self.buffers = {proc.stdout: bytearray(), proc.stderr: bytearray()}
        self.limits = {proc.stdout: 128, proc.stderr: 512}
        self.open = set(self.buffers)

    def read(self, deadline):
        check(self.open, "capture-eof")
        ready, _, _ = select.select(list(self.open), [], [], _remaining(deadline))
        check(ready, "capture-deadline")
        for stream in ready:
            self._read_stream(stream)

    def _read_stream(self, stream):
        data, limit = self.buffers[stream], self.limits[stream]
        chunk = os.read(stream.fileno(), limit - len(data) + 1)
        check(len(data) + len(chunk) <= limit, "capture-bound")
        if chunk:
            data.extend(chunk)
        else:
            self.open.remove(stream)

    def expect_line(self, line, deadline):
        out = self.buffers[self.proc.stdout]
        while out != line:
            check(len(self.open) == 2 and not self.buffers[self.proc.stderr] and line.startswith(out),
                  "capture-handshake")
            self.read(deadline)
        check(len(self.open) == 2 and not self.buffers[self.proc.stderr] and self.proc.poll() is None,
              "capture-handshake")
        out.clear()

    def send_input(self, data, deadline):
        with self.proc.stdin as stream, memoryview(data) as pending:
            fd = stream.fileno()
            os.set_blocking(fd, False)
            offset = 0
            while offset < len(pending):
                reads, writes, _ = select.select(list(self.open), [stream], [], _remaining(deadline))
                check(reads or writes, "capture-deadline")
                for ready in reads:
                    self._read_stream(ready)
                if writes:
                    _remaining(deadline)
                    offset += os.write(fd, pending[offset:])

    def ready_port(self, deadline, *, partner=False):
        out = self.buffers[self.proc.stdout]
        while b"\n" not in out:
            check(self.proc.stdout in self.open, "gateway-ready")
            self.read(deadline)
        match = (_READY if not partner else re.compile(rb"https://127\.0\.0\.1:([1-9][0-9]{0,4})/deliveries\n")
                 ).fullmatch(out)
        check(match and len(self.open) == 2 and not self.buffers[self.proc.stderr]
              and self.proc.poll() is None, "gateway-ready")
        port = int(match[1])
        check(port <= 65535, "gateway-port")
        return port

    def finish(self, deadline):
        while self.open:
            self.read(deadline)
        code = self.proc.wait(timeout=_remaining(deadline))
        return code, bytes(self.buffers[self.proc.stdout]), bytes(self.buffers[self.proc.stderr])


def _interrupt(stream):
    try:
        stream.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def _https_order(port, trust, token, body, deadline, *, path="/orders"):
    """Post once over P2's verified loopback TLS, without exposing token or body."""
    status = None
    try:
        # Unlike create_default_context, this never consults SSLKEYLOGFILE.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_verify_locations(cafile=str(trust))
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
            tcp.settimeout(_remaining(deadline))
            tcp.connect(("127.0.0.1", port))
            tcp.settimeout(_remaining(deadline))
            with context.wrap_socket(tcp, server_hostname="127.0.0.1") as stream:
                conn = http.client.HTTPConnection("127.0.0.1", port)
                conn.sock = stream
                conn.auto_open = False
                # Bound cumulative response time, not just each socket read.
                timer = Timer(_remaining(deadline), _interrupt, (stream,))
                timer.daemon = True
                timer.start()
                try:
                    _remaining(deadline)
                    conn.request("POST", path, body, {
                        "Authorization": f"Bearer {token}", "Content-Type": "application/json",
                    })
                    with conn.getresponse() as response:
                        status = response.status
                        empty = response.read(1) == b"" and response.length in (None, 0)
                        _remaining(deadline)
                        return status, empty
                finally:
                    timer.cancel()
                    conn.close()
    except _FAILED:
        return status, False


def _typed(stage, key, err, companion_lines):
    for sqlstate in TRANSIENT:
        marker = f"edi-p3-edi-ha/v1 at_stage={stage} key={key} sqlstate={sqlstate}\n".encode("ascii")
        if any(err == marker + line for line in companion_lines):
            return sqlstate
    return None


class IngestApply:
    """Attach to a trusted coordinator's already-preflighted P2 Flow.

    `plan_path` and `config_path` are sealed v1 inputs; `flow` has the same
    configuration and prepared loopback TLS/credentials in a root-owned 0700
    workspace. Preflight must independently bind the binaries, approved private
    assets, DNS, CA pins, TLS and IMDS; this adapter does not perform it.

    `ingress(key, deadline=...)` and `apply(key, deadline=...)` each perform one
    operation on a generated plan key. `deadline` is an optional absolute
    monotonic attempt cutoff, clamped to the plan's sample limit and finish.
    Invalid scope/key or an out-of-window invocation raises `watch.Rejected`.
    The coordinator must serialize calls and enforce the stop/reconciliation
    policy. An unclassified or typed error never authorizes a retry or advance.
    """

    def __init__(self, plan_path, config_path, flow):
        _require_root()
        try:
            sealed_cfg = decode(load_sealed(config_path, limit=8192))
            cfg = P2.config(config_path)
            check(cfg == sealed_cfg == flow.cfg and cfg["tenant"] == flow.tenant, "p2-binding")
            plan, (self._start, _, self._finish), _ = plan_for(load_sealed(plan_path), cfg)
            check(plan["version"] == 1, "legacy-ingest-plan")
            self._work = Path(flow.work)
            binary_dir = Path(flow.bin)
            ca = Path(flow.db[2])
            self._trust = Path(flow.trust)
            self._token = flow.tokens[f"tenant_{cfg['tenant']}"]
            self._partner_token = flow.tokens[f"partner_{cfg['tenant']}"]
            tls_files = tuple(map(Path, (flow.certificate, flow.tls_key, flow.credentials)))
            check(all(p.is_absolute() for p in (self._work, binary_dir, ca))
                  and all(p.parent == self._work for p in (self._trust, *tls_files))
                  and all(re.fullmatch(r"[0-9a-f]{64}", token) for token in (self._token, self._partner_token))
                  and self._token != self._partner_token, "flow-paths")
            with evidence_directory(self._work):
                pass
        except (P2.Failure, OSError, ValueError, TypeError, KeyError, AttributeError, IndexError):
            raise Rejected("adapter-config") from None
        self._fixture = Evidence(cfg["tenant"])
        self._sample_limit = plan["sample_limit_s"]
        self._keys = frozenset(fixture_key(plan["run_id"], i) for i in range(1, MAX_ATTEMPTS + 1))
        self._env = {**P2.edi_child_env(), "EDI_P3_HA_RUN_ID": plan["run_id"]}
        db = (cfg["tenant"], cfg["db_host"], ca, cfg["db_client_id"], cfg["storage_account"])
        self._gateway = (binary_dir / "edi-local-gateway", "--azure-p2", *db, cfg["raw_writer_client_id"], *tls_files)
        self._worker = (binary_dir / "edi-p2-apply", *db, cfg["raw_reader_client_id"])

    def _deadline(self, key, deadline):
        check(isinstance(key, str) and key in self._keys, "fixture-key")
        if deadline is not None:
            check(type(deadline) in (int, float), "attempt-deadline")
            try:
                check(math.isfinite(deadline), "attempt-deadline")
            except OverflowError:
                raise Rejected("attempt-deadline") from None
        now = utc_now()
        check(self._start <= now < self._finish, "plan-window")
        bound = time.monotonic() + min(self._sample_limit, (self._finish - now).total_seconds())
        return bound if deadline is None else min(deadline, bound)

    def ingress(self, key, *, deadline=None):
        """Return the unchanged HTTP status, plus only separately correlated evidence."""
        limit = self._deadline(key, deadline)
        status = None
        try:
            _remaining(limit)
            with P2.child(self._gateway, work=self._work, env=self._env) as proc:
                capture = _Capture(proc)
                port = capture.ready_port(limit)
                body = P2.json_bytes(self._fixture.order(key))
                status, empty = _https_order(port, self._trust, self._token, body, limit)
                check(empty and proc.poll() is None, "gateway-result")
                # Dedicated process and pipe EOF rule out stale or late markers.
                os.killpg(proc.pid, signal.SIGKILL)
                code, out, err = capture.finish(limit)
                check(code == -signal.SIGKILL and _READY.fullmatch(out), "gateway-exit")
            _remaining(limit)
            if status == 201 and not err:
                return Result("ingress", key, Outcome.REPORTED_SUCCESS, status)
            sqlstate = _typed("ingress", key, err, (_GATEWAY_ERROR,)) if status == 500 else None
            if sqlstate:
                return Result("ingress", key, Outcome.TYPED_ERROR, status, sqlstate)
        except _FAILED:
            pass
        return Result("ingress", key, http_status=status)

    def apply(self, key, *, deadline=None):
        """Invoke the Rust claim/apply worker once; require its exact result pair."""
        limit = self._deadline(key, deadline)
        try:
            _remaining(limit)
            with P2.child((*self._worker, key), work=self._work, env=self._env) as proc:
                code, out, err = _Capture(proc).finish(limit)
            _remaining(limit)
            if (code, out, err) == (0, b"apply=applied\n", b""):
                return Result("apply", key, Outcome.REPORTED_SUCCESS)
            sqlstate = _typed("apply", key, err, _APPLY_ERRORS) if code == 1 and not out else None
            if sqlstate:
                return Result("apply", key, Outcome.TYPED_ERROR, sqlstate=sqlstate)
        except _FAILED:
            pass
        return Result("apply", key)

    def functional_ack(self, key, delivery_id, *, deadline):
        """One partner-authenticated ACK; any uncertain response stops the run."""
        check(P2.uuid_is_canonical(delivery_id), "ack-id")
        limit = self._deadline(key, deadline)
        body = P2.json_bytes({"delivery_id": delivery_id, "kind": "functional", "accepted": True})
        with P2.child(self._gateway, work=self._work, env=self._env) as proc:
            capture = _Capture(proc)
            port = capture.ready_port(limit)
            status, empty = _https_order(port, self._trust, self._partner_token, body, limit, path="/acks")
            check(status == 204 and empty and proc.poll() is None, "functional-ack")
            os.killpg(proc.pid, signal.SIGKILL)
            code, out, err = capture.finish(limit)
            check(code == -signal.SIGKILL and _READY.fullmatch(out) and not err, "functional-ack")
        return {"delivery_id": delivery_id, "auth": "partner", "http_status": status}
