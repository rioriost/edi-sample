"""Verify apply credential binding and bounded anonymous pipe I/O."""

from contextlib import contextmanager
import os
from pathlib import Path
import sys
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import held_apply as apply
import held_writer_leaf as held
from ingest_apply import _Capture
from guest_driver import HeldPreflight
from ingest_apply import Outcome
from test_guest_preflight import NOW, TENANT
from test_host_writer_credentials import IssuerFixture, READER_OBJECT
from test_watch import START, uid, workspace
from watch import P2, Rejected, decode
from writer_credential_channel import WriterAccessToken, WriterCredentialRequest


BINARY = Path("/opt/edi/edi-p2-apply")
CA = Path("/opt/edi/horizondb.pem")


class Fixture(IssuerFixture):
    def __init__(self, path):
        super().__init__(path)
        self.path = path
        self.binding = self.host.binding(self.unit, uid(900))
        self.writer_scope = self.scope()
        self.blob_scope = self.reader_scope(self.writer_scope)
        self.preflight = HeldPreflight(self.plan.run_id, self.sha, self.binding.invocation_id, 2)
        self.reader = Mock(side_effect=lambda request, *, preflight: self.access(request))
        self.writer = Mock(side_effect=lambda role, *, preflight, deadline:
                           self.access(self.writer_scope.request(role, deadline)))
        self.proc = object()
        self.child = Mock(side_effect=self.child_context)
        self.capture = Mock()
        self.capture.finish.return_value = (0, b"apply=applied\n", b"")

    def access(self, request):
        return WriterAccessToken(self.token(request), NOW + 1800)

    @contextmanager
    def child_context(self, *_args, **_kw):
        yield self.proc

    @contextmanager
    def environment(self):
        with self.clock(), patch.object(held, "time", SimpleNamespace(
            monotonic=self.host.clock.monotonic, monotonic_ns=lambda: round(self.host.clock.monotonic() * 10**9),
            time_ns=lambda: NOW * 10**9,
        )), patch.object(held, "utc_now", return_value=START), patch.object(held, "_verified_assets"), \
                patch.object(held, "protected_runtime"), patch.object(P2, "child", self.child), \
                patch.object(held, "_Capture", return_value=self.capture) as capture_factory, \
                patch.dict(os.environ, {"INVOCATION_ID": self.binding.invocation_id.replace("-", ""),
                                        "EDI_DEPLOYMENT_PROFILE": "production-like"}):
            self.capture_factory = capture_factory
            self.host.clock.advance(1)
            yield

    def leaf(self, **overrides):
        return apply.HeldApply(self.plan.raw(), self.plan.cfg, **({
            "scope": self.writer_scope, "blob_scope": self.blob_scope, "preflight": self.preflight,
            "acquire_writer": self.writer, "acquire_blob_read": self.reader,
            "uid": self.binding.worker_uid, "cgroup": self.binding.cgroup,
            "binary": BINARY, "binary_sha256": "a" * 64, "ca": CA, "work": self.path,
        } | overrides))


class HeldApplyTests(unittest.TestCase):
    def test_exact_piped_credentials_and_earliest_deadline(self):
        with workspace() as path:
            f = Fixture(path)
            with f.environment():
                worker = f.leaf()
                f.reader.assert_not_called()
                f.writer.assert_not_called()
                key = f.plan.key(1)
                self.assertEqual(worker.apply(key, deadline=3).outcome, Outcome.REPORTED_SUCCESS)
                read_req = WriterCredentialRequest(
                    f.plan.run_id, f.sha, f.binding.invocation_id, TENANT, "raw_reader_client_id",
                    f.plan.cfg["raw_reader_client_id"], READER_OBJECT, "https://storage.azure.com/", 2,
                )
                f.reader.assert_called_once_with(read_req, preflight=f.preflight)
                f.writer.assert_called_once_with("db_client_id", preflight=f.preflight, deadline=2)
                argv, = f.child.call_args.args
                cfg = f.plan.cfg
                self.assertEqual(argv, (BINARY, "--p3-held-credentials-stdin", "a", cfg["db_host"], cfg["db_ip"], CA,
                                        cfg["db_client_id"], cfg["storage_account"], cfg["raw_reader_client_id"], key))
                self.assertEqual(f.child.call_args.kwargs, {
                    "work": path, "stdin": True,
                    "env": {**P2.CLEAN_ENV, "EDI_DEPLOYMENT_PROFILE": "production-like",
                            "EDI_P3_HA_RUN_ID": f.plan.run_id},
                })
                f.capture_factory.assert_called_once_with(f.proc)
                self.assertEqual([call[0] for call in f.capture.method_calls], ["expect_line", "send_input", "finish"])
                f.capture.expect_line.assert_called_once_with(b"held-credentials-ready\n", 2)
                f.capture.finish.assert_called_once_with(2)
                envelope, cutoff = f.capture.send_input.call_args.args
                self.assertEqual(cutoff, 2)
                self.assertTrue(decode(envelope) == {
                    "version": 1, "deadline_unix_ms": NOW * 1000 + 1500, "deadline_monotonic_ns": 2_000_000_000,
                    "db": {"token": f.token(f.scope().request("db_client_id", 2)), "expires_on": NOW + 1800},
                    "blob": {"token": f.token(read_req), "expires_on": NOW + 1800},
                })

    def test_blob_write_grant_or_foreign_scope_does_not_authorize_apply_read(self):
        with workspace() as path:
            f = Fixture(path)
            with f.environment():
                wrong = f.scope().request("raw_writer_client_id", 2)
                with self.assertRaisesRegex(Rejected, "^held-apply-scope$"):
                    f.leaf(blob_scope=f.reader_scope(f.scope()))
                worker = f.leaf()
                f.reader.side_effect = lambda _, *, preflight: f.access(wrong)
                with self.assertRaisesRegex(Rejected, "^writer-credential-token$"):
                    worker.apply(f.plan.key(1), deadline=2)
                f.writer.assert_called_once()
                f.child.assert_not_called()

    def test_expired_acquisition_and_foreign_invocation_do_not_spawn_the_child(self):
        with workspace() as path:
            f = Fixture(path)
            with f.environment():
                worker = f.leaf()
                with patch.dict(os.environ, {"INVOCATION_ID": uid(333).replace("-", "")}):
                    with self.assertRaisesRegex(Rejected, "^held-apply-scope$"):
                        worker.apply(f.plan.key(1), deadline=2)
                with patch.object(held.os, "getpid", return_value=worker._owner + 1):
                    with self.assertRaisesRegex(Rejected, "^held-apply-scope$"):
                        worker.apply(f.plan.key(1), deadline=2)
                f.reader.assert_not_called()

                def late(role, *, preflight, deadline):
                    f.host.clock.advance(2)
                    return f.access(f.scope().request(role, deadline))

                f.writer.side_effect = late
                with self.assertRaisesRegex(Rejected, "^writer-credential-deadline$"):
                    worker.apply(f.plan.key(1), deadline=2)
                f.reader.assert_not_called()
                f.child.assert_not_called()

    def test_unclassified_result_stops_instead_of_retrying_with_ambient_credentials(self):
        with workspace() as path:
            f = Fixture(path)
            with f.environment():
                f.capture.finish.return_value = (1, b"", b"opaque failure")
                with self.assertRaisesRegex(Rejected, "^held-apply-outcome-unknown$"):
                    f.leaf().apply(f.plan.key(1), deadline=2)
                self.assertEqual(f.child.call_count, 1)

    def test_wall_clock_step_during_acquisition_does_not_extend_original_deadline(self):
        with workspace() as path:
            f = Fixture(path)
            with f.environment(), patch.object(held.time, "time_ns", return_value=NOW * 10**9) as wall:
                def stepped(request, *, preflight):
                    wall.return_value += 3 * 10**9
                    return f.access(request)

                f.reader.side_effect = stepped
                with self.assertRaisesRegex(Rejected, "^held-apply-deadline$"):
                    f.leaf().apply(f.plan.key(1), deadline=2)
                f.child.assert_not_called()

    def test_wall_clock_step_during_child_handshake_prevents_credential_delivery(self):
        with workspace() as path:
            f = Fixture(path)
            with f.environment(), patch.object(held.time, "time_ns", return_value=NOW * 10**9) as wall:
                def stepped(*_):
                    wall.return_value += 3 * 10**9

                f.capture.expect_line.side_effect = stepped
                with self.assertRaisesRegex(Rejected, "^held-apply-outcome-unknown$"):
                    f.leaf().apply(f.plan.key(1), deadline=2)
                f.capture.send_input.assert_not_called()

    def test_child_without_protection_handshake_gets_no_input(self):
        with workspace() as path:
            f = Fixture(path)
            with f.environment():
                f.capture.expect_line.side_effect = Rejected("capture-handshake")
                with self.assertRaisesRegex(Rejected, "^held-apply-outcome-unknown$"):
                    f.leaf().apply(f.plan.key(1), deadline=2)
                f.capture.send_input.assert_not_called()

    def test_child_grants_wait_for_the_host_enrollment_and_keep_the_original_deadline(self):
        for result in ("confirmed", "rejected", "late"):
            with self.subTest(result=result), workspace() as path:
                f = Fixture(path)
                f.proc = SimpleNamespace(pid=921)

                def enroll(pid, *, deadline):
                    self.assertEqual((pid, deadline), (921, 2))
                    f.capture.expect_line.assert_called_once_with(b"held-credentials-ready\n", 2)
                    f.capture.send_input.assert_not_called()
                    if result == "rejected":
                        raise Rejected("no-live-child")
                    if result == "late":
                        f.host.clock.advance(deadline - f.host.clock.monotonic())

                with f.environment():
                    leaf = f.leaf(enroll_leaf=enroll)
                    if result == "confirmed":
                        self.assertEqual(leaf.apply(f.plan.key(1), deadline=2).outcome, Outcome.REPORTED_SUCCESS)
                        f.capture.send_input.assert_called_once()
                    else:
                        with self.assertRaisesRegex(Rejected, "^held-apply-outcome-unknown$"):
                            leaf.apply(f.plan.key(1), deadline=2)
                        f.capture.send_input.assert_not_called()
                        f.capture.finish.assert_not_called()

    def test_real_pipe_handles_full_frame_eof_and_output_bound(self):
        good = ("import os, sys\n"
                "os.write(1, b'held-credentials-ready\\n')\n"
                "if sys.stdin.buffer.read() == b'x' * 33_792:\n"
                "    os.write(1, b'apply=applied\\n')\n")
        excessive = ("import os, signal\n"
                     "os.write(1, b'held-credentials-ready\\n')\n"
                     "os.read(0, 1)\n"
                     "os.write(2, b'x' * 513)\n"
                     "signal.pause()\n")
        with workspace() as path:
            for script in (good, excessive):
                with self.subTest(excess=script == excessive):
                    deadline = time.monotonic() + 2
                    with P2.child([sys.executable, "-IB", "-c", script], work=path, stdin=True) as proc:
                        capture = _Capture(proc)
                        capture.expect_line(b"held-credentials-ready\n", deadline)
                        if script == good:
                            capture.send_input(b"x" * 33_792, deadline)
                            self.assertEqual(capture.finish(deadline), (0, b"apply=applied\n", b""))
                        else:
                            with self.assertRaisesRegex(Rejected, "^capture-bound$"):
                                capture.send_input(b"x" * 33_792, deadline)
                                capture.finish(deadline)
                    self.assertIsNotNone(proc.returncode)


if __name__ == "__main__":
    unittest.main()
