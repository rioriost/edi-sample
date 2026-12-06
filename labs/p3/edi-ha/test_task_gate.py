from contextlib import nullcontext
from dataclasses import replace
import os
import socket
import time
import unittest
from unittest.mock import Mock, patch

import host_task_gate as host
from systemd_binding import ServiceBinding
from test_watch import uid
from watch import Rejected
from worker_release import _UCred
from worker_stop import _ids
import worker_task_gate as worker
from writer_credential_channel import _nanoseconds


_RUN, _PLAN, _INVOCATION = uid(11), "a" * 64, uid(13)
_ROOT_PID, _UID, _MAIN = 310, 1100, 320
_BINDING = ServiceBinding(uid(12), "p3-held.service", "/system.slice/p3-held.service",
                          _INVOCATION, 312, _MAIN, 13, "", _UID, 1)


class TaskGateTests(unittest.TestCase):
    def setUp(self):
        self.peer = Mock()
        self.peer.__enter__ = Mock(return_value=self.peer)
        self.peer.__exit__ = Mock(return_value=False)
        self.peer.send.side_effect = lambda frame, *_: len(frame)
        self.ids = _ids(_RUN, _PLAN, _INVOCATION)
        self.deadline = time.monotonic() + 10
        self.cutoff = _nanoseconds(self.deadline - 1)
        self.args = {"run_id": _RUN, "plan_sha256": _PLAN}

    def arm(self):
        self.inventory = Mock(binding=_BINDING)
        self.inventory.enroll_child.return_value = 901
        self.latch = Mock(spec=host.HostLatch)
        self.latch.admit_task_confirmation.side_effect = lambda *_, **__: nullcontext()
        self.enterContext(patch.object(os, "geteuid", return_value=0))
        self.enterContext(patch.object(host, "_setup"))
        self.enterContext(patch.object(host, "bind_activating_peer", return_value=replace(_BINDING, socket_cookie=2)))
        self.receive = self.enterContext(patch.object(host, "_receive"))
        return self.enterContext(host.arm_task_gate(self.peer, self.inventory, latch=self.latch, **self.args,
                                                    bind_by=self.deadline - 2, release_by=self.deadline))

    def test_supervisor_returns_precise_enrolled_child_and_rejects_reuse(self):
        serve = self.arm()
        frame = worker._request(self.ids, self.cutoff, 1, 551)
        self.receive.return_value = frame
        self.assertEqual(serve(deadline=self.deadline - 0.5), (551, 901))
        self.latch.bind_task_socket.assert_called_once_with(
            _BINDING, 2, bind_by=self.deadline - 2, wait_until=self.deadline)
        self.assertEqual(self.receive.call_args.args[-1], (_MAIN, _UID))
        self.peer.send.assert_called_once_with(frame + worker._TICKS.pack(901), socket.MSG_DONTWAIT)
        self.assertEqual(self.inventory.enroll_child.call_args.args, (551,))
        self.receive.return_value = worker._request(self.ids, self.cutoff, 2, 551)
        with self.assertRaisesRegex(Rejected, "^host-task-gate-duplicate$"):
            serve(deadline=self.deadline)
        self.peer.send.assert_called_once()
        self.peer.close.assert_called_once()

    def test_foreign_invocation_is_rejected_before_sampling_or_reply(self):
        serve = self.arm()
        self.receive.return_value = worker._request(_ids(_RUN, _PLAN, uid(44)), self.cutoff, 1, 551)
        with self.assertRaisesRegex(Rejected, "^task-gate-frame$"):
            serve(deadline=self.deadline)
        self.inventory.enroll_child.assert_not_called()
        self.peer.send.assert_not_called()
        self.peer.close.assert_called_once()

    def test_denied_admission_blocks_reply_even_if_closure_follows_sampling(self):
        for already_closed in (True, False):
            with self.subTest(already_closed=already_closed):
                serve = self.arm()
                self.receive.return_value = worker._request(self.ids, self.cutoff, 1, 551)
                denial = Rejected("latch-task-gate-admission")
                self.latch.admit_task_confirmation.side_effect = (
                    [denial] if already_closed else [nullcontext(), denial]
                )
                self.inventory.enroll_child.reset_mock()
                self.peer.close.reset_mock()
                deadline = self.deadline - 1.5
                with self.assertRaisesRegex(Rejected, "^latch-task-gate-admission$"):
                    serve(deadline=deadline)
                args = self.latch.admit_task_confirmation.call_args.kwargs
                self.assertEqual(args["request_ns"], self.cutoff)
                self.assertLessEqual(args["deadline"], deadline)
                self.assertEqual(self.inventory.enroll_child.call_count, int(not already_closed))
                self.peer.send.assert_not_called()
                self.peer.close.assert_called_once()

    def test_writer_requires_the_exact_reply_and_does_not_continue_after_rejection(self):
        self.peer.getsockopt.return_value = _UCred.pack(_ROOT_PID, 0, 0)
        self.enterContext(patch.object(os, "getresuid", create=True, return_value=(_UID,) * 3))
        self.enterContext(patch.object(socket, "SO_PEERCRED", 17, create=True))
        self.enterContext(patch.dict(os.environ, {"INVOCATION_ID": _INVOCATION.replace("-", "")}))
        self.enterContext(patch.object(worker, "_setup"))
        gate = worker.TaskGate(self.peer, **self.args, invocation_id=_INVOCATION, supervisor_pid=_ROOT_PID, uid=_UID)
        with patch.object(worker, "_receive", side_effect=lambda *args: self.peer.send.call_args.args[0]
                          + worker._TICKS.pack(901)) as receive:
            gate(551, deadline=self.deadline)
            self.assertEqual(receive.call_args.args[-1], (_ROOT_PID, 0))
            first = self.peer.send.call_args.args[0]
            receive.side_effect = None
            receive.return_value = first + worker._TICKS.pack(901)
            with self.assertRaisesRegex(Rejected, "^task-gate-enrollment$"):
                gate(552, deadline=self.deadline)
            with self.assertRaisesRegex(Rejected, "^task-gate-enrollment$"):
                gate(553, deadline=self.deadline)
            self.assertEqual(self.peer.send.call_count, 2)
            self.peer.close.assert_called_once()
