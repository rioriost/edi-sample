from dataclasses import replace
import os
import socket
from threading import Event
import time
import unittest
from unittest.mock import Mock, patch

from host_stop import StopMonitor
from test_host_latch import A, Fixture
from test_watch import uid, workspace
from watch import Rejected


class StopMonitorTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(socket, "SO_PASSCRED", 16, create=True))
        self.enterContext(patch("host_stop.os.get_inheritable", return_value=False))
        self.enterContext(patch("host_stop.os.geteuid", return_value=0))
        self.peer = Mock(family=socket.AF_UNIX, type=socket.SOCK_SEQPACKET)
        path = self.enterContext(workspace())
        f = Fixture(path)
        self.binding = f.binding(A, uid(900))
        self.bind = self.enterContext(patch("host_stop.bind_activating_peer", return_value=replace(
            self.binding, socket_cookie=self.binding.socket_cookie + 1,
        )))
        self.pidfd = self.enterContext(patch("host_stop._peer_pidfd", side_effect=lambda _: os.open(os.devnull, os.O_RDONLY)))
        self.receive = self.enterContext(patch("host_stop._receive"))
        self.queue = self.enterContext(patch("host_stop.queue_bound_stop"))
        self.close = Mock(return_value={"status": "closed"})
        self.plan, self.head = f.plan_sha256, "e" * 64

    def arm(self, *, window=1):
        now = time.monotonic()
        self.receive_by, self.stop_by = now + window, now + 2
        return StopMonitor(self.peer, self.binding, run_id=uid(123), plan_sha256=self.plan,
                           bind_by=self.receive_by, receive_by=self.receive_by, stop_by=self.stop_by,
                           fence_epoch=uid(345), close_admission=self.close)

    def test_request_closes_first_and_queues_target_once(self):
        self.receive.side_effect = lambda *_: (self.head, time.monotonic() + 1, False)
        self.queue.side_effect = lambda *_args, **_kw: self.close.assert_called_once()
        monitor = self.arm()
        self.receive.assert_not_called()
        monitor.mark_released()
        self.assertEqual(monitor.result(timeout=2)["trigger"], "worker-request")
        self.assertEqual(self.close.call_args.kwargs["guest_head_sha256"], self.head)
        self.assertFalse(self.close.call_args.kwargs["aborted"])
        self.queue.assert_called_once_with(self.binding, deadline=self.stop_by)

    def test_no_release_or_untrusted_frame_still_requests_stop(self):
        for release in (False, True):
            with self.subTest(release=release):
                self.close.reset_mock()
                self.queue.reset_mock()
                self.receive.side_effect = Rejected("host-stop-peer")
                monitor = self.arm(window=0.15)
                if release:
                    monitor.mark_released()
                outcome = monitor.result(timeout=2)
                self.assertEqual(outcome["trigger"], "stop-rejected" if release else "release-deadline")
                self.close.assert_called_once_with(fence_epoch=uid(345), guest_head_sha256=self.plan, aborted=True,
                                                   deadline=self.stop_by)
                self.queue.assert_called_once_with(self.binding, deadline=self.stop_by)

    def test_stop_dispatch_remains_mandatory_when_durable_closure_fails(self):
        self.receive.side_effect = lambda *_: (self.head, time.monotonic() + 1, False)
        self.close.side_effect = OSError("test journal failure")
        monitor = self.arm()
        monitor.mark_released()
        with self.assertRaisesRegex(OSError, "test journal failure"):
            monitor.result(timeout=2)
        self.queue.assert_called_once_with(self.binding, deadline=self.stop_by)

    def test_same_release_socket_cannot_be_substituted_for_stop_channel(self):
        self.bind.return_value = self.binding
        with self.assertRaisesRegex(Rejected, "^host-stop-binding$"):
            self.arm()
        self.pidfd.assert_not_called()

    def test_supervisor_context_exit_uses_abort_not_worker_ack(self):
        entered, proceed = Event(), Event()

        def receive(*_):
            entered.set()
            if not proceed.wait(1):
                raise TimeoutError
            return self.head, time.monotonic() + 1, False

        self.receive.side_effect = receive
        self.peer.shutdown.side_effect = lambda _: proceed.set()
        monitor = self.arm()
        monitor.mark_released()
        self.assertTrue(entered.wait(1))
        self.assertEqual(monitor.finish_on_exit()["trigger"], "supervisor-exit")
        self.close.assert_called_once_with(fence_epoch=uid(345), guest_head_sha256=self.plan, aborted=True,
                                           deadline=self.stop_by)
        self.queue.assert_called_once_with(self.binding, deadline=self.stop_by)
