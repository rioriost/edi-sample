import socket
import unittest
from unittest.mock import MagicMock, patch

from test_watch import uid
from watch import Rejected
from worker_release import _UCred, release_frame, wait_for_release


class WorkerReleaseTests(unittest.TestCase):
    def setUp(self):
        self.identity = {"run_id": uid(12), "plan_sha256": "b" * 64, "invocation_id": uid(33)}
        self.peer = MagicMock(family=socket.AF_UNIX, type=socket.SOCK_SEQPACKET)
        self.peer.getsockopt.return_value = _UCred.pack(100, 0, 0)
        self.peer.recvmsg.return_value = (self.packet(), [], 0, None)
        self.enterContext(patch("worker_release.sys.platform", "linux"))
        self.enterContext(patch.object(socket, "SO_PEERCRED", 17, create=True))
        self.clock = self.enterContext(patch("worker_release.time.monotonic_ns", return_value=2_000_000_000))

    def packet(self, **overrides):
        return release_frame(**{**self.identity, "deadline": 3, **overrides})

    def wait(self):
        return wait_for_release(self.peer, **self.identity, deadline=4)

    def test_exact_pinned_packet_releases_and_discards_the_channel(self):
        self.assertEqual(self.wait(), 3_000_000_000)
        self.peer.settimeout.assert_called_once_with(2)
        self.peer.recvmsg.assert_called_once()
        self.peer.__exit__.assert_called_once()

    def test_nonroot_peer_never_reaches_packet_read(self):
        self.peer.getsockopt.return_value = _UCred.pack(100, 1000, 1000)
        with self.assertRaisesRegex(Rejected, "worker-release-supervisor"):
            self.wait()
        self.peer.recvmsg.assert_not_called()
        self.peer.__exit__.assert_called_once()

    def test_mismatch_truncation_or_disconnected_peer_never_release(self):
        for packet, flags in ((self.packet(run_id=uid(99)), 0), (self.packet(invocation_id=uid(44)), 0),
                              (self.packet(plan_sha256="c" * 64), 0), (b"", 0),
                              (self.packet(), socket.MSG_TRUNC), (self.packet(), socket.MSG_CTRUNC)):
            with self.subTest(packet=packet, flags=flags):
                self.peer.recvmsg.return_value = (packet, [], flags, None)
                with self.assertRaisesRegex(Rejected, "worker-release-frame"):
                    self.wait()

    def test_delayed_frame_or_invalid_cutoff_never_release(self):
        self.clock.side_effect = [2_000_000_000, 3_000_000_000]
        with self.assertRaisesRegex(Rejected, "worker-release-deadline"):
            self.wait()
        self.clock.side_effect = None
        self.peer.recvmsg.return_value = (self.packet(deadline=5), [], 0, None)
        with self.assertRaisesRegex(Rejected, "worker-release-deadline"):
            self.wait()
