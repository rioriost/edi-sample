from contextlib import ExitStack
import errno
import socket
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import systemd_binding as sb
from test_watch import START, uid
from watch import Rejected


UNIT = "edi-probe.service"
CGROUP = f"/system.slice/{UNIT}"
PID = 321
UID = 431


class BindingTests(unittest.TestCase):
    def setUp(self):
        stack = self.enterContext(ExitStack())
        self.peer = Mock(family=socket.AF_UNIX, type=socket.SOCK_STREAM)
        self.peer.getsockopt.side_effect = lambda level, opt, length: {
            sb._UCred.size: sb._UCred.pack(PID, UID, UID), sb._U64.size: sb._U64.pack(123), sb._Int.size: sb._Int.pack(27),
        }[length]
        self.props = {**sb._EXPECTED, "Id": UNIT, "ControlGroup": CGROUP, "MainPID": str(PID),
                      "InvocationID": uid(777).replace("-", "")}
        self.manager = stack.enter_context(patch.object(sb, "_manager", return_value=self.props))
        stack.enter_context(patch.object(sb, "_read_manager", return_value=b"a(sasbttttuii) 0\n" * len(sb._HOOKS)))
        self.read = stack.enter_context(patch.object(sb, "_read", side_effect=self._read))
        self.kernel = stack.enter_context(patch.object(sb, "read_kernel_id", return_value=2**44 + 17))
        self.poll = stack.enter_context(patch.object(sb.select, "poll")).return_value
        self.poll.poll.return_value = []
        self.close = stack.enter_context(patch.object(sb.os, "close"))
        stack.enter_context(patch.object(sb.time, "monotonic", return_value=3))
        stack.enter_context(patch.object(sb, "utc_now", return_value=START))
        stack.enter_context(patch.object(sb.sys, "platform", "linux"))
        stack.enter_context(patch.object(sb.os, "uname", return_value=SimpleNamespace(machine="aarch64")))
        stack.enter_context(patch.object(sb.socket, "SO_PEERCRED", 17, create=True))

    @staticmethod
    def _read(path):
        if path.name == "27":
            return f"Pid:\t{PID}\nNSpid:\t{PID}\n".encode("ascii")
        if path.name == "cgroup":
            return f"0::{CGROUP}\n".encode("ascii")
        return f"{PID} (held ) writer) S ".encode("ascii") + b"0 " * 18 + b"5001 0\n"

    def bind(self, **overrides):
        return sb.bind_activating_peer(self.peer, **{
            "boot_id": uid(11), "unit": UNIT, "cgroup": CGROUP, "worker_uid": UID, "deadline": 5,
            **overrides,
        })

    def test_exact_live_peer_and_full_kernel_identity(self):
        binding = self.bind()
        self.assertEqual((binding.pid, binding.start_ticks, binding.kernel_id, binding.invocation_id),
                         (PID, 5001, 2**44 + 17, uid(777)))
        self.assertEqual((binding.worker_uid, binding.socket_cookie), (UID, 123))
        self.assertEqual(self.manager.call_count, 2)
        self.close.assert_called_once_with(27)

    def test_unscoped_or_already_ready_unit_never_reads_kernel_binding(self):
        actual = self.props.copy()
        for key, value in (("MainPID", "322"), ("ActiveState", "active"), ("Delegate", "yes"),
                           ("TriggeredBy", "probe.timer")):
            with self.subTest(key=key):
                self.manager.return_value = {**actual, key: value}
                with self.assertRaisesRegex(Rejected, "systemd-service-binding"):
                    self.bind()
        self.kernel.assert_not_called()

    def test_incomplete_or_nonempty_lifecycle_hook_array_stops_binding(self):
        empty = b"a(sasbttttuii) 0\n"
        for reply in (empty * (len(sb._HOOKS) - 1), empty * (len(sb._HOOKS) - 1) + b"a(sasbttttuii) 1 ...\n"):
            with self.subTest(reply=reply), patch.object(sb, "_read_manager", return_value=reply):
                with self.assertRaisesRegex(Rejected, "systemd-service-hooks"):
                    self.bind()
        self.kernel.assert_not_called()

    def test_replaced_invocation_or_dead_peer_cannot_use_an_old_binding(self):
        self.manager.side_effect = [self.props, {**self.props, "InvocationID": uid(999).replace("-", "")}]
        with self.assertRaisesRegex(Rejected, "systemd-binding-changed"):
            self.bind()
        self.manager.side_effect = None
        self.poll.poll.side_effect = [[], [(27, 1)]]
        with self.assertRaisesRegex(Rejected, "systemd-binding-changed"):
            self.bind()
        self.assertEqual(self.close.call_count, 2)

    def test_does_not_open_an_arbitrary_pid_when_peer_pidfd_is_unavailable(self):
        self.peer.getsockopt.side_effect = [
            sb._UCred.pack(PID, UID, UID), sb._U64.pack(123), OSError(errno.ENOPROTOOPT, "no"),
        ]
        with self.assertRaisesRegex(Rejected, "systemd-peer-pidfd-unavailable"):
            self.bind()
        self.manager.assert_not_called()
        self.kernel.assert_not_called()
        self.close.assert_not_called()

    def test_stop_refuses_replaced_invocation_or_recreated_cgroup(self):
        bound = self.bind()
        active = {**self.props, "ActiveState": "active", "SubState": "running"}
        with patch.object(sb.subprocess, "run") as command:
            self.manager.return_value = {**active, "InvocationID": uid(999).replace("-", "")}
            with self.assertRaisesRegex(Rejected, "^systemd-stop-binding$"):
                sb.queue_bound_stop(bound, deadline=5)
            self.manager.return_value = active
            self.kernel.return_value = bound.kernel_id + 1
            with self.assertRaisesRegex(Rejected, "^systemd-stop-binding$"):
                sb.queue_bound_stop(bound, deadline=5)
            command.assert_not_called()
