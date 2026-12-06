import unittest
from unittest.mock import patch

from systemd_binding import ServiceBinding
import systemd_watchdog as wd
from test_watch import uid
from watch import Rejected


class WatchdogTests(unittest.TestCase):
    def setUp(self):
        self.worker = ServiceBinding(uid(21), "worker.service", "/slice/worker.service", uid(22),
                                     300, 123, 1234, "", 1000, 330)
        self.units = wd.WatchdogUnits("supervisor.service", "deadline.service", uid(23))
        self.invocation = uid(24)
        self.series = {"BindsTo": "supervisor.service deadline.service",
                       "After": "deadline.service basic.target supervisor.service", **wd._KILL}
        self.show = self.enterContext(patch.object(wd, "_show", return_value=self.series))
        self.enterContext(patch.object(wd, "_manager"))
        self.enterContext(patch.object(wd, "_invocation"))
        self.enterContext(patch.object(wd, "sys", platform="linux"))
        self.enterContext(patch.object(wd.os, "geteuid", return_value=0))
        self.enterContext(patch.object(wd.time, "monotonic", return_value=10))
        self.enterContext(patch.object(wd.time, "monotonic_ns", return_value=10_000_000_000))
        self.enterContext(patch.object(wd, "_active", side_effect=lambda unit, *_a, watchdog: {
            "unit": unit, "kernel_id": 302 if watchdog else 301, "cgroup": "/slice/" + unit,
        }))
        self.timer = b"t 5000000\nt 0\n"
        self.enterContext(patch.object(wd, "_dbus", side_effect=lambda _, interface, *_a:
                                     b"t 9000000\n" if interface == "Unit" else self.timer))

    def verify(self):
        return wd.verify_watchdog(self.worker, self.units, self.invocation, receive_by=12, stop_by=15, deadline=11)

    def test_deadline_is_after_notify_budget_and_leaves_stop_reserve(self):
        receipt = self.verify()
        self.assertEqual(receipt["deadline_expires_monotonic_ns"], 14_000_000_000)
        for runtime in (b"t 3000000\nt 0\n", b"t 5600000\nt 0\n", b"t 5000000\nt 1\n"):
            self.timer = runtime
            with self.assertRaisesRegex(Rejected, "^systemd-watchdog-window$"):
                self.verify()

    def test_both_exact_dependencies_with_ordering_and_unconditional_kill_are_required(self):
        for key, value in (("BindsTo", "supervisor.service"), ("After", "deadline.service"),
                           ("KillSignal", "15")):
            with self.subTest(key=key):
                self.show.return_value = {**self.series, key: value}
                with self.assertRaisesRegex(Rejected, "^systemd-watchdog-dependencies$"):
                    self.verify()

    def test_disabled_native_runtime_fails_closed(self):
        self.timer = b"t 18446744073709551615\nt 0\n"
        with self.assertRaisesRegex(Rejected, "^systemd-watchdog-clock$"):
            self.verify()
