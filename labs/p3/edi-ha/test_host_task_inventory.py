from contextlib import nullcontext
import os
import time
import unittest
from unittest.mock import patch

from child_reap import ChildState
import host_task_inventory as host
from systemd_binding import ServiceBinding
from test_fork_inventory import _GROUP, _ID, events
from test_watch import uid, workspace
from watch import P2, Rejected


class HostTaskTests(unittest.TestCase):
    def setUp(self):
        self.binding = ServiceBinding(uid(21), "edi-synthetic.service", _GROUP, uid(22),
                                      _ID, 22, 400, "", 1000, 330)
        self.enterContext(patch.object(os, "geteuid", return_value=0))
        main = self.enterContext(open(os.devnull, "rb"))
        self.pidfd = main.fileno()
        self.deadline = time.monotonic() + 2
        self.stage = self.enterContext(workspace())
        self.listing = self.stage / "cgroup.threads"
        self.listing.write_bytes(b"22\n")
        root = os.open(self.stage, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, root)
        self.group = self.enterContext(patch.object(host, "open_cgroup", return_value=nullcontext((root, _ID))))
        self.enterContext(patch.object(host, "_boot_ns", side_effect=[39, 45, 50, 56]))
        self.enterContext(patch.object(host, "_pid", return_value=22))
        self.enterContext(patch.object(host, "_process", side_effect=lambda n, _: 378 + n))
        self.enterContext(patch.object(host, "_tgid", side_effect={23: 23, 24: 24, 25: 22}.__getitem__))
        self.main_state = self.enterContext(patch.object(host, "_state", return_value=ChildState.LIVE))
        self.absent = self.enterContext(patch.object(host, "cgroup_absent", return_value=True))
        factory = self.enterContext(patch.object(host, "ReapObserver"))
        self.reaper = factory.return_value.__enter__.return_value
        self.reaper.bind.side_effect = lambda n, ticks, **_: f"{n}:{ticks}"
        self.reaper.state.return_value = ChildState.LIVE
        self.reaper.observe_reaped.side_effect = lambda keys, **_: {key: "reap-utc" for key in keys}
        self.collector = self.enterContext(host.observe_tasks(self.binding, original_main_pidfd=self.pidfd,
                                                             launch_after_ns=15, deadline=self.deadline))
        self.stream = P2.json_bytes([{"seq": n, **row} for n, row in enumerate(events(), 1)])

    def reconcile(self):
        return self.collector.reconcile(self.stream, stream_sha256=P2.digest(self.stream), deadline=self.deadline)

    def test_process_grandchild_and_native_thread_are_live_bound_then_reconciled(self):
        self.listing.write_bytes(b"25\n22\n24\n23\n")
        self.collector.sample(deadline=self.deadline)
        self.assertEqual([(call.args, call.kwargs["tgid"]) for call in self.reaper.bind.call_args_list],
                         [((23, 401), 23), ((24, 402), 24), ((25, 403), 22)])
        self.main_state.return_value = ChildState.REAPED
        ledger = self.reconcile()
        self.assertEqual(ledger["thread_groups"], {"23:401": 23, "24:402": 24, "25:403": 22})
        self.assertEqual(ledger["started"].keys(), ledger["reaped"].keys())
        self.absent.assert_called_once_with(_GROUP, boot_id=self.binding.boot_id)

    def test_missed_short_lived_grandchild_cannot_disappear_from_both_inventories(self):
        self.listing.write_bytes(b"22\n23\n25\n")
        self.collector.sample(deadline=self.deadline)
        self.main_state.return_value = ChildState.REAPED
        with self.assertRaisesRegex(Rejected, "^fork-inventory-coverage$"):
            self.reconcile()
        self.reaper.observe_reaped.assert_not_called()
        with self.assertRaisesRegex(Rejected, "^host-tasks-spent$"):
            self.reconcile()

    def test_sampling_a_reused_numeric_tid_poison_collects_no_evidence(self):
        self.listing.write_bytes(b"22\n23\n")
        self.collector.sample(deadline=self.deadline)
        self.reaper.state.return_value = ChildState.REAPED
        with self.assertRaisesRegex(Rejected, "^host-tasks-reuse$"):
            self.collector.sample(deadline=self.deadline)
        with self.assertRaisesRegex(Rejected, "^host-tasks-spent$"):
            self.reconcile()

    def test_incomplete_main_reap_does_not_yield_a_terminal_ledger(self):
        self.listing.write_bytes(b"22\n23\n24\n25\n")
        self.collector.sample(deadline=self.deadline)
        self.main_state.return_value = ChildState.EXITED
        with self.assertRaisesRegex(Rejected, "^host-tasks-main-not-terminal$"):
            self.reconcile()
        self.absent.assert_not_called()

    def test_enrollment_matches_process_leader_original_parent_and_live_start_ticks(self):
        self.listing.write_bytes(b"22\n23\n24\n25\n")
        status = {"23": b"Tgid:\t23\nPPid:\t22\n", "24": b"Tgid:\t24\nPPid:\t23\n"}
        with patch.object(host, "_read", side_effect=lambda path: status[path.parent.name]):
            self.assertEqual(self.collector.enroll_child(23, deadline=self.deadline), 401)
            with self.assertRaisesRegex(Rejected, "^host-tasks-direct-child$"):
                self.collector.enroll_child(24, deadline=self.deadline)
        with self.assertRaisesRegex(Rejected, "^host-tasks-spent$"):
            self.reconcile()
