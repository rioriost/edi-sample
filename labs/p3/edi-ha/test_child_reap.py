import os
import select
import time
import unittest
from unittest.mock import patch

import child_reap as reap
from systemd_binding import ServiceBinding
from test_watch import uid
from watch import Rejected


class ReapTests(unittest.TestCase):
    def test_exit_without_hangup_or_live_pid_is_not_reap(self):
        with patch.object(select, "poll") as poll, patch.object(reap, "_pid", return_value=-1) as pid:
            p = poll.return_value
            p.poll.return_value = [(7, select.POLLIN)]
            self.assertIs(reap._state(7), reap.ChildState.EXITED)
            pid.assert_not_called()
            p.poll.return_value = [(7, select.POLLIN | select.POLLHUP)]
            pid.return_value = 321
            with self.assertRaisesRegex(Rejected, "^child-pidfd-reap$"):
                reap._state(7)
            pid.return_value = -1
            self.assertIs(reap._state(7), reap.ChildState.REAPED)

    def set_up_child(self):
        self.enterContext(patch.object(reap, "sys", platform="linux"))
        self.enterContext(patch.object(os, "geteuid", return_value=0))
        pidfd = self.enterContext(patch.object(os, "pidfd_open", create=True,
                                               side_effect=lambda *_: os.open(os.devnull, os.O_RDONLY)))
        self.enterContext(patch.object(reap, "_pid", return_value=997))
        state = self.enterContext(patch.object(reap, "_state", return_value=reap.ChildState.LIVE))
        self.enterContext(patch.object(reap, "read_kernel_id", return_value=342))
        proc = self.enterContext(patch.object(reap, "_process", return_value=441))
        binding = ServiceBinding(uid(21), "worker.service", "/slice/worker.service", uid(22),
                                 342, 241, 400, "", 1000, 330)
        return reap.ReapObserver(binding), proc, state, pidfd

    def test_exact_live_identity_is_required_before_registration(self):
        observer, proc, state, opener = self.set_up_child()
        with observer:
            proc.return_value = 442
            with self.assertRaisesRegex(Rejected, "^child-reap-binding$"):
                observer.bind(997, 441, deadline=time.monotonic() + 1)
            with self.assertRaisesRegex(Rejected, "^child-reap-unknown$"):
                observer.state("997:441")
            proc.return_value = 441
            state.side_effect = [reap.ChildState.LIVE, reap.ChildState.EXITED]
            with self.assertRaisesRegex(Rejected, "^child-reap-binding$"):
                observer.bind(997, 441, deadline=time.monotonic() + 1)
            self.assertEqual(opener.call_count, 2)

    def test_inventory_must_match_and_observation_cannot_be_retried(self):
        observer, *_ = self.set_up_child()
        with observer:
            deadline = time.monotonic() + 1
            name = observer.bind(997, 441, deadline=deadline)
            with self.assertRaisesRegex(Rejected, "^child-reap-coverage$"):
                observer.observe_reaped({name, "998:450"}, deadline=deadline)
            with self.assertRaisesRegex(Rejected, "^child-reap-spent$"):
                observer.observe_reaped({name}, deadline=deadline)

    def test_zombie_at_cutoff_cannot_complete(self):
        observer, _, state, _ = self.set_up_child()
        with observer:
            name = observer.bind(997, 441, deadline=time.monotonic() + 1)
            state.return_value = reap.ChildState.EXITED
            with self.assertRaisesRegex(Rejected, "^child-reap-deadline$"):
                observer.observe_reaped({name}, deadline=time.monotonic() + 0.025)

    def test_nonleader_uses_a_thread_pidfd_and_rechecks_group_while_live(self):
        observer, _, _, opener = self.set_up_child()
        deadline = time.monotonic() + 1
        with observer, patch.object(reap, "_tgid", return_value=240) as group:
            with self.assertRaisesRegex(Rejected, "^child-reap-binding$"):
                observer.bind(997, 441, tgid=241, deadline=deadline)
            group.return_value = 241
            child = observer.bind(997, 441, tgid=241, deadline=deadline)
            self.assertEqual(child, "997:441")
        self.assertEqual([call.args for call in opener.call_args_list], [(997, os.O_EXCL)] * 2)
