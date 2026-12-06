import unittest

from fork_inventory import verify_coverage
from watch import P2, Rejected


_GROUP = "/system.slice/edi-synthetic.service"
_ID = (1 << 32) + 71


def cgroup(kind, stamp, *, group=_GROUP, ident=_ID):
    return {"event": kind, "boot_ns": stamp, "root": 0, "level": group.count("/"), "id": ident, "path": group}


def birth(stamp, parent, child):
    return {"event": "sched_process_fork", "boot_ns": stamp, "parent_tid": parent, "child_tid": child}


def events():
    return [birth(10, 1, 21), cgroup("cgroup_mkdir", 20), birth(30, 1, 22),
            birth(40, 22, 23), birth(42, 23, 24), birth(55, 22, 25), cgroup("cgroup_rmdir", 60), birth(70, 1, 26)]


def verify(rows, expected, *, pin=None, **options):
    raw = P2.json_bytes([{"seq": seq, **row} for seq, row in enumerate(rows, 1)])
    return verify_coverage(raw, expected, stream_sha256=pin or P2.digest(raw), **{
        "main_tid": 22, "kernel_id": _ID, "cgroup": _GROUP,
        "launch_after_ns": 15, "bound_before_ns": 39, **options,
    })


class ForkInventoryTests(unittest.TestCase):
    def test_exact_transitive_ancestry_and_no_undercount(self):
        rows = events()
        observed = verify(rows, {23, 24, 25})
        self.assertEqual({tid: row["parent_tid"] for tid, row in observed.items()}, {23: 22, 24: 23, 25: 22})
        for expected in ({23, 25}, {23, 24, 25, 26}, set()):
            with self.subTest(expected=expected), self.assertRaisesRegex(Rejected, "^fork-inventory-coverage$"):
                verify(rows, expected)

    def test_pin_and_live_bound_main_launch_are_required(self):
        rows = events()
        expected = {23, 24, 25}
        for error, options in (
            ("fork-stream-pin", {"pin": "0" * 64}),
            ("fork-inventory-main", {"bound_before_ns": 29}),
            ("fork-inventory-cgroup", {"main_tid": 28}),
        ):
            with self.subTest(error=error), self.assertRaisesRegex(Rejected, f"^{error}$"):
                verify(rows, expected, **options)

    def test_refuses_reuse_late_forks_and_different_cgroup_generations(self):
        rows = events()
        for changed, error in (
            ([*rows[:2], birth(25, 23, 60), *rows[2:]], "fork-inventory-ancestry"),
            ([*rows[:3], birth(32, 1, 22), *rows[3:]], "fork-inventory-main"),
            ([*rows, birth(71, 1, 24)], "fork-inventory-tid-reuse"),
            ([*rows, birth(72, 24, 29)], "fork-inventory-ancestry"),
            ([*rows[:6], cgroup("cgroup_rmdir", 60, ident=_ID - (1 << 32)), rows[-1]], "fork-inventory-cgroup"),
            ([*rows[:6], cgroup("cgroup_mkdir", 57, group=_GROUP + "/nested", ident=_ID + 10), *rows[6:]],
             "fork-inventory-cgroup"),
        ):
            with self.subTest(error=error, rows=changed), self.assertRaisesRegex(Rejected, f"^{error}$"):
                verify(changed, {23, 24, 25})
