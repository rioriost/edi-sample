"""Synthetic, sealed-export tests; never read tracefs or operate a cgroup."""

import unittest

from cgroup_observation import Rejected, collect
from test_process_fence import A, AT, HOST_A, HOST_B, Proof
from test_watch import uid
from watch import P2, decode


_SECOND = 10**9


def _ns(milliseconds):
    return 100 * _SECOND + milliseconds * 10**6


class Capture:
    def __init__(self):
        self.report = Proof(version=2)
        row = self.report.evidence["units"][A]["cgroup_removal"]
        scope, gate = self.report.scope, self.report.gate
        bound = row["bound"].copy()
        bound_at = bound.pop("at")
        self.binding = {
            "version": 1, "capture_id": uid(200), "ownership": row["ownership"], **bound,
            "fence_epoch": gate["fence_epoch"], "ack_sha256": gate["ack_sha256"],
            "start_utc": scope["start_utc"], "bound_at": bound_at,
            "closed_at": self.report.evidence["hosts"][HOST_A]["closed_at"], "fenced_at": gate["fenced_at"],
            "observe_through": gate["final_to"], "inventory_before": gate["inventory_before"],
        }
        path, ident = bound["cgroup"], bound["kernel_id"]
        self.events = [
            self.event(1, "cgroup_mkdir", 100, "/other.slice", 20),
            self.event(2, "cgroup_mkdir", 14_500, path, ident),
            self.event(3, "cgroup_rmdir", 18_200, path, ident),
            self.event(4, "cgroup_rmdir", 20_600, "/other.slice", 20),
        ]
        self.continuity = {
            "version": 1, "capture_id": self.binding["capture_id"], "host_id": HOST_A, "boot_id": bound["boot_id"],
            "profile": "linux-cgroup-v2-mkdir-rmdir-v1", "clock": "boot",
            "coverage": "continuous-all-v2-mkdir-rmdir", "lost_events": 0, "max_error_us": 1000,
            "start": {"boot_ns": _ns(-500), "at": AT(-0.5)}, "end": {"boot_ns": _ns(21_000), "at": AT(21)},
        }

    @staticmethod
    def event(seq, kind, ms, path, ident):
        return {"seq": seq, "boot_ns": _ns(ms), "event": kind, "root": 0,
                "level": path.count("/"), "id": ident, "path": path}

    def documents(self):
        stream = P2.json_bytes(self.events)
        continuity = {"event_count": len(self.events), "stream_sha256": P2.digest(stream), **self.continuity}
        return stream, P2.json_bytes(continuity), P2.json_bytes(self.binding)

    def collect(self):
        stream, continuity, binding = self.documents()
        return collect(stream, continuity, binding, continuity_sha256=P2.digest(continuity),
                       binding_sha256=P2.digest(binding))


class ObservationTests(unittest.TestCase):
    def test_exact_kernel_lifecycle_produces_a_verifier_removal_row(self):
        capture = Capture()
        result = capture.collect()
        self.assertEqual(result["bound"]["at"], capture.binding["bound_at"])
        self.assertEqual(result["removed"]["kernel_id"], capture.events[2]["id"])
        self.assertEqual(result["removed"]["at"], AT(18.201))
        capture.report.evidence["units"][A]["cgroup_removal"] = result
        self.assertEqual(capture.report.verify()["evidence_version"], 2)

    def test_loss_counts_and_unattested_or_truncated_exports_reject(self):
        capture = Capture()
        stream, continuity, binding = capture.documents()
        pins = {"continuity_sha256": P2.digest(continuity), "binding_sha256": P2.digest(binding)}
        with self.assertRaisesRegex(Rejected, "^continuity-pin$"):
            collect(stream, b"{}", binding, **pins)
        with self.assertRaisesRegex(Rejected, "^binding-pin$"):
            collect(stream, continuity, b"{}", **pins)
        with self.assertRaisesRegex(Rejected, "^stream-pin$"):
            collect(P2.json_bytes(capture.events[1:]), continuity, binding, **pins)

        for change in ({"lost_events": 1}, {"lost_events": False}, {"event_count": 3},
                       {"coverage": "partial"}):
            with self.subTest(change=change):
                capture = Capture()
                capture.continuity.update(change)
                with self.assertRaisesRegex(Rejected, "^trace-continuity$"):
                    capture.collect()
        capture = Capture()
        capture.events[2]["seq"] += 1
        with self.assertRaisesRegex(Rejected, "^trace-continuity$"):
            capture.collect()

    def test_wrong_boot_host_capture_or_kernel_clock_rejects(self):
        for field, value, error in (
            ("boot_id", uid(500), "trace-origin"), ("host_id", HOST_B, "trace-origin"),
            ("capture_id", uid(500), "trace-origin"), ("profile", "unknown-kernel", "trace-profile"),
            ("clock", "local", "trace-profile"), ("max_error_us", 10_000, "trace-clock"),
            ("end", {"at": AT(21), "boot_ns": _ns(20_990)}, "trace-clock"),
            ("end", {"at": AT(20.5), "boot_ns": _ns(20_500)}, "trace-window"),
        ):
            with self.subTest(field=field):
                capture = Capture()
                capture.continuity[field] = value
                with self.assertRaisesRegex(Rejected, f"^{error}$"):
                    capture.collect()

        capture = Capture()
        capture.events[3]["boot_ns"] = _ns(18_199)
        with self.assertRaisesRegex(Rejected, "^trace-clock$"):
            capture.collect()

    def test_stale_or_clock_uncertain_removal_rejects(self):
        for ms in (17_199, 17_200, 19_000, 19_001):
            with self.subTest(ms=ms):
                capture = Capture()
                capture.events[2]["boot_ns"] = _ns(ms)
                with self.assertRaisesRegex(Rejected, "^trace-fence-window$"):
                    capture.collect()

        capture = Capture()
        capture.events[1]["boot_ns"] = _ns(15_001)
        with self.assertRaisesRegex(Rejected, "^trace-fence-window$"):
            capture.collect()

    def test_replacement_at_same_path_and_reuse_at_other_path_reject(self):
        capture = Capture()
        path, ident = capture.binding["cgroup"], capture.binding["kernel_id"]
        for other_path, other_id, error in (
            (path, ident + 1, "trace-replacement"), ("/another.slice/probe.service", ident, "trace-replacement"),
            (path, ident, "trace-lifecycle"),
        ):
            with self.subTest(path=other_path, ident=other_id):
                capture = Capture()
                capture.events.append(capture.event(5, "cgroup_mkdir", 20_700, other_path, other_id))
                with self.assertRaisesRegex(Rejected, f"^{error}$"):
                    capture.collect()

    def test_requires_an_ordered_positive_unified_mkdir_and_rmdir(self):
        for event, error in (
            ("cgroup_release", "trace-event"), ("stat_ENOENT", "trace-event"),
            ("sys_exit_rmdir", "trace-event"), ("cgroup_mkdir", "trace-lifecycle"),
        ):
            with self.subTest(event=event):
                capture = Capture()
                capture.events[2]["event"] = event
                with self.assertRaisesRegex(Rejected, f"^{error}$"):
                    capture.collect()
        for changed in ({"root": 1}, {"id": 0}, {"level": 1}, {"path": "/../probe.service"}):
            with self.subTest(changed=changed):
                capture = Capture()
                capture.events[2].update(changed)
                with self.assertRaisesRegex(Rejected, "^trace-event$"):
                    capture.collect()
        capture = Capture()
        capture.events.pop(2)
        capture.events[-1]["seq"] = 3
        with self.assertRaisesRegex(Rejected, "^trace-incomplete$"):
            capture.collect()
        capture = Capture()
        capture.events.pop(1)
        for seq, event in enumerate(capture.events, 1):
            event["seq"] = seq
        with self.assertRaisesRegex(Rejected, "^trace-lifecycle$"):
            capture.collect()

    def test_strict_json_and_size_bounds_apply_even_with_attested_digest(self):
        _, continuity, binding = Capture().documents()
        wrapper = decode(continuity)
        for stream, error in ((b'[{"id":1,"id":2}]', "stream-json"), (b" " * (96 * 1024 + 1), "stream-size")):
            with self.subTest(error=error):
                wrapper["stream_sha256"] = P2.digest(stream)
                attestation = P2.json_bytes(wrapper)
                with self.assertRaisesRegex(Rejected, f"^{error}$"):
                    collect(stream, attestation, binding, continuity_sha256=P2.digest(attestation),
                            binding_sha256=P2.digest(binding))


if __name__ == "__main__":
    unittest.main()
