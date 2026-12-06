from datetime import timedelta
import os
import socket
import stat
import unittest
from unittest.mock import Mock, patch

import host_delivery_capture as host
from guest_driver import FenceProof
from inventory_source import decode_source
from test_inventory import Bundle, DATA_OBSERVERS, SQL_OBSERVER
from test_watch import Fixture, sealed, uid, workspace
from watch import P2, Rejected, time_utc


class DeliveryCaptureTests(unittest.TestCase):
    def setUp(self):
        self.root = self.enterContext(workspace())
        self.f = Fixture(host.SUBSCRIPTION)
        self.f.plan.update(version=2, sql_observer=SQL_OBSERVER, data_observers=DATA_OBSERVERS)
        self.bundle = Bundle(self.f)
        self.plan = P2.digest(self.f.raw())
        self.subjects = {
            kind: host.DeliverySubject(self.root / label, 1600 + i, uid(722 + i))
            for i, (kind, label) in enumerate((("dispatch", "work"), ("partner", "archive")))
        }
        for item in self.subjects.values():
            item.directory.mkdir(mode=0o700)
        self.fences = {
            "ready": {"epoch": uid(781), "from": self.f.at(0), "to": self.f.at(2)},
            "final": {"epoch": uid(782), "from": self.f.at(17), "to": self.f.at(19)},
        }
        self.ack = "d" * 64
        self.boot = uid(783)
        self.at = time_utc(self.f.at(1))

        def sample(deadline):
            if self.at > deadline:
                raise host.ClockRejected("deadline")
            return self.at, 20

        clock = Mock()
        clock.sample.side_effect = sample
        clock.monotonic_at.side_effect = lambda dt: 20 + (dt - self.at).total_seconds()
        self.enterContext(patch.object(host, "ResultClock", return_value=clock))
        self.enterContext(patch.object(host, "root_directory", host.evidence_directory))
        self.enterContext(patch.object(host.sys, "platform", "linux"))
        self.enterContext(patch.object(host, "os", wraps=os)).geteuid.return_value = 0

        # Unit tests keep the filesystem under the test runner's UID. The Linux
        # guest qualification exercises source directories owned by distinct UIDs.
        original_dir, original_file = host._directory, host._original
        self.enterContext(patch.object(host, "_directory", side_effect=lambda info, _: original_dir(info, os.geteuid())))
        self.enterContext(patch.object(host, "_original",
                                      side_effect=lambda fd, name, _, dev: original_file(fd, name, os.geteuid(), dev)))
        self.pidfd = self.enterContext(patch.object(host, "_peer_pidfd"))
        self.pid = self.enterContext(patch.object(host, "_pid"))
        self.state = self.enterContext(patch.object(host, "_state", return_value=host.ChildState.LIVE))
        self.enterContext(patch.object(host, "_process", return_value=100))
        self.absent = self.enterContext(patch.object(host, "cgroup_absent", return_value=True))

    def bind(self):
        return self.enterContext(host.bind_delivery_capture(self.f.raw(), self.f.cfg, plan_sha256=self.plan,
                                                           boot_id=self.boot, **self.subjects))

    def peers(self, capture):
        for i, (kind, item) in enumerate(self.subjects.items(), 1):
            unit = f"{kind}.service"
            binding = host.ServiceBinding(self.boot, unit, "/system.slice/" + unit, uid(950 + i), i,
                                          111 + i, 100, self.f.at(3), item.uid, 1000 + i)
            peer = Mock(family=socket.AF_UNIX, type=socket.SOCK_SEQPACKET)
            peer.getsockopt.return_value = host._U64.pack(binding.socket_cookie)
            self.pidfd.return_value = os.open(self.root, os.O_RDONLY)
            self.pid.return_value = binding.pid
            capture.retain_peer(kind, binding, peer)

    def originals(self):
        originals = {}
        for i in range(1, 4):
            ack = self.f.ack(i)
            key, partner = ack["key"], ack["partner"][0]
            dispatch = self.subjects["dispatch"].directory / f"{key}-dispatch"
            dispatch.mkdir(mode=0o700)
            (dispatch.parent / f"{key}-publish").mkdir(mode=0o700)
            intent = (f"edi-p3-edi-ha/v1 dispatch-started key={key} delivery_id={partner['delivery_id']} "
                      f"sha256={partner['sha256']}\n").encode("ascii")
            raw = P2.json_bytes(partner) + b"\n"
            intent_path = dispatch / "dispatch-intent.raw"
            partner_path = self.subjects["partner"].directory / f"{i:02d}.partner.jsonl"
            sealed(intent_path, intent)
            sealed(partner_path, raw)
            sealed(dispatch / "partner-result.jsonl", b"untrusted projection, not an original\n")
            originals[("dispatch", i)] = intent_path, intent
            originals[("partner", i)] = partner_path, raw
        return originals

    def final(self, capture, *, ack=None):
        self.at = time_utc(self.f.at(18))
        proof = FenceProof(self.f.run_id, self.plan, self.ack, self.fences["final"]["epoch"],
                           time_utc(self.f.at(16.9)))
        return capture.final(self.fences["final"], self.root / "final", orders=3, proof=proof,
                             ack_sha256=self.ack if ack is None else ack)

    def start(self):
        capture = self.bind()
        ready = capture.ready(self.fences["ready"], self.root / "ready")
        self.peers(capture)
        return capture, ready

    def test_publishes_exact_originals_under_distinct_source_ids_after_removal(self):
        capture, ready = self.start()
        originals = self.originals()
        self.state.return_value = host.ChildState.REAPED
        final = self.final(capture)
        self.assertEqual(self.absent.call_count, 4)
        for receipt in (ready, final):
            phase = receipt["phase"]
            snapshot = self.root / phase / "verified"
            for kind, item in self.subjects.items():
                raw = (snapshot / f"{kind}.source.json").read_bytes()
                self.assertEqual(P2.digest(raw), receipt["source_sha256"][kind])
                meta, artifact = decode_source(raw, plan_sha256=self.plan, phase=phase,
                                               fence_epoch=self.fences[phase]["epoch"], kind=kind)
                self.assertEqual(meta["observer_id"], item.observer_id)
                self.assertEqual(artifact, b"" if phase == "ready" else self.bundle.artifacts[kind])
                if phase == "ready":
                    self.assertFalse(list((snapshot / kind).iterdir()))
                else:
                    suffix = host._SUFFIX[kind]
                    for i in range(1, 4):
                        saved = snapshot / kind / f"{i:02d}.{suffix}"
                        source, native = originals[kind, i]
                        self.assertEqual((saved.read_bytes(), source.read_bytes()), (native, native))
                        self.assertNotEqual(saved.stat().st_ino, source.stat().st_ino)
                        self.assertEqual(stat.S_IMODE(saved.stat().st_mode), 0o400)
        with self.assertRaisesRegex(Rejected, "^delivery-capture-final$"):
            self.final(capture)

    def test_ready_rejects_an_occupied_native_root(self):
        capture = self.bind()
        sealed(self.subjects["partner"].directory / "01.partner.jsonl", b"preexisting\n")
        with self.assertRaisesRegex(Rejected, "^delivery-native-coverage$"):
            capture.ready(self.fences["ready"], self.root / "ready")
        self.assertFalse((self.root / "ready").exists())

    def test_rejects_unrelated_fence_and_does_not_read_exited_unreaped_partner(self):
        capture, _ = self.start()
        with self.assertRaisesRegex(Rejected, "^delivery-capture-final$"):
            self.final(capture, ack="e" * 64)
        self.state.side_effect = [host.ChildState.REAPED, host.ChildState.EXITED]
        with patch.object(host, "_original") as read:
            with self.assertRaisesRegex(Rejected, "^delivery-capture-not-terminal$"):
                self.final(capture)
            read.assert_not_called()
        self.assertFalse((self.root / "final").exists())

    def test_rejects_a_replaced_native_root_even_if_its_contents_are_plausible(self):
        capture, _ = self.start()
        archive = self.subjects["partner"].directory
        archive.rename(archive.with_name("old-archive"))
        archive.mkdir(mode=0o700)
        self.originals()
        self.state.return_value = host.ChildState.REAPED
        with self.assertRaisesRegex(Rejected, "^delivery-native-changed$"):
            self.final(capture)
        self.assertFalse((self.root / "final").exists())

    def test_rejects_a_hard_link_to_dispatch_original(self):
        capture, _ = self.start()
        originals = self.originals()
        intent, _ = originals["dispatch", 1]
        os.link(intent, self.root / "hardlink")
        self.state.return_value = host.ChildState.REAPED
        with self.assertRaisesRegex(Rejected, "^delivery-native-file$"):
            self.final(capture)
        self.assertFalse((self.root / "final").exists())

    def test_late_publication_remains_pending(self):
        pending = self.root / "pending"
        pending.mkdir()
        with host.evidence_directory(self.root) as fd:
            sample = Mock(side_effect=(None, Rejected("deadline")))
            with self.assertRaisesRegex(Rejected, "^deadline$"):
                host._publish(fd, sample)
        self.assertTrue(pending.is_dir())
        self.assertFalse((self.root / "verified").exists())
