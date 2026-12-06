from pathlib import Path
import stat
import subprocess
import sys
import unittest

import delivery_inventory
import inventory
import inventory_custody
from inventory_source import decode_source, encode_source
from test_inventory import Bundle, DATA_OBSERVERS, SQL_OBSERVER
from test_watch import Fixture, sealed, workspace
from watch import P2, Rejected, decode, evidence_directory


class Snapshot:
    def __init__(self, path, bundle, kind):
        self.path, self.bundle, self.kind = path, bundle, kind
        path.mkdir(mode=0o700)
        meta = bundle.metadata
        self.capture = {
            "version": 1, "plan_sha256": meta["plan_sha256"], "kind": kind, "phase": meta["phase"],
            "fence": meta["fence"], "observer_id": meta["sources"][kind]["observer_id"],
            "captured_at": meta["sources"][kind]["captured_at"], "record_sha256": [],
        }
        self.rows = inventory.journal(bundle.artifacts[kind])
        for i, row in enumerate(self.rows, 1):
            if kind == "dispatch":
                key = bundle.fixture.ack(i)["key"]
                raw = (f"edi-p3-edi-ha/v1 dispatch-started key={key} delivery_id={row['delivery_id']} "
                       f"sha256={row['sha256']}\n").encode("ascii")
            else:
                raw = P2.json_bytes(row) + b"\n"
            self.capture["record_sha256"].append(P2.digest(raw))
            sealed(self.record(i), raw)

    def record(self, i):
        suffix = "dispatch-intent.raw" if self.kind == "dispatch" else "partner.jsonl"
        return self.path / f"{i:02d}.{suffix}"

    def replace(self, i, raw, *, repin):
        path = self.record(i)
        path.unlink()
        sealed(path, raw)
        if repin:
            self.capture["record_sha256"][i - 1] = P2.digest(raw)

    def project(self):
        f = self.bundle.fixture
        raw = P2.json_bytes(self.capture)
        with evidence_directory(self.path) as fd:
            kind, envelope = delivery_inventory.project(f.raw(), f.cfg, raw, P2.digest(raw), fd)
        assert kind == self.kind
        return envelope


class DeliveryInventoryTests(unittest.TestCase):
    def setUp(self):
        self.work = self.enterContext(workspace())
        self.fixture = Fixture()
        self.fixture.plan.update(version=2, sql_observer=SQL_OBSERVER, data_observers=DATA_OBSERVERS)

    def test_native_journals_are_published_as_distinct_sources_and_reconciled(self):
        plan = self.work / "plan.json"
        cfg = self.work / "p2-config.json"
        sealed(plan, self.fixture.raw())
        sealed(cfg, P2.json_bytes(self.fixture.cfg))
        for phase in ("ready", "final"):
            with self.subTest(phase=phase):
                bundle = Bundle(self.fixture, phase)
                fence = bundle.metadata["fence"]
                sources = self.work / f"{phase}-sources"
                sources.mkdir(mode=0o700)
                pins = {}
                for kind in inventory.FILES:
                    envelope_file = sources / f"{kind}.source.json"
                    if kind in ("dispatch", "partner"):
                        snapshot = Snapshot(self.work / f"{phase}-{kind}", bundle, kind)
                        capture = self.work / f"{phase}-{kind}.capture.json"
                        raw = P2.json_bytes(snapshot.capture)
                        sealed(capture, raw)
                        command = [sys.executable, "-B", Path(delivery_inventory.__file__),
                                   plan, cfg, capture, P2.digest(raw), snapshot.path, sources]
                        if phase == "ready" and kind == "dispatch":
                            alias = subprocess.run([*command[:-1], snapshot.path], capture_output=True, timeout=5)
                            self.assertEqual(alias.returncode, 1)
                            self.assertEqual(decode(alias.stdout)["step"], "delivery-source-directory")
                        result = subprocess.run(command, capture_output=True, timeout=5, check=True)
                        envelope = envelope_file.read_bytes()
                        self.assertEqual(decode(result.stdout), {
                            "version": 1, "status": "delivery-source-produced", "kind": kind,
                            "capture_sha256": P2.digest(raw), "sha256": P2.digest(envelope),
                        })
                        self.assertEqual(stat.S_IMODE(envelope_file.stat().st_mode), 0o400)
                        meta, artifact = decode_source(envelope, plan_sha256=bundle.metadata["plan_sha256"],
                                                       phase=phase, fence_epoch=fence["epoch"], kind=kind)
                        self.assertEqual(meta["observer_id"], bundle.metadata["sources"][kind]["observer_id"])
                        self.assertEqual(artifact, bundle.artifacts[kind])
                        repeat = subprocess.run(command, capture_output=True, timeout=5)
                        self.assertEqual(repeat.returncode, 1)
                        self.assertEqual(decode(repeat.stdout)["step"], "delivery-source-exists")
                        self.assertEqual(envelope_file.read_bytes(), envelope)
                    else:
                        raw = P2.json_bytes(bundle.artifacts[kind])
                        envelope = encode_source(
                            plan_sha256=bundle.metadata["plan_sha256"], phase=phase, fence_epoch=fence["epoch"],
                            kind=kind, source={**bundle.metadata["sources"][kind], "sha256": P2.digest(raw)}, artifact=raw,
                        )
                        sealed(envelope_file, envelope)
                    pins[kind] = P2.digest(envelope)
                custody = P2.json_bytes({"version": 1, "plan_sha256": bundle.metadata["plan_sha256"],
                                         "phase": phase, "fence": fence, "source_sha256": pins})
                receipt = inventory_custody.publish(self.fixture.raw(), self.fixture.cfg, custody, P2.digest(custody),
                                                    sources, self.work / f"{phase}-output")
                for kind in ("dispatch", "partner"):
                    self.assertEqual(receipt["data"]["inventory"][kind], inventory.journal(bundle.artifacts[kind]))

    def test_dispatch_rejects_unexpected_files_and_requires_the_pinned_original(self):
        snapshot = Snapshot(self.work / "dispatch", Bundle(self.fixture), "dispatch")
        stray = snapshot.path / "extra"
        sealed(stray, b"extra")
        with self.assertRaisesRegex(Rejected, "^delivery-snapshot-files$"):
            snapshot.project()
        stray.unlink()
        original = snapshot.record(1).read_bytes()
        foreign = original.replace(self.fixture.ack(1)["key"].encode(), self.fixture.ack(2)["key"].encode())
        snapshot.replace(1, foreign, repin=False)
        with self.assertRaisesRegex(Rejected, "^delivery-record-pin$"):
            snapshot.project()
        snapshot.replace(1, foreign, repin=True)
        with self.assertRaisesRegex(Rejected, "^dispatch-intent-binding$"):
            snapshot.project()
        snapshot.record(1).unlink()
        with self.assertRaisesRegex(Rejected, "^delivery-snapshot-files$"):
            snapshot.project()

    def test_partner_rejects_partial_and_duplicate_receipts_even_when_pinned(self):
        snapshot = Snapshot(self.work / "partner", Bundle(self.fixture), "partner")
        row = {**snapshot.rows[1], "delivery_id": snapshot.rows[0]["delivery_id"]}
        snapshot.replace(2, P2.json_bytes(row), repin=True)
        with self.assertRaisesRegex(Rejected, "^journal-partial$"):
            snapshot.project()
        snapshot.replace(2, P2.json_bytes(row) + b"\n", repin=True)
        with self.assertRaisesRegex(Rejected, "^delivery-record-duplicate$"):
            snapshot.project()
