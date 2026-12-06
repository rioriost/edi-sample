"""Synthetic verification tests; no Linux collector or Azure access required."""

from contextlib import redirect_stdout
from copy import deepcopy
from io import StringIO
import unittest
from unittest.mock import patch

from process_fence import P2, Rejected, main, verify
from test_watch import Fixture, sealed, uid, workspace
from watch import decode


A, B, BOOTSTRAP = "probe.service", "b-writer.service", "bootstrap.service"
HOST_A, HOST_B, HOST_BOOTSTRAP = (uid(i) for i in (101, 102, 103))
AT = Fixture.at


class Proof:
    def __init__(self, version=1):
        fixture = Fixture()
        hosts = {host: {"boot_id": uid(10 + i), "supervisor_invocation_id": uid(20 + i)}
                 for i, host in enumerate((HOST_A, HOST_B, HOST_BOOTSTRAP))}
        paths = {path: {unit: {"host_id": host, "cgroup": f"/edi.slice/{unit}"}}
                 for path, unit, host in (("tenant-a/probe", A, HOST_A), ("tenant-b/write", B, HOST_B),
                                          ("bootstrap", BOOTSTRAP, HOST_BOOTSTRAP))}
        self.scope = {
            "version": 1, "run_id": fixture.run_id, "plan_sha256": P2.digest(fixture.raw()),
            "start_utc": fixture.plan["start_utc"], "finish_by_utc": fixture.plan["finish_by_utc"],
            "sample_limit_s": fixture.plan["sample_limit_s"], "hosts": hosts, "paths": paths,
        }
        self.gate = {
            "version": 1, "run_id": fixture.run_id, "plan_sha256": self.scope["plan_sha256"],
            "ready_epoch": uid(51), "fence_epoch": uid(52), "ack_sha256": P2.digest(b"ack"),
            "guest_head_sha256": P2.digest(b"handoff"), "ack_at": AT(17),
            "fenced_at": AT(19), "handoff_at": AT(19.2), "inventory_before": AT(22),
            "final_from": AT(19.3), "final_to": AT(20.5),
        }
        self.evidence = {
            "version": version, "scope_sha256": P2.digest(P2.json_bytes(self.scope)), "gate": deepcopy(self.gate),
            "hosts": {host: {**identity, "launch_control": "durable-run-latch", "audit_from": AT(0),
                             "closed_at": AT(17.2), "held_through": AT(20.6), "pending_launches": 0}
                      for host, identity in hosts.items()},
            "units": {unit: {**item, "launch_count": 0, "ledger_committed_at": AT(18)}
                      for group in paths.values() for unit, item in group.items()},
        }
        self.launch(A, uid(31))

    def launch(self, unit, invocation, *, kernel_id=2**40 + 27):
        row = self.evidence["units"][unit]
        del row["ledger_committed_at"]
        row.update(launch_count=1, invocation_id=invocation,
                   terminal={"at": AT(18.5), "invocation_id": invocation,
                             "active_state": "inactive", "sub_state": "dead"},
                   ledger={"committed_at": AT(18.8), "writes_drained_at": AT(18.4),
                           "started": {"321:54321": AT(16), "321:54326": AT(17.1)},
                           "reaped": {"321:54321": AT(16.5), "321:54326": AT(18.1)}})
        if self.evidence["version"] == 1:
            row["cgroup_v2"] = {"at": AT(18.6), "populated": 0, "nr_descendants": 0}
        else:
            host = row["host_id"]
            identity = {**self.scope["hosts"][host], "host_id": host, "invocation_id": invocation,
                        "cgroup": row["cgroup"], "kernel_id": kernel_id}
            row["cgroup_removal"] = {
                "ownership": "supervisor-exclusive",
                "bound": {**identity, "at": AT(15)},
                "removed": {**identity, "at": AT(18.2), "operation": "cgroup-v2-rmdir", "result": 0,
                            "fence_epoch": self.gate["fence_epoch"], "ack_sha256": self.gate["ack_sha256"]},
            }

    def raws(self):
        return tuple(map(P2.json_bytes, (self.scope, self.gate, self.evidence)))

    def verify(self, *, pins=None, raw=None):
        raws = self.raws() if raw is None else raw
        pins = tuple(map(P2.digest, raws)) if pins is None else pins
        return verify(*raws, **dict(zip(("scope_sha256", "gate_sha256", "evidence_sha256"), pins)))


class ProcessFenceTests(unittest.TestCase):
    def setUp(self):
        for target in ("socket.getaddrinfo", "socket.create_connection", "subprocess.Popen"):
            self.enterContext(patch(target, side_effect=AssertionError("unexpected external action")))

    def test_complete_probe_fence_with_other_writers_unlaunched_or_separately_fenced(self):
        proof = Proof()
        receipt = proof.verify()
        self.assertEqual(receipt["status"], "process-fence-evidence-verified")
        self.assertEqual((receipt["fenced_units"], receipt["not_launched_units"]), (1, 2))
        self.assertEqual(receipt["guest_head_sha256"], proof.gate["guest_head_sha256"])
        proof.launch(B, uid(32))
        proof.launch(BOOTSTRAP, uid(33))
        self.assertEqual(proof.verify()["fenced_units"], 3)

    def test_rejects_unpinned_or_mismatched_gate(self):
        for binding, wrong in (("run_id", uid(777)), ("plan_sha256", "f" * 64), ("fence_epoch", uid(778)),
                               ("ack_sha256", "e" * 64), ("guest_head_sha256", "d" * 64),
                               ("fenced_at", AT(19.1)), ("final_from", AT(19.5)), ("final_to", AT(21))):
            with self.subTest(binding=binding):
                proof = Proof()
                before = tuple(map(P2.digest, proof.raws()))
                proof.evidence["gate"][binding] = wrong
                with self.assertRaisesRegex(Rejected, "^evidence-pin$"):
                    proof.verify(pins=before)
                with self.assertRaisesRegex(Rejected, "^evidence-binding$"):
                    proof.verify()

    def test_scope_pin_is_not_replaceable_and_covers_each_unit_in_a_path(self):
        proof = Proof()
        original_scope_pin = P2.digest(proof.raws()[0])
        proof.scope["paths"]["tenant-b/write"]["dispatch-b.service"] = {
            "host_id": HOST_B, "cgroup": "/edi.slice/dispatch-b.service",
        }
        proof.evidence["scope_sha256"] = P2.digest(proof.raws()[0])
        _, gate_pin, evidence_pin = map(P2.digest, proof.raws())
        with self.assertRaisesRegex(Rejected, "^scope-pin$"):
            proof.verify(pins=(original_scope_pin, gate_pin, evidence_pin))
        with self.assertRaisesRegex(Rejected, "^fields$"):
            proof.verify()  # Approved scope has a second B unit; its evidence is missing.

    def test_rejects_partial_coverage_and_foreign_host_or_invocation(self):
        cases = (
            (lambda p: p.scope["paths"].pop("bootstrap"), "fields"),
            (lambda p: p.evidence["units"].pop(B), "fields"),
            (lambda p: p.evidence["units"].update({"extra.service": {}}), "fields"),
            (lambda p: p.evidence["hosts"].pop(HOST_B), "fields"),
            (lambda p: p.evidence["hosts"][HOST_A].update(boot_id=uid(500)), "host-binding"),
            (lambda p: p.evidence["hosts"][HOST_A].update(supervisor_invocation_id=uid(500)), "host-binding"),
            (lambda p: p.evidence["units"][A].update(host_id=HOST_B), "unit-binding"),
            (lambda p: p.evidence["units"][A].update(cgroup=f"/other.slice/{A}"), "unit-binding"),
            (lambda p: p.evidence["units"][A]["terminal"].update(invocation_id=uid(500)), "unit-not-terminal"),
        )
        for case, (mutate, error) in enumerate(cases):
            with self.subTest(case=case):
                proof = Proof()
                mutate(proof)
                proof.evidence["scope_sha256"] = P2.digest(P2.json_bytes(proof.scope))
                with self.assertRaisesRegex(Rejected, f"^{error}$"):
                    proof.verify()

    def test_rejects_stale_incomplete_or_reopened_fence(self):
        cases = (
            (lambda p: p.gate.update(ack_at=AT(15)), "gate-window"),
            (lambda p: p.gate.update(final_to=AT(22)), "gate-window"),
            (lambda p: p.gate.update(fence_epoch=p.gate["ready_epoch"]), "gate-binding"),
            (lambda p: p.evidence["hosts"][HOST_B].update(audit_from=AT(1)), "closure-window"),
            (lambda p: p.evidence["hosts"][HOST_A].update(held_through=AT(20.4)), "closure-window"),
            (lambda p: p.evidence["hosts"][HOST_A].update(pending_launches=1), "launch-closure"),
            (lambda p: p.evidence["hosts"][HOST_A].update(launch_control="grouped-read"), "launch-closure"),
            (lambda p: p.evidence["units"][A]["terminal"].update(at=AT(17.1)), "unit-window"),
        )
        for case, (mutate, error) in enumerate(cases):
            with self.subTest(case=case):
                proof = Proof()
                mutate(proof)
                proof.evidence["gate"] = deepcopy(proof.gate)
                with self.assertRaisesRegex(Rejected, f"^{error}$"):
                    proof.verify()

    def test_process_names_absence_and_empty_or_nonterminal_group_do_not_substitute(self):
        for field, value, error in (
            ("terminal", None, "fields"),
            ("terminal", {"at": AT(18), "invocation_id": uid(31),
                          "active_state": "active", "sub_state": "running"}, "unit-not-terminal"),
            ("cgroup_v2", {"at": AT(18.6), "populated": 1, "nr_descendants": 0}, "cgroup-not-empty"),
            ("cgroup_v2", {"at": AT(18.6), "populated": 0, "nr_descendants": 1}, "cgroup-not-empty"),
            ("cgroup_v2", {"at": AT(18.6), "populated": False, "nr_descendants": 0}, "cgroup-not-empty"),
            ("cgroup_v2", {"at": AT(18.6), "absent": True}, "fields"),
        ):
            with self.subTest(field=field, value=value):
                proof = Proof()
                proof.evidence["units"][A][field] = value
                with self.assertRaisesRegex(Rejected, f"^{error}$"):
                    proof.verify()
        proof = Proof()
        proof.evidence["units"][A] = {"matching_process_names": []}
        with self.assertRaisesRegex(Rejected, "^unit-binding$"):
            proof.verify()

    def test_children_must_be_accounted_for_and_drained_before_fence(self):
        for change, error in (
            ({"reaped": {"321:54321": AT(16.5)}}, "child-ledger"),
            ({"reaped": {"321:54321": AT(16.5), "321:54326": AT(18.9)}}, "child-ledger"),
            ({"started": {"321:54321": AT(16), "321:54326": AT(17.3)}}, "child-ledger"),
            ({"writes_drained_at": AT(19.2)}, "unit-window"),
            ({"committed_at": AT(19.2)}, "unit-window"),
            ({"started": {}, "reaped": {}}, "probe-child-evidence"),
        ):
            with self.subTest(change=change):
                proof = Proof()
                proof.evidence["units"][A]["ledger"].update(change)
                with self.assertRaisesRegex(Rejected, f"^{error}$"):
                    proof.verify()

    def test_v2_removal_before_terminal_read_and_strict_version_split(self):
        v1, v2 = Proof(), Proof(version=2)
        self.assertNotIn("evidence_version", v1.verify())
        receipt = v2.verify()
        self.assertEqual(receipt["evidence_version"], 2)
        self.assertEqual((receipt["fenced_units"], receipt["not_launched_units"]), (1, 2))
        v2.launch(B, uid(32))  # The same kernel ID can denote different objects on distinct boots.
        self.assertEqual(v2.verify()["fenced_units"], 2)

        for proof, version in ((v1, 2), (v2, 1)):
            proof.evidence["version"] = version
            with self.assertRaisesRegex(Rejected, "^fields$"):
                proof.verify()
        for invalid_version in (2.0, True, 3):
            v2.evidence["version"] = invalid_version
            with self.assertRaisesRegex(Rejected, "^evidence-binding$"):
                v2.verify()

    def test_v2_requires_positive_matching_object_removal(self):
        cases = (
            ("removed", {"kernel_id": 41}, "cgroup-removal-binding"),
            ("bound", {"kernel_id": True}, "cgroup-removal-binding"),
            ("bound", {"kernel_id": 2**64}, "cgroup-removal-binding"),
            ("removed", {"boot_id": uid(500)}, "cgroup-removal-binding"),
            ("bound", {"supervisor_invocation_id": uid(500)}, "cgroup-removal-binding"),
            ("removed", {"host_id": HOST_B}, "cgroup-removal-binding"),
            ("removed", {"invocation_id": uid(500)}, "cgroup-removal-binding"),
            ("bound", {"cgroup": "/other.slice/probe.service"}, "cgroup-removal-binding"),
            ("removed", {"operation": "lookup"}, "cgroup-not-removed"),
            ("removed", {"result": -2}, "cgroup-not-removed"),  # ENOENT is not successful removal.
            ("removed", {"result": False}, "cgroup-not-removed"),
            ("removed", {"at": AT(17.1)}, "cgroup-removal-window"),
            ("removed", {"at": AT(18.6)}, "cgroup-removal-window"),
            ("bound", {"at": AT(-1)}, "cgroup-removal-window"),
            ("bound", {"at": AT(16.1)}, "child-ledger"),
        )
        for record, change, error in cases:
            with self.subTest(record=record, change=change):
                proof = Proof(version=2)
                proof.evidence["units"][A]["cgroup_removal"][record].update(change)
                with self.assertRaisesRegex(Rejected, f"^{error}$"):
                    proof.verify()

        for absent in (None, {"absent": True}, {"at": AT(18.2), "errno": "ENOENT"}):
            with self.subTest(absent=absent):
                proof = Proof(version=2)
                proof.evidence["units"][A]["cgroup_removal"]["removed"] = absent
                with self.assertRaisesRegex(Rejected, "^fields$"):
                    proof.verify()

    def test_v2_rejects_replayed_removal_even_with_a_new_pinned_gate(self):
        for field, value in (("fence_epoch", uid(500)), ("ack_sha256", P2.digest(b"later ack"))):
            with self.subTest(field=field):
                proof = Proof(version=2)
                proof.gate[field] = value
                proof.evidence["gate"] = deepcopy(proof.gate)
                with self.assertRaisesRegex(Rejected, "^cgroup-removal-gate$"):
                    proof.verify()

        proof = Proof(version=2)
        unit = "probe-other.service"
        item = {"host_id": HOST_A, "cgroup": f"/edi.slice/{unit}"}
        proof.scope["paths"]["tenant-a/probe"][unit] = item
        proof.evidence["scope_sha256"] = P2.digest(proof.raws()[0])
        proof.evidence["units"][unit] = {**item, "launch_count": 0, "ledger_committed_at": AT(18)}
        proof.launch(unit, uid(40))
        with self.assertRaisesRegex(Rejected, "^cgroup-removal-reuse$"):
            proof.verify()

    def test_v2_removal_does_not_replace_latch_terminal_or_drain(self):
        cases = (
            ("cgroup_removal", {"ownership": "writer-delegated"}, "cgroup-ownership"),
            ("terminal", {"active_state": "deactivating"}, "unit-not-terminal"),
            ("terminal", {"at": AT(19.1)}, "unit-window"),
            ("ledger", {"reaped": {"321:54321": AT(16.5)}}, "child-ledger"),
            ("ledger", {"writes_drained_at": None}, "timestamp"),
            ("ledger", {"writes_drained_at": AT(19.1)}, "unit-window"),
            ("ledger", {"committed_at": AT(18.4)}, "unit-window"),
        )
        for field, change, error in cases:
            with self.subTest(field=field, change=change):
                proof = Proof(version=2)
                proof.evidence["units"][A][field].update(change)
                with self.assertRaisesRegex(Rejected, f"^{error}$"):
                    proof.verify()
        proof = Proof(version=2)
        proof.evidence["hosts"][HOST_B]["held_through"] = AT(20.4)
        with self.assertRaisesRegex(Rejected, "^closure-window$"):
            proof.verify()

    def test_cli_sealed_inputs_and_strict_json(self):
        with workspace() as work:
            paths = [work / f"{name}.json" for name in ("scope", "gate", "evidence")]
            raws = Proof().raws()
            pins = tuple(map(P2.digest, raws))
            for path, raw in zip(paths, raws):
                sealed(path, raw)
            args = [*map(str, paths), *pins]
            with redirect_stdout(StringIO()) as output:
                self.assertEqual(main(args), 0)
            self.assertEqual(decode(output.getvalue().encode())["status"], "process-fence-evidence-verified")

            paths[2].unlink()
            duplicate = b'{"version":1,' + raws[2][1:]
            sealed(paths[2], duplicate)
            with redirect_stdout(StringIO()) as output:
                self.assertEqual(main([*args[:-1], P2.digest(duplicate)]), 1)
            self.assertEqual(decode(output.getvalue().encode())["step"], "evidence-json")

            paths[0].chmod(0o600)
            with redirect_stdout(StringIO()) as output:
                self.assertEqual(main(args), 1)
            self.assertEqual(decode(output.getvalue().encode())["step"], "sealed-file")


if __name__ == "__main__":
    unittest.main()
