"""Synthetic, independent inventory artifacts and end-to-end gate checks."""

import base64
from contextlib import redirect_stdout
from copy import deepcopy
import io
import json
import unittest
from unittest.mock import patch

import inventory
from p2_evidence import P2, config_fingerprint
from sql_reads import SqlReads
from test_watch import Fixture, sealed, uid, workspace
import watch


def b64(raw):
    return base64.b64encode(raw).decode("ascii")


SQL_OBSERVER = {"client_id": uid(130), "object_id": uid(131)}
DATA_OBSERVERS = {"blob": {"client_id": uid(133), "object_id": uid(134)},
                  "bus": {"client_id": uid(135), "object_id": uid(136)}}


def fill_sql_tables(tables, role, key, snap):
    ref = [role, "order-v1", key]
    for table, field in inventory.SCALAR.items():
        if snap[field] is not None:
            tables[table].append(ref + snap[field][1:])
    tables["effect_ledger"] += [ref + effect[1:] for effect in snap["effects"]]
    tables["audit"] += [ref + [event] for event in reversed(snap["audit"])]
    tables["consumer_ledger"] += [ref + consumer[1:] for consumer in snap["consumers"]]
    tables["ack"] += [ref + [kind, accepted] for kind, accepted in snap["acks"].items()]


class Bundle:
    def __init__(self, fixture, phase="final"):
        self.fixture = fixture
        is_final = phase == "final"
        capture = fixture.at(18 if is_final else 0)
        opened = fixture.at(17.1 if is_final else 0)
        role = fixture.p2.role
        observer = fixture.plan.get("sql_observer")
        login = f"edi_observer_{fixture.cfg['tenant']}" if observer else role
        tables = {table: [] for table in P2.TABLES}
        manifests, reads, accepts, dispatch, partner = [], [], [], [], []
        for i, t in enumerate((2, 13, 16) if is_final else (), 1):
            entry = fixture.ack(i)
            key, sql = entry["key"], entry["sql"]
            fill_sql_tables(tables, role, key, sql)
            body = P2.json_bytes(fixture.p2.order(key))
            tag = f'"0x8DE0{i}"'
            blob = {"name": entry["blob_sha256"], "etag": tag}
            manifests.append({**blob, "size": len(body), "kind": "BlockBlob"})
            reads.append({**blob, "body_b64": b64(body), "http_status": 206,
                          "if_match": tag, "at": fixture.at(17.3)})
            message_id, body = fixture.p2.broker_event(key)
            accepts.append({
                "message_id": message_id, "body_b64": b64(body), "sequence": entry["sequence"], "body_type": "DATA",
                "enqueued_at": fixture.at(t), "peeked_at": fixture.at(t + 0.1),
            })
            dispatch.extend(entry["dispatch"])
            partner.extend(entry["partner"])
        q = {"at": opened, "metrics": inventory.METRICS.copy(), "peek": {"active": [], "dead_letter": []}}
        self.artifacts = {
            "sql": {**fixture.route, "result": {
                "session": {"database": "edi_p2", "user": login, "session_user": login, "scope": role,
                            "server_major": 17, "read_only": True, "tls": "TLSv1.3",
                            "row_security": dict.fromkeys(P2.TABLES, True)},
                "tables": tables,
            }},
            "blob": {
                "before": {"at": opened, "items": list(reversed(manifests)), "next": None},
                "reads": reads, "after": {"at": capture, "items": deepcopy(manifests), "next": None},
            },
            "queue": {"before": q, "after": {**deepcopy(q), "at": capture}},
            "provider": accepts,
            "dispatch": b"".join(P2.json_bytes(row) + b"\n" for row in dispatch),
            "partner": b"".join(P2.json_bytes(row) + b"\n" for row in partner),
        }
        self.metadata = {
            "version": fixture.plan["version"], "plan_sha256": P2.digest(fixture.raw()), "phase": phase,
            "fence": {"epoch": uid(809 if is_final else 808), "from": opened, "to": capture},
            "sources": {
                name: {"observer_id": uid(900 + i), "scope": scope, "captured_at": capture}
                for i, (name, scope) in enumerate(
                    inventory.scopes(fixture.cfg, fixture.route["writer"], fixture.run_id,
                                     sql_observer=observer, data_observers=fixture.plan.get("data_observers")).items()
                )
            },
        }

    @property
    def tables(self):
        return self.artifacts["sql"]["result"]["tables"]

    def seal(self, path):
        path.mkdir(mode=0o700)
        manifest = deepcopy(self.metadata)
        for kind, value in self.artifacts.items():
            raw = value if isinstance(value, bytes) else P2.json_bytes(value)
            manifest["sources"][kind]["sha256"] = P2.digest(raw)
            sealed(path / inventory.FILES[kind], raw)
        raw = P2.json_bytes(manifest)
        sealed(path / "manifest.json", raw)
        return P2.digest(raw)

    def produce(self, path):
        pin = self.seal(path)
        with watch.evidence_directory(path) as fd:
            return inventory.produce(self.fixture.raw(), self.fixture.cfg, fd, pin)


def merge(fixture, produced, index):
    kind, at, old = fixture.events[index]
    assert kind == produced["type"] and fixture.at(at) == produced["at"]
    data = produced["data"]
    if kind == "ready":
        data = {**data, "nodes": old["nodes"]}
    fixture.events[index] = (kind, at, data)


class InventoryTests(unittest.TestCase):
    def test_v2_inventory_binds_sql_observer_session_and_both_identity_ids(self):
        fixture = Fixture()
        fixture.plan.update(version=2, sql_observer=SQL_OBSERVER.copy())
        with workspace() as work:
            valid = Bundle(fixture)
            receipt = valid.produce(work / "valid")
            self.assertEqual(receipt["provenance"]["sources"]["sql"]["scope"], {
                **SQL_OBSERVER, "writer": fixture.route["writer"], "database": "edi_p2",
                "login": "edi_observer_a",
            })
            self.assertEqual(list(receipt["data"]["inventory"]["sql"]), [fixture.key(i) for i in range(1, 4)])

            for name, changes, reason in (
                ("writer-session", {"user": "edi_tenant_a", "session_user": "edi_tenant_a"}, "sql-session"),
                ("set-role", {"user": "edi_observer_a", "session_user": "edi_tenant_a"}, "sql-session"),
                ("other-tenant", {"scope": "edi_tenant_b"}, "sql-session"),
                ("wrong-identity", {"object_id": uid(132)}, "source-binding"),
                ("writer-identity", {"client_id": fixture.cfg["db_client_id"]}, "source-binding"),
            ):
                with self.subTest(case=name):
                    bundle = Bundle(fixture)
                    if reason == "sql-session":
                        bundle.artifacts["sql"]["result"]["session"].update(changes)
                    else:
                        bundle.metadata["sources"]["sql"]["scope"].update(changes)
                    with self.assertRaisesRegex(watch.Rejected, f"^{reason}$"):
                        bundle.produce(work / name)

            downgraded = Bundle(fixture, "ready")
            downgraded.metadata["version"] = 1
            with self.assertRaisesRegex(watch.Rejected, "^manifest-binding$"):
                downgraded.produce(work / "downgraded")

    def test_v2_rejects_reuse_of_existing_identity_before_accepting_an_inventory(self):
        fixture = Fixture()
        fixture.plan.update(version=2, sql_observer={**SQL_OBSERVER, "client_id": fixture.cfg["db_client_id"]})
        with workspace() as work, self.assertRaisesRegex(watch.Rejected, "^plan-sql-observer$"):
            Bundle(fixture).produce(work / "bundle")

    def test_scoped_plan_binds_independent_blob_and_bus_sources(self):
        fixture = Fixture()
        fixture.plan.update(version=2, sql_observer=SQL_OBSERVER, data_observers=deepcopy(DATA_OBSERVERS))
        with workspace() as work:
            for phase in ("ready", "final"):
                with self.subTest(phase=phase):
                    bundle = Bundle(fixture, phase)
                    sources = bundle.produce(work / phase)["provenance"]["sources"]
                    self.assertEqual(sources["blob"]["scope"]["object_id"], DATA_OBSERVERS["blob"]["object_id"])
                    self.assertEqual(sources["provider"]["scope"]["client_id"], DATA_OBSERVERS["bus"]["client_id"])
                    self.assertEqual(sources["queue"]["scope"]["peek_identity"], DATA_OBSERVERS["bus"])
            for kind, untrusted in (
                ("blob", {"client_id": fixture.cfg["raw_reader_client_id"]}),
                ("provider", {"client_id": fixture.cfg["receiver_client_id"]}),
                ("queue", {"peek_identity": DATA_OBSERVERS["blob"]}),
            ):
                with self.subTest(kind=kind):
                    bundle = Bundle(fixture)
                    bundle.metadata["sources"][kind]["scope"].update(untrusted)
                    with self.assertRaisesRegex(watch.Rejected, "^source-binding$"):
                        bundle.produce(work / kind)
            for name, value in (("app-reader", fixture.cfg["raw_reader_client_id"]),
                                ("sql", SQL_OBSERVER["client_id"]), ("blob", DATA_OBSERVERS["blob"]["object_id"])):
                fixture.plan["data_observers"]["bus"]["object_id"] = value
                with self.subTest(overlap=name), self.assertRaisesRegex(watch.Rejected, "^plan-data-observers$"):
                    Bundle(fixture).produce(work / f"overlap-{name}")

    def test_v2_cannot_open_sql_with_the_legacy_writer_token_path(self):
        fixture = Fixture()
        fixture.cfg.update(db_ip="10.66.0.68", blob_ip="10.66.0.69", bus_ip="10.66.0.70")
        fixture.plan.update(version=2, sql_observer=SQL_OBSERVER.copy(),
                            config_sha256=config_fingerprint(fixture.cfg))
        with patch.object(P2, "Sql") as legacy, self.assertRaisesRegex(watch.Rejected, "^legacy-sql-plan$"):
            SqlReads(fixture.raw(), fixture.cfg, None, None, None)
        legacy.assert_not_called()

    def test_sealed_empty_and_nonempty_inventories_feed_the_existing_watch(self):
        fixture = Fixture()
        with (
            workspace() as work,
            patch("socket.getaddrinfo", side_effect=AssertionError("unexpected network")),
            patch("subprocess.Popen", side_effect=AssertionError("unexpected subprocess")),
        ):
            plan, config, records = fixture.paths(work)
            for phase, index in (("ready", 0), ("final", -1)):
                source = work / phase
                pin = Bundle(fixture, phase).seal(source)
                with redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(inventory.main([str(plan), str(config), str(source), pin]), 0)
                result = json.loads(out.getvalue())
                self.assertEqual(result["provenance"]["manifest_sha256"], pin)
                self.assertEqual(set(result["provenance"]["sources"]), set(inventory.FILES))
                self.assertNotIn("body_b64", out.getvalue())
                merge(fixture, result, index)
            for index, (_, raw) in enumerate(fixture.stream(), 1):
                sealed(records / watch.record_name(index), raw)
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(watch.main(["verify", str(plan), str(config), str(records)]), 0)
            self.assertEqual(json.loads(out.getvalue())["reconciled"], {
                "effects": 3, "publications": 3, "deliveries": 3,
            })

    def test_audit_and_provider_counts_are_not_receipts(self):
        cases = (
            lambda b: b.tables.update(audit=6),
            lambda b: b.tables["audit"][0].__setitem__(3, b.tables["audit"][1][3]),
            lambda b: b.artifacts.update(provider={"message_count": 3}),
            lambda b: b.artifacts["provider"][0].update(body_b64=b.artifacts["provider"][1]["body_b64"]),
            lambda b: b.artifacts["provider"][0].update(sequence=b.artifacts["provider"][1]["sequence"]),
            lambda b: b.artifacts["provider"][0].update(enqueued_at=b.fixture.at(-1)),
        )
        for mutate in cases:
            with self.subTest(case=mutate.__code__.co_firstlineno), workspace() as work:
                bundle = Bundle(Fixture())
                mutate(bundle)
                with self.assertRaises((watch.Rejected, P2.Failure)):
                    bundle.produce(work / "bundle")

    def test_provider_sequence_must_match_watch_ack_even_with_equal_counts_and_bytes(self):
        fixture = Fixture()
        bundle = Bundle(fixture)
        bundle.artifacts["provider"][0]["sequence"] = 44
        with workspace() as work:
            merge(fixture, bundle.produce(work / "final"), -1)
            with self.assertRaisesRegex(watch.Rejected, "reconciliation"):
                fixture.feed()

    def test_sql_rejects_unscoped_extra_duplicate_or_hidden_rows(self):
        cases = (
            lambda b: b.tables["effect_ledger"][0].__setitem__(2, "foreign-synthetic-key"),
            lambda b: b.tables["audit"][0].__setitem__(1, "other-agreement"),
            lambda b: b.tables["orders"].append(b.tables["orders"][0]),
            lambda b: b.tables["effect_ledger"].pop(),
            lambda b: b.tables["inbox"].extend([b.tables["inbox"][0]] * inventory.CAP),
            lambda b: b.artifacts["sql"]["result"]["session"]["row_security"].update(audit=False),
            lambda b: b.artifacts["sql"]["result"]["session"].update(tls="TLSv1.2"),
        )
        for mutate in cases:
            with self.subTest(case=mutate.__code__.co_firstlineno), workspace() as work:
                bundle = Bundle(Fixture())
                mutate(bundle)
                with self.assertRaises((watch.Rejected, P2.Failure)):
                    bundle.produce(work / "bundle")

    def test_resume_read_requires_unpublished_exactly_applied_final_fixture(self):
        f = Fixture()
        b = Bundle(f)
        key = f.key(3)
        for table in ("consumer_ledger", "delivery", "delivery_attempt", "ack"):
            b.tables[table][:] = [row for row in b.tables[table] if row[2] != key]
        b.tables["outbox"][-1][3] = False
        value = b.artifacts["sql"]["result"]
        rows = inventory.sql_inventory(value, f.p2, f.run_id, current=(key, "applied"))
        self.assertEqual(list(rows), [f.key(i) for i in (1, 2, 3)])
        self.assertIs(rows[key]["outbox"][1], False)
        with self.assertRaises((watch.Rejected, P2.Failure)):
            inventory.sql_inventory(value, f.p2, f.run_id, current=(f.key(2), "applied"))
        b.tables["outbox"][-1][3] = True
        with self.assertRaises((watch.Rejected, P2.Failure)):
            inventory.sql_inventory(value, f.p2, f.run_id, current=(key, "applied"))

    def test_blob_requires_closed_listing_conditional_read_and_unchanged_etag(self):
        cases = (
            lambda b: b.artifacts["blob"]["before"].update(next="continuation"),
            lambda b: b.artifacts["blob"]["before"]["items"].pop(),
            lambda b: b.artifacts["blob"]["after"]["items"][0].update(etag='"0x1234"'),
            lambda b: b.artifacts["blob"]["reads"][0].update(if_match='"0xABCD"'),
            lambda b: b.artifacts["blob"]["reads"][0].update(at=b.fixture.at(16)),
            lambda b: b.artifacts["blob"]["reads"][0].update(body_b64=b.artifacts["blob"]["reads"][1]["body_b64"]),
        )
        for mutate in cases:
            with self.subTest(case=mutate.__code__.co_firstlineno), workspace() as work:
                bundle = Bundle(Fixture())
                mutate(bundle)
                with self.assertRaises(watch.Rejected):
                    bundle.produce(work / "bundle")

    def test_zero_counter_cannot_hide_a_message_or_unfinished_journal_line(self):
        cases = (
            lambda b: b.artifacts["queue"]["before"]["peek"]["dead_letter"].append({"sequence": 2}),
            lambda b: b.artifacts["queue"]["after"]["metrics"].update(scheduled=1),
            lambda b: b.artifacts.update(partner=b.artifacts["partner"] + b'{"incomplete":'),
            lambda b: b.artifacts.update(dispatch=b.artifacts["dispatch"] + b.artifacts["dispatch"]),
        )
        for mutate in cases:
            with self.subTest(case=mutate.__code__.co_firstlineno), workspace() as work:
                bundle = Bundle(Fixture())
                mutate(bundle)
                with self.assertRaises(watch.Rejected):
                    bundle.produce(work / "bundle")

    def test_requires_distinct_in_scope_sources_equal_to_independent_manifest_pin(self):
        fixture = Fixture()
        with workspace() as work:
            final = work / "final"
            pin = Bundle(fixture).seal(final)
            with watch.evidence_directory(final) as fd:
                with self.assertRaisesRegex(watch.Rejected, "manifest-pin"):
                    inventory.produce(fixture.raw(), fixture.cfg, fd, "3" * 64)
                path = final / inventory.FILES["provider"]
                raw = path.read_bytes()
                path.unlink()
                sealed(path, raw + b"\n")
                with self.assertRaisesRegex(watch.Rejected, "source-pin"):
                    inventory.produce(fixture.raw(), fixture.cfg, fd, pin)
            duplicate = Bundle(fixture)
            queue_observer = duplicate.metadata["sources"]["queue"]["observer_id"]
            duplicate.metadata["sources"]["provider"]["observer_id"] = queue_observer
            with self.assertRaisesRegex(watch.Rejected, "source-binding"):
                duplicate.produce(work / "duplicate")
            stale = Bundle(fixture)
            stale.metadata["sources"]["sql"]["captured_at"] = fixture.at(6)
            with self.assertRaisesRegex(watch.Rejected, "source-binding"):
                stale.produce(work / "stale")


if __name__ == "__main__":
    unittest.main()
