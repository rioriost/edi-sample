"""Synthetic, standard-library checks; no Azure or pipeline invocation."""

from contextlib import contextmanager, redirect_stdout
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import io
import json
import os
from pathlib import Path
import secrets
import shutil
import unittest
from unittest.mock import patch
import uuid

import watch
from p2_evidence import Evidence, P2, config_fingerprint, fixture_key


HERE = Path(__file__).resolve().parent
START = datetime(2030, 1, 1, tzinfo=timezone.utc)


def uid(number):
    return str(uuid.UUID(int=number))


@contextmanager
def workspace():
    root = HERE / f".test-{secrets.token_hex(8)}"
    root.mkdir(mode=0o700)
    try:
        yield root
    finally:
        shutil.rmtree(root)


def sealed(path, raw):
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as stream:
        stream.write(raw)
    path.chmod(0o400)


class Fixture:
    def __init__(self, subscription=None):
        subscription = subscription or uid(702)
        scope = f"/subscriptions/{subscription}/resourceGroups/{watch.GROUP}"
        cluster = "azhdp3edihaabcdefghijklm"
        self.cfg = {
            "tenant": "a", "db_host": f"{cluster}.rw.sample.japaneast.horizondb.azure.com",
            "db_ip": "10.0.0.4", "blob_ip": "10.0.0.5", "bus_ip": "10.0.0.6",
            "storage_account": "stp3edihaabcdefghijklm",
            "bus_host": f"sb-edi-horizondb-p3-edi-ha-{subscription[:8]}.z12.servicebus.azure.net",
            **{key: uid(i) for i, key in enumerate(sorted(k for k in P2.FIELDS if k.endswith("_id")), 1)},
        }
        self.plan = {
            "version": 1, "run_id": uid(703),
            "cluster_id": f"{scope}/providers/Microsoft.HorizonDb/clusters/{cluster}",
            "config_sha256": config_fingerprint(self.cfg), "start_utc": watch.wall_text(START),
            "request_by_utc": self.at(10), "finish_by_utc": self.at(25), "sample_limit_s": 5,
        }
        self.run_id = self.plan["run_id"]
        self.route = {
            "writer": {
                "fqdn": self.cfg["db_host"], "ip": self.cfg["db_ip"],
                "private_endpoint_id": (
                    f"{scope}/providers/Microsoft.Network/privateEndpoints/pe-edi-horizondb-p3-edi-ha-db"
                ),
            },
            "db_tls": "TLSv1.3",
        }
        self.p2 = Evidence("a")
        nodes = [{"id": f"{self.plan['cluster_id']}/pools/defaultpool/nodes/nd-{zone}", "zone": zone, "role": role}
                 for zone, role in (("2", "writer"), ("1", "reader"))]
        reversal = {"request_id": uid(704), "lro_http_status": 200, "lro_status": "Succeeded",
                    "writer": self.route["writer"],
                    "nodes": [{**node, "role": "reader" if node["role"] == "writer" else "writer"} for node in nodes]}
        acks = [self.ack(i) for i in range(1, 4)]
        final = {
            "sql": {row["key"]: row["sql"] for row in acks},
            "blobs": [row["blob_sha256"] for row in acks],
            "broker": [{**{k: row["broker"][0][k] for k in ("message_id", "sha256")}, "sequence": row["sequence"]}
                       for row in acks],
            "dispatch": [row["dispatch"][0] for row in acks],
            "partner": [row["partner"][0] for row in acks],
            "queue": {"active": 0, "dead_letter": 0},
        }
        self.events = [
            ("ready", 0, {**self.route, "nodes": nodes, "inventory": deepcopy(watch.EMPTY)}),
            ("begin", 1, self.begin(1, 1)),
            ("ack", 3, acks[0]),
            ("begin", 5, self.begin(2, 2)),
            ("request", 6, {"method": "POST", "path": f"{self.plan['cluster_id']}/failover", "api_version": watch.API,
                            "mode": "planned", "http_status": 202, "request_id": uid(704)}),
            ("transient", 8, self.transient(2)),
            ("begin", 9, self.begin(2, 3, "apply")),
            ("reversal", 12, reversal),
            ("ack", 14, acks[1]),
            ("begin", 15, self.begin(3, 4)),
            ("ack", 17, acks[2]),
            ("final", 18, {**self.route, "inventory": final}),
        ]
        # Keep each source independent so tests can model drift.
        self.events = [(kind, t, deepcopy(data)) for kind, t, data in self.events]

    @staticmethod
    def at(offset):
        return watch.wall_text(START + timedelta(seconds=offset))

    def key(self, ordinal):
        return fixture_key(self.run_id, ordinal)

    def begin(self, ordinal, number, resume="ingress"):
        return {**self.route, "attempt": number, "key": self.key(ordinal), "resume": resume}

    def snapshot(self, key, *, state, delivery_id=None):
        applied = state == "applied"
        return {
            "inbox": [self.p2.role, state, self.p2.raw_sha256(key), int(applied), True],
            "order": [self.p2.role, key, 2, 125, 250, "JPY"] if applied else None,
            "effects": [[self.p2.role, "create_order", key]] if applied else [], "conflicts": 0,
            "outbox": [self.p2.role, delivery_id is not None, self.p2.outbox_hash(key)] if applied else None,
            "audit": ["applied", "received"] if applied else ["received"],
            "consumers": [[self.p2.role, "delivery"]] if delivery_id else [],
            "delivery": [self.p2.role, "transport_confirmed"] if delivery_id else None,
            "attempt": [self.p2.role, delivery_id] if delivery_id else None,
            "acks": {"transport": True, "functional": True} if delivery_id else {},
        }

    def ack(self, ordinal):
        key, delivery_id = self.key(ordinal), uid(710 + ordinal)
        message_id, body = self.p2.broker_event(key)
        bus = {"message_id": message_id, "sha256": P2.digest(body)}
        partner = {"delivery_id": delivery_id, "sha256": self.p2.outbox_hash(key)}
        return {
            "key": key, "sql": self.snapshot(key, state="applied", delivery_id=delivery_id),
            "blob_sha256": self.p2.raw_sha256(key), "sequence": ordinal,
            "broker": [{"stage": "send-started", **bus}, {"stage": "sent", **bus},
                       {"stage": "received", **bus, "sequence": ordinal, "count": 0, "locked_until": 1893456060},
                       {"stage": "completed"}],
            "dispatch": [{"stage": "dispatch-started", **partner}], "partner": [partner],
            "functional_ack": {"delivery_id": delivery_id, "auth": "partner", "http_status": 204},
        }

    def transient(self, ordinal):
        key = self.key(ordinal)
        return {"key": key, "at_stage": "ingress", "sqlstate": "08006",
                "sql": self.snapshot(key, state="pending"), "blob_sha256": self.p2.raw_sha256(key),
                "broker": [], "dispatch": [], "partner": []}

    def raw(self):
        return P2.json_bytes(self.plan)

    def stream(self):
        previous = P2.digest(self.raw())
        for kind, offset, data in self.events:
            row = P2.json_bytes({"type": kind, "at": self.at(offset), "previous_sha256": previous, "data": data})
            previous = P2.digest(row)
            yield offset, row

    def paths(self, work):
        records = work / "records"
        records.mkdir(mode=0o700)
        plan, config = work / "plan.json", work / "config.json"
        sealed(plan, self.raw())
        sealed(config, P2.json_bytes(self.cfg))
        return plan, config, records

    def feed(self):
        verifier = watch.Watch(self.raw(), self.cfg)
        for _, row in self.stream():
            verifier.feed(row)
        return verifier.receipt


class WatchTests(unittest.TestCase):
    def test_exact_convergence_across_failover_including_verified_pending_resume(self):
        result = Fixture().feed()
        self.assertEqual((result["acknowledged_orders"], result["attempts"], result["verified_transients"]), (3, 4, 1))
        self.assertEqual((result["cutover_ack_bracket_ms"], result["max_sampled_ack_interval_ms"]), (14000, 11000))
        self.assertEqual(result["reconciled"], {"effects": 3, "publications": 3, "deliveries": 3})

    def test_healthy_cutover_does_not_require_a_transient(self):
        fixture = Fixture()
        fixture.events[5:7] = [("ack", 10, fixture.ack(2))]
        fixture.events.pop(7)  # Previous key completed during the control-plane window.
        fixture.events[7] = ("begin", 15, fixture.begin(3, 3))
        self.assertEqual(fixture.feed()["verified_transients"], 0)

    def test_rejects_bad_request_correlation_role_churn_or_endpoint_drift(self):
        for index, field, value in (
            (4, "method", "GET"), (4, "mode", "forced"), (7, "request_id", uid(705)),
            (7, "nodes", Fixture().events[0][2]["nodes"]), (7, "writer", {}),
            (9, "writer", {}),
        ):
            with self.subTest(index=index, field=field):
                fixture = Fixture()
                fixture.events[index][2][field] = value
                with self.assertRaises(watch.Rejected):
                    fixture.feed()
        fixture = Fixture()
        fixture.events.insert(5, ("request", 7, fixture.events[4][2]))
        with self.assertRaisesRegex(watch.Rejected, "failover-request"):
            fixture.feed()

    def test_neither_a_resumed_key_nor_an_inflight_ack_counts_as_fresh_recovery(self):
        fixture = Fixture()
        fixture.events[6] = ("begin", 12.5, fixture.events[6][2])
        fixture.events[6:8] = reversed(fixture.events[6:8])
        final = fixture.events[-1][2]["inventory"]
        del final["sql"][fixture.key(3)]
        for name in ("blobs", "broker", "dispatch", "partner"):
            final[name].pop()
        del fixture.events[9:11]
        with self.assertRaisesRegex(watch.Rejected, "ack-bracket"):
            fixture.feed()

    def test_never_admits_unknown_egress_or_reposts_a_pending_ingress(self):
        for value in (("at_stage", "publish"), ("at_stage", "dispatch"), ("sqlstate", "28P01"),
                      ("broker", [{"stage": "send-started"}]), ("dispatch", [{"stage": "dispatch-started"}]),
                      ("partner", [{"delivery_id": uid(800)}])):
            fixture = Fixture()
            fixture.events[5][2][value[0]] = value[1]
            with self.subTest(value=value), self.assertRaisesRegex(watch.Rejected, "unsafe-resume"):
                fixture.feed()
        fixture = Fixture()
        fixture.events[6][2]["resume"] = "ingress"
        with self.assertRaisesRegex(watch.Rejected, "attempt-sequence"):
            fixture.feed()

    def test_apply_ambiguity_can_only_advance_after_exact_unpublished_commit(self):
        fixture = Fixture()
        key = fixture.key(2)
        transient = {**fixture.transient(2), "at_stage": "apply", "sql": fixture.snapshot(key, state="applied")}
        fixture.events[9][2]["attempt"] = 5
        fixture.events[7:7] = [("transient", 10, transient), ("begin", 11, fixture.begin(2, 4, "publish"))]
        self.assertEqual(fixture.feed()["verified_transients"], 2)
        fixture.events[7][2]["sql"]["outbox"][1] = True
        with self.assertRaises(P2.Failure):
            fixture.feed()

    def test_rejects_loss_duplicate_effects_or_broker_and_partner_drift(self):
        for mutate in (
            lambda f: f.events[8][2]["sql"]["effects"].append(["edi_tenant_a", "create_order", f.key(2)]),
            lambda f: f.events[8][2]["broker"][2].update(count=1),
            lambda f: f.events[8][2]["broker"].insert(1, f.events[8][2]["broker"][0]),
            lambda f: f.events[8][2]["dispatch"].append(f.events[8][2]["dispatch"][0]),
            lambda f: f.events[8][2]["partner"].append(f.events[8][2]["partner"][0]),
            lambda f: f.events[8][2]["functional_ack"].update(auth="tenant"),
            lambda f: f.events[-1][2]["inventory"]["sql"].pop(f.key(1)),
            lambda f: f.events[-1][2]["inventory"]["queue"].update(dead_letter=1),
        ):
            fixture = Fixture()
            mutate(fixture)
            with self.subTest(mutation=mutate.__code__.co_firstlineno), self.assertRaises((watch.Rejected, P2.Failure)):
                fixture.feed()

    def test_rejects_unscoped_config_and_duplicate_p2_identities(self):
        for change in ({"db_host": "other.rw.sample.japaneast.horizondb.azure.com"},
                       {"db_client_id": uid(1), "other_db_client_id": uid(1)},
                       {"blob_ip": "8.8.8.8"}):
            with self.subTest(change=change), workspace() as work, redirect_stdout(io.StringIO()) as out:
                fixture = Fixture()
                fixture.cfg.update(change)
                fixture.plan["config_sha256"] = config_fingerprint(fixture.cfg)
                self.assertEqual(watch.main(["verify", *map(str, fixture.paths(work))]), 1)
                self.assertEqual(json.loads(out.getvalue())["status"], "rejected")

    def test_cli_sealed_and_chained_receipt_and_tamper(self):
        fixture = Fixture()
        with workspace() as work:
            plan, config, records = fixture.paths(work)
            for n, (_, row) in enumerate(fixture.stream(), 1):
                sealed(records / watch.record_name(n), row)
            args = ["verify", str(plan), str(config), str(records)]
            with (
                redirect_stdout(io.StringIO()) as out,
                patch("socket.getaddrinfo", side_effect=AssertionError("unexpected network")),
                patch("subprocess.Popen", side_effect=AssertionError("unexpected subprocess")),
            ):
                self.assertEqual(watch.main(args), 0)
            self.assertEqual(json.loads(out.getvalue())["final_record_sha256"], P2.digest(row))
            first = records / watch.record_name(1)
            raw = first.read_bytes()
            first.unlink()
            sealed(first, raw + b"\n")
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(watch.main(args), 1)
            self.assertEqual(json.loads(out.getvalue())["step"], "record-chain")

    def test_live_watch_waits_for_pre_ack_readiness_then_tracks_stream_to_final(self):
        for tamper in (False, True):
            fixture = Fixture()
            with self.subTest(tamper=tamper), workspace() as work:
                _, _, records = fixture.paths(work)
                events = iter(enumerate(fixture.stream(), 1))
                now = START - timedelta(seconds=1)
                announced = []

                def publish(_):
                    nonlocal now
                    number, (at, raw) = next(events)
                    if number == 5:
                        self.assertEqual([x["status"] for x in announced], ["ready"])
                        if tamper:
                            first = records / watch.record_name(1)
                            original = first.read_bytes()
                            first.unlink()
                            sealed(first, original + b"\n")
                    now = START + timedelta(seconds=at)
                    sealed(records / watch.record_name(number), raw)

                with watch.evidence_directory(records) as fd:
                    def collect():
                        return watch.Watch(fixture.raw(), fixture.cfg).read(
                            fd, follow=True, notify=announced.append, clock=lambda: now, sleep=publish)

                    if tamper:
                        with self.assertRaisesRegex(watch.Rejected, "record-changed"):
                            collect()
                    else:
                        self.assertEqual(collect()["status"], "verified-local-receipt")

    def test_live_watch_with_no_observations_stops_at_cutoff(self):
        fixture = Fixture()
        with workspace() as work:
            _, _, records = fixture.paths(work)
            now = START - timedelta(seconds=1)

            def advance(_):
                nonlocal now
                now += timedelta(seconds=1)

            with watch.evidence_directory(records) as fd, self.assertRaisesRegex(watch.Rejected, "sample-cutoff"):
                watch.Watch(fixture.raw(), fixture.cfg).read(fd, follow=True, clock=lambda: now, sleep=advance)


if __name__ == "__main__":
    unittest.main()
