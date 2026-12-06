import base64
import importlib.util
import json
import subprocess
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


spec = importlib.util.spec_from_file_location("ha_guest", Path(__file__).parents[1] / "scripts" / "guest.py")
guest = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guest)

SOURCE = "azhdp3ha1234567890123.rw.sql-stamp.japaneast.horizondb.azure.com"
TARGET = "azhdp3restore1234567890123.rw.sql-stamp.japaneast.horizondb.azure.com"
CLIENT = "c1111111-1111-1111-1111-111111111111"
PRINCIPAL = "d2222222-2222-2222-2222-222222222222"
FIXTURE = "f3333333-3333-3333-3333-333333333333"
TLS = b"SSL connection (protocol: TLSv1.3, cipher: TLS_AES_256_GCM_SHA384, compression: off)\n"
BEFORE = "2026-11-28T07:00:00.111111Z"
AFTER = "2026-11-28T07:00:05.111111Z"
PRIOR = {
    "mode": "seed", "status": "pass", "version": 1, "tls": "TLSv1.3",
    "source_fqdn": SOURCE, "source_ip": "10.65.0.68", "fixture_id": FIXTURE,
    "before_utc": BEFORE, "post_commit_utc": "2026-11-28T07:00:00.222222Z",
    "restore_point_utc": "2026-11-28T07:00:02Z", "after_utc": AFTER,
    "before_rows": 1, "after_rows": 1, "watch_rows": 0, "balance": 0, "aggregate_count": 2,
}


def state(count, *, after=True):
    return {
        "before_rows": 1, "after_rows": int(after), "watch_rows": count, "balance": count,
        "aggregate_count": 1 + int(after) + count, "before_utc": BEFORE, "after_utc": AFTER if after else None,
        "first_id": 1 if count else None, "last_id": count or None, "effect_sum": count,
        "wrong_markers": 0, "wrong_operations": 0, "balance_rows": 1,
    }


class FixtureTests(unittest.TestCase):
    def test_scoped_name_ip_and_independent_dns_match(self):
        self.assertTrue(guest.valid_endpoint(SOURCE, "10.65.0.68"))
        self.assertTrue(guest.valid_endpoint(TARGET, "10.65.0.69", target=True))
        for fqdn, ip in [(TARGET, "10.65.0.68"), (SOURCE, "10.65.0.128"),
                         (SOURCE, "10.65.0.068"), (SOURCE + ".", "10.65.0.68")]:
            with self.subTest(fqdn=fqdn, ip=ip):
                self.assertFalse(guest.valid_endpoint(fqdn, ip))
        with patch.object(guest, "execute", return_value=subprocess.CompletedProcess(
            [], 0, b"10.65.0.68 STREAM x\n10.65.0.68 DGRAM x\n", b""
        )):
            guest.verify_dns(SOURCE, "10.65.0.68")
            with self.assertRaisesRegex(guest.FixtureError, "private-dns"):
                guest.verify_dns(SOURCE, "10.65.0.69")
        with patch.object(guest, "execute", return_value=subprocess.CompletedProcess(
            [], 0, b"10.65.0.68 STREAM x\n10.65.0.69 STREAM x\n", b""
        )):
            with self.assertRaisesRegex(guest.FixtureError, "private-dns"):
                guest.verify_dns(SOURCE, "10.65.0.68")

    def test_imds_rejects_mismatched_identity_audience_and_short_lifetime(self):
        valid = {"appid": CLIENT, "oid": PRINCIPAL, "tid": FIXTURE, "aud": guest.AUDIENCE, "exp": 2000}
        for changes in ({}, {"azp": FIXTURE}, {"oid": FIXTURE}, {"aud": "https://management.azure.com"},
                        {"exp": 1120}, {"nbf": 1001}):
            with self.subTest(changes=changes):
                body = base64.urlsafe_b64encode(json.dumps({**valid, **changes}).encode()).decode().rstrip("=")
                response = json.dumps({"access_token": f"abc.{body}.def", "token_type": "Bearer"}).encode()
                if changes:
                    with self.assertRaises(ValueError):
                        guest.token_from_imds(response, CLIENT, PRINCIPAL, valid_for=120, now=1000)
                else:
                    self.assertEqual(guest.token_from_imds(response, CLIENT, PRINCIPAL, valid_for=120, now=1000),
                                     f"abc.{body}.def")

    def test_psql_has_strict_tls_read_only_and_token_in_child_env_only(self):
        secret = "synthetic-token-not-a-credential"
        db = guest.Database(SimpleNamespace(fqdn=SOURCE, expected_ip="10.65.0.68"), secret)
        with patch.dict("os.environ", {"PGSERVICE": "wrong", "SSLKEYLOGFILE": "wrong", "HTTPS_PROXY": "wrong"}):
            with patch.object(guest, "execute", return_value=subprocess.CompletedProcess([], 0, TLS + b"{}\n", b"")) as run:
                self.assertEqual(db.sql(guest.STATE, fixture=FIXTURE), [{}])
                argv = run.call_args.args[0]
                env, sql = (run.call_args.kwargs[key] for key in ("env", "data"))
                self.assertNotIn(secret, " ".join(argv))
                self.assertNotIn(secret.encode(), sql)
                self.assertEqual(env["PGPASSWORD"], secret)
                self.assertEqual((env["PGHOST"], env["PGHOSTADDR"]), (SOURCE, "10.65.0.68"))
                self.assertEqual((env["PGSSLMODE"], env["PGSSLMINPROTOCOLVERSION"]), ("verify-full", "TLSv1.3"))
                self.assertEqual(env["PGCONNECT_TIMEOUT"], "3")
                self.assertTrue({"PGSERVICE", "SSLKEYLOGFILE", "HTTPS_PROXY"}.isdisjoint(env))
                self.assertIn("default_transaction_read_only=on", env["PGOPTIONS"])
                self.assertIn(b"\\conninfo", sql)
        for output in (b"{}", TLS.replace(b"1.3", b"1.2") + b"{}\n",
                       TLS + b"SSL Connection|false\n{}\n"):
            with self.assertRaisesRegex(guest.FixtureError, "client-tls"):
                guest.decode_sql(output, 1)

    def test_transient_startup_and_ambiguous_transaction_but_not_access_or_schema_errors(self):
        connection = b'psql: error: connection to server at "lab" (10.65.0.68), port 5432 failed: '
        self.assertIs(guest.transient_error(connection + b"timeout expired\n", 2), False)
        self.assertIs(guest.transient_error(
            b"psql:<stdin>:14: FATAL:  57P01: terminating connection due to administrator command\n"
            b"LOCATION:  example\npsql:<stdin>:14: connection to server was lost\n", 2), True)
        for diagnostic in (connection + b"FATAL:  28P01: access denied\n",
                           connection + b"SSL error: certificate verify failed\n",
                           b'psql:<stdin>:6: ERROR:  42P01: relation not found\n',
                           b"psql:<stdin>:6: ERROR:  55P03: lock timeout\n",
                           connection + b"timeout expired\n" + connection + b"FATAL:  access denied\n"):
            self.assertIsNone(guest.transient_error(diagnostic, 2))

    def test_psql_disconnect_trailer_and_shutdown_warning_do_not_mask_permanent_errors(self):
        prefix = b"psql:<stdin>:1: "
        trailer = prefix + b"error: connection to server was lost\n"
        warning = prefix + b"WARNING:  57P01: terminating connection due to immediate shutdown command\n"
        closed = prefix + b"server closed the connection unexpectedly\n\tThis probably means it stopped.\n"
        self.assertIs(guest.transient_error(closed + trailer, 2), True)
        self.assertIs(guest.transient_error(warning + b"LOCATION:  synthetic\n" + closed + trailer, 2), True)
        self.assertIsNone(guest.transient_error(warning, 2))
        self.assertIsNone(guest.transient_error(closed + trailer, 3))
        self.assertIsNone(guest.transient_error(prefix + b"ERROR:  42501: denied\n" + closed + trailer, 2))

    def test_restore_rejects_same_endpoint_and_any_after_or_watch_data(self):
        args = SimpleNamespace(mode="restore-check", fqdn=TARGET, expected_ip="10.65.0.69")
        prior = guest.seed_evidence(json.dumps(PRIOR), args)
        with self.assertRaisesRegex(guest.FixtureError, "seed-evidence"):
            guest.seed_evidence(json.dumps({**PRIOR, "source_ip": args.expected_ip}), args)
        with self.assertRaisesRegex(guest.FixtureError, "seed-evidence"):
            guest.seed_evidence(json.dumps({**PRIOR, "restore_point_utc": "2026-11-28T07:00:00Z"}), args)
        for fixture_state in (state(0), state(1, after=False), {**state(0, after=False), "before_utc": AFTER}):
            db = SimpleNamespace(sql=lambda *a, **k: [fixture_state])
            with self.assertRaisesRegex(guest.FixtureError, "fixture-state"):
                guest.restore_check(db, args, prior)
        db = SimpleNamespace(sql=lambda *a, **k: [state(0, after=False)])
        self.assertEqual(guest.restore_check(db, args, prior)["aggregate_count"], 1)

    def test_post_failover_read_only_reconciliation_accepts_at_most_one_uncertain_effect(self):
        args = SimpleNamespace(mode="post-failover", fqdn=SOURCE, expected_ip="10.65.0.68", acknowledged_ids=17)
        prior = guest.seed_evidence(json.dumps(PRIOR), args)

        def verify(row):
            def sql(script, **kwargs):
                self.assertEqual(script, guest.STATE)
                self.assertFalse(kwargs.get("writable", False))
                return [row]

            return guest.post_failover(SimpleNamespace(sql=sql), args, prior)

        for count in (17, 18):
            proof = verify(state(count))
            self.assertEqual(proof["unacknowledged_effects"], count - 17)
            self.assertEqual(proof["watch_rows"], count)
        for malformed in (state(16), state(19), {**state(17), "effect_sum": 18}, state(17, after=False)):
            with self.assertRaisesRegex(guest.FixtureError, "fixture-state"):
                verify(malformed)

    def test_permanent_sql_diagnostic_never_copies_the_message(self):
        db = guest.Database(SimpleNamespace(fqdn=SOURCE, expected_ip="10.65.0.68"), "synthetic-token")
        with patch.object(guest, "execute", return_value=subprocess.CompletedProcess(
            [], 3, TLS, b"psql:<stdin>:6: ERROR:  25006: do not copy this message\n"
        )):
            with self.assertRaisesRegex(guest.FixtureError, "sql-permanent") as result:
                db.sql(guest.OPERATION, fixture=FIXTURE, op=1, writable=True)
        self.assertEqual(result.exception.evidence, {"psql_exit": 3, "psql_phase": "statement", "sqlstate": "25006"})

    def test_only_watch_writes_retry_a_read_only_route_or_transaction(self):
        db = guest.Database(SimpleNamespace(fqdn=SOURCE, expected_ip="10.65.0.68"), "synthetic-token")
        connection = b'psql: error: connection to server at "lab" (10.65.0.68), port 5432 failed: '
        for error, uncertain in (
            (connection + b"session is read-only\n", False),
            (b"psql:<stdin>:4: ERROR:  25006: cannot execute INSERT in a read-only transaction\n", True),
        ):
            with self.subTest(error=error), patch.object(guest, "execute", return_value=subprocess.CompletedProcess(
                [], 2, b"", error
            )) as run:
                with self.assertRaises(guest.TransientSQL) as failure:
                    db.sql(guest.OPERATION, fixture=FIXTURE, op=17, writable=True, watch_write=True)
                self.assertIs(failure.exception.uncertain, uncertain)
                self.assertEqual(run.call_args.kwargs["env"]["PGTARGETSESSIONATTRS"], "read-write")
                with self.assertRaisesRegex(guest.FixtureError, "sql-permanent"):
                    db.sql(guest.SEED, fixture=FIXTURE, writable=True)
                self.assertNotIn("PGTARGETSESSIONATTRS", run.call_args.kwargs["env"])
        self.assertIsNone(guest.transient_error(
            connection + b"session is read-only\n" + connection + b"FATAL:  28P01: access denied\n",
            2, watch_write=True))

    def test_seed_does_not_insert_after_marker_if_candidate_predates_commit_observation(self):
        args = SimpleNamespace(fqdn=SOURCE, expected_ip="10.65.0.68")
        statements = []

        def sql(script, **kwargs):
            statements.append((script, kwargs.get("writable", False)))
            if script == guest.POINT:
                return [{"post_commit_utc": PRIOR["post_commit_utc"]}, {"restore_point_utc": "2026-11-28T07:00:00Z"}]
            return []

        with self.assertRaisesRegex(guest.FixtureError, "seed-point"):
            guest.seed(SimpleNamespace(sql=sql), args)
        self.assertEqual(statements, [("", False), (guest.SEED, True), (guest.POINT, False)])


class WatchTests(unittest.TestCase):
    def run_watch(self, failures):
        now = 0
        calls = []
        persisted = set()
        args = SimpleNamespace(start_at="2026-11-28T07:00:01Z", duration=30,
                               fqdn=SOURCE, expected_ip="10.65.0.68")

        def sleep(seconds):
            nonlocal now
            now += seconds

        def sql(script, *, op=None, **_):
            if script == guest.STATE:
                return [state(len(persisted))]
            calls.append(op)
            if len(calls) in failures:
                failure = failures[len(calls)]
                if isinstance(failure, guest.TransientSQL) and failure.uncertain:
                    persisted.add(op)  # Simulate a commit whose acknowledgement was lost.
                raise failure
            replayed = op in persisted
            persisted.add(op)
            return [{"replayed": replayed, "success_utc": AFTER}]

        try:
            result = guest.watch(SimpleNamespace(sql=sql), args, PRIOR, clock=lambda: now, sleep=sleep,
                                 wall_now=lambda: "2026-11-28T07:00:00.000000Z")
        except guest.FixtureError as error:
            result = error
        return result, calls

    def test_retries_same_id_after_lost_ack_and_reports_gap(self):
        result, calls = self.run_watch({2: guest.TransientSQL(True), 3: guest.TransientSQL(False)})
        self.assertEqual(calls[:5], [1, 2, 2, 2, 3])
        self.assertEqual(result["transient_attempts"], 2)
        self.assertEqual(result["uncertain_attempts"], 1)
        self.assertEqual(result["replay_count"], 1)
        self.assertEqual(result["max_observed_gap_ms"], 3000)
        self.assertEqual(result["max_ack_interval_ms"], 3000)
        self.assertEqual(result["acknowledged_ids"], result["balance"])
        self.assertEqual(result["acknowledged_ids"], result["watch_rows"])

    def test_no_outage_is_success_but_permanent_error_is_not_retried(self):
        result, _ = self.run_watch({})
        self.assertFalse(result["outage_observed"])
        self.assertIsNone(result["max_observed_gap_ms"])
        self.assertEqual(result["max_ack_interval_ms"], 1000)
        result, calls = self.run_watch({2: guest.FixtureError("sql-permanent", {"sqlstate": "25006"})})
        self.assertEqual(calls, [1, 2])
        self.assertEqual(result.step, "sql-permanent")
        self.assertEqual(result.evidence["acknowledged_ids"], 1)
        self.assertEqual(result.evidence["sqlstate"], "25006")

    def test_fails_when_watch_expires_with_a_pending_id(self):
        result, calls = self.run_watch({i: guest.TransientSQL(True) for i in range(2, 30)})
        self.assertEqual(result.step, "watch-pending")
        self.assertEqual(set(calls[1:]), {2})
        self.assertEqual(result.evidence["acknowledged_ids"], 1)


if __name__ == "__main__":
    unittest.main()
