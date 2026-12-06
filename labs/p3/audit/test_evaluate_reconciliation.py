import io
import json
from pathlib import Path
import subprocess
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

import evaluate_reconciliation
import collect_local_reconciliation as collector
import sql_queue_notices as queue


AS_OF = "2026-11-28T08:00:00Z"
OBSERVED = "2026-11-28T07:59:59Z"
SENTINEL = "DO_NOT_PRINT_INPUT"


def observation(**changes):
    aggregate = {
        "schemaVersion": 1,
        "sourceEvents": 0,
        "unassignedEvents": 0,
        "pendingEvents": 0,
        "verifiedEvents": 0,
        "inconsistentEvents": 0,
        "orphanedAssignments": 0,
        "inconsistentBatches": 0,
        "oldestUnverifiedEventAtUtc": None,
    }
    return {"observedAtUtc": OBSERVED, "aggregate": dict(aggregate, **changes)}


class ReconciliationEvaluationTest(unittest.TestCase):
    def assert_status(self, sample, status, reason, *, age="60", as_of=AS_OF, argv=None):
        if argv is None:
            argv = [SENTINEL, as_of, age]
        if isinstance(sample, OSError):
            source = {"side_effect": sample}
        else:
            data = sample if isinstance(sample, bytes) else json.dumps(sample).encode("utf-8")
            source = {"return_value": io.BytesIO(data)}
        out, err = io.StringIO(), io.StringIO()
        with patch.object(evaluate_reconciliation, "open", create=True, **source):
            with redirect_stdout(out), redirect_stderr(err):
                result = evaluate_reconciliation.main(argv)
        self.assertEqual(result, {"healthy": 0, "alert": 1, "invalid": 2}[status])
        self.assertEqual(out.getvalue(), f'{{"status":"{status}","reason":"{reason}"}}\n')
        self.assertEqual(err.getvalue(), "")

    def test_healthy_without_backlog(self):
        for sample in (observation(), observation(sourceEvents=4, verifiedEvents=4)):
            self.assert_status(sample, "healthy", "within_limits", age="0")

    def test_backlog_age_threshold_is_inclusive_at_as_of_time(self):
        for oldest, status, reason in (
            ("2026-11-28T07:59:00.000001Z", "healthy", "within_limits"),
            ("2026-11-28T07:59:00.000000Z", "healthy", "within_limits"),
            ("2026-11-28T07:58:59.999999Z", "alert", "backlog_age_exceeded"),
        ):
            with self.subTest(oldest=oldest):
                self.assert_status(observation(sourceEvents=3, unassignedEvents=1, pendingEvents=1,
                                               verifiedEvents=1, oldestUnverifiedEventAtUtc=oldest),
                                   status, reason)

    def test_positive_anomaly_counts_alert_even_without_old_backlog(self):
        for sample in (
            observation(sourceEvents=1, inconsistentEvents=1,
                        oldestUnverifiedEventAtUtc="2026-11-28T07:59:58.000000Z"),
            observation(orphanedAssignments=1),
            observation(inconsistentBatches=1),
        ):
            self.assert_status(sample, "alert", "reconciliation_anomaly")

    def test_invalid_freshness_or_order_is_not_healthy_or_a_ledger_alert(self):
        sample = observation()
        for observed, status, reason in (
            ("2026-11-28T07:55:00Z", "healthy", "within_limits"),
            ("2026-11-28T07:54:59.999999Z", "invalid", "stale_observation"),
            ("2026-11-28T08:00:00.000001Z", "invalid", "future_observation"),
        ):
            with self.subTest(observed=observed):
                self.assert_status(dict(sample, observedAtUtc=observed), status, reason)
        self.assert_status(dict(observation(orphanedAssignments=1), observedAtUtc="2026-11-28T07:54:59Z"),
                           "invalid", "stale_observation")
        self.assert_status(observation(sourceEvents=1, unassignedEvents=1,
                                       oldestUnverifiedEventAtUtc="2026-11-28T07:59:59.000001Z"),
                           "invalid", "future_backlog_time")

    def test_missing_extra_or_invalid_timestamps(self):
        sample = observation()
        cases = (
            ({"aggregate": sample["aggregate"]}, "invalid_envelope"),
            (dict(sample, asOfUtc=AS_OF), "invalid_envelope"),
            (dict(sample, observedAtUtc=None), "invalid_observation_time"),
            (dict(sample, observedAtUtc="2026-02-29T08:00:00Z"), "invalid_observation_time"),
            (dict(sample, observedAtUtc="2026-11-28T08:00:00+00:00"), "invalid_observation_time"),
            (observation(sourceEvents=1, pendingEvents=1), "invalid_backlog_time"),
            (observation(oldestUnverifiedEventAtUtc="2026-11-28T07:59:59.000000Z"), "invalid_backlog_time"),
            (observation(sourceEvents=1, pendingEvents=1,
                         oldestUnverifiedEventAtUtc="2026-11-28T07:59:59Z"), "invalid_backlog_time"),
        )
        for value, reason in cases:
            with self.subTest(value=value):
                self.assert_status(value, "invalid", reason)
        del sample["aggregate"]["oldestUnverifiedEventAtUtc"]
        self.assert_status(sample, "invalid", "invalid_aggregate")

    def test_requires_exact_v1_shape_counts_and_event_partition(self):
        cases = (
            (observation()["aggregate"], "invalid_envelope"),
            (dict(observation(), aggregate=[]), "invalid_aggregate"),
            (observation(**{SENTINEL: SENTINEL}), "invalid_aggregate"),
            (observation(schemaVersion=True), "invalid_schema_version"),
            (observation(schemaVersion=2), "invalid_schema_version"),
            (observation(verifiedEvents=0.0), "invalid_counts"),
            (observation(orphanedAssignments=False), "invalid_counts"),
            (observation(inconsistentEvents="0"), "invalid_counts"),
            (observation(inconsistentBatches=-1), "invalid_counts"),
            (observation(sourceEvents=2**63, verifiedEvents=2**63), "invalid_counts"),
            (observation(sourceEvents=1), "mismatched_totals"),
            (observation(verifiedEvents=1), "mismatched_totals"),
        )
        for sample, reason in cases:
            with self.subTest(sample=sample):
                self.assert_status(sample, "invalid", reason)

    def test_unparseable_or_duplicate_json_never_echoes_input(self):
        data = json.dumps(observation()).encode("utf-8")
        cases = (
            (data.replace(b'"observedAtUtc":', b'"observedAtUtc":null,"observedAtUtc":'), "duplicate_json_key"),
            (data.replace(b'"sourceEvents": 0', b'"\\u0073ourceEvents": 0,"sourceEvents": 0'), "duplicate_json_key"),
            (data.replace(b'"sourceEvents": 0', b'"sourceEvents": NaN'), "invalid_json"),
            (data + b"\n" + data, "invalid_json"),
            (f'{{"{SENTINEL}"'.encode("ascii"), "invalid_json"),
            (b"\xff", "invalid_json"),
            (b" " * (evaluate_reconciliation.MAX_BYTES + 1), "oversized_observation"),
            (OSError(SENTINEL), "unreadable_observation"),
        )
        for sample, reason in cases:
            with self.subTest(reason=reason):
                self.assert_status(sample, "invalid", reason)

    def test_invalid_cli_arguments_emit_only_status(self):
        for argv in ([SENTINEL, "60"], [SENTINEL, AS_OF, AS_OF, "60"]):
            self.assert_status(observation(), "invalid", "invalid_arguments", argv=argv)
        self.assert_status(observation(), "invalid", "invalid_as_of_time", as_of=SENTINEL)
        for age in ("-1", "1.5", "1e2", "1000000000000"):
            self.assert_status(observation(), "invalid", "invalid_backlog_limit", age=age)


class LocalCollectionTest(unittest.TestCase):
    def test_failed_or_ambiguous_sql_capture_never_reports_healthy(self):
        healthy = json.dumps(observation()).encode("ascii") + b"\n"
        for result, reason in (
            (subprocess.CompletedProcess([], 1, healthy, b""), "collection_failed"),
            (subprocess.CompletedProcess([], 0, healthy, SENTINEL.encode("ascii")), "collection_failed"),
            (subprocess.CompletedProcess([], 0, b"\n", b""), "invalid_collection_output"),
            (subprocess.CompletedProcess([], 0, healthy * 2, b""), "invalid_collection_output"),
            (subprocess.TimeoutExpired([], 8, output=healthy), "collection_timeout"),
        ):
            with self.subTest(reason=reason):
                capture = {"side_effect": result} if isinstance(result, Exception) else {"return_value": result}
                out, err = io.StringIO(), io.StringIO()
                with patch.object(collector, "local_socket_dir", return_value=Path("/fixture")), \
                        patch.object(collector.os.path, "lexists", return_value=False), \
                        patch.object(collector.subprocess, "run", **capture), \
                        redirect_stdout(out), redirect_stderr(err):
                    self.assertEqual(collector.main(["/fixture/psql", "/fixture", "60"]), 2)
                self.assertEqual(out.getvalue(), f'{{"status":"invalid","reason":"{reason}"}}\n')
                self.assertEqual(err.getvalue(), "")

    def test_untrusted_connection_input_never_launches_psql(self):
        with patch.object(collector.subprocess, "run") as run:
            with self.assertRaisesRegex(evaluate_reconciliation.InvalidInput, "invalid_socket_directory"):
                collector.local_socket_dir("192.0.2.1")
            with patch.object(collector.os.path, "lexists", return_value=True), \
                    self.assertRaisesRegex(evaluate_reconciliation.InvalidInput, "unexpected_password_file"):
                collector.collect("/fixture/psql", Path("/fixture"))
            run.assert_not_called()


class SqlQueueClockTest(unittest.TestCase):
    def test_uses_database_snapshot_time_without_accepting_future_backlog(self):
        started = evaluate_reconciliation.timestamp(AS_OF, "invalid_as_of_time")
        for oldest, code, status, reason in (
            ("2026-11-28T07:59:00.002000Z", 0, "healthy", "within_limits"),
            ("2026-11-28T07:59:00.001999Z", 1, "alert", "backlog_age_exceeded"),
            ("2026-11-28T08:00:00.002001Z", 2, "invalid", "future_backlog_time"),
        ):
            with self.subTest(oldest=oldest):
                sample = observation(sourceEvents=1, unassignedEvents=1, oldestUnverifiedEventAtUtc=oldest)
                sample["observedAtUtc"] = "2026-11-28T08:00:00.002000Z"
                output = io.StringIO()
                with patch.object(queue, "datetime") as host, patch.object(queue, "state_path", return_value=Path(SENTINEL)), \
                        patch.object(queue, "query", return_value=json.dumps(sample).encode()), \
                        patch.object(queue, "record") as record, redirect_stdout(output):
                    host.now.return_value = started
                    self.assertEqual(queue.main(["collect", "/fixture", "60"]), code)
                self.assertEqual(json.loads(output.getvalue()), {"status": status, "reason": reason})
                record.assert_called_once_with(Path(SENTINEL), status, reason, started)


if __name__ == "__main__":
    unittest.main()
