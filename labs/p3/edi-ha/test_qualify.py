from contextlib import redirect_stdout
from copy import deepcopy
import io
import json
import unittest

from arm_observer import SUBSCRIPTION
import qualify
from p2_evidence import P2
from test_inventory import Bundle, SQL_OBSERVER
from test_watch import Fixture, sealed, workspace
import watch


def control(fixture):
    run = "p3-ediha-20300101t0000z"
    pin = P2.digest(fixture.raw())
    base = {"version": 1, "status": "arm-observed", "plan_sha256": pin,
            "run_id": fixture.run_id, "deployment_run": run, "writer": fixture.route["writer"]}
    request = fixture.events[4][2]
    request_id = request["request_id"]
    op = f"/subscriptions/{SUBSCRIPTION}/providers/Microsoft.HorizonDb/locations/japaneast/azureAsyncOperation/{request_id}"
    return {"version": 1, "plan_sha256": pin, "deployment_run": run,
            "before": {**base, "nodes": fixture.events[0][2]["nodes"], "at": fixture.at(0)},
            "after": {**base, "nodes": fixture.events[7][2]["nodes"], "at": fixture.at(12)},
            "post": {**request, "sent_at": fixture.at(6), "at": fixture.at(6.1), "operation_path": op},
            "terminal": {"at": fixture.at(11), "method": "GET", "operation_path": op, "api_version": watch.API,
                         "request_id": request_id, "http_status": 200, "status": "Succeeded"}}


class QualificationTests(unittest.TestCase):
    def test_complete_stream_requires_all_three_independent_pins(self):
        for version in (1, 2):
            fixture = Fixture(SUBSCRIPTION)
            if version == 2:
                fixture.plan.update(version=2, sql_observer=SQL_OBSERVER.copy())
            with self.subTest(version=version), workspace() as work:
                plan, config, records = fixture.paths(work)
                for index, (_, raw) in enumerate(fixture.stream(), 1):
                    sealed(records / watch.record_name(index), raw)
                arm = work / "arm.json"
                raw = P2.json_bytes(control(fixture))
                sealed(arm, raw)
                ready, final = work / "ready", work / "final"
                pins = [P2.digest(raw), Bundle(fixture, "ready").seal(ready), Bundle(fixture).seal(final)]
                paths = [str(path) for path in (plan, config, records, arm, ready, final)]
                with redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(qualify.main([*paths, *pins]), 0)
                result = json.loads(out.getvalue())
                self.assertEqual((result["status"], result["reconciled"]),
                                 ("qualified-edi-ha-evidence", {"effects": 3, "publications": 3, "deliveries": 3}))
                for index in range(len(pins)):
                    mismatched = pins[:]
                    mismatched[index] = "0" * 64
                    with redirect_stdout(io.StringIO()):
                        self.assertEqual(qualify.main([*paths, *mismatched]), 1)

    def test_healthy_local_stream_cannot_override_wrong_control_plane(self):
        fixture = Fixture(SUBSCRIPTION)
        verifier = watch.Watch(fixture.raw(), fixture.cfg)
        for _, row in fixture.stream():
            verifier.feed(row)
        for field, update, error in (
            ("terminal", {"http_status": 202}, "control-request"),
            ("terminal", {"operation_path": "/unrelated"}, "control-request"),
            ("terminal", {"at": fixture.at(13)}, "control-timeline"),
            ("post", {"sent_at": fixture.at(2)}, "control-timeline"),
            ("after", {"nodes": fixture.events[0][2]["nodes"]}, "control-roles"),
            ("after", {"writer": {**fixture.route["writer"], "ip": "10.0.0.12"}}, "control-observation"),
        ):
            with self.subTest(field=field, update=update):
                receipt = deepcopy(control(fixture))
                receipt[field].update(update)
                with self.assertRaisesRegex(watch.Rejected, error):
                    qualify.verify_arm(verifier, receipt)
