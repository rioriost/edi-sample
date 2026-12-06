import copy
import unittest

import fixture
import managed


RUN = "7e13f083-012d-47dc-9323-6329c710eb39"
TARGET = {"account": "stp3wormdb0123456789abc", "ledgerId": "1234567890abcdef" * 2}


def observation():
    rows = []
    for label in ("tenant-a", "tenant-b"):
        key, _, raw, _ = fixture.expected(RUN, label)
        role = managed.LOGIN[label]
        for event, time in (("applied", "02"), ("received", "01")):
            rows.append(dict(tenant_id=role, agreement_id="order-v1", message_key=key,
                             event=event, actor_role=role, message_sha256=raw,
                             occurred_at=f"2026-11-28T13:00:{time}.000000Z"))
    return {"schemaVersion": 1, "targets": [TARGET], "source": rows, "batches": [], "memberships": []}


class FixtureTests(unittest.TestCase):
    def test_exact_native_events_create_fixed_pledge(self):
        seal = fixture.verify_source(observation(), RUN, TARGET, transferred=False)
        self.assertEqual(seal, fixture.canonical(dict(schemaVersion=1, profile="stock",
                                                    target=TARGET, batchIds=[1], sourceEvents=4)) + b"\n")

    def test_bad_event_or_premature_claim_is_refused(self):
        data = observation()
        for field, altered in (("actor_role", "edi_tenant_b"), ("message_sha256", "0" * 64),
                               ("event", "received"), ("occurred_at", "invalid")):
            wrong = copy.deepcopy(data)
            wrong["source"][0][field] = altered
            with self.subTest(field=field), self.assertRaises(managed.Failure):
                fixture.verify_source(wrong, RUN, TARGET, transferred=False)
        data["batches"].append({"batchId": 1})
        with self.assertRaisesRegex(managed.Failure, "^fixture-already-claimed$"):
            fixture.verify_source(data, RUN, TARGET, transferred=False)

    def test_readable_but_extra_tenant_order_or_incorrect_typed_scope_is_refused(self):
        class FakeGuest:
            def sql(self, stage, label, script, **kwargs):
                result = {table: [] for table in fixture.TABLES}
                if label == "tenant-b":
                    result["orders"].append(["edi_tenant_b", "other-agreement", "unexpected"])
                return (result,)

        with self.assertRaisesRegex(managed.Failure, "^fixture-tenant-inventory$"):
            fixture.verify_tenants(FakeGuest(), RUN, empty=True)


if __name__ == "__main__":
    unittest.main()
