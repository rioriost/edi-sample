import hashlib
import unittest

from project_suppression import project
from verify_recovery import InvalidEvidence


A = ["edi_tenant_a", "order-v1", "same-key"]
B = ["edi_tenant_b", "order-v1", "same-key"]
UUID_A = "00000000-0000-4000-8000-000000000001"
UUID_B = "00000000-0000-4000-8000-000000000002"


class ProjectSuppressionTests(unittest.TestCase):
    def setUp(self):
        self.tables = {
            "delivery": [A + ["transport_confirmed"], B + ["unknown"]],
            "delivery_attempt": [A + [UUID_A], B + [UUID_B]],
            "ack": [A + ["transport", True], A + ["business", False], B + ["functional", True]],
        }

    def test_hashes_logical_key_not_attempt_or_business_ack_and_separates_tenants(self):
        expected = {
            "heldUnknownDeliveries": [
                hashlib.sha256(b'["edi_tenant_b","order-v1","same-key"]').hexdigest()
            ],
            "retainedConfirmedDeliveries": [
                hashlib.sha256(b'["edi_tenant_a","order-v1","same-key"]').hexdigest()
            ],
        }
        self.assertEqual(project(self.tables), expected)
        self.tables["delivery_attempt"] = [B + [UUID_A], A + [UUID_B]]
        self.assertEqual(project(self.tables), expected)

    def test_incomplete_or_contradictory_transport_evidence_cannot_qualify(self):
        for update in (
            {"ack": [A + ["functional", True], B + ["business", True]]},
            {"ack": [A + ["transport", False]]},
            {"ack": self.tables["ack"] + [B + ["transport", True]]},
            {"ack": self.tables["ack"] + [A + ["transport", True]]},
            {"delivery_attempt": [A + [UUID_A]]},
            {"delivery_attempt": [A + [UUID_A], B + [UUID_A]]},
            {"delivery": [A + ["transport_confirmed"], B + ["sending"]]},
            {"delivery": [A + ["transport_confirmed"], B + ["queued"]]},
        ):
            with self.subTest(update=update), self.assertRaises(InvalidEvidence):
                project(self.tables | update)

    def test_a_queued_delivery_is_not_proof_of_suppression(self):
        self.tables["delivery"].append(["edi_tenant_a", "order-v1", "queued-key", "queued"])
        self.assertEqual(sum(map(len, project(self.tables).values())), 2)

    def test_truncation_sentinel_never_passes_as_complete(self):
        with self.assertRaisesRegex(InvalidEvidence, "incomplete SQL inventory"):
            project(self.tables | {"delivery": [A + ["queued"]] * 65})


if __name__ == "__main__":
    unittest.main()
