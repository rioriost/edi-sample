import base64
import contextlib
import hashlib
import importlib.util
import io
import ssl
import unittest
from pathlib import Path
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    "certificate_expiry", Path(__file__).parents[1] / "scripts" / "check_certificate_expiry.py"
)
expiry = importlib.util.module_from_spec(spec)
spec.loader.exec_module(expiry)

FIXTURES = Path(__file__).with_name("fixtures")
LEAF = FIXTURES / "synthetic-expiry-leaf.pem"
LEAF_PIN = "c8277c7a587880fc19d2d60441174db9316477c0dcb7bb6f793d3b56c7a39183"
CA = FIXTURES / "synthetic-expiry-ca.pem"
CA_PIN = "9e7f996efa54f4ab81e67d2d64c03e620c4245eb1196239606cfd56354736988"
THRESHOLD = "2026-12-02T00:00:00Z"
OBSERVED = "2026-12-01T12:00:00Z"
NOT_AFTER = "2027-01-01T00:00:00Z"


class CertificateExpiryTest(unittest.TestCase):
    def check(self, path=LEAF, *, pin=LEAF_PIN, observed=OBSERVED, as_of=THRESHOLD, options=()):
        args = [str(path), "--expected-sha256", pin, "--as-of", as_of, *options]
        if observed is not None:
            args.extend(["--observed-at", observed])
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = expiry.main(args)
        return code, stdout.getvalue(), stderr.getvalue()

    def assert_status(self, result, code, status):
        self.assertEqual(result, (code, f"P3_CERTIFICATE_EXPIRY_{status} not_after={NOT_AFTER}\n", ""))

    def assert_invalid(self, result, reason):
        self.assertEqual(result, (3, "", f"P3_CERTIFICATE_EXPIRY_INVALID {reason}\n"))

    def test_warning_starts_at_exact_threshold(self):
        self.assert_status(self.check(as_of="2026-12-01T23:59:59Z"), 0, "OK")
        self.assert_status(self.check(), 1, "NEAR")
        self.assert_status(self.check(options=("--warn-days", "29")), 0, "OK")

    def test_overdue_at_expiry_and_after(self):
        before = "2026-12-31T23:59:59Z"
        self.assert_status(self.check(as_of=before, observed=before), 1, "NEAR")
        self.assert_status(self.check(as_of=NOT_AFTER, observed=before), 2, "OVERDUE")
        after = "2027-01-01T00:00:01Z"
        self.assert_status(self.check(as_of=after, observed=after), 2, "OVERDUE")

    def test_capture_must_be_fresh_and_not_from_future(self):
        self.assert_status(self.check(observed="2026-12-01T00:00:00Z"), 1, "NEAR")
        self.assert_invalid(self.check(observed="2026-11-30T23:59:59Z"), "stale_observation")
        self.assert_invalid(self.check(options=("--max-age-hours", "11")), "stale_observation")
        self.assert_invalid(self.check(observed="2026-12-02T00:00:01Z"), "future_observation")
        self.assert_invalid(self.check(as_of=NOT_AFTER), "stale_observation")

    def test_missing_or_unusable_capture_metadata_is_invalid(self):
        self.assert_invalid(self.check(observed=None), "invalid_arguments")
        self.assert_invalid(self.check(observed="2026-12-01T12:00:00"), "invalid_arguments")
        self.assert_invalid(self.check(observed="2026-02-30T00:00:00Z"), "invalid_arguments")
        self.assert_invalid(self.check(observed="2025-12-31T23:59:59Z", as_of="2026-01-01T00:00:00Z"),
                            "unusable_validity")
        self.assert_invalid(self.check(path=FIXTURES / "missing.pem"), "unreadable_certificate")

    def test_certificate_must_match_independent_pin_and_be_a_leaf(self):
        self.assert_invalid(self.check(pin=CA_PIN), "pin_mismatch")
        self.assert_invalid(self.check(pin=LEAF_PIN[:-1]), "invalid_pin")
        self.assert_invalid(self.check(path=CA, pin=CA_PIN), "not_a_leaf")

    def test_malformed_pem_or_der_is_invalid(self):
        with patch.object(expiry, "read_pem", return_value=LEAF.read_bytes() + CA.read_bytes()):
            self.assert_invalid(self.check(), "malformed_certificate")
        leaf_der = ssl.PEM_cert_to_DER_cert(LEAF.read_text(encoding="ascii"))
        for der in (b"\x30\x00", leaf_der + b"\x00"):
            with self.subTest(length=len(der)):
                pem = b"-----BEGIN CERTIFICATE-----\n" + base64.b64encode(der) + b"\n-----END CERTIFICATE-----\n"
                # Even a matched pin cannot make invalid DER usable.
                with patch.object(expiry, "read_pem", return_value=pem):
                    self.assert_invalid(self.check(pin=hashlib.sha256(der).hexdigest()), "malformed_certificate")
