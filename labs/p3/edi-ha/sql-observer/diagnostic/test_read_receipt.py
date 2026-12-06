import unittest

from read_receipt import LOG_LIMIT, check_early_baseline, read_receipt


CHALLENGE = "52f2ee3c153d13e9bd50bd2118540b12"
PREFIX = b"p3-sqldiag:" + CHALLENGE.encode("ascii")
RESULT = (b" observer-capability-observed owner-bootstrap=0 owner-catalog=1 owner-superuser=1 "
          b"public-execute=1 public-usage=1")


class ReceiptTests(unittest.TestCase):
    def test_closed_baseline_rejects_empty_or_any_preexisting_diagnostic_marker(self):
        check_early_baseline(b"boot complete\r\n")
        stale = b"p3-sqldiag-early:" + b"0" * 32 + b"\r\n"
        chunks = b"\n".join(repr(part).encode("ascii") for part in (stale[:10], stale[10:]))
        for log in (b"", b"b''\n", chunks, b"boot\r\n" + PREFIX + b" truncated", b"b'bad\\x'\n"):
            with self.subTest(log=log), self.assertRaises(ValueError):
                check_early_baseline(log)

    def test_exact_fresh_serial_receipt_with_azure_cli_chunk_boundaries(self):
        record = PREFIX + RESULT
        log = b"unrelated serial data\r\n" + record + b"\r\nlogin: "
        chunks = (log[:41], log[41:100], log[100:])
        for source in (log, "\n".join(map(repr, chunks)).encode("ascii")):
            self.assertEqual(read_receipt(source, CHALLENGE), record + b"\n")

    def test_does_not_accept_stale_duplicate_injected_or_truncated_receipts(self):
        record = PREFIX + RESULT
        stale = record.replace(CHALLENGE.encode("ascii"), b"0" * 32)
        self.assertEqual(read_receipt(stale + b"\n" + record + b"\n", CHALLENGE), record + b"\n")
        for unreadable in (
                stale + b"\n", (record + b"\n") * 2, record, b"login: " + record + b"\n",
                record + b" private text\n", record.replace(b"public-execute=1", b"public-execute=2") + b"\n",
                record + b"\n" + PREFIX + b" malformed\n", b"b'bad\\x'\n", b"a" * (LOG_LIMIT + 1)):
            with self.subTest(sample=unreadable[:30]), self.assertRaises(ValueError):
                read_receipt(unreadable, CHALLENGE)

    def test_closed_verification_receipt_is_distinct_from_a_runtime_observation(self):
        early = b"p3-sqldiag-early:" + CHALLENGE.encode("ascii")
        observed = PREFIX + RESULT + b"\n"
        self.assertEqual(read_receipt(early + b"\r\n", CHALLENGE, early=True), early + b"\n")
        self.assertEqual(read_receipt(early + b"\n" + observed, CHALLENGE), observed)
        for log in (early, b"boot: " + early + b"\n", (early + b"\n") * 2, early + b"\n" + observed):
            with self.subTest(log=log), self.assertRaises(ValueError):
                read_receipt(log, CHALLENGE, early=True)


if __name__ == "__main__":
    unittest.main()
