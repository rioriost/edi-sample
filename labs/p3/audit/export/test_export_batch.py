from functools import partial
import hashlib
import json
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

from export_batch import BlobSink, ExportError, blob_target, encode_batch, publish_once, transfer_once


class FakeLedger:
    def __init__(self, batch):
        self.batch = batch
        self.acknowledged = []
        self.fail_ack = False

    def claim(self):
        return self.batch

    def acknowledge(self, batch_id, digest):
        if self.fail_ack:
            return False
        self.acknowledged.append((batch_id, digest))
        self.batch = None
        return True


class ExportBatchTests(unittest.TestCase):
    def setUp(self):
        self.record = {
            "tenant_id": "edi_tenant_a",
            "agreement_id": "order-v1",
            "message_key": "synthetic",
            "event": "received",
            "actor_role": "edi_tenant_a",
            "message_sha256": "9" * 64,
            "occurred_at": "2026-11-28T01:00:00.000123Z",
        }
        self.batch = {"batchId": 50, "records": [self.record]}
        self.ledger = FakeLedger(self.batch)
        path = self.enterContext(tempfile.TemporaryDirectory())
        self.sink = Path(path)
        self.dest = self.sink / "batch-0000000000000000050.json"
        self.publish = partial(publish_once, self.sink)

    def test_ack_retry_verifies_same_file_without_overwrite(self):
        self.ledger.fail_ack = True
        with self.assertRaisesRegex(ExportError, "did not confirm"):
            transfer_once(self.ledger, self.publish)
        stored, inode = self.dest.read_bytes(), self.dest.stat().st_ino
        self.assertEqual(json.loads(stored), self.batch)
        self.assertEqual(self.ledger.acknowledged, [])
        self.ledger.fail_ack = False
        self.assertTrue(transfer_once(self.ledger, self.publish))
        self.assertEqual(self.dest.stat().st_ino, inode)
        self.assertEqual(self.ledger.acknowledged, [(50, hashlib.sha256(stored).hexdigest())])
        self.assertFalse(transfer_once(self.ledger, self.publish))
        self.assertEqual(list(self.sink.iterdir()), [self.dest])

    def test_differing_preexisting_bytes_are_neither_overwritten_nor_acknowledged(self):
        wrong = b"unrelated-synthetic-data"
        self.dest.write_bytes(wrong)
        with self.assertRaisesRegex(ExportError, "existing batch differs"):
            transfer_once(self.ledger, self.publish)
        self.assertEqual(self.dest.read_bytes(), wrong)
        self.assertEqual(self.ledger.acknowledged, [])

    def test_refuses_malformed_metadata_and_out_of_order_records(self):
        later = self.record | {"message_key": "zzz"}
        invalid = (
            [self.record | {"payload": "synthetic payload"}],
            [self.record | {"actor_role": "edi_tenant_b"}],
            [self.record | {"occurred_at": "2026-11-31T01:00:00.000123Z"}],
            [self.record, self.record],
            [later, self.record],
        )
        for records in invalid:
            with self.subTest(records=len(records)), self.assertRaises(ExportError):
                transfer_once(FakeLedger(self.batch | {"records": records}), self.publish)
        self.assertEqual(list(self.sink.iterdir()), [])

    def test_concurrent_retries_keep_one_object(self):
        payload = b'{"synthetic":true}\n'
        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(lambda _: publish_once(self.sink, 50, payload), range(2)))
        self.assertEqual(self.dest.read_bytes(), payload)
        self.assertEqual(list(self.sink.iterdir()), [self.dest])

    def test_does_not_follow_sink_symlinks(self):
        target = self.sink / "other.json"
        target.write_bytes(b"other")
        self.dest.symlink_to(target)
        with self.assertRaises(OSError):
            transfer_once(self.ledger, self.publish)
        self.assertEqual(target.read_bytes(), b"other")
        self.assertEqual(self.ledger.acknowledged, [])


class AzureFailure(Exception):
    pass


class HttpFailure(AzureFailure):
    def __init__(self, status, code):
        self.status_code, self.error_code = status, code


class BlobSinkTests(unittest.TestCase):
    ledger_id = "4267125fac7f4a9495f0d7b40cdc4435"
    etag = '"0x1234"'

    def setUp(self):
        batch = {"batchId": 50, "records": [{
            "tenant_id": "edi_tenant_a", "agreement_id": "order-v1", "message_key": "synthetic",
            "event": "received", "actor_role": "edi_tenant_a", "message_sha256": "9" * 64,
            "occurred_at": "2026-11-28T01:00:00.000123Z",
        }]}
        self.ledger = FakeLedger(batch)
        _, self.payload = encode_batch(batch)
        self.writer, self.reader = Mock(), Mock()
        self.upload = self.writer.get_blob_client.return_value.upload_blob
        self.upload.return_value = {"etag": self.etag}
        self.download = self.reader.get_blob_client.return_value.download_blob
        self.download.return_value = SimpleNamespace(
            properties=SimpleNamespace(etag=self.etag, blob_type="BlockBlob"),
            size=len(self.payload), readall=Mock(return_value=self.payload),
        )
        self.sink = BlobSink(self.ledger_id, self.writer, self.reader, AzureFailure, HttpFailure, "json-settings")

    def test_denied_ack_retries_same_key_with_independent_read_and_no_second_put(self):
        self.ledger.fail_ack = True
        self.download.side_effect = [HttpFailure(404, "BlobNotFound"), self.download.return_value,
                                     self.download.return_value]
        with self.assertRaisesRegex(ExportError, "did not confirm"):
            transfer_once(self.ledger, self.sink.publish)
        self.ledger.fail_ack = False
        self.assertTrue(transfer_once(self.ledger, self.sink.publish))
        key = f"{self.ledger_id}/batch-0000000000000000050.json"
        self.writer.get_blob_client.assert_called_once_with(key)
        self.assertEqual(self.reader.get_blob_client.call_count, 3)
        self.reader.get_blob_client.assert_called_with(key)
        self.upload.assert_called_once_with(self.payload, overwrite=False, blob_type="BlockBlob",
                                            content_settings="json-settings", timeout=5)
        self.download.assert_called_with(offset=0, length=len(self.payload) + 1, max_concurrency=1, timeout=5)
        self.assertEqual(self.ledger.acknowledged, [(50, hashlib.sha256(self.payload).hexdigest())])

    def test_uncertain_or_rejected_write_does_not_read_back_or_ack(self):
        self.download.side_effect = HttpFailure(404, "BlobNotFound")
        for failure in (AzureFailure(), HttpFailure(409, "BlobImmutableDueToPolicy"),
                        HttpFailure(403, "AuthorizationPermissionMismatch")):
            with self.subTest(failure=failure), self.assertRaises(ExportError):
                self.upload.side_effect = failure
                transfer_once(self.ledger, self.sink.publish)
        self.assertEqual(self.download.call_count, 3)
        self.assertEqual(self.ledger.acknowledged, [])

    def test_only_exact_blob_absence_permits_create(self):
        for failure in (AzureFailure(), HttpFailure(404, "ContainerNotFound"),
                        HttpFailure(403, "AuthorizationPermissionMismatch")):
            with self.subTest(failure=failure), self.assertRaisesRegex(ExportError, "readback failed"):
                self.download.side_effect = failure
                transfer_once(self.ledger, self.sink.publish)
        self.upload.assert_not_called()
        self.assertEqual(self.ledger.acknowledged, [])

    def test_collision_with_different_bytes_is_never_acknowledged(self):
        self.download.side_effect = [HttpFailure(404, "BlobNotFound"), self.download.return_value]
        self.upload.side_effect = HttpFailure(412, "ConditionNotMet")
        self.download.return_value.readall.return_value = b"x" * len(self.payload)
        with self.assertRaisesRegex(ExportError, "existing audit Blob differs"):
            transfer_once(self.ledger, self.sink.publish)
        self.assertEqual(self.ledger.acknowledged, [])

    def test_matching_concurrent_create_is_read_back_before_ack(self):
        self.download.side_effect = [HttpFailure(404, "BlobNotFound"), self.download.return_value]
        self.upload.side_effect = HttpFailure(409, "BlobAlreadyExists")
        self.assertTrue(transfer_once(self.ledger, self.sink.publish))
        self.assertEqual(self.ledger.acknowledged, [(50, hashlib.sha256(self.payload).hexdigest())])

    def test_successful_write_without_matching_immutable_readback_is_never_acknowledged(self):
        properties = self.download.return_value.properties
        for etag, blob_type, size in (
                ('"0x999"', "BlockBlob", len(self.payload)),
                (self.etag, "AppendBlob", len(self.payload)),
                (self.etag, "BlockBlob", len(self.payload) + 1)):
            with self.subTest(etag=etag, blob_type=blob_type, size=size), self.assertRaises(ExportError):
                properties.etag, properties.blob_type = etag, blob_type
                self.download.return_value.size = size
                self.download.side_effect = [HttpFailure(404, "BlobNotFound"), self.download.return_value]
                transfer_once(self.ledger, self.sink.publish)
        self.download.return_value.readall.assert_not_called()
        self.assertEqual(self.ledger.acknowledged, [])

    def test_rejects_unbound_or_noncanonical_ledger_destinations(self):
        for value in (None, {}, {"account": "example.com", "ledgerId": self.ledger_id},
                      {"account": "testacct", "ledgerId": self.ledger_id, "container": "other"},
                      {"account": "testacct", "ledgerId": "0" * 32}):
            with self.subTest(value=value), self.assertRaisesRegex(ExportError, "invalid audit Blob destination"):
                blob_target(value)


if __name__ == "__main__":
    unittest.main()
