import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from reconcile_blob import CheckpointMismatch, ObservationError, load_checkpoint, reconcile


LEDGER = "4267125fac7f4a9495f0d7b40cdc4435"
FIRST = f"{LEDGER}/batch-0000000000000000001.json"
LAST = f"{LEDGER}/batch-0000000000000000004.json"
ETAG = '"0x1234"'
PAYLOAD = b'{"batchId":1}\n'
DIGEST = hashlib.sha256(PAYLOAD).hexdigest()


def blob(name=FIRST, etag=ETAG, payload=PAYLOAD):
    return SimpleNamespace(name=name, blob_type="BlockBlob", size=len(payload), etag=etag)


def pages(*rows):
    return SimpleNamespace(by_page=lambda: iter([iter(rows)]))


class CheckpointTests(unittest.TestCase):
    def test_digest_and_binding_are_required_before_processing(self):
        checkpoint = {
            "schemaVersion": 1,
            "target": {"account": "syntheticaudit", "ledgerId": LEDGER},
            "batches": [{"batchId": number, "size": len(PAYLOAD), "sha256": DIGEST} for number in (1, 4)],
        }
        with TemporaryDirectory() as work:
            path = Path(work) / "checkpoint.json"
            data = json.dumps(checkpoint).encode()
            path.write_bytes(data)
            trusted = hashlib.sha256(data).hexdigest()
            self.assertEqual(load_checkpoint(path, trusted), (
                "syntheticaudit", LEDGER, {FIRST: (len(PAYLOAD), DIGEST), LAST: (len(PAYLOAD), DIGEST)},
            ))
            for corrupted in (data + b"\n", data.replace(b'"batchId": 4', b'"batchId": 1'),
                              data.replace(b'"schemaVersion": 1', b'"schemaVersion": 1, "schemaVersion": 1')):
                path.write_bytes(corrupted)
                with self.assertRaisesRegex(ObservationError, "checkpoint_digest_mismatch"):
                    load_checkpoint(path, trusted)
                if corrupted != data + b"\n":
                    with self.assertRaisesRegex(ObservationError, "invalid_checkpoint"):
                        load_checkpoint(path, hashlib.sha256(corrupted).hexdigest())

    def test_inventory_sets_and_readback_must_match(self):
        expected = {FIRST: (len(PAYLOAD), DIGEST)}
        for reason, before, downloaded, payload, after in (
            ("missing_blob", [], blob(), PAYLOAD, [blob()]),
            ("unexpected_blob", [blob(), blob(LAST)], blob(), PAYLOAD, [blob()]),
            ("blob_metadata_mismatch", [blob(payload=b"")], blob(), PAYLOAD, [blob()]),
            ("blob_readback_mismatch", [blob()], blob(etag='"0x1235"'), PAYLOAD, [blob()]),
            ("blob_readback_mismatch", [blob()], blob(), b"x" * len(PAYLOAD), [blob()]),
            ("inventory_changed", [blob()], blob(), PAYLOAD, [blob(etag='"0x1235"')]),
        ):
            with self.subTest(reason=reason):
                container = Mock()
                container.list_blobs.side_effect = [pages(*before), pages(*after)]
                container.get_blob_client.return_value.download_blob.return_value = SimpleNamespace(
                    properties=downloaded, size=downloaded.size, readall=lambda: payload,
                )
                with self.assertRaisesRegex(CheckpointMismatch, f"^{reason}$"):
                    reconcile(container, LEDGER, expected)
                if reason in {"missing_blob", "unexpected_blob", "blob_metadata_mismatch"}:
                    container.get_blob_client.assert_not_called()
