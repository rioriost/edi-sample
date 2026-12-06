import copy
import hashlib
import json
import shutil
import subprocess
import sys
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import issue

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from export_batch import encode_batch
from reconcile_blob import CheckpointMismatch, load_checkpoint, reconcile

TARGET = {"account": "syntheticaudit", "ledgerId": "4267125fac7f4a9495f0d7b40cdc4435"}
STAMP = "2026-11-28T11:11:12.123456Z"


def event(tenant, key, *, state="received"):
    return {"tenant_id": tenant, "agreement_id": "order-v1", "message_key": key, "event": state,
            "actor_role": tenant, "message_sha256": "a" * 64, "occurred_at": STAMP}


def fixture(profile="stock"):
    a, b = sorted(issue.TENANTS[profile])
    by_batch = {
        1: [event(a, "another", state="applied"), event(b, "first")],
        4: [event(a, "first")],
    }
    work = {
        bid: (encode_batch({"batchId": bid, "records": rows})[1] if profile == "stock"
              else issue.canonical({"batchId": bid, "records": rows}))
        for bid, rows in by_batch.items()
    }
    seal = {"schemaVersion": 1, "target": dict(TARGET), "profile": profile, "batchIds": [1, 4], "sourceEvents": 3}
    obs = {
        "schemaVersion": 1, "targets": [dict(TARGET)],
        "batches": [{"batchId": bid, "verifiedSha256": hashlib.sha256(work[bid]).hexdigest(), "recordsMatch": True}
                    for bid in (4, 1)],
        "source": list(reversed(by_batch[1] + by_batch[4])),
        "memberships": [{"batchId": bid, **{key: row[key] for key in issue.KEY}}
                        for bid in (4, 1) for row in reversed(by_batch[bid])],
    }
    return seal, obs, work


class IssuanceTests(unittest.TestCase):
    def setUp(self):
        self.dir = HERE / (".test-" + uuid.uuid4().hex[:8])
        self.dir.mkdir(mode=0o700)
        self.addCleanup(shutil.rmtree, self.dir)

    def cli(self, seal_raw, obs, seal_digest=None):
        seal_path = self.dir / "seal.json"
        seal_path.write_bytes(seal_raw)
        return subprocess.run([sys.executable, "-I", "-B", str(HERE / "issue.py"), "--seal", seal_path,
                               "--seal-sha256", seal_digest or hashlib.sha256(seal_raw).hexdigest()],
                              input=obs, capture_output=True, timeout=5)

    def test_cli_to_real_checkpoint_and_mocked_blob_reader(self):
        seal, obs, published = fixture()
        result = self.cli(issue.canonical(seal), issue.canonical(obs))
        self.assertEqual(result.returncode, 0, result.stderr)
        trusted = hashlib.sha256(result.stdout).hexdigest()
        self.assertEqual(result.stderr, f"P3_AUDIT_CHECKPOINT_PASS sha256={trusted}\n".encode())
        path = self.dir / "checkpoint.json"
        path.write_bytes(result.stdout)
        account, ledger, expected = load_checkpoint(path, trusted)
        self.assertEqual((account, ledger), (TARGET["account"], TARGET["ledgerId"]))
        blobs = {f"{ledger}/batch-{bid:019d}.json": data for bid, data in published.items()}
        self.assertEqual(expected, {name: (len(data), hashlib.sha256(data).hexdigest()) for name, data in blobs.items()})
        self.assertNotIn(b"records", result.stdout)
        self.assertNotIn(b"another", result.stdout)
        self.assertEqual(set(json.loads(result.stdout)), {"schemaVersion", "target", "batches"})

        container = Mock()
        info = {name: SimpleNamespace(name=name, blob_type="BlockBlob", size=len(data), etag='"0x1234"')
                for name, data in blobs.items()}
        container.list_blobs.side_effect = lambda **_: SimpleNamespace(by_page=lambda: iter([iter(info.values())]))
        def client(name):
            return SimpleNamespace(download_blob=lambda **_: SimpleNamespace(
                properties=info[name], size=info[name].size, readall=lambda: blobs[name]))

        container.get_blob_client.side_effect = client
        reconcile(container, ledger, expected)
        name = next(iter(blobs))
        blobs[name] = blobs[name].replace(b'"received"', b'"rejected"')
        self.assertEqual(len(blobs[name]), expected[name][0])
        with self.assertRaisesRegex(CheckpointMismatch, "^blob_readback_mismatch$"):
            reconcile(container, ledger, expected)

    def test_equal_counts_cannot_hide_mismatched_or_duplicate_rows(self):
        seal, base, _ = fixture()

        def reassign(obs):
            for row in obs["memberships"]:
                row["batchId"] = 4

        for alter, reason in (
            (lambda obs: obs["targets"].append(dict(TARGET)), "target_mismatch"),
            (lambda obs: obs["targets"][0].update(account="syntheticother"), "target_mismatch"),
            (lambda obs: obs["batches"].pop(), "batch_set_mismatch"),
            (lambda obs: obs["batches"][0].update(batchId=99), "batch_set_mismatch"),
            (lambda obs: obs["batches"][0].update(batchId=1), "batch_set_mismatch"),
            (lambda obs: obs["batches"][0].update(verifiedSha256=None), "pending_batch"),
            (lambda obs: obs["batches"][0].update(verifiedSha256="b" * 64), "verified_digest_mismatch"),
            (lambda obs: obs["batches"][0].update(recordsMatch=False), "ledger_records_mismatch"),
            (lambda obs: obs["source"].pop(), "source_count_mismatch"),
            (lambda obs: obs["source"].append(obs["source"][0]), "source_count_mismatch"),
            (lambda obs: obs["source"].__setitem__(1, obs["source"][0]), "duplicate_source"),
            (lambda obs: obs["source"][0].update(occurred_at="2026-02-31T11:11:12.123456Z"), "invalid_source"),
            (lambda obs: obs["memberships"].__setitem__(1, obs["memberships"][0]), "duplicate_membership"),
            (lambda obs: obs["memberships"][0].update(message_key="not-native"), "unexpected_membership"),
            (reassign, "batch_size_mismatch"),
        ):
            obs = copy.deepcopy(base)
            alter(obs)
            with self.subTest(reason=reason), self.assertRaisesRegex(issue.IssuanceError, f"^{reason}$"):
                issue.issue(seal, obs)

    def test_cli_refuses_untrusted_or_ambiguous_inputs_without_printing_them(self):
        seal, obs, _ = fixture()
        raw = issue.canonical(seal)
        invalid = issue.canonical(obs).replace(b'"schemaVersion":1', b'"schemaVersion":1,"schemaVersion":1')
        for request, pin, reason in (
            (issue.canonical(obs), "0" * 64, "seal_digest_mismatch"),
            (invalid, None, "invalid_observation"),
            (b"secret-tag" + b"x" * issue.MAX_OBSERVATION_BYTES, None, "invalid_observation"),
        ):
            with self.subTest(reason=reason):
                result = self.cli(raw, request, pin)
                self.assertEqual((result.returncode, result.stdout), (2, b""))
                self.assertEqual(result.stderr, f"P3_AUDIT_CHECKPOINT_FAIL reason={reason}\n".encode())

    def test_managed_role_names_require_the_sealed_profile(self):
        seal, obs, _ = fixture("managed-audit-ddl")
        checkpoint, sha256 = issue.issue(seal, obs)
        self.assertEqual(sha256, hashlib.sha256(checkpoint).hexdigest())
        self.assertEqual(json.loads(checkpoint)["batches"][0]["batchId"], 1)
        with self.assertRaisesRegex(issue.IssuanceError, "^invalid_source$"):
            issue.issue(seal | {"profile": "stock"}, obs)


if __name__ == "__main__":
    unittest.main()
