from copy import deepcopy
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import unittest
from unittest.mock import patch

import inventory
import inventory_custody
import inventory_sign
import inventory_transport
from inventory_source import encode_source
from test_inventory import Bundle, DATA_OBSERVERS, SQL_OBSERVER
from test_watch import Fixture, sealed, uid, workspace
from watch import P2, Rejected, decode


class InventoryCustodyTests(unittest.TestCase):
    def setUp(self):
        self.fixture = Fixture()
        self.fixture.plan.update(version=2, sql_observer=SQL_OBSERVER, data_observers=DATA_OBSERVERS)
        self.plan = self.fixture.raw()
        self.bundle = Bundle(self.fixture, "ready")
        self.work = self.enterContext(workspace())
        self.sources = self.work / "sources"
        self.sources.mkdir(mode=0o700)
        self.output = self.work / "output"
        self.custody = {"version": 1, "plan_sha256": P2.digest(self.plan), "phase": "ready",
                        "fence": self.bundle.metadata["fence"], "source_sha256": {}}
        for kind in inventory.FILES:
            self.write_source(kind)

    def write_source(self, kind, *, meta=None, fence_epoch=None, payload=None):
        artifact = self.bundle.artifacts[kind]
        if payload is None:
            payload = artifact if isinstance(artifact, bytes) else P2.json_bytes(artifact)
        source = {**self.bundle.metadata["sources"][kind], "sha256": P2.digest(payload), **(meta or {})}
        raw = encode_source(plan_sha256=self.custody["plan_sha256"], phase=self.custody["phase"],
                            fence_epoch=fence_epoch or self.custody["fence"]["epoch"],
                            kind=kind, source=source, artifact=payload)
        path = self.sources / f"{kind}.source.json"
        path.unlink(missing_ok=True)
        sealed(path, raw)
        self.custody["source_sha256"][kind] = P2.digest(raw)

    def publish(self, pin=None, **options):
        raw = P2.json_bytes(self.custody)
        return inventory_custody.publish(self.plan, self.fixture.cfg, raw, pin or P2.digest(raw),
                                         self.sources, self.output, **options)

    def cli_command(self):
        plan = self.work / "plan.json"
        config = self.work / "p2-config.json"
        custody = self.work / "custody.json"
        sealed(plan, self.plan)
        sealed(config, P2.json_bytes(self.fixture.cfg))
        raw = P2.json_bytes(self.custody)
        sealed(custody, raw)
        return [sys.executable, "-B", Path(inventory_custody.__file__),
                plan, config, custody, P2.digest(raw), self.sources, self.output]

    def sign(self, kind, *, signer=None, namespace=inventory_custody.SIGNATURE_NAMESPACE):
        envelope = self.sources / f"{kind}.source.json"
        result = subprocess.run(
            [inventory_custody.SSH_KEYGEN, "-Y", "sign", "-f", self.keys[signer or kind], "-n", namespace],
            input=envelope.read_bytes(), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5, check=True,
        )
        proof = envelope.with_suffix(".json.sig")
        proof.unlink(missing_ok=True)
        sealed(proof, result.stdout)

    def create_signers(self):
        self.keys = {}
        self.policy = {"version": 1, "plan_sha256": self.custody["plan_sha256"], "signers": {}}
        for kind in inventory.FILES:
            path = self.work / f"{kind}-key"
            subprocess.run(
                [inventory_custody.SSH_KEYGEN, "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", path],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5, check=True,
            )
            path.chmod(0o400)
            self.keys[kind] = path
            self.policy["signers"][kind] = {
                "observer_id": self.bundle.metadata["sources"][kind]["observer_id"],
                "public_key": path.with_suffix(".pub").read_text(encoding="ascii").strip(),
            }
        return self.pin_policy(self.policy)

    def signed_sources(self):
        raw = self.create_signers()
        for kind in inventory.FILES:
            self.sign(kind)
        return raw

    def sign_approved(self, kind, signers_raw, *, key=None, custody_pin=None, **options):
        custody = P2.json_bytes(self.custody)
        return inventory_sign.sign_source(
            self.plan, self.fixture.cfg, custody, custody_pin or P2.digest(custody), signers_raw,
            kind=kind, sources=self.sources, private_key=self.keys[kind] if key is None else key, **options,
        )

    def pin_policy(self, policy):
        raw = P2.json_bytes(policy)
        self.custody["signers_sha256"] = P2.digest(raw)
        return raw

    def create_recipient(self, name):
        private_dir = self.work / name
        private_dir.mkdir(mode=0o700)
        path = private_dir / "identity"
        subprocess.run([self.age_tools / "age-keygen", "-o", path],
                       capture_output=True, timeout=5, check=True)
        path.chmod(0o400)
        result = subprocess.run([self.age_tools / "age-keygen", "-y", path],
                                capture_output=True, timeout=5, check=True)
        return path, result.stdout.decode("ascii").strip()

    def encrypted_request(self):
        tools = os.environ.get("EDI_P3_TEST_AGE_TOOLS")
        installed = shutil.which("age")
        self.assertTrue(tools or installed, "Install the age tools or set EDI_P3_TEST_AGE_TOOLS")
        self.age_tools = Path(tools) if tools else Path(installed).absolute().parent
        self.identity, self.custody["age_recipient"] = self.create_recipient("custodian")
        self.inbox = self.work / "ciphertext"
        self.inbox.mkdir(mode=0o700)
        return self.create_signers()

    def test_refuses_unapproved_custody_or_modified_envelope_before_output(self):
        with self.assertRaisesRegex(Rejected, "^custody-pin$"):
            self.publish("f" * 64)
        path = self.sources / "blob.source.json"
        raw = path.read_bytes()
        path.unlink()
        sealed(path, raw + b"\n")
        with self.assertRaisesRegex(Rejected, "^custody-blob-pin$"):
            self.publish()
        self.assertFalse(self.output.exists())

    def test_matching_local_pins_cannot_substitute_an_old_fence(self):
        self.write_source("provider", fence_epoch=uid(999))
        with self.assertRaisesRegex(Rejected, "^custody-provider:"):
            self.publish()
        self.assertFalse(self.output.exists())

    def test_pin_valid_envelopes_do_not_bypass_the_independent_observer_model(self):
        sql_observer = self.bundle.metadata["sources"]["sql"]["observer_id"]
        self.write_source("queue", meta={"observer_id": sql_observer})
        with self.assertRaisesRegex(Rejected, "^source-binding$"):
            self.publish()
        self.assertFalse((self.output / "verified").exists())

    def test_published_bundle_cannot_be_substituted_on_repeat(self):
        command = self.cli_command()
        result = subprocess.run(command, capture_output=True, timeout=10, check=True)
        receipt = decode(result.stdout)
        self.assertEqual(receipt["status"], "inventory-produced")
        verified = self.output / "verified"
        pin = receipt["provenance"]["manifest_sha256"]
        self.assertEqual(P2.digest((verified / "manifest.json").read_bytes()), pin)
        repeat = subprocess.run(command, capture_output=True, timeout=5)
        self.assertEqual(repeat.returncode, 1)
        self.assertEqual(decode(repeat.stdout)["step"], "custody-output-exists")
        self.assertEqual(P2.digest((verified / "manifest.json").read_bytes()), pin)
        self.assertFalse((self.output / "pending").exists())

    def test_signed_custody_cli_cannot_downgrade_and_identifies_the_signature_policy(self):
        raw = self.create_signers()
        policy = self.work / "signers.json"
        sealed(policy, raw)
        command = self.cli_command()
        for kind, key in self.keys.items():
            signer = [sys.executable, "-B", Path(inventory_sign.__file__), *command[3:7],
                      policy, kind, self.sources, key]
            result = subprocess.run(signer, capture_output=True, timeout=15, check=True)
            receipt = decode(result.stdout)
            proof = self.sources / f"{kind}.source.json.sig"
            self.assertEqual(receipt["status"], "inventory-source-signed")
            self.assertEqual(receipt["source_sha256"], self.custody["source_sha256"][kind])
            self.assertEqual(receipt["signature_sha256"], P2.digest(proof.read_bytes()))
            self.assertEqual(stat.S_IMODE(proof.stat().st_mode), 0o400)
        result = subprocess.run(command, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(decode(result.stdout)["step"], "custody-signers-required")
        self.assertFalse(self.output.exists())
        result = subprocess.run([*command, "--signers", policy], capture_output=True, timeout=35, check=True)
        receipt = decode(result.stdout)
        self.assertEqual(receipt["provenance"]["source_authentication"], {
            "scheme": "openssh-ed25519", "custody_sha256": P2.digest(P2.json_bytes(self.custody)),
            "signers_sha256": P2.digest(raw),
        })
        self.assertEqual(receipt["data"]["inventory"]["sql"], {})
        self.assertTrue((self.output / "verified" / "manifest.json").is_file())

    def test_signing_requires_independent_pins_and_capture_binding_before_using_key(self):
        raw = self.create_signers()
        with patch.object(inventory_sign, "_sign") as sign:
            with self.assertRaisesRegex(Rejected, "^custody-pin$"):
                self.sign_approved("blob", raw, custody_pin="d" * 64)
            with self.assertRaisesRegex(Rejected, "^custody-signers-pin$"):
                self.sign_approved("blob", raw + b"\n")
            self.custody["source_sha256"]["blob"] = "d" * 64
            with self.assertRaisesRegex(Rejected, "^inventory-sign-source-pin$"):
                self.sign_approved("blob", raw)
            self.write_source("blob", meta={"captured_at": self.fixture.at(11)})
            with self.assertRaisesRegex(Rejected, "^inventory-sign-source-binding$"):
                self.sign_approved("blob", raw)
            self.write_source("blob", fence_epoch=uid(999))
            with self.assertRaisesRegex(Rejected, "^inventory-source$"):
                self.sign_approved("blob", raw)
            sign.assert_not_called()
        self.assertFalse((self.sources / "blob.source.json.sig").exists())

    def test_signing_rejects_another_source_key_and_does_not_replace_a_signature(self):
        raw = self.create_signers()
        path = self.sources / "blob.source.json.sig"
        with self.assertRaisesRegex(Rejected, "^custody-blob-signature$"):
            self.sign_approved("blob", raw, key=self.keys["sql"])
        self.assertFalse(path.exists())
        first = self.sign_approved("blob", raw)
        with patch.object(inventory_sign, "_sign") as sign, self.assertRaises(FileExistsError):
            self.sign_approved("blob", raw)
        sign.assert_not_called()
        self.assertEqual(P2.digest(path.read_bytes()), first["signature_sha256"])

    def test_signing_requires_a_protected_nonaliased_private_key(self):
        raw = self.create_signers()
        key = self.keys["blob"]
        path = self.work / "aliased-key"
        path.symlink_to(key)
        with self.assertRaisesRegex(Rejected, "^inventory-sign-private-key$"):
            self.sign_approved("blob", raw, key=path)
        key.chmod(0o440)
        with self.assertRaisesRegex(Rejected, "^inventory-sign-private-key$"):
            self.sign_approved("blob", raw)
        self.assertFalse((self.sources / "blob.source.json.sig").exists())

    def test_wrong_signer_namespace_or_changed_envelope_fails_before_publication(self):
        raw = self.signed_sources()
        for overrides in ({"signer": "sql"}, {"namespace": "other-inventory"}):
            with self.subTest(overrides=overrides):
                self.sign("blob", **overrides)
                with self.assertRaisesRegex(Rejected, "^custody-blob-signature$"):
                    self.publish(signers_raw=raw)
                self.assertFalse(self.output.exists())
        self.sign("blob")
        self.write_source("blob", payload=P2.json_bytes(self.bundle.artifacts["blob"]) + b"\n")
        with self.assertRaisesRegex(Rejected, "^custody-blob-signature$"):
            self.publish(signers_raw=raw)
        self.assertFalse(self.output.exists())

    def test_signer_policy_must_be_pinned_to_this_plan_and_independent(self):
        raw = self.signed_sources()
        with self.assertRaisesRegex(Rejected, "^custody-signers-pin$"):
            self.publish(signers_raw=raw + b"\n")
        with self.assertRaisesRegex(Rejected, "^custody-signers-scope$"):
            self.publish(signers_raw=self.pin_policy({**self.policy, "plan_sha256": "a" * 64}))
        trial = deepcopy(self.policy)
        trial["signers"]["blob"]["public_key"] = trial["signers"]["sql"]["public_key"]
        with self.assertRaisesRegex(Rejected, "^custody-signers-identity$"):
            self.publish(signers_raw=self.pin_policy(trial))
        trial["signers"]["blob"] = {**self.policy["signers"]["blob"], "observer_id": uid(999)}
        with self.assertRaisesRegex(Rejected, "^custody-blob-signer$"):
            self.publish(signers_raw=self.pin_policy(trial))
        self.assertFalse(self.output.exists())

    def test_authentication_cannot_bypass_reconciliation(self):
        raw = self.signed_sources()
        self.write_source("partner", payload=b'{"delivery_id":"wrong"}\n')
        self.sign("partner")
        with self.assertRaisesRegex(Rejected, "^delivery-journals$"):
            self.publish(signers_raw=raw)
        self.assertFalse((self.output / "verified").exists())

    def test_encrypted_cli_reconciles_all_six_and_does_not_replace_ciphertext(self):
        signers_raw = self.encrypted_request()
        policy = self.work / "signers.json"
        sealed(policy, signers_raw)
        senders = self.sources
        self.sources = self.inbox
        command = self.cli_command()
        for kind, key in self.keys.items():
            signer = [sys.executable, "-B", Path(inventory_sign.__file__), *command[3:7],
                      policy, kind, senders, key, "--age-bin-dir", self.age_tools, "--outbox", self.inbox]
            result = subprocess.run(signer, capture_output=True, timeout=15, check=True)
            receipt = decode(result.stdout)
            packet = self.inbox / f"{kind}.source.age"
            self.assertEqual(receipt["status"], "inventory-source-encrypted")
            self.assertEqual(receipt["ciphertext_sha256"], P2.digest(packet.read_bytes()))
            self.assertEqual(stat.S_IMODE(packet.stat().st_mode), 0o400)
        self.assertEqual(sorted(path.name for path in senders.iterdir()),
                         sorted(f"{kind}.source.json" for kind in inventory.FILES))
        repeat = subprocess.run(signer, capture_output=True, timeout=15)
        self.assertEqual(repeat.returncode, 1)
        self.assertEqual(decode(repeat.stdout)["step"], "inventory-sign-exists")
        self.assertEqual(receipt["ciphertext_sha256"], P2.digest(packet.read_bytes()))

        result = subprocess.run([*command, "--signers", policy, "--age-bin-dir", self.age_tools,
                                 "--age-identity", self.identity], capture_output=True, timeout=35, check=True)
        receipt = decode(result.stdout)
        self.assertEqual(receipt["provenance"]["source_transport"], {
            "scheme": "age-v1-x25519", "recipient": self.custody["age_recipient"],
        })
        self.assertEqual(receipt["provenance"]["source_authentication"]["signers_sha256"], P2.digest(signers_raw))
        for kind, value in self.bundle.artifacts.items():
            published = self.output / "verified" / inventory.FILES[kind]
            self.assertEqual(published.read_bytes(), value if isinstance(value, bytes) else P2.json_bytes(value))

    def test_encrypted_request_rejects_plaintext_wrong_keys_and_replayed_packets(self):
        policy = self.encrypted_request()
        options = {"signers_raw": policy, "age_tools": self.age_tools, "identity_path": self.identity}
        with patch.object(inventory_sign, "_sign") as sign:
            with self.assertRaisesRegex(Rejected, "^custody-transport-required$"):
                self.sign_approved("blob", policy)
            sign.assert_not_called()
        with self.assertRaisesRegex(Rejected, "^custody-transport-required$"):
            self.publish(signers_raw=policy)
        with self.assertRaisesRegex(Rejected, "^custody-source-files$"):
            self.publish(**options)
        for kind in inventory.FILES:
            self.sign_approved(kind, policy, age_tools=self.age_tools, outbox=self.inbox)
        self.sources = self.inbox
        wrong_key, wrong_recipient = self.create_recipient("other-custodian")
        with self.assertRaisesRegex(Rejected, "^inventory-transport-recipient$"):
            self.publish(**{**options, "identity_path": wrong_key})
        path = self.inbox / "sql.source.age"
        packet = path.read_bytes()
        second_recipient = subprocess.run(
            [self.age_tools / "age", "-r", self.custody["age_recipient"], "-r", wrong_recipient],
            input=b"not an approved single-recipient packet", capture_output=True, timeout=5, check=True,
        ).stdout
        for altered, reason in ((packet[:-1], "decrypt"), (second_recipient, "packet")):
            path.unlink()
            sealed(path, altered)
            with self.assertRaisesRegex(Rejected, f"^inventory-transport-{reason}$"):
                self.publish(**options)
        path.unlink()
        sealed(path, packet)
        self.custody["source_sha256"]["blob"] = "d" * 64
        with self.assertRaisesRegex(Rejected, "^inventory-transport-custody$"):
            self.publish(**options)
        self.assertFalse(self.output.exists())

    def test_valid_ciphertext_is_not_a_substitute_for_an_enrolled_signature(self):
        signers_raw = self.encrypted_request()
        for kind in inventory.FILES:
            self.sign(kind, signer="sql" if kind == "blob" else None)
            name = self.sources / f"{kind}.source.json"
            packet = inventory_transport.encrypt(
                name.read_bytes(), name.with_suffix(".json.sig").read_bytes(),
                P2.digest(P2.json_bytes(self.custody)), self.custody["age_recipient"], self.age_tools,
            )
            sealed(self.inbox / f"{kind}.source.age", packet)
        self.sources = self.inbox
        with self.assertRaisesRegex(Rejected, "^custody-blob-signature$"):
            self.publish(signers_raw=signers_raw, age_tools=self.age_tools, identity_path=self.identity)
        self.assertFalse(self.output.exists())
