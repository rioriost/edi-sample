import base64
import copy
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import guest
import statements as sql


def fixture_config():
    return {
        "writer": "azhdp3ddla234567890bcd.rw.ab-12.japaneast.horizondb.azure.com",
        "private_endpoint_ipv4": "10.65.0.68",
        "tenant_id": "00000000-0000-0000-0000-000000000001",
        "identities": {
            label: {"client_id": f"00000000-0000-0000-0000-{100 + index:012d}",
                    "object_id": f"00000000-0000-0000-0000-{200 + index:012d}"}
            for index, label in enumerate(sql.LABELS)
        },
    }


class ConfigTests(unittest.TestCase):
    def test_exact_isolated_scope(self):
        source = fixture_config()
        self.assertEqual(guest.config_from_json(json.dumps(source))["phase"], "preflight")
        for key, invalid in (
            ("writer", source["writer"].replace(".rw.", ".ro.")),
            ("writer", source["writer"].replace("japaneast", "japanwest")),
            ("writer", source["writer"].replace("azhdp3ddl", "azhdp3ha")),
            ("writer", source["writer"] + "'; SELECT 1"),
            ("private_endpoint_ipv4", "10.65.0.67"),
            ("private_endpoint_ipv4", "10.65.0.127"),
            ("private_endpoint_ipv4", "10.65.0.130"),
            ("phase", "apropos"),
        ):
            with self.subTest(key=key, invalid=invalid), self.assertRaises(ValueError):
                guest.config_from_json(json.dumps(source | {key: invalid}))

    def test_no_aliases_or_duplicate_keys(self):
        source = fixture_config()
        for name in ("extra", "duplicated-oid", "duplicate-json"):
            config = copy.deepcopy(source)
            if name == "extra":
                config["identities"]["admin"] = config["identities"]["bootstrap"]
            if name == "duplicated-oid":
                config["identities"]["manager"]["object_id"] = config["identities"]["bootstrap"]["object_id"]
            raw = json.dumps(config)
            if name == "duplicate-json":
                raw = raw[:-1] + ', "phase": "preflight", "phase": "apply"}'
            with self.subTest(name=name), self.assertRaises(ValueError):
                guest.config_from_json(raw)


class AuthTests(unittest.TestCase):
    def setUp(self):
        self.config = fixture_config()
        self.identity = self.config["identities"]["tenant-a"]
        self.now = 1800000000
        self.claims = {"aud": guest.AUDIENCE, "tid": self.config["tenant_id"], "oid": self.identity["object_id"],
                       "appid": self.identity["client_id"], "nbf": self.now - 1, "exp": self.now + 600}

    def verify(self, claims, identity=None):
        payload = base64.urlsafe_b64encode(json.dumps(claims).encode("ascii")).decode("ascii").rstrip("=")
        token = f"eyJhbGciOiJSUzI1NiJ9.{payload}.synthetic"
        response = json.dumps({"access_token": token, "token_type": "Bearer"}).encode("ascii")
        return guest.token_from_imds(response, identity or self.identity, self.config["tenant_id"], now=self.now)

    def test_identity_specific_claims(self):
        self.assertTrue(self.verify(self.claims))
        with self.assertRaises(ValueError):
            self.verify(self.claims, self.config["identities"]["tenant-b"])
        for update in ({"oid": guest.ZERO_UUID}, {"tid": guest.ZERO_UUID}, {"aud": "https://management.azure.com"},
                       {"azp": guest.ZERO_UUID}, {"exp": self.now + guest.MAX_RUN}, {"nbf": self.now + 1},
                       {"idtyp": "user"}):
            with self.subTest(update=update), self.assertRaises(ValueError):
                self.verify(self.claims | update)

    def test_psql_has_no_token_in_arguments_or_input(self):
        config = fixture_config()
        fixture = guest.Guest(config)
        fixture.tokens = {"manager": "token-for-manager"}
        output = ("You are connected to database ...\n"
                  "SSL connection (protocol: TLSv1.3, cipher: TLS_AES_128_GCM_SHA256, compression: off)\n"
                  "true\n").encode("ascii")
        with patch.object(fixture, "run", return_value=(0, output, b"")) as run:
            self.assertEqual(fixture.sql("stage", "manager", "SELECT true;", read_only=True, rows=1), [True])
        _, argv = run.call_args.args
        args = run.call_args.kwargs
        self.assertNotIn("token-for-manager", " ".join(argv))
        self.assertNotIn(b"token-for-manager", args["data"])
        self.assertEqual(args["env"]["PGPASSWORD"], "token-for-manager")
        self.assertEqual(args["env"]["PGSSLMODE"], "verify-full")
        self.assertEqual(args["env"]["PGHOSTADDR"], config["private_endpoint_ipv4"])
        self.assertIn("default_transaction_read_only=on", args["env"]["PGOPTIONS"])

    def test_tls_and_diagnostics_are_sanitized(self):
        with self.assertRaises(guest.Failure) as out:
            guest.results("stage", b"You are connected to database ...\nSSL connection (protocol: TLSv1.2)\n", 0)
        self.assertEqual(out.exception.reason, "tls-attestation")
        fixture = guest.Guest(fixture_config())
        fixture.tokens = {"manager": "not-a-real-token"}
        with patch.object(fixture, "run", return_value=(3, b"", b"psql:<stdin>:15: ERROR:  42501: arbitrary secret\n")):
            with self.assertRaises(guest.Failure) as out:
                fixture.sql("denial", "manager", "SELECT true;")
        self.assertEqual(out.exception.sqlstate, "42501")
        self.assertNotIn("secret", str(out.exception))


class BoundsTests(unittest.TestCase):
    def test_kills_overflow_and_timeout(self):
        with self.assertRaises(guest.OutputLimit):
            guest.bounded([sys.executable, "-c", "import os; os.write(2, b'x' * 32768)"], timeout=3, cap=64)
        with self.assertRaises(subprocess.TimeoutExpired):
            guest.bounded([sys.executable, "-c", "import time; time.sleep(10)"], timeout=0.1)

    def test_canonical_batch_binds_verified_row_and_id(self):
        row = {"tenant_id": sql.LOGIN["tenant-a"], "occurred_at": "2026-11-28T10:00:00.000000Z"}
        batch = {"batchId": 1, "records": [row]}
        digest = guest.batch_digest(batch, row, 1)
        self.assertEqual(digest, guest.batch_digest({"records": [dict(reversed(list(row.items())))], "batchId": 1}, row, 1))
        for replacement in ({"batchId": True}, {"batchId": 2}, {"records": [row | {"tenant_id": "unknown"}]}):
            with self.assertRaises(guest.Failure):
                guest.batch_digest(batch | replacement, row, 1)


if __name__ == "__main__":
    unittest.main()
