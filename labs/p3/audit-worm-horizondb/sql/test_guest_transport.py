"""Transport, reservation, and export-state tests; no Azure or DNS traffic."""

import base64
import hashlib
import json
import os
import shutil
import stat
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

import guest
from test_managed import fixture


TARGET = {"account": fixture()["blob_account"], "ledgerId": "1" * 32}
BATCH = {"batchId": 1, "records": [
    {"tenant_id": "edi_tenant_a", "agreement_id": "order-v1", "message_key": "p3-test",
     "event": "received", "actor_role": "edi_tenant_a", "message_sha256": "a" * 64,
     "occurred_at": "2026-11-28T00:00:00.000000Z"},
]}


def jwt(claims):
    payload = base64.urlsafe_b64encode(guest._encoded(claims)).rstrip(b"=").decode("ascii")
    return "a." + payload + ".a"


class FixtureGuest(guest.Guest):
    def __init__(self):
        super().__init__(fixture(), runtime=True)
        self.calls = []
        self.dns = f"{self.config['private_endpoint_ipv4']} STREAM test\n".encode("ascii")
        self.bad_claim = None
        self.tls = b'TLSv1.3'
        self.status = 0

    def run(self, stage, argv, **kwargs):
        self.calls.append((stage, argv, kwargs))
        if stage == "dependencies":
            return 0, b"psql (PostgreSQL) 16.9\n", b""
        if stage == "private-dns":
            return 0, self.dns, b""
        if stage.startswith("imds-"):
            label = stage.removeprefix("imds-")
            identity = self.config["identities"][label]
            claims = {"tid": self.config["tenant_id"], "oid": identity["object_id"],
                      "appid": identity["client_id"], "aud": guest._prior.AUDIENCE,
                      "exp": int(time.time()) + 1000}
            if self.bad_claim is not None:
                claims[self.bad_claim] = "wrong"
            return 0, guest._encoded({"token_type": "Bearer", "access_token": jwt(claims)}), b""
        if self.status:
            return self.status, b"", b"psql:<stdin>:4: ERROR:  42501: untrusted diagnostic\n"
        env = kwargs["env"]
        connection = f'You are connected to database "{env["PGDATABASE"]}" as user "{env["PGUSER"]}" on host.\n'
        return (0, connection.encode("ascii") + b"SSL connection (protocol: " + self.tls +
                b", cipher: TLS_AES_128_GCM_SHA256, compression: off)\n", b"")


class TransportTests(unittest.TestCase):
    def connect(self, db):
        prior = guest._prior
        mode = SimpleNamespace(st_mode=stat.S_IFREG | 0o755, st_uid=0)
        with patch.object(guest, "_trust_dir"), patch.object(guest.os, "stat", return_value=mode), \
                patch.object(prior, "read_root_file", return_value=b"pinned") as ca, \
                patch.object(prior, "check_ca") as pins:
            db.connect()
        ca.assert_called_once_with(guest.CA, 16384, private=False)
        pins.assert_called_once_with(b"pinned")

    def test_exact_dns_and_imds_claims_before_psql(self):
        db = FixtureGuest()
        db.dns += b"192.0.2.1 STREAM additional\n"
        with self.assertRaisesRegex(guest.Failure, "private-dns"):
            self.connect(db)
        self.assertEqual([call[0] for call in db.calls], ["dependencies", "private-dns"])

        for field in ("aud", "tid", "oid", "appid"):
            with self.subTest(field=field):
                db = FixtureGuest()
                self.connect(db)
                db.bad_claim = field
                with self.assertRaisesRegex(guest.Failure, "imds-checkpoint"):
                    guest.managed._sql(db, "snapshot", "checkpoint", "SELECT 1;\n", read_only=True)
                stage, argv, _ = db.calls[-1]
                url = urlsplit(argv[-1])
                self.assertEqual(stage, "imds-checkpoint")
                self.assertEqual(url.netloc, "169.254.169.254")
                self.assertEqual(parse_qs(url.query)["client_id"], [db.config["identities"]["checkpoint"]["client_id"]])
                self.assertIn("--noproxy", argv)

    def test_tls_and_session_guard_and_sanitized_sql_failure(self):
        db = FixtureGuest()
        self.connect(db)
        db.tls = b"TLSv1.2"
        with self.assertRaises(guest.Failure) as raised:
            guest.managed._sql(db, "snapshot", "checkpoint", "SELECT 1;\n", read_only=True)
        self.assertEqual(raised.exception.reason, "tls-attestation")
        _, argv, kwargs = db.calls[-1]
        env = kwargs["env"]
        self.assertEqual(env["PGHOST"], db.config["writer"])
        self.assertEqual(env["PGHOSTADDR"], db.config["private_endpoint_ipv4"])
        self.assertEqual(env["PGUSER"], guest.managed.LOGIN["checkpoint"])
        self.assertEqual(env["PGSSLMODE"], "verify-full")
        self.assertEqual(env["PGREQUIREAUTH"], "password")
        self.assertEqual(env["PGSSLMINPROTOCOLVERSION"], "TLSv1.3")
        self.assertEqual(env["PGSSLMAXPROTOCOLVERSION"], "TLSv1.3")
        self.assertNotIn(env["PGPASSWORD"], argv)
        self.assertIn(b"inet_server_addr() IS NOT NULL", kwargs["data"])
        self.assertNotIn(b"pg_stat_ssl", kwargs["data"])
        self.assertIn(b"server_version_num", kwargs["data"])
        db.tls = b"TLSv1.3"
        db.status = 3
        with self.assertRaises(guest.Failure) as raised:
            guest.managed._sql(db, "denial-checkpoint", "checkpoint", "SELECT 1;\n")
        self.assertEqual(guest._diagnostic(raised.exception),
                         {"stage": "denial-checkpoint", "reason": "postgres", "sqlstate": "42501"})

    def test_cleanup_executes_despite_journal_failure(self):
        db = FixtureGuest()
        self.connect(db)
        db._state_fd = 0
        with patch.object(guest, "_journal", side_effect=guest.Failure("owner-lease-release", reason="journal")):
            with self.assertRaises(guest.Failure):
                # This is the real cleanup control flow, with the wire command mocked.
                guest.managed._sql(db, "owner-lease-release", "exporter", "SELECT 1;\n", cleanup=True)
        self.assertEqual(db.calls[-1][0], "owner-lease-release")
        self.assertIs(db.calls[-1][2]["cleanup"], True)


class JournalTests(unittest.TestCase):
    def setUp(self):
        work = Path(__file__).parent / (".journal-test-" + uuid4().hex)
        work.mkdir(mode=0o700)
        self.addCleanup(shutil.rmtree, work)
        self.work = work
        actual_stat = os.fstat

        def root_stat(fd):
            info = actual_stat(fd)
            return SimpleNamespace(st_uid=0, st_mode=info.st_mode, st_nlink=info.st_nlink, st_size=info.st_size)

        self.enterContext(patch.object(guest.os, "fstat", side_effect=root_stat))
        self.enterContext(patch.object(guest.os, "geteuid", return_value=0))
        self.enterContext(patch.object(guest.resource, "setrlimit"))
        self.enterContext(patch.object(guest, "_config", return_value=fixture()))
        self.enterContext(patch.object(guest, "_seal", return_value=("a" * 64, "observer")))
        self.enterContext(patch.object(guest, "_state", side_effect=lambda: os.open(work, os.O_RDONLY)))
        self.connected = self.enterContext(patch.object(guest.Guest, "connect"))

    def test_failed_install_keeps_irreversible_reservation(self):
        fault = guest.Failure("installer-ddl", reason="postgres", sqlstate="23514")
        fault.cleanup.append("owner-lease-release")
        with patch.object(guest.managed, "install", side_effect=fault) as install:
            with self.assertRaisesRegex(guest.Failure, "installer-ddl"):
                guest._install()
            with self.assertRaisesRegex(guest.Failure, "install-reservation"):
                guest._install()
        self.connected.assert_called_once()
        install.assert_called_once()
        self.assertFalse((self.work / guest.VERIFIED).exists())
        last = json.loads((self.work / guest.JOURNAL).read_bytes().splitlines()[-1])
        self.assertEqual(last["stage"], "install")
        self.assertEqual(last["error"]["sqlstate"], "23514")
        self.assertEqual(last["error"]["cleanup"], ["owner-lease-release"])
        with self.assertRaisesRegex(guest.Failure, "install-receipt"):
            guest.open_installed()
        self.connected.assert_called_once()

    def test_readback_requires_same_seal_and_verified_terminal_record(self):
        with patch.object(guest.managed, "install", return_value=TARGET):
            self.assertEqual(guest._install(), TARGET)
        self.assertEqual(guest.open_installed()._target, TARGET)
        with patch.object(guest, "_seal", return_value=("b" * 64, "observer")):
            with self.assertRaisesRegex(guest.Failure, "install-receipt"):
                guest.open_installed()
        with (self.work / guest.JOURNAL).open("ab") as stream:
            stream.write(b'{"stage":"install","outcome":"failed"}\n')
        with self.assertRaisesRegex(guest.Failure, "install-receipt"):
            guest.open_installed()
        self.assertEqual(self.connected.call_count, 2)


class LedgerTests(unittest.TestCase):
    def test_claim_and_mark_are_bound_in_separate_calls_and_observer_has_own_actor(self):
        db = SimpleNamespace(config=fixture())
        installed = guest.Installed(db, TARGET, "checkpoint-transaction")
        observation = {"schemaVersion": 1, "targets": [TARGET], "source": [], "batches": [], "memberships": []}
        with patch.object(guest.managed, "_sql", side_effect=[[TARGET], [BATCH], [True], [observation]]) as query:
            with self.assertRaisesRegex(guest.Failure, "exporter-claim"):
                installed.claim()
            self.assertEqual(installed.bind_for_blob(), TARGET)
            self.assertEqual(installed.claim(), BATCH)
            with self.assertRaisesRegex(guest.Failure, "exporter-mark"):
                installed.acknowledge(1, "a" * 64)
            with self.assertRaisesRegex(guest.Failure, "exporter-claim"):
                installed.claim()
            _, body = guest._batch.encode_batch(BATCH)
            self.assertTrue(installed.acknowledge(1, hashlib.sha256(body).hexdigest()))
            self.assertEqual(installed.observe(), observation)
        call = query.call_args_list
        self.assertEqual([item.args[2] for item in call], ["exporter", "exporter", "exporter", "checkpoint"])
        for item, operation in zip(call[1:3], ("claim_batch", "mark_verified"), strict=True):
            script = item.args[3]
            self.assertLess(script.index(TARGET["ledgerId"]), script.index(operation))
            self.assertFalse(item.kwargs["read_only"])

    def test_uncertain_mutation_disables_further_attempts_in_same_adapter(self):
        installed = guest.Installed(SimpleNamespace(config=fixture()), TARGET, "")
        with patch.object(guest.managed, "_sql", side_effect=[[TARGET], guest.Failure("exporter-claim")]) as query:
            installed.bind_for_blob()
            with self.assertRaises(guest.Failure):
                installed.claim()
            with self.assertRaisesRegex(guest.Failure, "exporter-claim"):
                installed.claim()
        self.assertEqual(query.call_count, 2)


if __name__ == "__main__":
    unittest.main()
