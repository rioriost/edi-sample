"""Verify that data result admission waits for each separate observer release."""

from contextlib import contextmanager, nullcontext
from copy import deepcopy
from dataclasses import replace
import os
import socket
import time
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

import data_observer_access
import held_data_observer as held
from test_guest_preflight import TENANT, fixture
from test_inventory import DATA_OBSERVERS, SQL_OBSERVER
from test_watch import uid, workspace
from watch import P2, Rejected, evidence_directory
from worker_release import _UCred


class HeldDataObserverTests(unittest.TestCase):
    def setUp(self):
        value = fixture(current=True)
        value.plan.update(version=2, sql_observer=SQL_OBSERVER.copy(), data_observers=deepcopy(DATA_OBSERVERS))
        self.plan, self.cfg = value.raw(), value.cfg
        plan_hash, invocation = P2.digest(self.plan), uid(806)
        client_id, object_id = DATA_OBSERVERS["blob"]["client_id"], DATA_OBSERVERS["blob"]["object_id"]
        self.identity = P2.json_bytes({"version": 1, "plan_sha256": plan_hash, "tenant_id": TENANT,
                                       "client_id": client_id, "object_id": object_id})
        self.approved = held.DataObserverTokenRequest(
            value.run_id, plan_hash, P2.digest(self.identity), invocation, TENANT, client_id, object_id,
            time.monotonic() + 8, held.BLOB,
        )
        self.binding = held.ResultChannelBinding(plan_hash, uid(807), invocation)
        self.release = Mock(family=socket.AF_UNIX, type=socket.SOCK_SEQPACKET)
        self.release.fileno.return_value = 4000
        self.release.getsockopt.return_value = _UCred.pack(309, 0, 0)
        self.credential = Mock()
        self.credential.fileno.return_value = 4001
        self.archive = self.enterContext(workspace())
        self.archive_fd = self.enterContext(evidence_directory(self.archive))
        self.enterContext(patch.object(held, "sys", SimpleNamespace(platform="linux")))
        self.enterContext(patch.dict(os.environ, {"INVOCATION_ID": invocation.replace("-", "")}))
        self.enterContext(patch.object(os, "get_inheritable", return_value=False))
        fstat = os.fstat
        self.enterContext(patch.object(os, "fstat", side_effect=lambda fd:
                                     SimpleNamespace(st_dev=1, st_ino=fd) if fd in (4000, 4001) else fstat(fd)))
        self.enterContext(patch.object(socket, "SO_PEERCRED", 17, create=True))
        self.acquire = AsyncMock()
        self.runtime = self.enterContext(patch.object(data_observer_access, "protected_runtime"))
        self.released = time.monotonic_ns() + 5_000_000_000
        self.wait = self.enterContext(patch.object(held, "wait_for_release", return_value=self.released))
        self.enterContext(patch.object(held, "data_observer_token_client", return_value=nullcontext(self.acquire)))
        self.accept = self.enterContext(patch.object(held, "accept_blob_results", side_effect=self.listener))
        self.bus_accept = self.enterContext(patch.object(held, "accept_bus_results", side_effect=self.listener))

    @contextmanager
    def listener(self, *_args, reader, **_kwargs):
        self.wait.assert_called_once()
        self.runtime.assert_called_once()
        yield reader

    def serve(self, *, approved=None, bus_identity=None, archive_fd=None):
        opts = dict(
            approved=approved or self.approved, result_binding=self.binding,
            release_peer=self.release, credential_peer=self.credential, supervisor_pid=309,
            uid=61744, cgroup="/system.slice/edi-held-blob-observer.service",
            result_ca="/observer/ca.pem", result_cert="/observer/cert.pem", result_key="/observer/key.pem",
            writer_leaf_sha256="b" * 64,
        )
        if bus_identity is None:
            return held.serve_held_blob_observer(self.plan, self.cfg, self.identity, **opts)
        return held.serve_held_bus_observer(
            self.plan, self.cfg, bus_identity, blob_identity_raw=self.identity,
            blob_identity_sha256=self.approved.identity_sha256,
            archive_fd=self.archive_fd if archive_fd is None else archive_fd, **opts,
        )

    def test_only_exact_released_identity_can_open_the_listener(self):
        with self.serve() as (reader, capture):
            self.assertTrue(reader.matches_approval(self.approved))
            self.assertIsInstance(capture, held.BlobInventoryCapture)
            self.assertLess(reader.lease_deadline, self.released / 1e9)
            self.acquire.assert_not_awaited()
        self.release.close.assert_called_once()
        self.credential.close.assert_called_once()

    def test_missing_release_or_substituted_identity_do_not_open_listener(self):
        self.wait.side_effect = Rejected("worker-release-frame")
        with self.assertRaisesRegex(Rejected, "^worker-release-frame$"), self.serve():
            self.fail("admitted before valid release")
        self.runtime.assert_not_called()
        self.wait.side_effect = None
        with self.assertRaisesRegex(Rejected, "^held-data-observer-approval$"), self.serve(
            approved=replace(self.approved, object_id=uid(811)),
        ):
            self.fail("issued a listener for a different object")
        self.accept.assert_not_called()
        self.acquire.assert_not_awaited()

    def test_bus_result_listener_requires_its_own_approved_identity(self):
        client_id, object_id = DATA_OBSERVERS["bus"]["client_id"], DATA_OBSERVERS["bus"]["object_id"]
        bus_identity = P2.json_bytes({"version": 1, "plan_sha256": self.approved.plan_sha256,
                                      "tenant_id": TENANT, "client_id": client_id, "object_id": object_id})
        with self.assertRaisesRegex(Rejected, "^held-data-observer-pins$"), self.serve(bus_identity=bus_identity):
            self.fail("Blob approval opened a Bus listener")
        self.wait.assert_not_called()
        bus = replace(self.approved, audience=held.BUS, identity_sha256=P2.digest(bus_identity),
                      client_id=client_id, object_id=object_id)
        with self.serve(bus_identity=bus_identity, approved=bus) as (result_reader, capture):
            self.assertIs(result_reader, capture)
            self.assertIsInstance(capture, held.BusInventoryCapture)
            self.assertEqual(capture.invocation_id, bus.invocation_id)
        self.accept.assert_not_called()
        self.bus_accept.assert_called_once()
        self.acquire.assert_not_awaited()

    def test_bus_rejects_missing_archive_before_opening_result_listener(self):
        ids = DATA_OBSERVERS["bus"]
        bus_identity = P2.json_bytes({"version": 1, "plan_sha256": self.approved.plan_sha256,
                                      "tenant_id": TENANT, **ids})
        bus = replace(self.approved, audience=held.BUS, identity_sha256=P2.digest(bus_identity), **ids)
        with self.assertRaisesRegex(Rejected, "^capture-archive$"), self.serve(
            bus_identity=bus_identity, approved=bus, archive_fd=-1,
        ):
            self.fail("opened a Bus listener without a capture directory")
        self.bus_accept.assert_not_called()
        self.acquire.assert_not_awaited()
