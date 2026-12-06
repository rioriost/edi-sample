from contextlib import contextmanager
from dataclasses import replace
import os
import socket
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import held_sql_observer as held
from test_guest_preflight import TENANT, fixture
from test_inventory import SQL_OBSERVER
from test_watch import uid
from watch import P2, Rejected
from worker_release import _UCred


class HeldSqlObserverTests(unittest.TestCase):
    def setUp(self):
        f = fixture()
        f.plan.update(version=2, sql_observer=SQL_OBSERVER.copy())
        self.plan, self.cfg = f.raw(), f.cfg
        self.pin = P2.digest(self.plan)
        invocation = uid(806)
        self.scope = held.ObserverTokenRequest(f.run_id, self.pin, invocation, TENANT,
                                               SQL_OBSERVER["client_id"], SQL_OBSERVER["object_id"],
                                               "edi_observer_a", 130)
        self.binding = held.ResultChannelBinding(self.pin, uid(807), invocation)
        self.issuer_pid = 309
        self.events = []
        self.release_peer = Mock(family=socket.AF_UNIX, type=socket.SOCK_SEQPACKET)
        self.release_peer.fileno.return_value = 40
        self.release_peer.getsockopt.return_value = _UCred.pack(self.issuer_pid, 0, 0)
        self.credential_peer = Mock()
        self.credential_peer.fileno.return_value = 41
        self.enterContext(patch.object(held, "sys", SimpleNamespace(platform="linux")))
        self.enterContext(patch.object(os, "get_inheritable", return_value=False))
        self.inodes = {40: 6, 41: 7}
        self.enterContext(patch.object(os, "fstat", side_effect=lambda fd: SimpleNamespace(
            st_dev=1, st_ino=self.inodes[fd],
        )))
        self.enterContext(patch.object(socket, "SO_PEERCRED", 17, create=True))
        self.acquire = Mock()
        self.accept = Mock()
        self.service_reader = Mock()
        self.client = self.enterContext(patch.object(held, "observer_token_client", side_effect=self.client_scope))
        self.release = self.enterContext(patch.object(held, "wait_for_release", side_effect=self.release_scope))
        self.reader = self.enterContext(patch.object(held, "ObserverSqlReads", side_effect=self.create_reader))
        self.listener = self.enterContext(patch.object(held, "accept_sql_results", side_effect=self.result_scope))

    @contextmanager
    def client_scope(self, *_args, **_kwargs):
        self.events.append("credential-authenticated")
        try:
            yield self.acquire
        finally:
            self.events.append("credential-closed")

    def release_scope(self, *_args, **_kwargs):
        self.events.append("released")
        return 125_000_000_003

    def create_reader(self, *_args, **_kwargs):
        self.events.append("runtime-checked")
        return self.service_reader

    @contextmanager
    def result_scope(self, *_args, **_kwargs):
        self.events.append("listener-opened")
        try:
            yield self.accept
        finally:
            self.events.append("listener-closed")

    def serve(self, **overrides):
        opts = {
            "approved": self.scope, "result_binding": self.binding, "release_peer": self.release_peer,
            "credential_peer": self.credential_peer, "supervisor_pid": self.issuer_pid,
            "uid": 61733, "cgroup": "/system.slice/edi-observer.service", "work": "/observer/work",
            "binary": "/observer/bin/edi-p3-sql-observer", "binary_sha256": "f" * 64, "db_ca": "/observer/db.pem",
            "result_ca": "/observer/result-ca.pem", "result_cert": "/observer/server.pem",
            "result_key": "/observer/server.key", "writer_leaf_sha256": "a" * 64,
        }
        return held.serve_held_sql_observer(self.plan, self.cfg, **(opts | overrides))

    def test_release_precedes_listener_and_restricts_reader_lease(self):
        with self.serve() as (accept_one, capture_inventory):
            self.assertIs(accept_one, self.accept)
            self.assertIs(capture_inventory, self.service_reader.capture_inventory)
            self.assertEqual(self.events, ["credential-authenticated", "released", "runtime-checked", "listener-opened"])
            self.client.assert_called_once_with(self.credential_peer, approved=self.scope, issuer_pid=self.issuer_pid)
            self.release.assert_called_once_with(self.release_peer, run_id=self.scope.run_id, plan_sha256=self.pin,
                                                 invocation_id=self.scope.invocation_id, deadline=130)
            self.assertIs(self.reader.call_args.kwargs["acquire_token"], self.acquire)
            self.assertLess(self.reader.call_args.kwargs["lease_deadline"], 125.000000003)
            self.assertIs(self.listener.call_args.kwargs["reader"], self.service_reader)
            self.acquire.assert_not_called()
        self.assertEqual(self.events[-2:], ["listener-closed", "credential-closed"])
        self.release_peer.close.assert_called_once()
        self.credential_peer.close.assert_called_once()

    def test_release_or_runtime_rejection_never_opens_listener(self):
        self.release.side_effect = Rejected("worker-release-frame")
        with self.assertRaisesRegex(Rejected, "^worker-release-frame$"), self.serve():
            self.fail("admitted without release")
        self.reader.assert_not_called()
        self.release.side_effect = self.release_scope
        self.reader.side_effect = Rejected("observer-runtime-swap")
        with self.assertRaisesRegex(Rejected, "^observer-runtime-swap$"), self.serve():
            self.fail("admitted without runtime protections")
        self.listener.assert_not_called()
        self.acquire.assert_not_called()
        self.assertEqual(self.credential_peer.close.call_count, 2)

    def test_mixed_scope_or_descriptor_alias_rejects_before_arming(self):
        with self.assertRaisesRegex(Rejected, "^held-observer-scope$"), self.serve(
            approved=replace(self.scope, object_id=uid(808)),
        ):
            self.fail("mixed roles admitted")
        with self.assertRaisesRegex(Rejected, "^held-observer-supervisor$"), self.serve(supervisor_pid=self.issuer_pid + 1):
            self.fail("wrong supervisor admitted")
        self.inodes[41] = self.inodes[40]
        with self.assertRaisesRegex(Rejected, "^held-observer-socket-alias$"), self.serve():
            self.fail("aliased sockets admitted")
        self.client.assert_not_called()
        self.release.assert_not_called()
