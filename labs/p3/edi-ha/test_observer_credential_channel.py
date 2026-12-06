"""Use synthetic claims and sockets; the real kernel path has a separate rehearsal."""

from array import array
import asyncio
from contextlib import contextmanager
from dataclasses import replace
import os
import socket
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

import host_observer_credentials as host
import observer_credential_channel as channel
from data_observer_access import DataObserverCredentialUnavailable, DataObserverTokenRequest
from guest_preflight import BLOB, BUS
from sql_observer_reads import ObserverCredentialUnavailable, ObserverTokenRequest
from systemd_binding import ServiceBinding
from test_guest_preflight import NOW, TENANT, imds_reply
from test_watch import uid
from watch import P2, Rejected
from worker_release import _UCred, _cutoff_ns


WORKER_PID, ISSUER_PID, UID = 700, 701, 61732


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tick = 100.0
        self.scope = ObserverTokenRequest(uid(1), "a" * 64, uid(2), TENANT, uid(3), uid(4), "edi_observer_a", 110)
        self.request = replace(self.scope, deadline_monotonic=105)
        self.peer = MagicMock(family=socket.AF_UNIX, type=socket.SOCK_SEQPACKET)
        self.peer.send.side_effect = lambda value, *_flags: len(value)
        self.enterContext(patch.object(channel, "sys", SimpleNamespace(platform="linux")))
        for key, value in (("SO_PEERCRED", 17), ("SO_PASSCRED", 16), ("SCM_CREDENTIALS", 2),
                           ("MSG_CMSG_CLOEXEC", 0x40000000)):
            self.enterContext(patch.object(socket, key, value, create=True))
        self.enterContext(patch.object(os, "get_inheritable", return_value=False))
        self.enterContext(patch.multiple(channel.time, monotonic=lambda: self.tick,
                                         monotonic_ns=lambda: round(self.tick * 1e9), time=lambda: NOW))

    def token(self, **claims):
        return imds_reply(self.scope.client_id, self.scope.object_id, self.scope.audience, NOW,
                          overrides=claims)["access_token"]

    def use_data_scope(self, audience):
        scope = self.scope
        self.scope = DataObserverTokenRequest(scope.run_id, scope.plan_sha256, "b" * 64, scope.invocation_id,
                                              TENANT, scope.client_id, scope.object_id, 110, audience)
        self.request = replace(self.scope, deadline_monotonic=105)

    def frame(self, request):
        return channel._prefix(request) + channel._TAIL.pack(b"n" * 16, _cutoff_ns(request.deadline_monotonic))

    def packet(self, data, pid, uid, *, flags=0, extra=()):
        return (data, [(socket.SOL_SOCKET, socket.SCM_CREDENTIALS, _UCred.pack(pid, uid, uid)), *extra], flags, None)


class IssuerTests(Fixture):
    def setUp(self):
        super().setUp()
        self.enterContext(patch.object(host.os, "geteuid", return_value=0))
        self.binding = ServiceBinding(uid(5), "observer.service", "/system.slice/observer.service",
                                      self.scope.invocation_id, 17, WORKER_PID, 23, "original-time", UID, 31)
        self.bind = self.enterContext(patch.object(host, "bind_activating_peer", return_value=replace(
            self.binding, at="credential-bind-time", socket_cookie=37,
        )))
        self.enterContext(patch.object(host, "_peer_pidfd", side_effect=self.take_fd))
        self.poll = self.enterContext(patch.object(host.select, "poll")).return_value
        self.poll.poll.return_value = []
        self.enterContext(patch.object(host, "_process", return_value=self.binding.start_ticks))
        self.kernel = self.enterContext(patch.object(host, "read_kernel_id", return_value=self.binding.kernel_id))
        self.admitted, self.in_guard = True, False
        self.issue = Mock(side_effect=self.issue_allowed)
        self.peer.send.side_effect = self.send_admitted
        self.peer.recvmsg.return_value = self.packet(self.frame(self.request), WORKER_PID, UID)

    def take_fd(self, _):
        self.fd = os.open(os.devnull, os.O_RDONLY)
        return self.fd

    @contextmanager
    def admit(self, binding, *, deadline):
        self.assertEqual(binding, self.binding)
        if not self.admitted or self.tick >= deadline:
            raise Rejected("test-closed")
        self.assertFalse(self.in_guard)
        self.in_guard = True
        try:
            yield
        finally:
            self.in_guard = False

    def issue_allowed(self, request):
        self.assertFalse(self.in_guard)
        self.assertEqual(replace(request, deadline_monotonic=self.request.deadline_monotonic), self.request)
        self.assertLessEqual(request.deadline_monotonic, self.request.deadline_monotonic)
        return self.token()

    def send_admitted(self, reply, flags):
        self.assertTrue(self.in_guard)
        self.assertEqual(flags, socket.MSG_DONTWAIT)
        self.peer.setblocking.assert_called_with(False)
        return len(reply)

    def serve(self):
        return host.serve_observer_tokens(self.peer, approved=self.scope, binding=self.binding, bind_by=103,
                                          admit=self.admit, issue_token=self.issue)

    def test_exact_issue_and_replay_stops_the_channel(self):
        with self.serve() as serve:
            self.issue.assert_not_called()
            serve()
            self.peer.send.assert_called_once_with(self.frame(self.request) + self.token().encode(), socket.MSG_DONTWAIT)
            with self.assertRaisesRegex(Rejected, "^observer-channel-issuance$"):
                serve()
        self.issue.assert_called_once()
        self.peer.close.assert_called_once()
        with self.assertRaises(OSError):
            os.fstat(self.fd)

    def test_original_activation_on_a_dedicated_socket_is_required(self):
        self.bind.return_value = self.binding
        with self.assertRaisesRegex(Rejected, "^observer-channel-binding$"), self.serve():
            self.fail("binding accepted on the release socket")
        self.issue.assert_not_called()

    def test_same_uid_wrong_pid_and_installed_descriptor_are_rejected(self):
        data = self.frame(self.request)
        self.assert_request_rejected(self.packet(data, WORKER_PID + 1, UID))
        rights_fd = os.open(os.devnull, os.O_RDONLY)
        self.assert_request_rejected(self.packet(data, WORKER_PID, UID, flags=socket.MSG_CTRUNC, extra=[
            (socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", [rights_fd]).tobytes()),
        ]))
        with self.assertRaises(OSError):
            os.fstat(rights_fd)

    def assert_request_rejected(self, packet):
        self.peer.recvmsg.return_value = packet
        with self.assertRaisesRegex(Rejected, "^observer-channel-issuance$"), self.serve() as serve:
            serve()
        self.issue.assert_not_called()
        self.peer.send.assert_not_called()

    def test_run_role_and_deadline_cannot_be_substituted(self):
        for changes in ({"run_id": uid(6)}, {"login": "edi_observer_b"},
                        {"deadline_monotonic": 99}, {"deadline_monotonic": 111}):
            self.assert_request_rejected(self.packet(self.frame(replace(self.request, **changes)), WORKER_PID, UID))

    def test_closed_admission_and_provider_failure_do_not_respond(self):
        self.admitted = False
        self.assert_request_rejected(self.peer.recvmsg.return_value)
        self.admitted = True
        self.issue.side_effect = ObserverCredentialUnavailable(self.token())
        with self.assertRaisesRegex(Rejected, "^observer-channel-issuance$"), self.serve() as serve:
            serve()
        self.issue.assert_called_once()
        self.peer.send.assert_not_called()

    def test_close_or_expiry_during_acquisition_never_delivers(self):
        for reason in ("closed", "late", "cgroup", "expired-bearer"):
            with self.subTest(reason=reason):
                self.admitted, self.tick, self.kernel.return_value = True, 100, self.binding.kernel_id

                def issue(_):
                    if reason == "closed":
                        self.admitted = False
                    elif reason == "late":
                        self.tick = 106
                    elif reason == "cgroup":
                        self.kernel.return_value = self.binding.kernel_id + 1
                    return self.token(exp=NOW + 1) if reason == "expired-bearer" else self.token()

                self.issue.side_effect = issue
                with self.assertRaisesRegex(Rejected, "^observer-channel-issuance$"), self.serve() as serve:
                    serve()
                self.issue.assert_called_once()
                self.peer.send.assert_not_called()
                self.issue.reset_mock()

    def test_data_observer_ipc_rejects_another_audience_and_manifest(self):
        old_request = self.request
        self.use_data_scope(BLOB)
        for wrong in (old_request, replace(self.request, audience=BUS),
                      replace(self.request, identity_sha256="d" * 64)):
            self.assert_request_rejected(self.packet(self.frame(wrong), WORKER_PID, UID))
        self.peer.recvmsg.return_value = self.packet(self.frame(self.request), WORKER_PID, UID)
        with self.serve() as serve:
            serve()
        self.issue.assert_called_once()
        self.peer.send.assert_called_once_with(self.frame(self.request) + self.token().encode(), socket.MSG_DONTWAIT)


class ClientTests(Fixture):
    def setUp(self):
        super().setUp()
        self.enterContext(patch.object(os, "getresuid", return_value=(UID, UID, UID), create=True))
        self.enterContext(patch.dict(os.environ, {"INVOCATION_ID": self.scope.invocation_id.replace("-", "")}))
        self.peer.getsockopt.return_value = _UCred.pack(ISSUER_PID, 0, 0)

    def client(self):
        return channel.observer_token_client(self.peer, approved=self.scope, issuer_pid=ISSUER_PID)

    def test_scope_and_actual_issuer_pid_are_pinned(self):
        self.peer.recvmsg.side_effect = lambda *_: self.packet(
            self.peer.send.call_args.args[0] + self.token().encode(), ISSUER_PID, 0,
        )
        with self.client() as acquire:
            with patch.object(os, "getpid", return_value=os.getpid() + 1):
                with self.assertRaisesRegex(ObserverCredentialUnavailable, "^observer-channel-process$"):
                    acquire(self.request)
            self.peer.send.assert_not_called()
            self.assertTrue(acquire(self.request) == self.token())
            with self.assertRaisesRegex(ObserverCredentialUnavailable, "^observer-channel-rejected$"):
                acquire(replace(self.request, client_id=uid(6)))
        self.peer.send.assert_called_once()

    def test_reply_must_be_fresh_and_from_the_pinned_root_process(self):
        for changed_nonce, sender in ((True, ISSUER_PID), (False, ISSUER_PID + 1)):
            def receive(*_):
                request = self.peer.send.call_args.args[0]
                if changed_nonce:
                    request = self.frame(self.request)
                return self.packet(request + self.token().encode(), sender, 0)

            self.peer.recvmsg.side_effect = receive
            with self.assertRaisesRegex(ObserverCredentialUnavailable, "^observer-channel-rejected$"):
                with self.client() as acquire:
                    acquire(self.request)
        self.assertEqual(self.peer.close.call_count, 2)

    def test_async_data_observer_credential_client_never_falls_back_to_sql(self):
        self.use_data_scope(BUS)
        self.peer.recvmsg.side_effect = lambda *_: self.packet(
            self.peer.send.call_args.args[0] + self.token().encode(), ISSUER_PID, 0,
        )

        async def run():
            with channel.data_observer_token_client(self.peer, approved=self.scope, issuer_pid=ISSUER_PID) as acquire:
                self.assertEqual(await acquire(self.request), self.token())
                with self.assertRaisesRegex(DataObserverCredentialUnavailable, "^observer-channel-rejected$"):
                    await acquire(replace(self.request, audience=P2.DB_RESOURCE))

        asyncio.run(run())
        self.peer.send.assert_called_once()
