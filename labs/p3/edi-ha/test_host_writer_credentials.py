"""Use the real host latch with synthetic credentials and no network."""

from contextlib import contextmanager
from dataclasses import replace
import os
import socket
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

import host_writer_credentials as writer
import writer_credential_channel as channel
from guest_driver import HeldPreflight
from test_guest_preflight import NOW, TENANT, fixture, imds_reply
from test_host_latch import Fixture as LatchFixture
from test_inventory import SQL_OBSERVER
from test_process_fence import A, B, HOST_B
from test_watch import uid, workspace
from watch import P2, Rejected, decode
from worker_release import _UCred


ROLES = {"db_client_id": P2.DB_RESOURCE, "raw_writer_client_id": "https://storage.azure.com/",
         "sender_client_id": "https://servicebus.azure.net", "receiver_client_id": "https://servicebus.azure.net"}
READER_OBJECT = uid(600)


class IssuerFixture:
    def __init__(self, path, *, other_unit=False):
        self.plan = fixture()
        self.plan.plan.update(version=2, sql_observer=SQL_OBSERVER.copy())
        self.host = LatchFixture(path)
        scope = decode(self.host.raw)
        self.sha = scope["plan_sha256"] = self.host.plan_sha256 = P2.digest(self.plan.raw())
        self.host.raw = P2.json_bytes(scope)
        self.host.pin = P2.digest(self.host.raw)
        self.unit = B if other_unit else A
        if other_unit:
            self.host.host = {"host_id": HOST_B, **scope["hosts"][HOST_B]}
            self.host.launchers = {B: self.host.factory(B, uid(900))}
        self.manifest = {"version": 1, "plan_sha256": self.sha, "tenant_id": TENANT,
                         "object_ids": {role: uid(500 + i) for i, role in enumerate(ROLES)}}
        self.verify_peer = Mock(return_value=True)
        self.provider = Mock(side_effect=self.token)
        self.send = Mock(return_value=True)

    def start(self, latch, *, release=True):
        self.host.clock.advance(1)
        latch.launch(self.unit, deadline=3)
        self.binding = self.host.binding(self.unit, uid(900))
        if release:
            self.host.release_writer(latch, self.binding, claim=self.unit == A)

    @staticmethod
    def token(request, **overrides):
        return imds_reply(request.client_id, request.object_id, request.audience, NOW, overrides)["access_token"]

    def scope(self, **overrides):
        raw = P2.json_bytes(self.manifest)
        return channel.WriterCredentialScope(self.plan.raw(), self.plan.cfg, raw, invocation_id=self.binding.invocation_id,
                                             **({"identity_sha256": P2.digest(raw)} | overrides))

    def reader_scope(self, writer_scope, *, fields=None, **pins):
        manifest = {"version": 1, "plan_sha256": self.sha, "tenant_id": TENANT,
                    "client_id": self.plan.cfg["raw_reader_client_id"], "object_id": READER_OBJECT}
        raw = P2.json_bytes(manifest | (fields or {}))
        return channel.BlobReaderCredentialScope(self.plan.raw(), self.plan.cfg, writer_scope, raw,
                                                 **({"identity_sha256": P2.digest(raw)} | pins))

    def issuer(self, latch, **overrides):
        return writer.WriterCredentialIssuer(latch, self.binding, self.scope(**overrides),
                                             socket_cookie=self.host.credential_cookie, verify_peer=self.verify_peer,
                                             acquire=self.provider)

    @contextmanager
    def clock(self):
        clock = SimpleNamespace(time=lambda: NOW, monotonic=self.host.clock.monotonic,
                                monotonic_ns=lambda: round(self.host.clock.monotonic() * 10**9))
        with patch.object(writer, "time", clock), patch.object(channel, "time", clock):
            yield


class WriterCredentialIssuerTests(unittest.TestCase):
    def test_only_the_four_exact_role_identities_receive_credentials_after_release(self):
        with workspace() as path:
            f = IssuerFixture(path)
            with f.host.arm() as latch, f.clock():
                f.start(latch, release=False)
                issuer = f.issuer(latch)
                with self.assertRaisesRegex(Rejected, "latch-credential-admission"):
                    issuer.deliver("db_client_id", deadline=2, send=f.send)
                f.provider.assert_not_called()
                f.host.release_writer(latch, f.binding)
                with self.assertRaisesRegex(Rejected, "writer-credential-role"):
                    issuer.deliver("raw_reader_client_id", deadline=2, send=f.send)
                for role, audience in ROLES.items():
                    issuer.deliver(role, deadline=2, send=f.send)
                    request = channel.WriterCredentialRequest(f.plan.run_id, f.sha, uid(900), TENANT, role,
                                                               f.plan.cfg[role], f.manifest["object_ids"][role],
                                                               audience, 2)
                    f.provider.assert_called_with(request)
                    f.send.assert_called_with(f.token(request), deadline=2)
                self.assertEqual((f.provider.call_count, f.send.call_count, f.verify_peer.call_count), (4, 4, 8))

    def test_unpinned_or_shared_principal_and_other_tenant_unit_are_not_eligible(self):
        with workspace() as path:
            f = IssuerFixture(path, other_unit=True)
            with f.host.arm() as latch, f.clock():
                f.start(latch)
                with self.assertRaisesRegex(Rejected, "writer-credential-pins"):
                    f.issuer(latch, identity_sha256="b" * 64)
                oid = f.manifest["object_ids"]["sender_client_id"]
                f.manifest["object_ids"]["sender_client_id"] = SQL_OBSERVER["object_id"]
                with self.assertRaisesRegex(Rejected, "writer-credential-pins"):
                    f.issuer(latch)
                f.manifest["object_ids"]["sender_client_id"] = oid
                issuer = f.issuer(latch)
                with self.assertRaisesRegex(Rejected, "latch-credential-scope"):
                    issuer.deliver("db_client_id", deadline=2, send=f.send)
                f.provider.assert_not_called()

    def test_a_returned_token_is_not_sent_if_wrong_expired_or_admission_closes(self):
        for case in ("other-role", "short-token", "provider-error", "late-provider", "closed-during-acquisition",
                     "peer-changed"):
            with self.subTest(case=case), workspace() as path:
                f = IssuerFixture(path)
                with f.host.arm() as latch, f.clock():
                    f.start(latch)
                    issuer = f.issuer(latch)

                    def acquire(request):
                        if case == "other-role":
                            return f.token(request, appid=f.plan.cfg["receiver_client_id"],
                                           oid=f.manifest["object_ids"]["receiver_client_id"])
                        if case == "short-token":
                            return f.token(request, exp=NOW + 1)
                        if case == "provider-error":
                            raise channel.WriterCredentialUnavailable("synthetic provider details")
                        if case == "late-provider":
                            f.host.clock.advance(2)
                        if case == "closed-during-acquisition":
                            self.assertEqual(latch.close_admission(**f.host.args)["status"], "closed-admission-only")
                        return f.token(request)

                    f.provider.side_effect = acquire
                    if case == "peer-changed":
                        f.verify_peer.side_effect = [True, False]
                    expected = {"other-role": "writer-credential-token", "short-token": "writer-credential-token",
                                "provider-error": "writer-credential-provider", "late-provider": "writer-credential-deadline",
                                "closed-during-acquisition": "latch-credential-admission", "peer-changed": "writer-credential-peer"}
                    with self.assertRaisesRegex(Rejected, f"^{expected[case]}$"):
                        issuer.deliver("sender_client_id", deadline=2, send=f.send)
                    self.assertEqual(f.provider.call_count, 1)
                    f.send.assert_not_called()


class CredentialSocketTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(channel, "sys", SimpleNamespace(platform="linux")))
        for key, value in (("SO_PEERCRED", 17), ("SO_PASSCRED", 16), ("SCM_CREDENTIALS", 2),
                           ("MSG_CMSG_CLOEXEC", 0x40000000)):
            self.enterContext(patch.object(socket, key, value, create=True))
        self.enterContext(patch.object(os, "get_inheritable", return_value=False))
        self.peer = MagicMock(family=socket.AF_UNIX, type=socket.SOCK_SEQPACKET)
        self.peer.send.side_effect = lambda value, *_flags: len(value)

    @staticmethod
    def packet(frame, pid, uid):
        return frame, [(socket.SOL_SOCKET, socket.SCM_CREDENTIALS, _UCred.pack(pid, uid, uid))], 0, None

    @contextmanager
    def serve(self, f, latch, *, cookie=None, peer=None, reader_scope=None, provider=None):
        cookie = f.host.credential_cookie if cookie is None else cookie
        peer = self.peer if peer is None else peer
        fresh = replace(f.binding, socket_cookie=cookie, at="credential-bind-time")
        fd = None

        def duplicate(_):
            nonlocal fd
            fd = os.open(os.devnull, os.O_RDONLY)
            return fd

        try:
            with patch.object(writer, "os", SimpleNamespace(geteuid=lambda: 0, close=os.close)), \
                    patch.object(writer, "bind_activating_peer", return_value=fresh), \
                    patch.object(writer, "_peer_pidfd", side_effect=duplicate), \
                    patch.object(writer, "_process", return_value=f.binding.start_ticks), \
                    patch.object(writer, "read_kernel_id", return_value=f.binding.kernel_id), \
                    patch.object(writer.select, "poll") as poll:
                poll.return_value.poll.return_value = []
                scope = f.scope() if reader_scope is None else reader_scope
                serve = writer.serve_writer_tokens if reader_scope is None else writer.serve_blob_reader_tokens
                with serve(peer, latch=latch, scope=scope, binding=f.binding, bind_by=1, wait_until=2.5,
                           acquire=f.provider if provider is None else provider) as issue:
                    yield issue
        finally:
            if fd is not None:
                with self.assertRaises(OSError):
                    os.fstat(fd)

    def test_blob_reader_identity_requires_its_own_pin_and_distinct_principal(self):
        with workspace() as path:
            f = IssuerFixture(path)
            f.binding = f.host.binding(f.unit, uid(900))
            scope = f.scope()
            reader = f.reader_scope(scope)
            self.assertEqual(reader.request("raw_reader_client_id", 2).object_id, READER_OBJECT)
            with self.assertRaisesRegex(Rejected, "^blob-reader-role$"):
                reader.request("raw_writer_client_id", 2)
            for fields, pins in (
                ({}, {"identity_sha256": "f" * 64}),
                ({"plan_sha256": "f" * 64}, {}),
                ({"tenant_id": uid(900)}, {}),
                ({"client_id": f.plan.cfg["raw_writer_client_id"]}, {}),
                ({"object_id": scope.request("raw_writer_client_id", 2).object_id}, {}),
                ({"object_id": SQL_OBSERVER["object_id"]}, {}),
            ):
                with self.subTest(fields=fields, pins=pins), self.assertRaisesRegex(Rejected, "^blob-reader-pins$"):
                    f.reader_scope(scope, fields=fields, **pins)

    def test_reader_and_writer_sockets_are_distinct_and_cannot_exchange_roles(self):
        with workspace() as path:
            f = IssuerFixture(path)
            payload = MagicMock(family=socket.AF_UNIX, type=socket.SOCK_SEQPACKET)
            payload.send.side_effect = lambda value, *_flags: len(value)
            reader_provider = Mock(side_effect=f.token)
            with f.host.arm() as latch, f.clock():
                f.start(latch, release=False)
                scope = f.scope()
                reader = f.reader_scope(scope)
                grant = reader.request("raw_reader_client_id", 2)
                writer_grant = scope.request("raw_writer_client_id", 2)
                read_frame = channel._prefix(grant) + channel._TAIL.pack(b"r" * 16, 2_000_000_000)
                write_frame = channel._prefix(writer_grant) + channel._TAIL.pack(b"w" * 16, 2_000_000_000)

                def packet(frame):
                    return self.packet(frame, f.binding.pid, f.binding.worker_uid)

                with f.host.protected_release(latch, f.binding) as (release, monitor):
                    with self.assertRaisesRegex(Rejected, "^latch-credential-bind$"):
                        with self.serve(f, latch, cookie=f.host.credential_cookie + 1,
                                        peer=payload, reader_scope=reader):
                            self.fail("reader socket bound without writer")
                    with self.serve(f, latch) as write:
                        for cookie in (f.host.credential_cookie, f.binding.socket_cookie, monitor.socket_cookie):
                            with self.assertRaisesRegex(Rejected, "^latch-credential-bind$"):
                                with self.serve(f, latch, cookie=cookie, peer=payload, reader_scope=reader):
                                    self.fail("read socket aliased to an existing cookie")
                        payload.reset_mock()
                        with self.serve(f, latch, cookie=f.host.credential_cookie + 1, peer=payload,
                                        reader_scope=reader, provider=reader_provider) as read:
                            latch.release(A, release, deadline=3)
                            payload.recvmsg.return_value = packet(read_frame)
                            read()
                            self.peer.recvmsg.return_value = packet(write_frame)
                            write()
                            reader_provider.assert_called_once_with(grant)
                            f.provider.assert_called_once_with(writer_grant)
                            payload.send.assert_called_once_with(read_frame + f.token(grant).encode(), socket.MSG_DONTWAIT)
                            self.peer.send.assert_called_once_with(write_frame + f.token(writer_grant).encode(),
                                                                   socket.MSG_DONTWAIT)
                            payload.recvmsg.return_value = packet(write_frame)
                            with self.assertRaisesRegex(Rejected, "^writer-channel-issuance$"):
                                read()
                            self.peer.recvmsg.return_value = packet(read_frame)
                            with self.assertRaisesRegex(Rejected, "^writer-channel-issuance$"):
                                write()
                    self.assertEqual(f.provider.call_count, 1)
                    self.assertEqual(self.peer.send.call_count, 1)
                    self.assertEqual(reader_provider.call_count, 1)
                    self.assertEqual(payload.send.call_count, 1)

    def test_blob_reader_rejects_unreleased_replayed_wrong_process_and_late_requests(self):
        for case in ("held", "replay", "other-pid", "closed-during-acquisition", "late-provider"):
            with self.subTest(case=case), workspace() as path:
                f = IssuerFixture(path)
                self.peer.send.reset_mock()
                with f.host.arm() as latch, f.clock():
                    f.start(latch, release=False)
                    reader = f.reader_scope(f.scope())
                    request = reader.request("raw_reader_client_id", 2)
                    frame = channel._prefix(request) + channel._TAIL.pack(b"r" * 16, 2_000_000_000)
                    self.peer.recvmsg.return_value = self.packet(
                        frame, f.binding.pid + int(case == "other-pid"), f.binding.worker_uid,
                    )

                    def acquire(grant):
                        if case == "closed-during-acquisition":
                            latch.close_admission(**f.host.args)
                        if case == "late-provider":
                            f.host.clock.advance(2)
                        return f.token(grant)

                    provider = Mock(side_effect=acquire)
                    writer_peer = MagicMock(family=socket.AF_UNIX, type=socket.SOCK_SEQPACKET)
                    with f.host.protected_release(latch, f.binding) as (release, _), \
                            self.serve(f, latch, peer=writer_peer), \
                            self.serve(f, latch, cookie=f.host.credential_cookie + 1,
                                       reader_scope=reader, provider=provider) as read:
                        if case != "held":
                            latch.release(A, release, deadline=3)
                        if case == "replay":
                            read()
                        with self.assertRaisesRegex(Rejected, "^writer-channel-issuance$"):
                            read()
                    self.assertEqual(provider.call_count, int(case in ("replay", "closed-during-acquisition", "late-provider")))
                    self.assertEqual(self.peer.send.call_count, int(case == "replay"))

    def test_blob_reader_client_binds_full_request_and_preflight(self):
        for case in ("valid", "other-object", "other-invocation"):
            with self.subTest(case=case), workspace() as path:
                f = IssuerFixture(path)
                self.peer.send.reset_mock()
                with f.host.arm() as latch, f.clock():
                    f.start(latch, release=False)
                    scope = f.reader_scope(f.scope())
                    request = scope.request("raw_reader_client_id", 2)
                    held = HeldPreflight(f.plan.run_id, f.sha, scope.invocation_id, 2)
                    if case == "other-object":
                        request = replace(request, object_id=uid(602))
                    if case == "other-invocation":
                        held = replace(held, invocation_id=uid(991))
                    sender, worker_uid = 601, f.binding.worker_uid
                    self.peer.getsockopt.return_value = _UCred.pack(sender, 0, 0)
                    self.peer.recvmsg.side_effect = lambda *_: self.packet(
                        self.peer.send.call_args.args[0] + f.token(request).encode(), sender, 0,
                    )
                    with patch.object(channel, "protected_runtime"), \
                            patch.object(os, "getresuid", return_value=(worker_uid,) * 3, create=True), \
                            patch.dict(os.environ, {"INVOCATION_ID": scope.invocation_id.replace("-", "")}), \
                            channel.blob_reader_token_client(self.peer, scope=scope, issuer_pid=sender,
                                                             uid=worker_uid, cgroup=f.binding.cgroup) as obtain:
                        self.peer.send.assert_not_called()
                        if case == "valid":
                            token = obtain(request, preflight=held)
                            self.assertTrue(token.token == f.token(request))
                            self.peer.send.assert_called_once()
                        else:
                            with self.assertRaises(channel.WriterCredentialUnavailable):
                                obtain(request, preflight=held)
                            self.peer.send.assert_not_called()

    def test_server_issues_one_exact_match_and_rejects_replay(self):
        with workspace() as path:
            f = IssuerFixture(path)
            with f.host.arm() as latch, f.clock():
                f.start(latch, release=False)
                request = f.scope().request("raw_writer_client_id", 2)
                frame = channel._prefix(request) + channel._TAIL.pack(b"x" * 16, 2_000_000_000)
                self.peer.recvmsg.return_value = self.packet(frame, f.binding.pid, f.binding.worker_uid)
                with f.host.protected_release(latch, f.binding) as (release, _), self.serve(f, latch) as issue:
                    f.provider.assert_not_called()
                    with self.assertRaisesRegex(Rejected, "^latch-credential-bind$"):
                        latch.bind_writer_credential_socket(f.binding, f.host.credential_cookie + 1,
                                                             bind_by=1, wait_until=2.5)
                    latch.release(A, release, deadline=3)
                    issue()
                    self.peer.setblocking.assert_called_once_with(False)
                    self.peer.send.assert_called_once_with(frame + f.token(request).encode(), socket.MSG_DONTWAIT)
                    with self.assertRaisesRegex(Rejected, "^writer-channel-issuance$"):
                        issue()
                f.provider.assert_called_once_with(request)
                self.peer.close.assert_called_once()

    def test_server_refuses_stop_socket_early_request_and_same_uid_child(self):
        for reason in ("stop-socket", "before-release", "other-pid"):
            with self.subTest(reason=reason), workspace() as path:
                f = IssuerFixture(path)
                self.peer.send.reset_mock()
                with f.host.arm() as latch, f.clock():
                    f.start(latch, release=False)
                    request = f.scope().request("sender_client_id", 2)
                    frame = channel._prefix(request) + channel._TAIL.pack(b"y" * 16, 2_000_000_000)
                    pid = f.binding.pid + int(reason == "other-pid")
                    self.peer.recvmsg.return_value = self.packet(frame, pid, f.binding.worker_uid)
                    with f.host.protected_release(latch, f.binding) as (release, monitor):
                        if reason == "stop-socket":
                            with self.assertRaisesRegex(Rejected, "^latch-credential-bind$"):
                                with self.serve(f, latch, cookie=monitor.socket_cookie):
                                    self.fail("credential socket aliases the stop socket")
                        else:
                            with self.serve(f, latch) as issue:
                                if reason == "other-pid":
                                    latch.release(A, release, deadline=3)
                                with self.assertRaisesRegex(Rejected, "^writer-channel-issuance$"):
                                    issue()
                    f.provider.assert_not_called()
                    self.peer.send.assert_not_called()

    def test_client_requires_held_scope_live_issuer_and_matching_reply(self):
        for reason in ("valid", "wrong-invocation", "wrong-sender", "wrong-role-token"):
            with self.subTest(reason=reason), workspace() as path:
                f = IssuerFixture(path)
                self.peer.send.reset_mock()
                with f.host.arm() as latch, f.clock():
                    f.start(latch, release=False)
                    scope = f.scope()
                    sender, uid_value = 601, f.binding.worker_uid
                    self.peer.getsockopt.return_value = _UCred.pack(sender, 0, 0)
                    role = "sender_client_id"
                    held = HeldPreflight(f.plan.run_id, f.sha,
                                         uid(990) if reason == "wrong-invocation" else scope.invocation_id, 2)

                    def reply(*_):
                        sent = self.peer.send.call_args.args[0]
                        actual_role = "receiver_client_id" if reason == "wrong-role-token" else role
                        token = f.token(scope.request(actual_role, 2)).encode()
                        return self.packet(sent + token, sender + int(reason == "wrong-sender"), 0)

                    self.peer.recvmsg.side_effect = reply
                    with patch.object(channel, "protected_runtime") as runtime, \
                            patch.object(os, "getresuid", return_value=(uid_value,) * 3, create=True), \
                            patch.dict(os.environ, {"INVOCATION_ID": scope.invocation_id.replace("-", "")}), \
                            channel.writer_token_client(self.peer, scope=scope, issuer_pid=sender,
                                                        uid=uid_value, cgroup=f.binding.cgroup) as obtain:
                        runtime.assert_called_once_with(uid_value, f.binding.cgroup, seal=True)
                        self.peer.send.assert_not_called()
                        if reason == "valid":
                            access = obtain(role, preflight=held, deadline=2)
                            self.assertEqual(access.expires_on, NOW + 1800)
                            self.assertTrue(access.token == f.token(scope.request(role, 2)))
                            self.assertNotIn(access.token, repr(access))
                        else:
                            with self.assertRaisesRegex(channel.WriterCredentialUnavailable, "^writer-channel-rejected$"):
                                obtain(role, preflight=held, deadline=2)
                        self.assertEqual(self.peer.send.call_count, int(reason != "wrong-invocation"))


if __name__ == "__main__":
    unittest.main()
