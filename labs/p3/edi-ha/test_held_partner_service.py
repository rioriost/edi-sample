from contextlib import contextmanager, nullcontext
from pathlib import Path
import socket
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import held_partner_service as service
import host_partner_enrollment as host
from test_watch import uid
from watch import P2, Rejected
from worker_release import release_frame


_RUN = uid(20)
_INVOCATION = uid(21)
_UNIT = "edi-held-partner.service"
_CGROUP = f"/system.slice/{_UNIT}"
_ROOT = Path("/run/edi-held/partner")
_PATH = _ROOT / "activation.json"
_PLAN = P2.json_bytes({"run_id": _RUN})
_IDENTITY = {"run_id": _RUN, "plan_sha256": P2.digest(_PLAN), "invocation_id": _INVOCATION}
_PORT = 20240
_URL = f"https://127.0.0.1:{_PORT}/deliveries"


class PartnerServiceTests(unittest.TestCase):
    def setUp(self):
        self.payload = {name: name.encode() for name in service._CREDENTIALS}
        self.policy = {"version": 1, "run_id": _RUN, "plan_sha256": _IDENTITY["plan_sha256"],
                       "uid": 1001, "writer_uid": 1002, "cgroup": _CGROUP, "supervisor_pid": 50,
                       "archive": str(_ROOT / "archive"), "release_deadline_monotonic_ns": 10**10,
                       "receipt_goal": 3, "writer_leaf_sha256": "a" * 64,
                       "credentials_sha256": {name: P2.digest(raw) for name, raw in self.payload.items()}}
        self.enterContext(patch.object(service.time, "monotonic_ns", return_value=2 * 10**9))
        self.enterContext(patch.dict(service.os.environ, {"NOTIFY_SOCKET": service._NOTIFY}))
        self.files = self.enterContext(patch.object(service, "_root_file", side_effect=lambda path: {
            "activation.json": P2.json_bytes(self.policy), "plan.json": _PLAN,
            "p2-config.json": P2.json_bytes({"tenant": "a"}),
        }[path.name]))

    def approval(self):
        return P2.digest(P2.json_bytes(self.policy))

    def test_strict_activation_rejects_replaced_keys_or_inconsistent_runtime(self):
        pin = self.approval()
        self.assertEqual(service.read_activation(_PATH, pin), self.policy)
        original = self.policy
        for overrides, step in (
            ({"writer_uid": original["uid"]}, "runtime"),
            ({"cgroup": "/user.slice/edi-held-partner.service"}, "runtime"),
            ({"receipt_goal": 2}, "budget"),
            ({"archive": "/run/edi-held/../unsafe"}, "archive"),
            ({"receipt_goal": True}, "budget"),
        ):
            self.policy = original | overrides
            with self.subTest(overrides=overrides):
                with self.assertRaisesRegex(Rejected, "^held-partner-activation-pin$"):
                    service.read_activation(_PATH, pin)
                with self.assertRaisesRegex(Rejected, f"^held-partner-activation-{step}$"):
                    service.read_activation(_PATH, self.approval())

    def test_release_precedes_loading_inputs_and_enrollment_precedes_first_receipt(self):
        peer = Mock()
        events = []
        peer.send.side_effect = lambda frame: events.append(service.enrollment_url(frame, **_IDENTITY)) or len(frame)
        accept = lambda: events.append("receipt")
        with (
            patch.object(service, "_systemd_invocation", return_value=_INVOCATION),
            patch.object(service, "protected_runtime"),
            patch.object(service, "connect_supervisor", return_value=nullcontext(peer)) as connect,
            patch.object(service, "receive_release", side_effect=Rejected("worker-release-frame")) as release,
            patch.object(service, "root_directory", return_value=nullcontext()),
            patch.object(service, "_credential_store", return_value=nullcontext((None, 42, 3))) as credentials,
            patch.object(service, "accept_held_partner", return_value=nullcontext((_URL, accept))) as receiver,
            patch.object(service, "_notify_ready", side_effect=lambda: events.append("ready")),
        ):
            with self.assertRaisesRegex(Rejected, "^worker-release-frame$"):
                service.run(_PATH, self.approval())
            self.files.assert_called_once_with(_PATH)
            receiver.assert_not_called()
            credentials.assert_not_called()
            peer.send.assert_not_called()
            self.assertEqual(events, [])

            release.side_effect = None
            release.return_value = 9 * 10**9
            self.assertEqual(service.run(_PATH, self.approval()), 3)
            self.assertEqual(events, [_URL, "ready", "receipt", "receipt", "receipt"])
            connect.assert_called_with(_ROOT / "release", 50, 10, reason="held-partner-supervisor")
            credentials.assert_called_once_with(_UNIT, 1001, _INVOCATION, files=set(service._CREDENTIALS))
            self.assertEqual(receiver.call_args.kwargs["lease_deadline"], 9)

    def test_substituted_credential_cannot_send_enrollment(self):
        peer = Mock()

        @contextmanager
        def bind(*args, open_fixture, **options):
            with open_fixture(options["key"], key=True):
                self.fail("unapproved server key reached receiver")
            yield

        with (
            patch.object(service, "_systemd_invocation", return_value=_INVOCATION),
            patch.object(service, "protected_runtime"),
            patch.object(service, "connect_supervisor", return_value=nullcontext(peer)),
            patch.object(service, "receive_release", return_value=9 * 10**9),
            patch.object(service, "root_directory", return_value=nullcontext()),
            patch.object(service, "_credential_store", return_value=nullcontext((None, 42, 3))),
            patch.object(service, "_credential_file", return_value=nullcontext((None, b"different key"))),
            patch.object(service, "accept_held_partner", side_effect=bind),
            patch.object(service, "_notify_ready") as notify,
        ):
            with self.assertRaisesRegex(Rejected, "^held-partner-credential-pin$"):
                service.run(_PATH, self.approval())
            peer.send.assert_not_called()
            notify.assert_not_called()


class PartnerEnrollmentTests(unittest.TestCase):
    def setUp(self):
        self.binding = SimpleNamespace(pid=50, start_ticks=123, invocation_id=_INVOCATION)
        self.peer = Mock(family=socket.AF_UNIX, type=socket.SOCK_SEQPACKET)
        self.peer.__enter__ = Mock(return_value=self.peer)
        self.peer.__exit__ = Mock(return_value=False)
        self.peer.send.side_effect = len
        candidate = service._enrollment(_PORT, **_IDENTITY)
        self.read = self.enterContext(patch.object(host, "_read_credential_packet",
                                                 return_value=(candidate, 50, 1001)))
        self.enterContext(patch.object(host, "bind_activating_peer", return_value=self.binding))
        self.process = self.enterContext(patch.object(host, "_process", return_value=self.binding.start_ticks))
        self.enterContext(patch.object(host, "_peer_pidfd", return_value=42))
        self.enterContext(patch.object(host.os, "close"))
        self.poll = self.enterContext(patch.object(host.select, "poll")).return_value.poll
        self.poll.return_value = []
        self.enterContext(patch.object(host.sys, "platform", "linux"))
        self.enterContext(patch.object(host.os, "geteuid", return_value=0))
        self.enterContext(patch.object(host.os, "get_inheritable", return_value=False))
        self.enterContext(patch.object(host.socket, "SO_PASSCRED", 16, create=True))
        self.enterContext(patch.object(host.time, "monotonic", return_value=2))

    def enroll(self, **kwargs):
        return host.release_and_enroll(self.peer, boot_id=uid(22), unit=_UNIT, cgroup=_CGROUP, uid=1001,
                                       run_id=_RUN, plan_sha256=_IDENTITY["plan_sha256"], deadline=9, **kwargs)

    def test_supervisor_returns_only_the_bound_canonical_loopback_endpoint(self):
        self.assertEqual(self.enroll(), (self.binding, _URL))
        self.peer.send.assert_called_once_with(release_frame(**_IDENTITY, deadline=9))
        self.process.assert_called_once_with(self.binding.pid, _CGROUP)
        self.peer.__exit__.assert_called_once()

    def test_tracker_must_accept_the_original_peer_before_release(self):
        retained = []

        def retain(binding, peer):
            self.peer.send.assert_not_called()
            retained.append((binding, peer))

        self.assertEqual(self.enroll(retain_peer=retain), (self.binding, _URL))
        self.assertEqual(retained, [(self.binding, self.peer)])
        self.peer.send.reset_mock()
        with self.assertRaisesRegex(Rejected, "tracking-rejected"):
            self.enroll(retain_peer=Mock(side_effect=Rejected("tracking-rejected")))
        self.peer.send.assert_not_called()

    def test_rejects_wrong_sender_and_changed_process(self):
        candidate, _, _ = self.read.return_value
        for sender in ((51, 1001), (50, 1002), (50, 1001)):
            self.read.return_value = (candidate, *sender)
            self.process.return_value = 124
            with self.subTest(sender=sender), self.assertRaisesRegex(Rejected, "^held-partner-enrollment-peer$"):
                self.enroll()

    def test_rejects_a_sender_that_exits_before_enrollment(self):
        self.poll.side_effect = [[], [(42, 1)]]
        with self.assertRaisesRegex(Rejected, "^held-partner-enrollment-peer$"):
            self.enroll()
        self.process.assert_not_called()

    def test_rejects_other_invocation_noncanonical_frames_and_port_aliases(self):
        raw, pid, user = self.read.return_value
        frames = (
            raw.replace(_INVOCATION.encode(), uid(31).encode()), raw + b"\n",
            raw.replace(str(_PORT).encode(), b"true"), raw.replace(str(_PORT).encode(), b"65536"),
        )
        for frame in frames:
            self.read.return_value = (frame, pid, user)
            with self.subTest(frame=frame), self.assertRaisesRegex(Rejected, "^held-partner-enrollment-frame$"):
                self.enroll()
