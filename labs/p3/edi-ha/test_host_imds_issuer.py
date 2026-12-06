from dataclasses import replace
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import guest_preflight as guest
import host_imds_issuer as host
from data_observer_access import DataObserverTokenRequest
from sql_observer_reads import ObserverTokenRequest
from test_guest_preflight import TENANT, imds_reply
from test_observer_runtime import CGROUP
from test_watch import uid
from watch import P2, Rejected
from writer_credential_channel import WriterCredentialRequest


class IssuerTests(unittest.TestCase):
    def setUp(self):
        self.request = WriterCredentialRequest(
            uid(302), "a" * 64, uid(303), TENANT, "sender_client_id", uid(304), uid(305), guest.BUS, 112.0,
        )
        self.vm_id = uid(306)
        self.role = "a"
        self.mono = 109.0
        self.wall = 1_800_000_000.0
        self.pid, self.dumpable = 435, 0
        clock = SimpleNamespace(monotonic=lambda: self.mono, time=lambda: self.wall)
        self.enterContext(patch.object(host, "sys", SimpleNamespace(platform="linux")))
        self.enterContext(patch.object(host, "os", SimpleNamespace(
            getpid=lambda: self.pid, getresuid=lambda: (0, 0, 0),
        )))
        self.enterContext(patch.object(host, "resource", SimpleNamespace(
            RLIMIT_CORE=4, setrlimit=lambda *_: None, getrlimit=lambda _: (0, 0),
        )))
        self.enterContext(patch.object(host, "_prctl", side_effect=lambda op:
                                     self.dumpable if op == host._PR_GET_DUMPABLE else 0))
        self.cgroup_check = self.enterContext(patch.object(host, "verify_unit_cgroup"))
        self.enterContext(patch.object(host, "time", clock))
        self.enterContext(patch.object(guest, "time", clock))
        self.command = self.enterContext(patch.object(guest.P2, "command", side_effect=self.response))
        self.vm_override = {}
        self.claims_override = {}

    def issuer(self):
        return host.HostImdsIssuer(host_role=self.role, vm_id=self.vm_id, cgroup=CGROUP, approvals=(self.request,))

    def response(self, args, work, *, timeout):
        url = urlsplit(args[-1])
        self.assertEqual((url.scheme, url.netloc), ("http", "169.254.169.254"))
        self.assertEqual(args[:2], ["/usr/bin/curl", "--disable"])
        self.assertEqual(args[args.index("--noproxy") + 1], "*")
        self.assertEqual(args[args.index("--max-filesize") + 1], str(guest.RESPONSE_LIMIT))
        self.assertIn("Metadata: true", args)
        self.assertNotIn("--location", args)
        self.assertLessEqual(float(args[args.index("--max-time") + 1]), timeout)
        self.assertLessEqual(timeout, self.request.deadline_monotonic - self.mono)
        if url.path == "/metadata/instance/compute":
            body = {"resourceId": guest.VM_ID.removesuffix("-a") + "-" + self.role,
                    "vmId": self.vm_id, "location": "japaneast", **self.vm_override}
        else:
            self.assertEqual(url.path, "/metadata/identity/oauth2/token")
            self.assertEqual(parse_qs(url.query), {"api-version": ["2018-02-01"],
                                                  "client_id": [self.request.client_id],
                                                  "resource": [self.request.audience]})
            body = self.token(self.claims_override)
        return 0, P2.json_bytes(body) + b"\n200", b""

    def token(self, overrides=None):
        return imds_reply(self.request.client_id, self.request.object_id, self.request.audience, int(self.wall), overrides)

    def test_explicit_writer_grant_validates_host_before_token_at_the_shorter_deadline(self):
        issue = self.issuer()
        self.command.assert_not_called()
        self.assertEqual(issue(replace(self.request, deadline_monotonic=110.25)), self.token()["access_token"])
        self.assertEqual(self.command.call_count, 2)
        self.assertEqual([call.kwargs["timeout"] for call in self.command.call_args_list], [1.25, 1.25])
        self.assertEqual([call.args for call in self.cgroup_check.call_args_list], [(CGROUP,)] * 4)

    def test_observer_grants_cannot_be_used_on_another_host(self):
        common = dict(run_id=self.request.run_id, plan_sha256=self.request.plan_sha256,
                      invocation_id=self.request.invocation_id, entra_tenant_id=TENANT,
                      client_id=self.request.client_id, object_id=self.request.object_id,
                      deadline_monotonic=self.request.deadline_monotonic)
        for role, request in (
            ("sql-observer", ObserverTokenRequest(**common, login="edi_observer_a")),
            ("blob-observer", DataObserverTokenRequest(**common, identity_sha256="b" * 64, audience=guest.BLOB)),
            ("bus-observer", DataObserverTokenRequest(**common, identity_sha256="c" * 64, audience=guest.BUS)),
        ):
            with self.subTest(role=role):
                with self.assertRaisesRegex(Rejected, "^host-imds-approval$"):
                    host.HostImdsIssuer(host_role="a", vm_id=self.vm_id, cgroup=CGROUP, approvals=(request,))
                self.request, self.role = request, role
                self.assertEqual(self.issuer()(request), self.token()["access_token"])
        self.assertEqual(self.command.call_count, 6)

    def test_unapproved_or_expired_requests_and_changed_process_never_reach_imds(self):
        issue = self.issuer()
        for changed in (
            {"client_id": uid(310)}, {"object_id": uid(311)}, {"invocation_id": uid(312)},
            {"plan_sha256": "c" * 64}, {"role": "receiver_client_id"}, {"audience": guest.DB},
        ):
            with self.subTest(changed=changed), self.assertRaisesRegex(Rejected, "^host-imds-approval$"):
                issue(replace(self.request, **changed))
        for stamp in (self.mono, self.request.deadline_monotonic + 0.1, float("inf")):
            with self.assertRaisesRegex(Rejected, "^host-imds-deadline$"):
                issue(replace(self.request, deadline_monotonic=stamp))
        self.pid += 1
        with self.assertRaisesRegex(Rejected, "^host-imds-runtime$"):
            issue(self.request)
        self.command.assert_not_called()

    def test_wrong_immutable_vm_identity_stops_before_requesting_a_bearer(self):
        self.vm_override = {"vmId": uid(307)}
        with self.assertRaisesRegex(Rejected, "^host-imds-vm$"):
            self.issuer()(self.request)
        self.command.assert_called_once()

    def test_lost_cgroup_protection_after_metadata_prevents_the_token_request(self):
        issue = self.issuer()
        self.cgroup_check.side_effect = [None, OSError("/private/unavailable")]
        with self.assertRaisesRegex(Rejected, "^host-imds-runtime$"):
            issue(self.request)
        self.command.assert_called_once()

    def test_unexpected_claims_and_late_imds_response_are_not_delivered(self):
        issue = self.issuer()
        self.claims_override = {"oid": uid(310)}
        with self.assertRaisesRegex(Rejected, "^imds-jwt-identity$"):
            issue(self.request)
        self.claims_override = {}

        def late(*args, **kwargs):
            reply = self.response(*args, **kwargs)
            if "/oauth2/token?" in args[0][-1]:
                self.mono += 4
            return reply

        self.command.side_effect = late
        with self.assertRaisesRegex(Rejected, "^imds-deadline$"):
            issue(self.request)
