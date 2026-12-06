"""Synthetic private-pipe and protocol tests; no network or Azure dependencies."""

from contextlib import contextmanager, ExitStack
from datetime import timedelta
import os
import sys
import time
import unittest
from unittest.mock import patch

import ingest_apply as ia
from p2_evidence import P2
from test_watch import Fixture, sealed, uid, workspace
from watch import Rejected, utc_now, wall_text


_CHILD = P2.child
_FAKE_GATEWAY = """
import os, signal, sys
from pathlib import Path

os.write(1, b'https://127.0.0.1:1234\\n')
os.write(2, sys.stdin.buffer.read())
Path('posted').touch()
signal.pause()
"""


def marker(stage, key, code="57P01"):
    return f"edi-p3-edi-ha/v1 at_stage={stage} key={key} sqlstate={code}\n".encode("ascii")


class AdapterTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.dict(os.environ, {"EDI_DEPLOYMENT_PROFILE": "production-like"}))
        self.work = stack.enter_context(workspace())
        self.fixture = Fixture()
        self.key = self.fixture.key(1)
        now = utc_now()
        self.fixture.plan.update(
            start_utc=wall_text(now - timedelta(seconds=5)),
            request_by_utc=wall_text(now + timedelta(seconds=60)),
            finish_by_utc=wall_text(now + timedelta(seconds=120)),
        )
        self.plan, self.config = self.work / "plan.json", self.work / "p2-config.json"
        sealed(self.plan, self.fixture.raw())
        sealed(self.config, P2.json_bytes(self.fixture.cfg))
        self.flow = P2.Flow(self.fixture.cfg.copy(), self.work / "db.pem", self.work, None)
        self.flow.bin = self.work
        stack.enter_context(patch.object(ia, "_require_root"))
        self.runner = ia.IngestApply(self.plan, self.config, self.flow)
        self.calls = []
        self.posts = 0
        self.code, self.out, self.err = 0, b"", b""
        self.response = 201, True
        self.hang = False
        stack.enter_context(patch.object(P2, "child", self.child))
        stack.enter_context(patch.object(ia, "_https_order", self.post))

    @contextmanager
    def child(self, args, *, work, env):
        self.calls.append(args)
        self.assertEqual(work, self.work)
        self.assertEqual(env, {**P2.CLEAN_ENV, "EDI_DEPLOYMENT_PROFILE": "production-like",
                               "EDI_P3_HA_RUN_ID": self.fixture.run_id})
        if args[0].name == "edi-local-gateway":
            (work / "posted").unlink(missing_ok=True)
            self.assertEqual(args[1:7], (
                "--azure-p2", *self.flow.db, self.fixture.cfg["storage_account"],
            ))
            self.assertEqual(args[7:], (
                self.fixture.cfg["raw_writer_client_id"], self.flow.certificate, self.flow.tls_key,
                self.flow.credentials,
            ))
            with _CHILD([sys.executable, "-IB", "-c", _FAKE_GATEWAY], work=work, env=env, stdin=b"") as proc:
                self.gateway = proc
                yield proc
        else:
            self.assertEqual(args, (
                self.work / "edi-p2-apply", *self.flow.db, self.fixture.cfg["storage_account"],
                self.fixture.cfg["raw_reader_client_id"], self.key,
            ))
            script = "import os, time\n"
            if self.hang:
                script += "time.sleep(20)\n"
            script += f"os.write(1, {self.out!r})\nos.write(2, {self.err!r})\nraise SystemExit({self.code})"
            with _CHILD([sys.executable, "-IB", "-c", script], work=work, env=env) as proc:
                yield proc

    def post(self, port, trust, token, body, deadline, *, path="/orders"):
        self.posts += 1
        self.assertEqual((port, trust), (1234, self.flow.trust))
        if path == "/orders":
            self.assertEqual(token, self.flow.tokens["tenant_a"])
            self.assertEqual(body, P2.json_bytes(self.flow.order(self.key)))
        else:
            self.assertEqual((path, token), ("/acks", self.flow.tokens["partner_a"]))
            self.assertEqual(body, P2.json_bytes({"delivery_id": uid(31), "kind": "functional", "accepted": True}))
        self.gateway.stdin.write(self.err)
        self.gateway.stdin.close()
        self.assertTrue(P2.wait_for(lambda: (self.work / "posted").exists() or None,
                                    min(1, deadline - time.monotonic()), self.gateway))
        return self.response

    def test_functional_ack_requires_partner_credentials_and_unambiguous_204(self):
        self.response = 204, True
        ack = self.runner.functional_ack(self.key, uid(31), deadline=time.monotonic() + 2)
        self.assertEqual(ack, {"delivery_id": uid(31), "auth": "partner", "http_status": 204})
        self.response = 500, True
        with self.assertRaisesRegex(Rejected, "functional-ack"):
            self.runner.functional_ack(self.key, uid(31), deadline=time.monotonic() + 2)
        self.assertEqual(self.posts, 2)

    def test_requires_bound_inputs_private_workspace_and_generated_key(self):
        for key in ["p2e2e-confirm-v1", self.key[:-2] + "33", self.key[:-2] + "00"]:
            for operation in (self.runner.ingress, self.runner.apply):
                with self.assertRaisesRegex(Rejected, "^fixture-key$"):
                    operation(key)
        self.flow.cfg["db_host"] = self.fixture.cfg["db_host"].replace("japaneast", "japanwest")
        with self.assertRaisesRegex(Rejected, "^p2-binding$"):
            ia.IngestApply(self.plan, self.config, self.flow)
        self.flow.cfg["db_host"] = self.fixture.cfg["db_host"]
        bad_plan = self.work / "wrong-scope.json"
        sealed(bad_plan, P2.json_bytes({**self.fixture.plan, "config_sha256": "0" * 64}))
        with self.assertRaisesRegex(Rejected, "^p2-binding$"):
            ia.IngestApply(bad_plan, self.config, self.flow)
        self.work.chmod(0o755)
        with self.assertRaisesRegex(Rejected, "^directory$"):
            ia.IngestApply(self.plan, self.config, self.flow)
        self.assertEqual(self.calls, [])

    def test_ingress_preserves_status_and_requires_correlated_stderr(self):
        good = marker("ingress", self.key, "08006")
        tail = ia._GATEWAY_ERROR
        typed = ia.Outcome.TYPED_ERROR
        unknown = ia.Outcome.UNCLASSIFIED
        for status, empty, stderr, outcome, code in (
            (201, True, b"", ia.Outcome.REPORTED_SUCCESS, None),
            (500, True, good + tail, typed, "08006"),
            (500, True, tail, unknown, None),
            (500, True, marker("ingress", self.fixture.key(2)) + tail, unknown, None),
            (500, True, marker("apply", self.key) + tail, unknown, None),
            (500, True, good + tail + good, unknown, None),
            (500, True, good[:-1] + tail, unknown, None),
            (500, True, good + tail + b"partial", unknown, None),
            (500, False, good + tail, unknown, None),
            (201, True, good + tail, unknown, None),
            (401, True, good + tail, unknown, None),
            (200, True, b"", unknown, None),
            (None, False, good + tail, unknown, None),
        ):
            with self.subTest(status=status, empty=empty, diagnostic=stderr):
                before = len(self.calls), self.posts
                self.response, self.err = (status, empty), stderr
                result = self.runner.ingress(self.key)
                self.assertEqual(result, ia.Result("ingress", self.key, outcome, status, code))
                self.assertEqual((len(self.calls), self.posts), (before[0] + 1, before[1] + 1))

    def test_apply_requires_failure_exit_empty_output_and_one_complete_marker(self):
        good = marker("apply", self.key)
        startup, query = ia._APPLY_ERRORS
        unknown = ia.Outcome.UNCLASSIFIED
        for code, out, err, outcome, sqlstate in (
            (0, b"apply=applied\n", b"", ia.Outcome.REPORTED_SUCCESS, None),
            (1, b"", good + startup, ia.Outcome.TYPED_ERROR, "57P01"),
            (1, b"", marker("apply", self.key, "08007") + query, ia.Outcome.TYPED_ERROR, "08007"),
            (1, b"", query, unknown, None),
            (1, b"", good + b"edi-p2-apply: HorizonDB TLS configuration is invalid\n", unknown, None),
            (1, b"", good + b"private details\n" + query, unknown, None),
            (1, b"", good + good + query, unknown, None),
            (1, b"", good + query[:-1], unknown, None),
            (1, b"", marker("apply", self.key, "57014") + query, unknown, None),
            (1, b"", good.replace(b"/v1", b"/v2") + query, unknown, None),
            (2, b"", good + query, unknown, None),
            (0, b"apply=applied\n", good + query, unknown, None),
            (1, b"apply=applied\n", good + query, unknown, None),
            (0, b"apply=not-claimed\n", b"", unknown, None),
            (0, b"apply=rejected\n", b"", unknown, None),
        ):
            with self.subTest(code=code, stdout=out, stderr=err):
                before = len(self.calls)
                self.code, self.out, self.err = code, out, err
                self.assertEqual(self.runner.apply(self.key), ia.Result("apply", self.key, outcome, sqlstate=sqlstate))
                self.assertEqual(len(self.calls), before + 1)

    def test_unclassified_on_capture_overflow_and_attempt_timeout(self):
        self.err = marker("apply", self.key) + ia._APPLY_ERRORS[0] + b"x" * 2048
        self.code = 1
        self.assertEqual(self.runner.apply(self.key), ia.Result("apply", self.key))
        self.hang = True
        then = time.monotonic()
        self.assertEqual(self.runner.apply(self.key, deadline=then + 0.1), ia.Result("apply", self.key))
        self.assertLess(time.monotonic() - then, 2)
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(self.runner.apply(self.key, deadline=then), ia.Result("apply", self.key))
        self.assertEqual(len(self.calls), 2)


class ScopeTests(unittest.TestCase):
    def test_requires_root_before_loading_configuration(self):
        with patch.object(ia.os, "geteuid", return_value=501):
            with self.assertRaisesRegex(Rejected, "^root-required$"):
                ia.IngestApply(None, None, None)


class HttpsTests(unittest.TestCase):
    def test_one_authenticated_post_over_verified_tls(self):
        with (patch.object(ia.socket, "socket") as socket,
              patch.object(ia.ssl, "SSLContext") as context,
              patch.object(ia.http.client, "HTTPConnection") as http):
            tcp = socket.return_value.__enter__.return_value
            tls = context.return_value.wrap_socket
            conn = http.return_value
            response = conn.getresponse.return_value.__enter__.return_value
            response.status, response.length = 500, 0
            response.read.return_value = b""
            token = "1" * 64
            self.assertEqual(ia._https_order(1234, "/private/ca.pem", token, b"{}", time.monotonic() + 1),
                             (500, True))
            context.assert_called_once_with(ia.ssl.PROTOCOL_TLS_CLIENT)
            context.return_value.load_verify_locations.assert_called_once_with(cafile="/private/ca.pem")
            tcp.connect.assert_called_once_with(("127.0.0.1", 1234))
            tls.assert_called_once_with(tcp, server_hostname="127.0.0.1")
            conn.request.assert_called_once_with("POST", "/orders", b"{}", {
                "Authorization": f"Bearer {token}", "Content-Type": "application/json",
            })


if __name__ == "__main__":
    unittest.main()
