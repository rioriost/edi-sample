import argparse
import base64
from contextlib import nullcontext, redirect_stderr
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import guest


SQL = (Path(__file__).resolve().parents[2] / "managed" / "capability.sql").read_bytes()
CA = b"""-----BEGIN CERTIFICATE-----
MIIBjTCCATSgAwIBAgIUWlNmdQ9RW9uoL8sEOSRWwfJamNMwCgYIKoZIzj0EAwIw
JTEjMCEGA1UEAwwaRGlhZ25vc3RpYyBPZmZsaW5lIFRlc3QgQ0EwHhcNMjYxMTMw
MDAyNDM3WhcNNDYxMTMwMDAyNDM3WjAlMSMwIQYDVQQDDBpEaWFnbm9zdGljIE9m
ZmxpbmUgVGVzdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABEGJAz2XKdXp
g/K9ymrQpdggpVwaN5HI3vLgeGP3rj8S7rhcbnuV50PL2z5tfBJjx40af3KWJCFZ
p12U0yXCAvWjQjBAMB0GA1UdDgQWBBTLD145YZChhxL+wEYf35c0VKQK0jAPBgNV
HRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAKBggqhkjOPQQDAgNHADBEAiAa
wkcGNC9OBpG06H5vhR1W4F3U4JiAb+oi+HHIwrn/vgIgRYgqNSmkiThZpoII8NEq
014JvzQr3ppbtoVUl83svDc=
-----END CERTIFICATE-----
"""
NOW = 1777593600  # 2026-05-01T00:00:00Z
WRITER = "azhdp3diagnostic123.rw.stamp-1.japaneast.horizondb.azure.com"
CLIENT = "961ac081-0506-452c-ac06-2c2f72a78da4"
TENANT = "c3616058-6ede-4998-a024-ab6dc6c489ab"
OBJECT = "2e0a57b9-9b6b-4ac7-a828-564757fe0079"
LINE = (b"observer-capability-observed owner-bootstrap=0 owner-catalog=1 owner-superuser=1 "
        b"public-execute=1 public-usage=0\n")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def scope(**changes):
    return {
        "version": 1, "phase": "runtime", "resource_group": guest.GROUP, "runner": guest.RUNNER,
        "writer": WRITER, "private_endpoint_ipv4": "10.65.0.68", "bootstrap_client_id": CLIENT,
        "bootstrap_object_id": OBJECT, "bootstrap_tenant_id": TENANT,
        "database": "postgres", "ca_sha256": digest(CA), "sql_sha256": digest(SQL),
        "not_before": "2026-04-30T23:59:00Z", "expires_at": "2026-05-01T00:10:00Z", **changes,
    }


def assets(approved, *, certificate=CA, sql=SQL):
    raw = json.dumps(approved).encode("ascii")
    args = argparse.Namespace(scope=Path("/fixture/scope.json"), ca=Path("/fixture/ca.pem"),
                              sql=Path("/fixture/capability.sql"), scope_sha256=digest(raw),
                              ca_sha256=digest(CA), sql_sha256=digest(SQL))
    return args, {args.scope: raw, args.ca: certificate, args.sql: sql}


def token_reply(**changes):
    def encode(raw):
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    claims = {
        "aud": guest.AUDIENCE, "appid": CLIENT, "tid": TENANT, "iss": f"https://sts.windows.net/{TENANT}/",
        "oid": OBJECT, "idtyp": "app",
        "iat": NOW - 10, "nbf": NOW - 10, "exp": NOW + 600, **changes,
    }
    token = ".".join(map(encode, (b'{"alg":"RS256"}', json.dumps(claims).encode("ascii"), b"mock-signature")))
    return json.dumps({"access_token": token, "token_type": "Bearer"}).encode("ascii")


class GuestTests(unittest.TestCase):
    def run_scope(self, args, files):
        with (patch.object(guest.time, "time", return_value=NOW),
              patch.object(guest, "trusted_file", side_effect=lambda path, *_a, **_kw: files[path])):
            return guest.execute(args)

    def test_read_only_flow_executes_exact_pinned_sql_for_either_approved_db(self):
        for database in ("postgres", "edi_p2"):
            with self.subTest(database=database):
                approved = scope(database=database)
                args, files = assets(approved)
                with (patch.object(guest, "sealed_ca", return_value=nullcontext(31)) as seal,
                      patch.object(guest, "imds_get", return_value=token_reply()) as imds,
                      patch.object(guest, "psql_capture", return_value=(0, LINE, b"")) as psql):
                    self.assertEqual(self.run_scope(args, files), LINE)
                seal.assert_called_once_with(CA)
                imds.assert_called_once_with(CLIENT, guest.IMDS_SECONDS)
                query, text, fd, token, cutoff = psql.call_args.args
                self.assertEqual((query, text, fd), (approved, SQL, 31))
                self.assertEqual(token, json.loads(token_reply())["access_token"])
                self.assertLessEqual(cutoff - time.monotonic(), guest.SQL_SECONDS)

    def test_wrong_scope_pins_window_or_assets_never_reach_imds(self):
        changes = (
            {"phase": "install"}, {"runner": "other-runner"}, {"resource_group": "other-group"},
            {"writer": "rw.stamp-1.japaneast.horizondb.azure.com"},
            {"writer": WRITER.replace(".rw.", ".ro.")}, {"writer": WRITER + "."},
            {"private_endpoint_ipv4": "10.65.0.64"}, {"private_endpoint_ipv4": "10.65.0.127"},
            {"private_endpoint_ipv4": "10.65.0.4"}, {"private_endpoint_ipv4": "::ffff:10.65.0.68"},
            {"bootstrap_client_id": CLIENT.upper()}, {"database": "postgres dbname=x"},
            {"bootstrap_object_id": CLIENT}, {"bootstrap_tenant_id": None},
            {"expires_at": "2026-05-01T00:15:00Z"}, {"expires_at": "2026-05-01T00:00:00Z"},
            {"not_before": "2026-05-01T00:00:01Z"}, {"ca_sha256": "0" * 64},
        )
        cases = [assets(scope(**change)) for change in changes]
        cases += [assets(scope(), sql=SQL + b"\n"), assets(scope(), certificate=CA + b"\n")]
        for pin in ("scope_sha256", "ca_sha256", "sql_sha256"):
            args, files = assets(scope())
            setattr(args, pin, "0" * 64)
            cases.append((args, files))
        with patch.object(guest, "imds_get") as imds:
            for index, (args, files) in enumerate(cases):
                with self.subTest(index=index), self.assertRaisesRegex(guest.Rejected, "^(input|assets|window)$"):
                    self.run_scope(args, files)
            imds.assert_not_called()

    def test_pinned_ca_must_be_only_parseable_cas(self):
        for invalid in (b"not a PEM", CA + b"unexpected data", CA * 2, CA.replace(b"MIIB", b"AABB", 1)):
            args, files = assets(scope(ca_sha256=digest(invalid)), certificate=invalid)
            args.ca_sha256 = digest(invalid)
            with (self.subTest(invalid=invalid[:25]), patch.object(guest, "imds_get") as imds,
                  self.assertRaisesRegex(guest.Rejected, "^assets$")):
                self.run_scope(args, files)
                imds.assert_not_called()

    def test_bad_claims_never_reach_psql(self):
        for changes in ({"aud": "https://management.azure.com/"}, {"appid": TENANT}, {"azp": TENANT},
                        {"oid": TENANT}, {"tid": OBJECT, "iss": f"https://sts.windows.net/{OBJECT}/"},
                        {"iss": "https://elsewhere.invalid/"}, {"nbf": NOW + 1}, {"exp": NOW + 45},
                        {"iat": NOW - guest.TOKEN_SECONDS}, {"idtyp": "user"}):
            args, files = assets(scope())
            with (self.subTest(changes=changes), patch.object(guest, "sealed_ca", return_value=nullcontext(31)),
                  patch.object(guest, "imds_get", return_value=token_reply(**changes)),
                  patch.object(guest, "psql_capture") as psql, self.assertRaisesRegex(guest.Rejected, "^imds$")):
                self.run_scope(args, files)
            psql.assert_not_called()

    def test_expiry_after_imds_prevents_new_connection_and_after_sql_rejects_receipt(self):
        args, files = assets(scope(expires_at="2026-05-01T00:00:01Z"))
        for wall, calls in (([NOW, NOW, NOW + 1], 0), ([NOW] * 4 + [NOW + 1], 1)):
            with (self.subTest(calls=calls), patch.object(guest.time, "time", side_effect=wall),
                  patch.object(guest, "trusted_file", side_effect=lambda path, *_a, **_kw: files[path]),
                  patch.object(guest, "sealed_ca", return_value=nullcontext(31)),
                  patch.object(guest, "imds_get", return_value=token_reply()) as imds,
                  patch.object(guest, "psql_capture", return_value=(0, LINE, b"")) as psql,
                  self.assertRaisesRegex(guest.Rejected, "^window$")):
                guest.execute(args)
            imds.assert_called_once()
            self.assertEqual(psql.call_count, calls)

    def test_imds_uses_one_direct_get_and_rejects_redirect_or_oversize(self):
        raw = token_reply()
        for status, length, body, valid in (
            (200, len(raw), raw, True), (302, len(raw), raw, False),
            (200, guest.IMDS_LIMIT + 1, raw, False), (200, None, b"a" * (guest.IMDS_LIMIT + 1), False),
        ):
            with self.subTest(status=status, length=length, valid=valid):
                with (patch.object(guest.http.client, "HTTPConnection") as constructor,
                      patch.dict(os.environ, {"HTTP_PROXY": "http://proxy.invalid:8080"})):
                    conn = constructor.return_value
                    reply = conn.getresponse.return_value.__enter__.return_value
                    reply.status, reply.length, reply.read.return_value = status, length, body
                    if valid:
                        self.assertEqual(guest.imds_get(CLIENT, 2), raw)
                        reply.read.assert_called_once_with(guest.IMDS_LIMIT + 1)
                    else:
                        with self.assertRaises(ValueError):
                            guest.imds_get(CLIENT, 2)
                    constructor.assert_called_once_with("169.254.169.254", 80, timeout=2)
                    conn.request.assert_called_once()
                    conn.close.assert_called_once()
                    method, target = conn.request.call_args.args
                    self.assertEqual(method, "GET")
                    url = urlsplit(target)
                    self.assertEqual((url.netloc, url.path), ("", "/metadata/identity/oauth2/token"))
                    self.assertEqual(parse_qs(url.query), {
                        "api-version": ["2018-02-01"], "client_id": [CLIENT], "resource": [guest.AUDIENCE],
                    })
                    self.assertEqual(conn.request.call_args.kwargs["headers"]["Metadata"], "true")

    def test_imds_wall_timeout_closes_client_without_retry(self):
        with patch.object(guest.http.client, "HTTPConnection") as constructor:
            conn = constructor.return_value
            conn.getresponse.side_effect = lambda: time.sleep(2)
            with self.assertRaises(TimeoutError):
                guest.imds_get(CLIENT, 0.05)
            conn.request.assert_called_once()
            conn.close.assert_called_once()

    def test_psql_exec_is_clean_and_sends_only_pinned_sql(self):
        launch = subprocess.Popen
        token = json.loads(token_reply())["access_token"]
        fixture = ("import hashlib, os, sys\n"
                   "os.fstat(int(os.environ['PGSSLROOTCERT'].split('/')[-1]))\n"
                   f"assert hashlib.sha256(sys.stdin.buffer.read()).hexdigest() == {digest(SQL)!r}\n"
                   f"sys.stdout.buffer.write({LINE!r})")
        with open(os.devnull, "rb") as ca:
            def replace_psql(argv, **kwargs):
                self.assertEqual(argv, [guest.LOADER, "--library-path", str(guest.CLIENT_DIR),
                                        str(guest.CLIENT_DIR / "psql"), "-X", "-w", "-qAt", "-v", "ON_ERROR_STOP=1",
                                        "-v", "capability_database=edi_p2", "-f", "-"])
                self.assertEqual(kwargs["pass_fds"], (ca.fileno(),))
                env = kwargs["env"]
                self.assertEqual(env["PGPASSWORD"], token)
                self.assertEqual(env["PGHOST"], WRITER)
                self.assertEqual(env["PGHOSTADDR"], "10.65.0.68")
                self.assertEqual(env["PGUSER"], guest.LOGIN)
                self.assertEqual(env["PGDATABASE"], "edi_p2")
                self.assertEqual(env["PGSSLMODE"], "verify-full")
                self.assertEqual(env["PGSSLMINPROTOCOLVERSION"], env["PGSSLMAXPROTOCOLVERSION"])
                self.assertEqual(env["PGSSLMINPROTOCOLVERSION"], "TLSv1.3")
                self.assertEqual(env["PGREQUIREAUTH"], "password")
                self.assertIn("default_transaction_read_only=on", env["PGOPTIONS"])
                self.assertTrue({"PGSERVICE", "SSLKEYLOGFILE", "HTTPS_PROXY", "LD_PRELOAD", "LD_LIBRARY_PATH"}.isdisjoint(env))
                return launch([sys.executable, "-IB", "-c", fixture], **kwargs)

            with (patch.object(guest.subprocess, "Popen", side_effect=replace_psql) as psql,
                  patch.dict(os.environ, {"PGSERVICE": "wrong", "SSLKEYLOGFILE": "wrong", "HTTPS_PROXY": "wrong",
                                          "LD_PRELOAD": "wrong", "LD_LIBRARY_PATH": "wrong"})):
                capture = guest.psql_capture(scope(database="edi_p2"), SQL, ca.fileno(), token, time.monotonic() + 2)
            self.assertEqual(guest.result(capture), LINE)
            psql.assert_called_once()

    def test_psql_excess_output_and_stall_kill_and_reap_local_child(self):
        launch = subprocess.Popen
        for fixture, failure, budget in (
            ("import sys; sys.stdin.buffer.read(); sys.stdout.buffer.write(b'x' * 8192)", ValueError, 2),
            ("import sys, time; sys.stdin.buffer.read(); time.sleep(4)", TimeoutError, 0.05),
        ):
            children = []

            def replace_psql(_argv, **kwargs):
                children.append(launch([sys.executable, "-IB", "-c", fixture], **kwargs))
                return children[-1]

            with (self.subTest(failure=failure), open(os.devnull, "rb") as ca,
                  patch.object(guest.subprocess, "Popen", side_effect=replace_psql),
                  self.assertRaises(failure)):
                guest.psql_capture(scope(), SQL, ca.fileno(), "synthetic", time.monotonic() + budget)
            self.assertEqual(len(children), 1)
            self.assertIsNotNone(children[0].poll())

    def test_closed_output_contract(self):
        for capture, stage in (
            ((1, LINE, b""), "sql"), ((0, LINE, b"WARNING: untrusted text\n"), "sql"),
            ((0, LINE + b"\n", b""), "sql"), ((0, LINE.rstrip(b"\n"), b""), "sql"),
            ((0, LINE.replace(b"owner-bootstrap=0", b"owner-bootstrap=2"), b""), "sql"),
            ((0, b"observer-capability-session\n", b""), "session"),
            ((0, b"observer-capability-profile\n", b""), "profile"),
        ):
            with self.subTest(capture=capture), self.assertRaisesRegex(guest.Rejected, "^" + stage + "$"):
                guest.result(capture)

    def test_cli_has_fixed_redacted_failures(self):
        argv = ["--scope", "/s", "--scope-sha256", digest(SQL), "--ca", "/c", "--ca-sha256", digest(CA),
                "--sql", "/q", "--sql-sha256", digest(SQL)]
        raw = io.BytesIO()
        with (io.TextIOWrapper(raw) as out, patch.object(guest.sys, "stdout", out),
              patch.object(guest, "runtime"), patch.object(guest, "execute", return_value=LINE),
              redirect_stderr(io.StringIO()) as err):
            self.assertEqual(guest.main(argv), 0)
            self.assertEqual(raw.getvalue(), LINE)
            self.assertEqual(err.getvalue(), "")
        for error, expected in ((guest.Rejected("profile"), "observer-capability-profile\n"),
                                (ValueError("provider payload"), "observer-capability-rejected stage=runtime\n")):
            with (patch.object(guest, "runtime"), patch.object(guest, "execute", side_effect=error),
                  patch.object(guest.sys, "stdout", new_callable=io.StringIO) as out,
                  redirect_stderr(io.StringIO()) as err):
                self.assertEqual(guest.main(argv), 1)
                self.assertEqual(out.getvalue(), "")
                self.assertEqual(err.getvalue(), expected)

    def test_boot_receipt_binds_a_valid_challenge_and_never_echoes_a_bad_one(self):
        argv = ["--scope", "/s", "--scope-sha256", digest(SQL), "--ca", "/c", "--ca-sha256", digest(CA),
                "--sql", "/q", "--sql-sha256", digest(SQL), "--boot-challenge"]
        challenge = "52f2ee3c153d13e9bd50bd2118540b12"
        with (io.TextIOWrapper(io.BytesIO()) as out, patch.object(guest.sys, "stdout", out),
              patch.object(guest, "runtime"), patch.object(guest, "execute", return_value=LINE) as execute,
              redirect_stderr(io.StringIO()) as err):
            self.assertEqual(guest.main([*argv, challenge]), 0)
            self.assertEqual(out.buffer.getvalue(), b"\np3-sqldiag:" + challenge.encode("ascii") + b" " + LINE)
            self.assertEqual(guest.main([*argv, "private text\nnot a challenge"]), 1)
            self.assertEqual(err.getvalue(), "observer-capability-rejected stage=input\n")
            execute.assert_called_once()

    def test_running_network_readback_boot_does_not_consume_the_runtime_attempt(self):
        args, files = assets(scope())
        challenge = "52f2ee3c153d13e9bd50bd2118540b12"
        argv = ["--check-boot-window", "--scope", str(args.scope), "--scope-sha256", args.scope_sha256,
                "--ca", str(args.ca), "--ca-sha256", args.ca_sha256, "--sql", str(args.sql),
                "--sql-sha256", args.sql_sha256, "--boot-challenge", challenge]
        for now, expected, stdout, stderr in (
            (NOW - 61, 1, f"\np3-sqldiag-early:{challenge}\n", ""),
            (NOW, 0, "", ""),
            (NOW + 600, 1, "", "observer-capability-rejected stage=window\n"),
        ):
            with (self.subTest(now=now), patch.object(guest, "runtime"),
                  patch.object(guest, "trusted_file", side_effect=lambda path, *_a, **_kw: files[path]),
                  patch.object(guest.time, "time", return_value=now), patch.object(guest, "execute") as execute,
                  patch.object(guest.sys, "stdout", new_callable=io.StringIO) as out,
                  redirect_stderr(io.StringIO()) as err):
                self.assertEqual(guest.main(argv), expected)
                self.assertEqual((out.getvalue(), err.getvalue()), (stdout, stderr))
                execute.assert_not_called()


if __name__ == "__main__":
    unittest.main()
