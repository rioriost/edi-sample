from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import check_blob_transport as probe


ACCOUNT = ("/subscriptions/10000000-0000-4000-8000-000000000001"
           "/resourceGroups/rg-edi-horizondb-p3-notice-feed"
           "/providers/Microsoft.Storage/storageAccounts/stp3notice0123456789abc")
HOST = "stp3notice0123456789abc.blob.core.windows.net"
IP = "10.76.16.4"
EXPIRY = "2026-12-01T22:00:00Z"
NOW = datetime(2026, 12, 1, 21, 59, 57, tzinfo=timezone.utc)


class NoticeTransportTest(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(probe.os.environ, {"HTTPS_PROXY": "http://unused.test:80"}, clear=True))
        self.enterContext(patch.object(probe, "monotonic", return_value=0))
        self.resolve = self.enterContext(patch.object(probe, "resolve", return_value=[IP]))
        self.connector = self.enterContext(patch.object(probe.socket, "socket"))
        self.raw = self.connector.return_value.__enter__.return_value
        self.raw.getpeername.return_value = (IP, 443)
        self.context = self.enterContext(patch.object(probe, "tls_context"))
        self.stream = self.context.return_value.wrap_socket.return_value.__enter__.return_value
        self.stream.version.return_value = "TLSv1.2"

    def check(self, account=ACCOUNT, ip=IP, clock=lambda: NOW):
        return probe.check(account, ip, EXPIRY, clock)

    def test_exact_resolver_result_connects_to_pinned_ip_with_canonical_sni(self):
        self.assertEqual(self.check(), {
            "status": "verified", "blobHost": HOST, "privateIp": IP, "tlsVersion": "TLSv1.2",
        })
        self.resolve.assert_called_once_with(HOST, 3)
        self.connector.assert_called_once_with(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP)
        self.raw.connect.assert_called_once_with((IP, 443))
        self.context.return_value.wrap_socket.assert_called_once_with(self.raw, server_hostname=HOST)
        self.stream.send.assert_not_called()
        self.stream.sendall.assert_not_called()

    def test_refuses_missing_mixed_or_misdirected_resolution_before_connecting(self):
        for addresses in ([], ["192.0.2.1"], ["10.76.16.5"], [IP, "192.0.2.1"], [IP, "2001:db8::1"]):
            with self.subTest(addresses=addresses):
                self.resolve.return_value = addresses
                with self.assertRaisesRegex(probe.CheckFailed, "^notice_transport_dns_mismatch$"):
                    self.check()
        self.connector.assert_not_called()

    def test_invalid_scope_address_or_trust_override_does_not_use_resolver(self):
        with self.assertRaisesRegex(probe.CheckFailed, "^invalid_notice_storage_id$"):
            self.check(account=ACCOUNT.replace("notice-feed", "audit-worm"))
        for ip in ("10.76.16.3", "10.76.16.31", "10.76.17.4", "::ffff:10.76.16.4"):
            with self.subTest(ip=ip), self.assertRaisesRegex(probe.CheckFailed, "^invalid_notice_transport_ip$"):
                self.check(ip=ip)
        with patch.dict(probe.os.environ, {"SSL_CERT_FILE": "/unreviewed.pem"}):
            with self.assertRaisesRegex(probe.CheckFailed, "^notice_transport_custom_trust$"):
                self.check()
        self.resolve.assert_not_called()

    def test_scope_expiry_prevents_late_dials_and_discards_late_tls(self):
        expired = datetime(2026, 12, 1, 22, tzinfo=timezone.utc)
        for count in (1, 3):
            with self.subTest(count=count):
                times = iter([NOW] * count + [expired])
                with self.assertRaisesRegex(probe.CheckFailed, "^notice_scope_expired$"):
                    self.check(clock=lambda: next(times))
                if count == 1:
                    self.raw.connect.assert_not_called()
                else:
                    self.stream.version.assert_called_once_with()

    def test_monotonic_budget_does_not_reset_after_dns(self):
        probe.monotonic.side_effect = [0, 0, 10]
        with self.assertRaisesRegex(probe.CheckFailed, "^notice_transport_deadline$"):
            self.check()
        self.raw.connect.assert_not_called()

    def test_wrong_tcp_peer_is_rejected_before_tls(self):
        self.raw.getpeername.return_value = ("10.76.16.5", 443)
        with self.assertRaisesRegex(probe.CheckFailed, "^notice_transport_peer_mismatch$"):
            self.check()
        self.context.return_value.wrap_socket.assert_not_called()

    def test_legacy_tls_does_not_yield_a_receipt(self):
        self.stream.version.return_value = "TLSv1.1"
        with self.assertRaisesRegex(probe.CheckFailed, "^notice_transport_tls_mismatch$"):
            self.check()


class ResolverTest(unittest.TestCase):
    def test_resolver_child_is_bounded_and_gets_absolute_name_without_proxy(self):
        completed = subprocess.CompletedProcess([], 0, stdout=b'["10.76.16.4"]')
        with patch.object(probe.subprocess, "run", return_value=completed) as execute:
            self.assertEqual(probe.resolve(HOST, 0.25), [IP])
            argv = execute.call_args.args[0]
            self.assertEqual(argv[1:4], ["-I", "-B", "-c"])
            self.assertEqual(argv[5:], [f"{HOST}."])
            self.assertEqual(execute.call_args.kwargs["timeout"], 0.25)
            execute.side_effect = subprocess.TimeoutExpired(argv, 0.25)
            with self.assertRaisesRegex(probe.CheckFailed, "^notice_transport_dns_failed$"):
                probe.resolve(HOST, 0.25)


@unittest.skipUnless(shutil.which("openssl"), "requires openssl for a disposable TLS fixture")
class LocalCertificateTest(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(probe.os.environ, {}, clear=True))
        work = Path(self.enterContext(TemporaryDirectory()))
        self.cert, key, config = (work / name for name in ("server.pem", "server.key", "req.cnf"))
        config.write_text(
            "[req]\nprompt = no\ndistinguished_name = dn\nx509_extensions = ext\n"
            f"[dn]\nCN = {HOST}\n[ext]\nsubjectAltName = DNS:{HOST}\n",
            encoding="ascii",
        )
        subprocess.run(["openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-config", str(config), "-out", str(self.cert), "-keyout", str(key)], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=10)
        self.server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.server.minimum_version = self.server.maximum_version = ssl.TLSVersion.TLSv1_2
        self.server.load_cert_chain(self.cert, key)
        self.client = probe.tls_context()

    def exchange(self, host, verified):
        def serve(peer):
            try:
                with self.server.wrap_socket(peer, server_side=True) as stream:
                    return stream.version()
            except ssl.SSLError:
                if verified:
                    raise
                return None

        raw, peer = socket.socketpair()
        with raw, peer, ThreadPoolExecutor(max_workers=1) as pool:
            raw.settimeout(2)
            peer.settimeout(2)
            result = pool.submit(serve, peer)
            if verified:
                self.assertEqual(probe.tls_version(raw, host, self.client), "TLSv1.2")
                self.assertEqual(result.result(timeout=3), "TLSv1.2")
            else:
                with self.assertRaisesRegex(probe.CheckFailed, "^notice_transport_certificate_failed$"):
                    probe.tls_version(raw, host, self.client)
                self.assertIsNone(result.result(timeout=3))

    def test_default_trust_rejects_untrusted_cert_and_required_hostname_is_checked(self):
        self.exchange(HOST, verified=False)
        self.client.load_verify_locations(cafile=self.cert)
        self.exchange("wrong.test", verified=False)
        self.exchange(HOST, verified=True)
