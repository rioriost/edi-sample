import asyncio
import contextlib
from io import StringIO
import json
from pathlib import Path
import socket
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch
from uuid import UUID

from azure.core.exceptions import HttpResponseError, ServiceRequestError
from azure.servicebus.exceptions import (
    ServiceBusAuthenticationError,
    ServiceBusAuthorizationError,
    ServiceBusConnectionError,
)
from azure.storage.blob import StorageErrorCode

import probe
import run_bus_probe


KEY = "a" * 32


def identities():
    return {key: str(UUID(int=index)) for index, key in enumerate(sorted(probe.CLIENT_KEYS), 1)}


def arguments(**overrides):
    flags = {
        "storage": "p2probestorage",
        "bus_endpoint": "https://p2-probe-bus.servicebus.windows.net:443/",
        "blob_ip": "10.240.34.20",
        "bus_ip": "10.240.34.21",
        "client_ids_json": json.dumps(identities()),
        "run_id": KEY,
        **overrides,
    }
    return [word for key, value in flags.items() if value is not None
            for word in ("--" + key.replace("_", "-"), value)]


def blob_arguments(**overrides):
    flags = {
        "bus_endpoint": None,
        "bus_ip": None,
        "client_ids_json": json.dumps({k: v for k, v in identities().items() if k.startswith("blob-")}),
        **overrides,
    }
    return ["--blob-only", *arguments(**flags)]


def bus_arguments(**overrides):
    flags = {
        "storage": None,
        "blob_ip": None,
        "bus_endpoint": "https://sb-edidev-abcdefghijklm.servicebus.windows.net:443/",
        "bus_ip": "10.77.0.4",
        "client_ids_json": json.dumps({k: v for k, v in identities().items() if k.startswith("bus-")}),
        **overrides,
    }
    return ["--service-bus-only", *arguments(**flags)]


def blob_error(status, code):
    error = HttpResponseError("do not log this")
    error.status_code = status
    error.error_code = code
    return error


class ValidationTests(unittest.TestCase):
    def test_exact_arm_address(self):
        for suffix in ("servicebus.windows.net", "z19.servicebus.azure.net"):
            for ending in ("", "/", ":443", ":443/"):
                host = f"p2-probe-bus.{suffix}"
                with self.subTest(suffix=suffix, ending=ending):
                    config = probe.parse_args(arguments(bus_endpoint=f"https://{host}{ending}"))
                    self.assertEqual(config.bus.host, host)

    def test_blob_only_rejects_bus_inputs_and_does_not_change_default(self):
        config = probe.parse_args(blob_arguments())
        self.assertIsNone(config.bus)
        for flags, reason in (
            (blob_arguments(bus_endpoint=""), "UnexpectedBusArguments"),
            (blob_arguments(bus_ip="10.240.34.21"), "UnexpectedBusArguments"),
            (blob_arguments(client_ids_json=json.dumps(identities())), "InvalidClientIds"),
            (blob_arguments()[1:], "InvalidArguments"),
            (arguments(bus_ip=None), "InvalidArguments"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(probe.GateFailure, reason):
                probe.parse_args(flags)

    def test_blob_only_needs_no_bus_sdk_and_has_separate_success_marker(self):
        output = StringIO()
        before = probe.logging.root.manager.disable
        self.addCleanup(probe.logging.disable, before)
        with patch.object(probe, "BUS_SDK_AVAILABLE", False), \
                patch.object(probe, "run", new_callable=AsyncMock) as run, contextlib.redirect_stdout(output):
            self.assertEqual(probe.main(blob_arguments()), 0)
            self.assertEqual(probe.main(arguments()), 1)
            run.assert_awaited_once()
        self.assertEqual(output.getvalue().splitlines(), [
            "P2_BLOB_ONLY_OK", "P2_MESSAGING_NO_GO stage=setup reason=DependencyUnavailable",
        ])

    def test_blob_only_rejects_bus_dns_and_direct_ip_before_connecting(self):
        async def try_bus():
            loop = asyncio.get_running_loop()
            with self.assertRaisesRegex(probe.GateFailure, "UnexpectedDnsLookup"):
                await loop.getaddrinfo("p2-probe-bus.servicebus.windows.net", 443)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                with self.assertRaisesRegex(probe.GateFailure, "UnexpectedSocketDestination"):
                    await loop.sock_connect(sock, ("10.240.34.21", 443))

        config = probe.parse_args(blob_arguments())
        with patch.object(asyncio.SelectorEventLoop, "getaddrinfo", new_callable=AsyncMock) as resolve, \
                patch.object(asyncio.SelectorEventLoop, "sock_connect", new_callable=AsyncMock) as connect, \
                asyncio.Runner(loop_factory=lambda: probe.PrivateDnsLoop(config)) as runner:
            runner.run(try_bus())
        resolve.assert_not_awaited()
        connect.assert_not_awaited()

    def test_bus_only_requires_standalone_endpoint_and_exact_role_set(self):
        config = probe.parse_args(bus_arguments())
        self.assertIsNone(config.blob)
        self.assertEqual(config.bus.ip, "10.77.0.4")
        for flags, reason in (
            (bus_arguments(storage="p2probestorage"), "UnexpectedBlobArguments"),
            (bus_arguments(blob_ip="10.240.34.20"), "UnexpectedBlobArguments"),
            (bus_arguments(bus_endpoint="https://p2-probe-bus.servicebus.windows.net"), "UnexpectedStandaloneNamespace"),
            (bus_arguments(bus_ip="10.240.34.21"), "InvalidPrivateEndpointIp"),
            (bus_arguments(bus_ip="10.77.0.3"), "InvalidPrivateEndpointIp"),
            (bus_arguments(bus_ip="10.77.0.31"), "InvalidPrivateEndpointIp"),
            (bus_arguments(bus_ip=None), "InvalidArguments"),
            (bus_arguments(client_ids_json=json.dumps(identities())), "InvalidClientIds"),
            (bus_arguments()[1:], "InvalidArguments"),
            (["--blob-only", *bus_arguments()], "InvalidArguments"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(probe.GateFailure, reason):
                probe.parse_args(flags)

    def test_bus_only_needs_identity_but_not_blob_sdk_and_reports_separate_result(self):
        output = StringIO()
        self.addCleanup(probe.logging.disable, probe.logging.root.manager.disable)
        with patch.object(probe, "BLOB_SDK_AVAILABLE", False), \
                patch.object(probe, "run", new_callable=AsyncMock) as run, contextlib.redirect_stdout(output):
            self.assertEqual(probe.main(bus_arguments()), 0)
            self.assertEqual(probe.main(arguments()), 1)
            with patch.object(probe, "IDENTITY_SDK_AVAILABLE", False):
                self.assertEqual(probe.main(bus_arguments()), 1)
            run.assert_awaited_once()
        self.assertEqual(output.getvalue().splitlines(), [
            "P2_SERVICE_BUS_ONLY_OK", "P2_MESSAGING_NO_GO stage=setup reason=DependencyUnavailable",
            "P2_SERVICE_BUS_ONLY_NO_GO stage=setup reason=DependencyUnavailable",
        ])

    def test_bus_trace_is_restricted_to_standalone_mode(self):
        for flags in (blob_arguments(), arguments()):
            with self.assertRaisesRegex(probe.GateFailure, "UnexpectedBusTrace"):
                probe.parse_args([*flags, "--trace-bus-operations"])

    def test_bus_only_rejects_blob_dns_and_direct_ip_before_connecting(self):
        async def try_blob():
            loop = asyncio.get_running_loop()
            with self.assertRaisesRegex(probe.GateFailure, "UnexpectedDnsLookup"):
                await loop.getaddrinfo("p2probestorage.blob.core.windows.net", 443)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                with self.assertRaisesRegex(probe.GateFailure, "UnexpectedSocketDestination"):
                    await loop.sock_connect(sock, ("10.240.34.20", 443))

        config = probe.parse_args(bus_arguments())
        with patch.object(asyncio.SelectorEventLoop, "getaddrinfo", new_callable=AsyncMock) as resolve, \
                patch.object(asyncio.SelectorEventLoop, "sock_connect", new_callable=AsyncMock) as connect, \
                asyncio.Runner(loop_factory=lambda: probe.PrivateDnsLoop(config)) as runner:
            runner.run(try_blob())
        resolve.assert_not_awaited()
        connect.assert_not_awaited()

    def test_invalid_cli_values(self):
        root = "https://p2-probe-bus.servicebus.windows.net"
        for overrides in (
            {"bus_endpoint": root + ":5671"}, {"bus_endpoint": root + "/outbox-a"},
            {"bus_endpoint": root + "?"}, {"bus_endpoint": root + "#"},
            {"bus_endpoint": root.replace("https://", "https://id@")},
            {"bus_endpoint": root.replace("https://", "http://")},
            {"bus_endpoint": root.replace("servicebus.windows.net", "z1.eventhubs.azure.net")},
            {"bus_endpoint": root.replace("servicebus.windows.net", "privatelink.servicebus.windows.net")},
            {"storage": "name.blob.core.windows.net"}, {"run_id": KEY.upper()},
            {"blob_ip": "10.240.34.32"}, {"blob_ip": "10.240.34.31"},
            {"blob_ip": "::ffff:10.240.34.20"}, {"bus_ip": "10.240.34.20"},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(probe.GateFailure):
                probe.parse_args(arguments(**overrides))

    def test_distinct_canonical_identity_roles(self):
        good = identities()
        repeated_key = json.dumps(good).replace("{", f'{{"blob-writer-a":"{good["blob-writer-a"]}",', 1)
        for raw in (
            repeated_key, json.dumps({**good, "extra": str(UUID(int=9))}),
            json.dumps({**good, "blob-reader-a": good["blob-writer-a"]}),
            json.dumps({**good, "blob-reader-a": good["blob-reader-a"].replace("-", "")}),
            json.dumps({**good, "blob-reader-a": str(UUID(int=0))}),
        ):
            with self.subTest(), self.assertRaises(probe.GateFailure):
                probe.client_ids(raw)
        self.assertEqual(probe.client_ids(json.dumps(good)), good)

    def test_dns_rejects_mixed_answers(self):
        pe = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("10.240.34.20", 443))
        public = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("192.0.2.1", 443))
        ipv6 = (socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("2001:db8::1", 443, 0, 0))
        probe.verify_addresses([pe], "10.240.34.20")
        for answers in ([], [pe, public], [pe, ipv6]):
            with self.subTest(answers=answers), self.assertRaises(probe.GateFailure):
                probe.verify_addresses(answers, "10.240.34.20")


class ErrorTests(unittest.TestCase):
    def test_storage_uses_status_and_specific_code(self):
        self.assertTrue(probe.blob_denied(blob_error(403, "AuthorizationPermissionMismatch")))
        for error in (
            blob_error(404, "AuthorizationPermissionMismatch"), blob_error(403, "AuthorizationFailure"),
            blob_error(403, "AuthenticationFailed"), blob_error(401, "AuthorizationPermissionMismatch"),
            ServiceRequestError("not a service denial"),
        ):
            with self.subTest(error=type(error)):
                self.assertFalse(probe.blob_denied(error))
        self.assertTrue(probe.blob_conflict(blob_error(409, StorageErrorCode.BLOB_ALREADY_EXISTS)))
        self.assertTrue(probe.blob_conflict(blob_error(412, "ConditionNotMet")))
        self.assertFalse(probe.blob_conflict(blob_error(409, "ContainerNotFound")))

    def test_bus_does_not_count_authentication_or_connection_as_denial(self):
        self.assertTrue(probe.bus_denied(ServiceBusAuthorizationError(message="sensitive")))
        self.assertFalse(probe.bus_denied(ServiceBusAuthenticationError(message="sensitive")))
        self.assertFalse(probe.bus_denied(ServiceBusConnectionError(message="sensitive")))

    def test_error_output_only_allows_known_fields(self):
        output = StringIO()
        with contextlib.redirect_stdout(output):
            probe.report_failure(probe.GateFailure("blob-a", "OperationFailed", blob_error(403, "secret-code")))
        self.assertEqual(
            output.getvalue(),
            "P2_MESSAGING_NO_GO stage=blob-a reason=OperationFailed error=HttpResponseError status=403\n",
        )


class FlowTests(unittest.IsolatedAsyncioTestCase):
    async def test_probe_executes_only_the_requested_data_paths(self):
        denied = blob_error(403, "AuthorizationPermissionMismatch")
        standalone_stages = []
        for flags, blob_enabled, bus_enabled, trace, stages in (
            (blob_arguments(), True, False, False, 9),
            (bus_arguments(), False, True, False, 11),
            ([*bus_arguments(), "--trace-bus-operations"], False, True, True, 11),
            (arguments(), True, True, False, 20),
        ):
            config = probe.parse_args(flags)
            output = StringIO()
            blob_context = AsyncMock()
            blob_context.__aenter__.return_value = Mock(get_blob_client=Mock())
            with (
                self.subTest(blob_enabled=blob_enabled, bus_enabled=bus_enabled),
                patch.dict(probe.os.environ, {}, clear=True),
                patch.object(probe, "verify_network", new_callable=AsyncMock) as network,
                patch.object(probe, "make_credential", return_value=AsyncMock()) as credential,
                patch.object(probe, "BlobServiceClient", return_value=blob_context) as blob_client,
                patch.object(probe, "ServiceBusClient", return_value=AsyncMock()) as bus_client,
                patch.object(probe, "prove_blob", new_callable=AsyncMock) as prove,
                patch.object(probe, "read", AsyncMock(side_effect=denied)) as read,
                patch.object(probe, "put", AsyncMock(side_effect=denied)) as put,
                patch.object(probe, "prove_bus", new_callable=AsyncMock) as prove_bus,
                patch.object(probe, "denied_send", new_callable=AsyncMock) as denied_send,
                patch.object(probe, "denied_receive", new_callable=AsyncMock) as denied_receive,
                contextlib.redirect_stdout(output),
            ):
                await probe.run(config)
                self.assertEqual([call.args[:2] for call in network.await_args_list],
                                 [(target.host, target.ip) for target in (config.blob, config.bus) if target is not None])
                self.assertCountEqual([f"{call.args[1]}-{call.args[2]}" for call in credential.call_args_list],
                                      config.client_ids.keys())
                self.assertEqual(blob_client.call_count, 4 if blob_enabled else 0)
                self.assertEqual([json.loads(call.args[2])["tenant"] for call in prove.await_args_list],
                                 ["edi_tenant_a", "edi_tenant_b"] if blob_enabled else [])
                self.assertEqual((read.await_count, put.await_count), (2, 4) if blob_enabled else (0, 0))
                self.assertEqual(bus_client.call_count, 4 if bus_enabled else 0)
                self.assertEqual(prove_bus.await_count, 2 if bus_enabled else 0)
                self.assertEqual([call.args[1:3] for call in denied_send.await_args_list],
                                 [("b", "a"), ("a", "a"), ("a", "b"), ("b", "b")] if bus_enabled else [])
                self.assertEqual([call.args[1] for call in denied_receive.await_args_list],
                                 ["b", "a", "a", "b"] if bus_enabled else [])
                lines = output.getvalue().splitlines()
                stage_lines = [line for line in lines if line.startswith(f"{config.marker}_STAGE ")]
                self.assertEqual(len(stage_lines), stages)
                self.assertEqual(len(lines) - len(stage_lines), 2 * stages if trace else 0)
                self.assertEqual(any("stage=blob-" in line for line in stage_lines), blob_enabled)
                self.assertEqual(any("stage=bus-" in line for line in stage_lines), bus_enabled)
                if trace:
                    self.assertEqual(stage_lines, standalone_stages)
                elif not blob_enabled:
                    standalone_stages = stage_lines

    async def test_verified_handshake_does_not_require_peer_shutdown(self):
        ip = "10.240.34.20"
        answers = [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, 443))]
        writer = Mock(wait_closed=AsyncMock(side_effect=TimeoutError))
        writer.get_extra_info.return_value.version.return_value = "TLSv1.3"
        with patch.object(asyncio.get_running_loop(), "getaddrinfo", AsyncMock(return_value=answers)), \
                patch.object(asyncio, "open_connection", AsyncMock(return_value=(None, writer))):
            await probe.verify_network("p2probestorage.blob.core.windows.net", ip, ssl.create_default_context())
        writer.transport.abort.assert_called_once()

    async def test_unexpected_error_is_not_swallowed(self):
        operation = AsyncMock(side_effect=blob_error(404, "BlobNotFound"))
        with self.assertRaises(HttpResponseError):
            await probe.must_reject(operation, probe.blob_denied, "UnexpectedReadAuthorization")
        operation.assert_awaited_once()

    async def test_blob_transport_blocks_second_request(self):
        transport = probe.BlobTransport(use_env_settings=False)
        budget = probe.BLOB_REQUEST.set(probe.BlobRequest())
        try:
            with patch.object(probe.AioHttpTransport, "send", new_callable=AsyncMock) as send:
                await transport.send(Mock())
                with self.assertRaisesRegex(probe.GateFailure, "UnexpectedBlobRequestReplay"):
                    await transport.send(Mock())
                send.assert_awaited_once()
        finally:
            probe.BLOB_REQUEST.reset(budget)

    async def test_bus_isolates_ids_and_completes_only_redelivery(self):
        body, message_id = probe.bus_message("a", KEY)
        self.assertNotEqual(message_id, probe.bus_message("b", KEY)[1])
        first = SimpleNamespace(
            message_id=message_id, body_type=probe.AmqpMessageBodyType.DATA, body=[body],
            sequence_number=101, delivery_count=0,
        )
        second = SimpleNamespace(**(vars(first) | {"delivery_count": 1}))
        send, receive = AsyncMock(), AsyncMock()
        send.__aenter__.return_value = send
        receive.__aenter__.return_value = receive
        send_client = Mock(get_queue_sender=Mock(return_value=send))
        receive_client = Mock(get_queue_receiver=Mock(return_value=receive))
        receive.receive_messages.side_effect = [[first], [], [second], []]
        output = StringIO()
        with contextlib.redirect_stdout(output):
            await probe.prove_bus(send_client, receive_client, "a", KEY, trace_stage="bus-a")
        self.assertEqual([call.args[0].message_id for call in send.send_messages.await_args_list],
                         [message_id, message_id])
        receive.abandon_message.assert_awaited_once_with(first)
        receive.complete_message.assert_awaited_once_with(second)
        prefix = "P2_SERVICE_BUS_ONLY_OP stage=bus-a"
        successes = output.getvalue().splitlines()
        for line in successes:
            self.assertRegex(line, r" utc=\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}\+00:00(?: elapsed_ms=\d+)?$")
            self.assertEqual(" elapsed_ms=" in line, " phase=ok " in line)
        self.assertEqual([line.split(" utc=", 1)[0] for line in successes], [
            f"{prefix} op={name} phase={phase}"
            for name in ("sender-open", "send", "duplicate-send", "sender-close",
                         "receiver-open", "receive", "check-duplicate", "abandon",
                         "redelivery", "complete", "check-final-empty", "receiver-close")
            for phase in ("begin", "ok")
        ])

        for failed in ("check-final-empty", "receiver-close"):
            error = TimeoutError("do not emit SDK error text")
            receive.receive_messages.side_effect = [[first], [], [second], error if failed == "check-final-empty" else []]
            receive.__aexit__.side_effect = error if failed == "receiver-close" else None
            output = StringIO()
            with self.subTest(failed=failed), contextlib.redirect_stdout(output), self.assertRaises(TimeoutError):
                await probe.prove_bus(send_client, receive_client, "a", KEY, trace_stage="bus-a")
            lines = [line.split(" utc=", 1)[0] for line in output.getvalue().splitlines()]
            self.assertIn(f"{prefix} op=complete phase=ok", lines)
            self.assertIn(f"{prefix} op={failed} phase=begin", lines)
            self.assertNotIn(f"{prefix} op={failed} phase=ok", lines)
            self.assertNotIn(str(error), output.getvalue())

        receive.reset_mock()
        receive.__aexit__.side_effect = None
        foreign = SimpleNamespace(**(vars(first) | {"message_id": probe.bus_message("b", KEY)[1]}))
        receive.receive_messages.side_effect = [[foreign]]
        with self.assertRaisesRegex(probe.GateFailure, "UnexpectedMessageId"):
            await probe.prove_bus(send_client, receive_client, "a", KEY)
        receive.abandon_message.assert_not_awaited()
        receive.complete_message.assert_not_awaited()


class WatchdogTests(unittest.TestCase):
    def run_supervisor(self, source: str, deadline: int):
        with TemporaryDirectory() as work:
            worker = Path(work) / "worker.py"
            worker.write_text(source)
            return subprocess.run(
                [sys.executable, "-B", "-c",
                 "from pathlib import Path; import sys, run_bus_probe as w; "
                 "w.PROBE = Path(sys.argv[1]); w.WATCHDOG_SECONDS = int(sys.argv[2]); "
                 "raise SystemExit(w.main(['--run-id', 'synthetic']))",
                 str(worker), str(deadline)],
                cwd=Path(run_bus_probe.__file__).parent, capture_output=True, text=True, timeout=8,
            )

    def test_watchdog_passes_the_standalone_trace_arguments_and_reports_exit(self):
        result = self.run_supervisor(
            "import sys\n"
            "assert sys.argv[1:] == ['--service-bus-only', '--trace-bus-operations', '--run-id', 'synthetic']\n"
            "print('P2_SERVICE_BUS_ONLY_OK', flush=True)\n",
            4,
        )
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, "P2_SERVICE_BUS_ONLY_OK\n", ""))
        failed = self.run_supervisor("raise RuntimeError('private SDK details')\n", 4)
        self.assertEqual((failed.returncode, failed.stdout, failed.stderr), (
            1, "P2_SERVICE_BUS_ONLY_NO_GO stage=watchdog reason=ProbeFailed\n", "",
        ))

    def test_watchdog_kills_a_worker_that_cannot_finish_and_does_not_retry(self):
        begin = "P2_SERVICE_BUS_ONLY_OP stage=bus-a op=receiver-close phase=begin"
        result = self.run_supervisor(
            "import sys, time\n"
            f"print({begin!r}, flush=True)\n"
            "print('private SDK details', file=sys.stderr, flush=True)\n"
            "time.sleep(20)\n"
            "print('P2_SERVICE_BUS_ONLY_OK', flush=True)\n",
            2,
        )
        self.assertEqual((result.returncode, result.stdout.splitlines(), result.stderr), (
            1, [begin, "P2_SERVICE_BUS_ONLY_NO_GO stage=watchdog reason=DeadlineExceeded"], "",
        ))


if __name__ == "__main__":
    unittest.main()
