import asyncio
from io import BytesIO
import json
import os
from pathlib import Path
import pty
import ssl
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

import bridge


HOST = "p2-probe-bus.servicebus.windows.net"
CLIENT_ID = "00000000-0000-0000-0000-00000000000a"
READY = {"status": "ready"}
OK = {"status": "ok"}
INVALID = {"status": "invalid"}
EMPTY = {"status": "empty"}
RECEIVE = b'{"op":"receive"}\n'
COMPLETE = b'{"op":"complete"}\n'
DEAD_LETTER = b'{"op":"dead_letter"}\n'
DATA = object()


def send(message_id="opaque-id", body="body"):
    return (json.dumps({"op": "send", "message_id": message_id, "body": body}, ensure_ascii=False) + "\n").encode()


def error(code):
    return {"status": "error", "code": code}


def replies(output):
    return [json.loads(line) for line in output.getvalue().split(b"\n") if line]


def delivery(body, message_id="opaque-id", body_type=DATA):
    return SimpleNamespace(message_id=message_id, body_type=body_type, body=body)


class StubSDK:
    """Only records the adapter boundary; it does not simulate broker guarantees."""

    def __init__(self):
        self.sender = SimpleNamespace(send_messages=AsyncMock())
        self.receiver = SimpleNamespace(
            receive_messages=AsyncMock(), complete_message=AsyncMock(), dead_letter_message=AsyncMock(),
        )
        self.credential = SimpleNamespace(close=AsyncMock())
        self.client = SimpleNamespace(
            get_queue_sender=Mock(return_value=self.sender),
            get_queue_receiver=Mock(return_value=self.receiver),
            close=AsyncMock(),
        )
        self.sdk = SimpleNamespace(
            transport=Mock(), credential=Mock(return_value=self.credential),
            client=Mock(return_value=self.client), message=Mock(),
            websocket=object(), peek_lock=object(), data=DATA,
        )


class BridgeTests(unittest.IsolatedAsyncioTestCase):
    async def exchange(self, raw, *, role="consume", tenant="a", host=HOST, client_id=CLIENT_ID,
                       env=None, stubs=None, output=None, **run_options):
        stubs = stubs or StubSDK()
        output = output if output is not None else BytesIO()
        with patch.object(bridge, "load_sdk", return_value=stubs.sdk):
            status = await bridge.run(
                [role, tenant, host, client_id], {"EDI_DEPLOYMENT_PROFILE": "production-like", **(env or {})},
                BytesIO(raw), output, **run_options,
            )
        for line in output.getvalue().splitlines(keepends=True):
            self.assertLessEqual(len(line), 2048)
            self.assertTrue(line.endswith(b"\n"))
        return status, replies(output)

    async def test_ready_without_contacting_azure(self):
        stubs = StubSDK()
        self.assertEqual(await self.exchange(b"", host="p2-probe-bus.z19.servicebus.azure.net", stubs=stubs),
                         (0, [READY]))
        factory = Mock()
        self.assertEqual(await self.exchange(b"", stubs=stubs, credential_factory=factory), (0, [READY]))
        factory.assert_not_called()
        stubs.sdk.credential.assert_not_called()
        stubs.sdk.client.assert_not_called()

    async def test_bad_config_precedes_sdk_imports(self):
        for role, tenant, host, identity, env in (
            ("send", "a", HOST, CLIENT_ID, {}),
            ("consume", "c", HOST, CLIENT_ID, {}),
            ("consume", "a", "https://" + HOST, CLIENT_ID, {}),
            ("consume", "a", HOST + ":443", CLIENT_ID, {}),
            ("consume", "a", HOST + "/outbox-a", CLIENT_ID, {}),
            ("consume", "a", "p2-probe-bus.privatelink.servicebus.windows.net", CLIENT_ID, {}),
            ("consume", "a", HOST, CLIENT_ID.upper(), {}),
            ("consume", "a", HOST, "00000000-0000-0000-0000-000000000000", {}),
            ("consume", "a", HOST, CLIENT_ID, {"AZURE_POD_IDENTITY_AUTHORITY_HOST": ""}),
            ("consume", "a", HOST, CLIENT_ID, {"AZURE_FEDERATED_TOKEN_FILE": "/not/read"}),
            ("consume", "a", HOST, CLIENT_ID, {"IDENTITY_ENDPOINT": "redacted"}),
        ):
            with self.subTest(role=role, tenant=tenant, host=host, identity=identity, env=env):
                output = BytesIO()
                with patch.object(bridge, "load_sdk") as load:
                    status = await bridge.run([role, tenant, host, identity],
                                              {"EDI_DEPLOYMENT_PROFILE": "production-like", **env}, BytesIO(), output)
                self.assertEqual((status, replies(output)), (1, [error("config")]))
                load.assert_not_called()

    async def test_real_bridge_requires_opt_in_even_with_a_local_broker_parent(self):
        for env in ({}, {"EDI_DEPLOYMENT_PROFILE": "development-test"}, {"EDI_DEPLOYMENT_PROFILE": ""}):
            output = BytesIO()
            with patch.object(bridge, "load_sdk") as load:
                status = await bridge.run(["publish", "a", HOST, CLIENT_ID], env, BytesIO(), output)
            self.assertEqual((status, replies(output)), (1, [error("config")]))
            load.assert_not_called()

    async def test_startup_error_is_redacted_and_not_ready(self):
        output = BytesIO()
        with patch.object(bridge, "load_sdk", side_effect=ImportError("private path")):
            status = await bridge.run(["publish", "a", HOST, CLIENT_ID], {"EDI_DEPLOYMENT_PROFILE": "production-like"},
                                      BytesIO(), output)
        self.assertEqual((status, replies(output)), (1, [error("startup")]))

    async def test_send_awaits_acceptance_and_preserves_bytes_and_id(self):
        stubs, output = StubSDK(), BytesIO()
        raw_body = "🦊" * 64
        message_id = "ä" * 64

        async def broker_accepts(*args, **kwargs):
            self.assertEqual(replies(output), [READY])

        stubs.sender.send_messages.side_effect = broker_accepts
        self.assertEqual(await self.exchange(send(message_id, raw_body), role="publish", tenant="b",
                                             stubs=stubs, output=output),
                         (0, [READY, OK]))
        stubs.sdk.message.assert_called_once_with(
            raw_body.encode(), message_id=message_id, content_type="application/json",
        )
        stubs.sender.send_messages.assert_awaited_once_with(stubs.sdk.message.return_value, timeout=10)
        self.assertEqual(stubs.client.get_queue_sender.call_args.args, ("outbox-b",))
        stubs.client.get_queue_receiver.assert_not_called()
        client = stubs.sdk.client.call_args
        self.assertEqual(client.args, (HOST, stubs.credential))
        self.assertIs(client.kwargs["transport_type"], stubs.sdk.websocket)
        self.assertIsNone(client.kwargs["http_proxy"])
        self.assertEqual(client.kwargs["retry_total"], 0)
        self.assertIs(client.kwargs["ssl_context"].verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(client.kwargs["ssl_context"].check_hostname)
        self.assertEqual(stubs.sdk.credential.call_args.kwargs["client_id"], CLIENT_ID)
        self.assertFalse(stubs.sdk.transport.call_args.kwargs["use_env_settings"])
        stubs.credential.close.assert_awaited_once()
        stubs.client.close.assert_awaited_once()

    async def test_explicit_factory_supplies_separate_scoped_credentials_for_both_roles(self):
        scope = "https://servicebus.azure.net//.default"
        configs = (
            bridge.Config("publish", "outbox-a", HOST, CLIENT_ID),
            bridge.Config("consume", "outbox-a", HOST, "00000000-0000-0000-0000-00000000000b"),
        )
        tokens = {config: object() for config in configs}
        credentials = {
            config: SimpleNamespace(get_token=AsyncMock(return_value=tokens[config]), close=AsyncMock())
            for config in configs
        }
        factory = Mock(side_effect=lambda config, scope: credentials[config])
        for config, raw, expected in zip(configs, (send(), RECEIVE), (OK, EMPTY)):
            with self.subTest(role=config.role):
                factory.reset_mock()
                stubs = StubSDK()
                seen_tokens, closed = [], []
                stubs.client.close.side_effect = lambda: closed.append("client")
                credentials[config].close.side_effect = lambda: closed.append("credential")

                async def transfer(*args, **kwargs):
                    credential = stubs.sdk.client.call_args.args[1]
                    seen_tokens.append(await credential.get_token(scope))
                    return []

                stubs.sender.send_messages.side_effect = transfer
                stubs.receiver.receive_messages.side_effect = transfer
                self.assertEqual(await self.exchange(
                    raw, role=config.role, client_id=config.client_id, stubs=stubs, credential_factory=factory,
                ), (0, [READY, expected]))
                factory.assert_called_once_with(config, scope)
                self.assertEqual(seen_tokens, [tokens[config]])
                credentials[config].get_token.assert_awaited_once_with(scope)
                self.assertEqual(closed, ["client", "credential"])
                stubs.sdk.credential.assert_not_called()
                stubs.sdk.transport.assert_not_called()
                if config.role == "publish":
                    stubs.client.get_queue_sender.assert_called_once()
                    stubs.client.get_queue_receiver.assert_not_called()
                else:
                    stubs.client.get_queue_receiver.assert_called_once()
                    stubs.client.get_queue_sender.assert_not_called()

    async def test_missing_or_failed_explicit_factory_never_uses_managed_identity(self):
        config = bridge.Config("receive", "outbox-a", HOST, CLIENT_ID)
        factory = Mock()
        with self.assertRaisesRegex(bridge.Failure, "^config$"):
            bridge.Session(config, StubSDK().sdk, credential_factory=factory)
        factory.assert_not_called()

        for role, raw, op in (("publish", send(), "send"), ("consume", RECEIVE, "receive")):
            for factory, expected in (
                (None, [error("config")]),
                (Mock(return_value=None), [READY, error(op)]),
                (Mock(side_effect=RuntimeError("private provider details")), [READY, error(op)]),
            ):
                with self.subTest(role=role, expected=expected):
                    stubs = StubSDK()
                    self.assertEqual(await self.exchange(
                        raw, role=role, stubs=stubs, credential_factory=factory,
                    ), (1, expected))
                    stubs.sdk.credential.assert_not_called()
                    stubs.sdk.transport.assert_not_called()
                    stubs.sdk.client.assert_not_called()

    async def test_explicit_credential_is_closed_on_failed_transfer_to_sdk(self):
        for failed in ("credential", "client", "link"):
            with self.subTest(failed=failed):
                stubs = StubSDK()
                credential = SimpleNamespace(close=AsyncMock())
                if failed != "credential":
                    credential.get_token = AsyncMock()
                if failed == "client":
                    stubs.sdk.client.side_effect = RuntimeError("client construction details")
                if failed == "link":
                    stubs.client.get_queue_receiver.side_effect = RuntimeError("link construction details")
                self.assertEqual(await self.exchange(
                    RECEIVE, stubs=stubs, credential_factory=Mock(return_value=credential),
                ), (1, [READY, error("receive")]))
                credential.close.assert_awaited_once()
                stubs.sdk.credential.assert_not_called()
                if failed == "link":
                    stubs.client.close.assert_awaited_once()

    async def test_explicit_credential_redacts_token_errors_and_rejects_other_scopes(self):
        for scope, calls in (("https://servicebus.azure.net//.default", 1), ("sb://" + HOST, 0)):
            with self.subTest(scope=scope):
                stubs = StubSDK()
                credential = SimpleNamespace(
                    get_token=AsyncMock(side_effect=RuntimeError("private token details")), close=AsyncMock(),
                )
                sdk_errors = []

                async def authenticate(*args, **kwargs):
                    try:
                        await stubs.sdk.client.call_args.args[1].get_token(scope)
                    except Exception as exc:
                        sdk_errors.append(str(exc))
                        raise

                stubs.sender.send_messages.side_effect = authenticate
                self.assertEqual(await self.exchange(
                    send(), role="publish", stubs=stubs, credential_factory=Mock(return_value=credential),
                ), (1, [READY, error("send")]))
                self.assertEqual(sdk_errors, ["credential"])
                self.assertEqual(credential.get_token.await_count, calls)
                credential.close.assert_awaited_once()
                stubs.sdk.credential.assert_not_called()

    async def test_failed_or_timed_out_send_never_acknowledges_or_retries(self):
        async def stalled_send(*args, **kwargs):
            await asyncio.sleep(2)

        for failure in (RuntimeError("secret request"), stalled_send):
            with self.subTest(failure=failure):
                stubs = StubSDK()
                stubs.sender.send_messages.side_effect = failure
                with patch.object(bridge, "IO_SECONDS", 0.1):
                    result = await self.exchange(send() + send(), role="publish", stubs=stubs)
                self.assertEqual(result, (1, [READY, error("send")]))
                stubs.sender.send_messages.assert_awaited_once()
                stubs.client.close.assert_awaited_once()

    async def test_exact_request_schema_and_utf8_budgets(self):
        stubs = StubSDK()
        for raw in (
            b'["send","opaque-id","body"]\n', b'{"op":"send","body":"body"}\n',
            b'{"op":"send","message_id":"id","body":"body","queue":"outbox-b"}\n',
            b'{"op":"send","message_id":"id","body":"","body":"duplicate"}\n',
            b'{"op":"send","message_id":"id","body":"\\ud800"}\n',
            b'{"op":"send","message_id":"id","body":"\xff"}\n',
            send(message_id=""), send(message_id="ä" * 65), send(body="🦊" * 65),
            send(body={"not": "a string"}), RECEIVE, b"\n", send()[:-1],
        ):
            with self.subTest(raw=raw):
                self.assertEqual(await self.exchange(raw, role="publish", stubs=stubs),
                                 (1, [READY, error("protocol")]))
        stubs.sdk.client.assert_not_called()

    async def test_frame_limit_includes_newline(self):
        raw = send().rstrip(b"\n")
        within_limit = raw.ljust(2047) + b"\n"
        self.assertEqual(await self.exchange(within_limit, role="publish"), (0, [READY, OK]))
        oversized = raw.ljust(2048) + b"\n"
        self.assertEqual(await self.exchange(oversized + within_limit, role="publish"),
                         (1, [READY, error("protocol")]))

    async def test_receive_and_complete_require_explicit_request_on_same_link(self):
        stubs, output = StubSDK(), BytesIO()
        received = delivery(iter((b"split \xf0\x9f", b"\xa6\x8a")))
        stubs.receiver.receive_messages.side_effect = [[received], []]
        message = {"status": "message", "message_id": received.message_id, "body": "split 🦊"}

        async def broker_completes(pending):
            self.assertIs(pending, received)
            self.assertEqual(replies(output), [READY, message])
            stubs.client.close.assert_not_awaited()

        stubs.receiver.complete_message.side_effect = broker_completes
        self.assertEqual(await self.exchange(RECEIVE + COMPLETE + RECEIVE, stubs=stubs, output=output),
                         (0, [READY, message, OK, EMPTY]))
        stubs.receiver.complete_message.assert_awaited_once()
        stubs.receiver.dead_letter_message.assert_not_awaited()
        stubs.client.get_queue_receiver.assert_called_once()
        options = stubs.client.get_queue_receiver.call_args
        self.assertEqual(options.args, ("outbox-a",))
        self.assertIs(options.kwargs["receive_mode"], stubs.sdk.peek_lock)
        self.assertEqual(options.kwargs["prefetch_count"], 0)
        self.assertTrue(all(call.kwargs["max_message_count"] == 1
                            for call in stubs.receiver.receive_messages.await_args_list))

    async def test_invalid_deliveries_remain_available_for_dead_letter(self):
        for received in (
            delivery(b"body", body_type="value"), delivery(b"body", message_id=b"id"),
            delivery(b"body", message_id=""), delivery(b"body", message_id="ä" * 65),
            delivery([b"\xff"]), delivery(["string section"]), delivery([b"x" * 256, b"x"]),
            delivery(b"\x00" * 256, message_id="\x00" * 128),
        ):
            with self.subTest(received=received):
                stubs = StubSDK()
                stubs.receiver.receive_messages.return_value = [received]
                self.assertEqual(await self.exchange(RECEIVE + DEAD_LETTER, stubs=stubs),
                                 (0, [READY, INVALID, OK]))
                stubs.receiver.dead_letter_message.assert_awaited_once_with(
                    received, reason="InvalidEdiEnvelope",
                )
                stubs.receiver.complete_message.assert_not_awaited()

    async def test_only_one_pending_delivery_and_no_settlement_on_exit(self):
        received = delivery(b"body")
        message = {"status": "message", "message_id": received.message_id, "body": "body"}
        for more, expected in ((b"", (0, [READY, message])),
                               (RECEIVE, (1, [READY, message, error("protocol")])),
                               (b'{"op":"complete","message_id":"id"}\n',
                                (1, [READY, message, error("protocol")]))):
            with self.subTest(more=more):
                stubs = StubSDK()
                stubs.receiver.receive_messages.return_value = [received]
                self.assertEqual(await self.exchange(RECEIVE + more, stubs=stubs), expected)
                stubs.receiver.receive_messages.assert_awaited_once()
                stubs.receiver.complete_message.assert_not_awaited()
                stubs.receiver.dead_letter_message.assert_not_awaited()
                stubs.client.close.assert_awaited_once()
        self.assertEqual(await self.exchange(COMPLETE), (1, [READY, error("protocol")]))
        self.assertEqual(await self.exchange(send()), (1, [READY, error("protocol")]))

    async def test_sdk_receive_and_settlement_failures_are_distinct_and_terminal(self):
        stubs = StubSDK()
        stubs.receiver.receive_messages.side_effect = RuntimeError("sensitive exception")
        self.assertEqual(await self.exchange(RECEIVE + RECEIVE, stubs=stubs),
                         (1, [READY, error("receive")]))
        stubs.receiver.receive_messages.assert_awaited_once()
        for operation, method, code in (
            (COMPLETE, "complete_message", "complete"),
            (DEAD_LETTER, "dead_letter_message", "dead_letter"),
        ):
            with self.subTest(code=code):
                stubs = StubSDK()
                stubs.receiver.receive_messages.return_value = [delivery(b"\xff")]
                settle = getattr(stubs.receiver, method)
                settle.side_effect = RuntimeError("sensitive exception")
                self.assertEqual(await self.exchange(RECEIVE + operation * 2, stubs=stubs),
                                 (1, [READY, INVALID, error(code)]))
                settle.assert_awaited_once()
                stubs.client.close.assert_awaited_once()

    async def test_real_sdk_objects_construct_without_a_connection(self):
        try:
            from azure.servicebus.aio._async_utils import create_authentication

            sdk = await asyncio.to_thread(bridge.load_sdk)
        except ModuleNotFoundError:
            self.skipTest("offline Azure SDK smoke check requires requirements.txt")

        async def token_for_auth(*args, get_token, **kwargs):
            return await get_token()

        with patch.dict(os.environ, {}, clear=True):
            for role in ("publish", "consume"):
                config = bridge.configuration([role, "a", HOST, CLIENT_ID], {})
                session = bridge.Session(config, sdk)
                self.addAsyncCleanup(session.resources.aclose)
                session.get_link()
                token = object()
                credential = SimpleNamespace(get_token=AsyncMock(return_value=token), close=AsyncMock())
                explicit = bridge.Session(config, sdk, credential_factory=lambda *_: credential)
                async with explicit.resources:
                    link = explicit.get_link()
                    with patch.object(link._amqp_transport, "create_token_auth_async", side_effect=token_for_auth):
                        self.assertIs(await create_authentication(link), token)
                    credential.get_token.assert_awaited_once_with("https://servicebus.azure.net//.default")
                credential.close.assert_awaited_once()
        message = sdk.message("🦊".encode(), message_id="opaque-id")
        self.assertEqual(json.loads(bridge.delivery_frame(message, sdk.data)),
                         {"status": "message", "message_id": "opaque-id", "body": "🦊"})

    def test_isolated_cli_only_writes_the_protocol_error(self):
        process = subprocess.run(
            [sys.executable, "-I", "-B", str(Path(bridge.__file__)), "--help"],
            input=b"", capture_output=True, timeout=5,
        )
        self.assertEqual(process.returncode, 1)
        self.assertEqual(process.stdout, b'{"status":"error","code":"config"}\n')
        self.assertEqual(process.stderr, b"")

    def test_isolated_cli_refuses_interactive_terminal(self):
        master, slave = pty.openpty()
        try:
            process = subprocess.run(
                [sys.executable, "-I", "-B", str(Path(bridge.__file__)), "consume", "a", HOST, CLIENT_ID],
                stdin=slave, capture_output=True, timeout=5,
            )
        finally:
            os.close(slave)
            os.close(master)
        self.assertEqual((process.returncode, process.stdout, process.stderr),
                         (1, b'{"status":"error","code":"config"}\n', b""))
