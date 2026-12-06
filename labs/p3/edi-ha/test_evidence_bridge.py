from datetime import datetime, timezone
from types import SimpleNamespace
import unittest

from evidence_bridge import bridge, instrument
from p2_evidence import Evidence, P2, fixture_key
from test_watch import uid


class BridgeTests(unittest.IsolatedAsyncioTestCase):
    async def test_publish_records_intent_first_and_never_resends_after_uncertain_reply(self):
        stages = []
        key = fixture_key(uid(1), 1)
        message_id, body = Evidence("a").broker_event(key)

        class LostPublication:
            async def request(self, _):
                stages.append("provider-call")
                raise bridge.Failure("send")

        observed, counters = instrument(LostPublication, "publish", message_id, body, None,
                                        lambda event: stages.append(event["stage"]))
        session = observed()
        request = P2.json_bytes({"op": "send", "message_id": message_id, "body": body.decode()}) + b"\n"
        with self.assertRaisesRegex(bridge.Failure, "send"):
            await session.request(request)
        with self.assertRaisesRegex(bridge.Failure, "protocol"):
            await session.request(request)
        self.assertEqual(stages, ["send-started", "provider-call"])
        self.assertEqual(counters["sent"], 0)

    async def test_settlement_correlates_provider_sequence_and_never_dead_letters(self):
        key = fixture_key(uid(1), 1)
        message_id, body = Evidence("a").broker_event(key)
        events, calls = [], []

        class Receiver:
            def __init__(self):
                self.pending = SimpleNamespace(sequence_number=4, delivery_count=0,
                                               locked_until_utc=datetime.fromtimestamp(100, timezone.utc))

            async def request(self, line):
                op = bridge.request_object(line)["op"]
                calls.append(op)
                return bridge.frame("message", message_id=message_id, body=body.decode()) if op == "receive" else bridge.frame("ok")

        wrong, _ = instrument(Receiver, "consume", message_id, body, 5, events.append, clock=lambda: 50)
        session = wrong()
        with self.assertRaisesRegex(bridge.Failure, "receive"):
            await session.request(b'{"op":"receive"}\n')
        with self.assertRaisesRegex(bridge.Failure, "protocol"):
            await session.request(b'{"op":"complete"}\n')
        self.assertEqual(calls, ["receive"])
        self.assertEqual(events, [])

        valid, counters = instrument(Receiver, "consume", message_id, body, 4, events.append, clock=lambda: 50)
        session = valid()
        await session.request(b'{"op":"receive"}\n')
        with self.assertRaisesRegex(bridge.Failure, "protocol"):
            await session.request(b'{"op":"dead_letter"}\n')
        await session.request(b'{"op":"complete"}\n')
        self.assertEqual(calls, ["receive", "receive", "complete"])
        self.assertEqual(counters, {"sent": 0, "received": 1, "completed": 1})
        self.assertEqual(events, [{"stage": "received", "message_id": message_id, "sha256": P2.digest(body),
                                   "sequence": 4, "count": 0, "locked_until": 100.0}, {"stage": "completed"}])
