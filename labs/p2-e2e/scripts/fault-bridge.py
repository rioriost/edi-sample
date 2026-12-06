#!/usr/bin/env python3
"""Test-only instrumentation around the unmodified Service Bus bridge."""

import asyncio
import hashlib
import importlib.util
import json
import logging
import os
from pathlib import Path
import sys
import time
import warnings


ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("p2_servicebus_bridge", ROOT / "adapters/servicebus/bridge.py")
bridge = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = bridge
spec.loader.exec_module(bridge)


class ReplyLost(Exception):
    pass


def record(stage, **fields):
    with open("fault-result.jsonl", "ab", buffering=0) as trace:
        trace.write(json.dumps({"stage": stage, **fields}, separators=(",", ":")).encode() + b"\n")
        os.fsync(trace.fileno())


def event(stage, message_id, body, **fields):
    record(stage, message_id=message_id, sha256=hashlib.sha256(body.encode()).hexdigest(), **fields)


def instrument(mode, expected_id, expected_hash):
    class ObservedSession(bridge.Session):
        locked_until = None

        async def request(self, line):
            request = bridge.request_object(line)
            op = request["op"]
            if op == "send":
                if (
                    mode == "no-send"
                    or request.get("message_id") != expected_id
                    or hashlib.sha256(request.get("body", "").encode()).hexdigest() != expected_hash
                ):
                    raise bridge.Failure("protocol")
            elif op == "complete" and mode == "before-complete":
                # The worker sends this frame only after its transaction commits. Keep
                # the real receiver link open without settling or renewing its lock.
                remaining = self.locked_until - time.time()
                if not 0 < remaining <= 75:
                    raise bridge.Failure("complete")
                record("before-complete")
                await asyncio.sleep(remaining + 1)
                if time.time() <= self.locked_until:
                    raise bridge.Failure("complete")
                raise ReplyLost

            response = await super().request(line)
            if op == "send" and response == bridge.frame("ok"):
                event("sent", request["message_id"], request["body"])
                if mode == "after-send":
                    raise ReplyLost
            elif op == "receive":
                reply = json.loads(response)
                if reply["status"] != "message":
                    raise bridge.Failure("receive")
                message_id, body = reply["message_id"], reply["body"]
                if message_id != expected_id or hashlib.sha256(body.encode()).hexdigest() != expected_hash:
                    raise bridge.Failure("receive")
                self.locked_until = self.pending.locked_until_utc.timestamp()
                event(
                    "received", message_id, body, sequence=self.pending.sequence_number,
                    count=self.pending.delivery_count, locked_until=self.locked_until,
                )
            elif op == "complete" and response == bridge.frame("ok"):
                record("completed")
                if mode == "after-complete":
                    raise ReplyLost
            return response

    return ObservedSession


async def run():
    mode, expected_id, expected_hash = json.loads(Path("fault-input.json").read_bytes())
    modes = {
        "after-send": "publish", "observe-send": "publish", "no-send": "publish",
        "before-complete": "consume", "after-complete": "consume", "observe-complete": "consume",
    }
    if modes.get(mode) != sys.argv[1]:
        return 1
    bridge.Session = instrument(mode, expected_id, expected_hash)
    try:
        return await bridge.run(sys.argv[1:], os.environ, sys.stdin.buffer, sys.stdout.buffer)
    except ReplyLost:
        if mode == "before-complete":
            record("lock-aged")
        return 0


if __name__ == "__main__":
    logging.disable(logging.CRITICAL)
    warnings.simplefilter("ignore")
    try:
        result = asyncio.run(run())
    except (Exception, KeyboardInterrupt):
        result = 1
    raise SystemExit(result)
