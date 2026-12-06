"""Drive one synthetic EDI attempt; progression needs independently read state."""

import asyncio
from datetime import timedelta
import os
import time

from ingest_apply import Outcome
from p2_evidence import Evidence, P2, fixture_key
from watch import TRANSIENT, check, utc_now


class Attempt:
    def __init__(self, egress, sql, provider):
        check(sql.run_id == egress.run_id and sql.p2.role == egress.p2.role, "attempt-scope")
        self.egress, self.sql, self.provider = egress, sql, provider
        self.run_id = egress.run_id
        self.p2 = Evidence(egress.cfg["tenant"])

    def no_egress(self, key):
        check(not any(os.path.lexists(self.egress.root / f"{key}-{stage}")
                      for stage in ("publish", "consume", "dispatch")), "unexpected-egress-attempt")

    async def drive(self, ordinal, resume, *, deadline, mutate):
        """Return an ACK or reconciled transition; all mutations require admission."""
        key = fixture_key(self.run_id, ordinal)
        check(resume in ("ingress", "apply", "publish"), "attempt-resume")
        now = utc_now()
        check(self.sql.start <= now < deadline <= self.sql.finish, "attempt-deadline")
        until = time.monotonic() + min(self.sql.limit, (deadline - now).total_seconds())
        deadline = min(deadline, now + timedelta(seconds=self.sql.limit))
        digest = self.p2.raw_sha256(key)

        async def observe(state):
            _, rows = await asyncio.to_thread(
                self.sql.observe, ordinal - int(state == "absent"),
                current=None if state == "completed" else (key, state), deadline=until,
            )
            return rows.get(key)

        async def read_blob(count):
            inventory = await self.provider.blob_inventory(count, deadline=deadline)
            if count == ordinal:
                check(any(row["name"] == digest for row in inventory["reads"]), "attempt-blob-readback")
            return inventory

        async def write(operation, *args):
            return await asyncio.to_thread(mutate, operation, *args, deadline=until)

        async def transient(result, stage, snapshot):
            check(result.key == key and result.at_stage == stage and result.outcome is Outcome.TYPED_ERROR
                  and result.sqlstate in TRANSIENT, "attempt-unclassified")
            self.no_egress(key)
            q = await self.provider.closed_peeks(deadline=deadline)
            check(q["peek"] == {"active": [], "dead_letter": []}, "attempt-broker-not-empty")
            return "transient", {"key": key, "at_stage": stage, "sqlstate": result.sqlstate, "sql": snapshot,
                                 "blob_sha256": digest, "broker": [], "dispatch": [], "partner": []}, None

        self.no_egress(key)
        if resume == "ingress":
            await observe("absent")
            await read_blob(ordinal - 1)
            result = await write(self.egress.gateway.ingress, key)
            check(result.key == key and result.at_stage == "ingress" and result.outcome in
                  (Outcome.REPORTED_SUCCESS, Outcome.TYPED_ERROR), "attempt-unclassified")
            snapshot = await observe("pending")
            await read_blob(ordinal)
            if result.outcome is Outcome.TYPED_ERROR:
                return await transient(result, "ingress", snapshot)
        else:
            await observe("pending" if resume == "apply" else "applied")
            await read_blob(ordinal)
        if resume != "publish":
            result = await write(self.egress.gateway.apply, key)
            check(result.key == key and result.at_stage == "apply" and result.outcome in
                  (Outcome.REPORTED_SUCCESS, Outcome.TYPED_ERROR), "attempt-unclassified")
            snapshot = await observe("applied")
            if result.outcome is Outcome.TYPED_ERROR:
                await read_blob(ordinal)
                return await transient(result, "apply", snapshot)

        await write(self.egress.publish, ordinal)
        provider = await self.provider.provider_peek(ordinal, deadline=deadline)
        sequence = provider["sequence"]
        events = await write(self.egress.consume, ordinal, provider)
        delivery = await write(self.egress.deliver, ordinal, sequence)
        delivery_id = delivery["dispatch"][0]["delivery_id"]
        ack = await write(self.egress.gateway.functional_ack, key, delivery_id)
        completed = await observe("completed")
        check(completed["attempt"] == [self.p2.role, ack["delivery_id"]], "attempt-final")
        q = await self.provider.closed_peeks(deadline=deadline)
        check(q["peek"] == {"active": [], "dead_letter": []} and time.monotonic() < until, "attempt-final")
        return "ack", {"key": key, "sql": completed, "blob_sha256": digest, "broker": events,
                       "sequence": sequence, **delivery, "functional_ack": ack}, provider
