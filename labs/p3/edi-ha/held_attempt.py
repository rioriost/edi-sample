"""Bind the writer's held attempt to independent SQL, Blob and Bus result peers."""

import asyncio
from contextlib import ExitStack, asynccontextmanager
from dataclasses import dataclass
import os
from pathlib import Path
import time

from attempt import Attempt
from blob_observer_results import BlobResultReads
from bus_observer_results import BusResultReads
from guest_driver import HeldPreflight
from held_credentials import bind_loopback, read_sdk_manifest, verify_partner_credentials
from held_dispatch import HeldPartnerEndpoint
from held_egress import HeldEgress
from inventory import DIGEST, string_matches
from observer_result_wire import ResultChannelBinding
from sdk_runtime import verify_worker
from sql_observer_results import SqlResultReads
from watch import P2, Rejected, check, decode, plan_for
from writer_credential_channel import (
    BlobReaderCredentialScope, WriterCredentialScope, blob_reader_token_client, writer_token_client,
)


@dataclass(frozen=True)
class HeldResultPeer:
    binding: ResultChannelBinding
    ca: Path
    cert: Path
    key: Path
    peer_sha256: str

    def options(self):
        return dict(binding=self.binding, ca=self.ca, cert=self.cert, key=self.key, peer_sha256=self.peer_sha256)


@dataclass(frozen=True)
class _ProviderReads:
    blob: BlobResultReads
    bus: BusResultReads

    async def blob_inventory(self, orders, *, deadline):
        return await self.blob.blob_inventory(orders, deadline=deadline)

    async def provider_peek(self, ordinal, *, deadline):
        return await self.bus.provider_peek(ordinal, deadline=deadline)

    async def closed_peeks(self, *, deadline):
        return await self.bus.closed_peeks(deadline=deadline)


@asynccontextmanager
async def bind_held_attempt(plan_raw, config_raw, preflight, *, writer_identity_raw, writer_identity_sha256,
                            blob_reader_identity_raw, blob_reader_identity_sha256, writer_peer, blob_reader_peer,
                            supervisor_pid, uid, cgroup, unit, loopback_manifest_sha256, work, binary_dir, ca, bus_ca,
                            sdk_runtime_sha256, sha256,
                            sql: HeldResultPeer, blob: HeldResultPeer, bus: HeldResultPeer,
                            partner: HeldPartnerEndpoint | None = None, enroll_leaf=None):
    """Use as the released guest's attempt factory with exclusively supervisor-pinned inputs.

    No credential request, external connection or child starts while binding.
    The supervisor still owns admission, process limits and reconciliation.
    ``bus_ca`` is the approved root-owned PEM trust set, readable by the held writer
    and pinned by ``sha256["servicebus-ca"]``. The unit loads the published
    SDK manifest into its private systemd credential store. The supervisor
    supplies the approved digest separately, not as a credential in that store.
    """
    with ExitStack() as stack:
        stack.callback(writer_peer.close)
        stack.callback(blob_reader_peer.close)
        check(isinstance(preflight, HeldPreflight) and type(plan_raw) is bytes and 0 < len(plan_raw) <= 8192
              and P2.digest(plan_raw) == preflight.plan_sha256
              and type(config_raw) is bytes and 0 < len(config_raw) <= 8192, "held-attempt-pins")
        cfg = decode(config_raw)
        scope = WriterCredentialScope(plan_raw, cfg, writer_identity_raw, identity_sha256=writer_identity_sha256,
                                      invocation_id=preflight.invocation_id)
        plan, _, _ = plan_for(plan_raw, cfg)
        check(scope.matches(preflight) and "data_observers" in plan, "held-attempt-observers")
        peers = (sql, blob, bus)
        check(all(isinstance(peer, HeldResultPeer) and isinstance(peer.binding, ResultChannelBinding)
                  and (peer.binding.plan_sha256, peer.binding.writer_invocation)
                  == (preflight.plan_sha256, preflight.invocation_id)
                  and P2.uuid_is_canonical(peer.binding.observer_invocation)
                  and string_matches(DIGEST, peer.peer_sha256) and peer.peer_sha256 != "0" * 64 for peer in peers)
              and len({preflight.invocation_id, *(peer.binding.observer_invocation for peer in peers)}) == 4
              and len({peer.peer_sha256 for peer in peers}) == 3, "held-attempt-observer-peers")
        check(partner is None or (isinstance(partner, HeldPartnerEndpoint) and partner.observer_invocation not in {
            preflight.invocation_id, *(peer.binding.observer_invocation for peer in peers),
        }), "held-attempt-partner-peer")
        files = [os.fstat(peer.fileno()) for peer in (writer_peer, blob_reader_peer)]
        check(len({(info.st_dev, info.st_ino) for info in files}) == 2, "held-attempt-socket-alias")
        blob_scope = BlobReaderCredentialScope(plan_raw, cfg, scope, blob_reader_identity_raw,
                                               identity_sha256=blob_reader_identity_sha256)
        lease = preflight.deadline_monotonic
        check(time.monotonic() < lease, "held-attempt-lease")

        runtime = dict(unit=unit, uid=uid, invocation_id=preflight.invocation_id)
        independent_partner = partner is not None

        def verify_sdk():
            raw = read_sdk_manifest(**runtime, independent_partner=independent_partner)
            return verify_worker(raw, sdk_runtime_sha256, uid=uid)

        try:
            python = await asyncio.to_thread(verify_sdk)
        except (Rejected, OSError, ValueError, RecursionError):
            raise Rejected("held-attempt-sdk-runtime") from None
        if independent_partner:
            check(time.monotonic() < lease, "held-attempt-lease")
            try:
                await asyncio.to_thread(verify_partner_credentials, partner, **runtime)
            except OSError:
                raise Rejected("held-attempt-partner-store") from None
        check(time.monotonic() < lease, "held-attempt-lease")
        issuer = dict(issuer_pid=supervisor_pid, uid=uid, cgroup=cgroup)
        acquire_writer = stack.enter_context(writer_token_client(writer_peer, scope=scope, **issuer))
        acquire_read = stack.enter_context(blob_reader_token_client(blob_reader_peer, scope=blob_scope, **issuer))
        tenant = scope.request("db_client_id", lease).entra_tenant_id

        def result_pin(kind):
            return P2.digest(P2.json_bytes({"version": 1, "plan_sha256": preflight.plan_sha256,
                                           "tenant_id": tenant, **plan["data_observers"][kind]}))

        def prepare():
            loopback = bind_loopback(plan_raw, config_raw, manifest_sha256=loopback_manifest_sha256,
                                     **runtime, independent_partner=independent_partner)
            sql_reads = SqlResultReads(plan_raw, cfg, lease_deadline=lease, **sql.options())
            blob_reads = BlobResultReads(plan_raw, cfg, identity_sha256=result_pin("blob"),
                                         lease_deadline=lease, **blob.options())
            bus_reads = BusResultReads(plan_raw, cfg, identity_sha256=result_pin("bus"),
                                       lease_deadline=lease, **bus.options())
            egress = HeldEgress(plan_raw, config_raw, preflight, scope=scope, blob_scope=blob_scope,
                                acquire_writer=acquire_writer, acquire_blob_read=acquire_read, loopback=loopback,
                                uid=uid, cgroup=cgroup, work=work, binary_dir=binary_dir, ca=ca, bus_ca=bus_ca, python=python,
                                sha256=sha256, partner=partner, enroll_leaf=enroll_leaf)
            return Attempt(egress, sql_reads, _ProviderReads(blob_reads, bus_reads))

        # A cancelled asset read may finish, but cannot open sockets or issue grants.
        check(time.monotonic() < lease, "held-attempt-lease")
        attempt = await asyncio.to_thread(prepare)
        check(time.monotonic() < lease, "held-attempt-lease")
        yield attempt
