"""Invocation-bound credential lifetime for the two independent data observers."""

import asyncio
from contextlib import asynccontextmanager
from dataclasses import dataclass, replace
from datetime import timedelta
import math
import os
import time

from arm_observer import SUBSCRIPTION
from azure_reads import ReadError, utc, validate_config
from guest_preflight import BLOB, BUS, token_claims
from observer_runtime import protected_runtime
from p2_evidence import P2
from watch import MAX_WINDOW, SCOPE, Rejected, check, decode, object_fields, plan_for, utc_now


_TOKEN_SCOPES = {BLOB: "https://storage.azure.com/.default", BUS: "https://servicebus.azure.net//.default"}


@dataclass(frozen=True)
class DataObserverTokenRequest:
    run_id: str
    plan_sha256: str
    identity_sha256: str
    invocation_id: str
    entra_tenant_id: str
    client_id: str
    object_id: str
    deadline_monotonic: float
    audience: str


class DataObserverCredentialUnavailable(Exception):
    """Fixed provider failure; no token or response is attached."""


class _ExplicitCredential:
    def __init__(self, token, expires, deadline, until, scope, label):
        self._token, self._expires, self._deadline, self._until = token, expires, deadline, until
        self._scope, self._label = scope, label

    async def get_token(self, *scopes, **_):
        from azure.core.credentials import AccessToken

        check(scopes == (self._scope,) and time.monotonic() < self._until
              and utc_now() < self._deadline and self._deadline.timestamp() < self._expires,
              f"{self._label}-credential")
        return AccessToken(self._token, self._expires)


def _identity(raw, sha256, plan_sha256, reserved, label):
    check(type(raw) is bytes and 0 < len(raw) <= 8192 and P2.digest(raw) == sha256, f"{label}-pins")
    manifest = decode(raw)
    object_fields(manifest, "version", "plan_sha256", "tenant_id", "client_id", "object_id")
    ids = (*reserved, manifest["tenant_id"], manifest["client_id"], manifest["object_id"])
    check(type(manifest["version"]) is int and manifest["version"] == 1 and manifest["plan_sha256"] == plan_sha256
          and all(P2.uuid_is_canonical(value) for value in ids) and len(ids) == len(set(ids)), f"{label}-identity")
    return manifest["tenant_id"], manifest["client_id"], manifest["object_id"]


class DataObserverAccess:
    def __init__(self, plan_raw, cfg, identity_raw, *, identity_sha256, invocation_id, lease_deadline,
                 uid, cgroup, acquire_token, audience, independent_blob=None):
        label = "blob-observer" if audience == BLOB else "bus-observer"
        try:
            check(type(plan_raw) is bytes and 0 < len(plan_raw) <= 8192, f"{label}-pins")
            validate_config(cfg)
            plan, (start, _, finish), _ = plan_for(plan_raw, cfg)
            check(plan["version"] == 2 and cfg["tenant"] == "a"
                  and SCOPE.fullmatch(plan["cluster_id"])[2] == SUBSCRIPTION, f"{label}-plan")
            reserved = [*(cfg[key] for key in P2.FIELDS if key.endswith("_id")), *plan["sql_observer"].values(),
                        invocation_id]
            plan_sha256 = P2.digest(plan_raw)
            tenant, client, principal = _identity(identity_raw, identity_sha256, plan_sha256, reserved, label)
            pinned = plan.get("data_observers")
            if pinned is not None:
                check(pinned["blob" if audience == BLOB else "bus"] == {"client_id": client, "object_id": principal}
                      and tenant not in (*pinned["blob"].values(), *pinned["bus"].values()), f"{label}-plan-identity")
            if audience == BUS:
                check(type(independent_blob) is tuple and len(independent_blob) == 2, f"{label}-blob-pin")
                blob_raw, blob_sha256 = independent_blob
                blob_tenant, blob_client, blob_principal = _identity(
                    blob_raw, blob_sha256, plan_sha256, (*reserved, client, principal), label,
                )
                check(blob_tenant == tenant, f"{label}-blob-tenant")
                if pinned is not None:
                    check(pinned["blob"] == {"client_id": blob_client, "object_id": blob_principal},
                          f"{label}-plan-identity")
            else:
                check(audience == BLOB and independent_blob is None, f"{label}-audience")
            check(os.environ.get("INVOCATION_ID") == invocation_id.replace("-", "")
                  and callable(acquire_token) and type(lease_deadline) in (float, int)
                  and math.isfinite(lease_deadline) and 0 < lease_deadline - time.monotonic() <= MAX_WINDOW,
                  f"{label}-binding")
        except (OSError, ReadError, P2.Failure, ValueError, TypeError, RecursionError):
            raise Rejected(f"{label}-config") from None
        protected_runtime(uid, cgroup, seal=True)
        self._plan, self._start, self._finish = plan, start, finish
        self._runtime, self._pid = (uid, cgroup), os.getpid()
        self._acquire_token, self._label = acquire_token, label
        self._request = DataObserverTokenRequest(
            plan["run_id"], plan_sha256, identity_sha256, invocation_id, tenant, client, principal, lease_deadline,
            audience,
        )

    @property
    def plan_sha256(self):
        return self._request.plan_sha256

    @property
    def identity_sha256(self):
        return self._request.identity_sha256

    @property
    def invocation_id(self):
        return self._request.invocation_id

    @property
    def lease_deadline(self):
        return self._request.deadline_monotonic

    def matches_approval(self, approval):
        return (isinstance(approval, DataObserverTokenRequest) and self.lease_deadline <= approval.deadline_monotonic
                and replace(self._request, deadline_monotonic=approval.deadline_monotonic) == approval)

    @asynccontextmanager
    async def operation(self, deadline):
        label, request = self._label, self._request
        check(self._pid == os.getpid() and os.environ.get("INVOCATION_ID") == request.invocation_id.replace("-", ""),
              f"{label}-binding")
        start = utc_now()
        check(utc(deadline) and self._start <= start < deadline <= self._finish, f"{label}-deadline")
        mono = time.monotonic()
        remaining = min(request.deadline_monotonic - mono, self._plan["sample_limit_s"],
                        (deadline - start).total_seconds())
        check(remaining > 0, f"{label}-deadline")
        until, cutoff = mono + remaining, min(deadline, start + timedelta(seconds=remaining))

        def verify_runtime():
            protected_runtime(*self._runtime)
            now = utc_now()
            check(start <= now < cutoff and time.monotonic() < until, f"{label}-deadline")
            return now

        try:
            async with asyncio.timeout(remaining):
                verify_runtime()
                supplied = await self._acquire_token(replace(request, deadline_monotonic=until))
                now = verify_runtime()
                try:
                    token, expires = token_claims(
                        {"token_type": "Bearer", "access_token": supplied},
                        request.client_id, request.object_id, request.entra_tenant_id, request.audience,
                        now=now.timestamp(), valid_until=cutoff.timestamp(),
                    )
                except (Rejected, P2.Failure, ValueError, RecursionError):
                    raise Rejected(f"{label}-credential") from None
                yield _ExplicitCredential(token, expires, cutoff, until, _TOKEN_SCOPES[request.audience], label), cutoff
                verify_runtime()
        except DataObserverCredentialUnavailable:
            raise Rejected(f"{label}-credential") from None
        except TimeoutError:
            raise Rejected(f"{label}-deadline") from None
        except ReadError:
            raise Rejected(f"{label}-read") from None
