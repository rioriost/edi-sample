#!/usr/bin/env python3
"""Verify runtime Blob permissions against one separately approved synthetic canary."""

from contextlib import ExitStack
from datetime import datetime, timezone
import hashlib
import json
import sys
from time import monotonic
from uuid import UUID

from blob_notice_transport import notice_blob_host, private_blob_transport
from blob_reconciliation_notices import CONTAINER, identity
from evaluate_reconciliation import InvalidInput, require
from export.export_batch import ETAG, ExportError, azure_blob_container, matches


DENIED = (403, "AuthorizationPermissionMismatch")
OVERWRITE_DENIED = (403, "UnauthorizedBlobOverwrite")
MISSING = (404, "BlobNotFound")


def utc_now():
    return datetime.now(timezone.utc)


def check(account, private_ip, run_id, expiry, writer_id, readback_id, monitor_id, *, clock=utc_now):
    host = notice_blob_host(account, private_ip)
    identities = {role: identity(pin) for role, pin in (
        ("publisher", writer_id), ("readback", readback_id), ("monitor", monitor_id),
    )}
    require(len(set(identities.values())) == 3, "invalid_notice_blob_identity")
    require(type(run_id) is str, "invalid_notice_canary_run")
    try:
        run = UUID(run_id)
    except ValueError:
        raise InvalidInput("invalid_notice_canary_run") from None
    require(run.version == 4 and str(run) == run_id, "invalid_notice_canary_run")
    try:
        expires_at = datetime.strptime(expiry, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        raise InvalidInput("invalid_notice_canary_expiry") from None
    require(expires_at.isoformat(timespec="seconds").replace("+00:00", "Z") == expiry, "invalid_notice_canary_expiry")
    deadline = monotonic() + 60

    def within_window():
        require(clock() < expires_at and monotonic() < deadline, "notice_canary_expired")

    within_window()
    try:
        from azure.core import MatchConditions
        from azure.core.exceptions import AzureError, HttpResponseError
    except ModuleNotFoundError:
        raise ExportError("install the pinned audit Blob dependencies") from None

    def attempt(label, call, *, error=None):
        within_window()
        try:
            result = call()
        except HttpResponseError as exc:
            code = getattr(exc, "error_code", None)
            status = exc.status_code, getattr(code, "value", code)
            if error is None or status != error:
                raise InvalidInput(f"notice_canary_wrong_status:{label}") from None
            within_window()
            return
        except AzureError:
            raise InvalidInput(f"notice_canary_request_failed:{label}") from None
        require(error is None, f"notice_canary_unexpected_success:{label}")
        within_window()
        return result

    prefix = f"_p3-authz-canary/{run_id}/"
    key = prefix + "canary.json"
    data = (json.dumps({"probeId": run_id, "purpose": "blob-authz-canary"}, separators=(",", ":")) + "\n").encode("ascii")
    denials = []

    def deny(label, call, error=DENIED):
        attempt(label, call, error=error)
        denials.append(label)

    def request_body(blob):
        return blob.download_blob(offset=0, length=len(data) + 1, max_concurrency=1, timeout=5)

    def verify(blob, label, etag):
        def exact():
            download = request_body(blob)
            return (download.properties.blob_type == "BlockBlob" and download.properties.etag == etag
                    and download.size == len(data) and download.readall() == data)

        require(attempt(label, exact), f"notice_canary_mismatch:{label}")

    def list_once(container):
        return next(container.list_blobs(name_starts_with=prefix, results_per_page=1, timeout=5).by_page(), None)

    with ExitStack() as stack:
        containers = {role: stack.enter_context(azure_blob_container(
            account, pin, container_name=CONTAINER, blob_transport=lambda: private_blob_transport(account, private_ip),
        )) for role, pin in identities.items()}
        blobs = {role: container.get_blob_client(key) for role, container in containers.items()}
        publisher = blobs["publisher"]
        attempt("unused", lambda: request_body(blobs["readback"]), error=MISSING)
        receipt = attempt("create", lambda: publisher.upload_blob(data, overwrite=False, blob_type="BlockBlob", timeout=5))
        etag = receipt.get("etag") if isinstance(receipt, dict) else None
        require(matches(ETAG, etag), "notice_canary_invalid_etag")
        for role in ("readback", "monitor"):
            verify(blobs[role], role, etag)

        match = {"etag": etag, "match_condition": MatchConditions.IfNotModified, "timeout": 5}
        deny("publisher_read", lambda: request_body(publisher))
        deny("publisher_overwrite", lambda: publisher.upload_blob(data, overwrite=True, blob_type="BlockBlob", **match),
             OVERWRITE_DENIED)
        deny("publisher_delete", lambda: publisher.delete_blob(**match))
        deny("publisher_list", lambda: list_once(containers["publisher"]))
        for role in ("readback", "monitor"):
            forbidden = containers[role].get_blob_client(prefix + f"forbidden-{role}.json")
            deny(f"{role}_write", lambda: forbidden.upload_blob(data, overwrite=False, blob_type="BlockBlob", timeout=5))
            deny(f"{role}_delete", lambda: blobs[role].delete_blob(**match))
            deny(f"{role}_list", lambda: list_once(containers[role]))
        verify(blobs["readback"], "final_readback", etag)
    within_window()
    return {"status": "verified", "blobHost": host, "privateIp": private_ip, "probeId": run_id, "etag": etag,
            "sha256": hashlib.sha256(data).hexdigest(), "denials": denials}


def main(argv):
    try:
        require(len(argv) == 7, "invalid_arguments")
        result = check(*argv)
    except (InvalidInput, ExportError) as exc:
        print(f"P3 notice canary: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
