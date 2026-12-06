#!/usr/bin/env python3
"""Reconcile a closed synthetic audit ledger prefix using a separate read identity."""

import argparse
import hashlib
import json
import logging
import sys
from pathlib import Path

from export_batch import (
    ETAG, MAX_RESPONSE, SHA256, ExportError, azure_blob_container, blob_target, managed_identity, matches,
)


MAX_BATCHES = 32


class ObservationError(ValueError):
    pass


class CheckpointMismatch(ValueError):
    pass


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ObservationError("invalid_checkpoint")
        result[key] = value
    return result


def load_checkpoint(path, trusted_sha256):
    if not matches(SHA256, trusted_sha256):
        raise ObservationError("invalid_checkpoint_digest")
    try:
        with path.open("rb") as stream:
            data = stream.read(MAX_RESPONSE + 1)
    except OSError:
        raise ObservationError("unreadable_checkpoint") from None
    return verify_checkpoint(data, trusted_sha256)


def verify_checkpoint(data, trusted_sha256):
    if len(data) > MAX_RESPONSE or hashlib.sha256(data).hexdigest() != trusted_sha256:
        raise ObservationError("checkpoint_digest_mismatch")
    try:
        checkpoint = json.loads(data.decode("utf-8"), object_pairs_hook=unique_fields)
        if (type(checkpoint) is not dict or checkpoint.keys() != {"schemaVersion", "target", "batches"}
                or type(checkpoint["schemaVersion"]) is not int or checkpoint["schemaVersion"] != 1
                or type(checkpoint["batches"]) is not list or len(checkpoint["batches"]) > MAX_BATCHES):
            raise ValueError()
        account, ledger = blob_target(checkpoint["target"])
        expected = {}
        previous = 0
        for row in checkpoint["batches"]:
            if (type(row) is not dict or row.keys() != {"batchId", "size", "sha256"}
                    or type(row["batchId"]) is not int or not previous < row["batchId"] < 2**63
                    or type(row["size"]) is not int or not 1 <= row["size"] < MAX_RESPONSE
                    or not matches(SHA256, row["sha256"])):
                raise ValueError()
            previous = row["batchId"]
            expected[f"{ledger}/batch-{previous:019d}.json"] = (row["size"], row["sha256"])
    except (ValueError, RecursionError):
        raise ObservationError("invalid_checkpoint") from None
    return account, ledger, expected


def inventory(container, ledger, expected):
    found = {}
    pages = container.list_blobs(name_starts_with=f"{ledger}/", results_per_page=MAX_BATCHES + 1, timeout=5)
    for page_number, page in enumerate(pages.by_page(), 1):
        if page_number > MAX_BATCHES + 1:
            raise ObservationError("inventory_page_limit")
        for item in page:
            if item.name not in expected or item.name in found:
                raise CheckpointMismatch("unexpected_blob")
            if item.blob_type != "BlockBlob" or item.size != expected[item.name][0] or not matches(ETAG, item.etag):
                raise CheckpointMismatch("blob_metadata_mismatch")
            found[item.name] = item.etag
    if found.keys() != expected.keys():
        raise CheckpointMismatch("missing_blob")
    return found


def reconcile(container, ledger, expected):
    before = inventory(container, ledger, expected)
    for name, (size, digest) in expected.items():
        download = container.get_blob_client(name).download_blob(
            offset=0, length=size + 1, max_concurrency=1, timeout=5,
        )
        if (download.properties.blob_type != "BlockBlob" or download.properties.etag != before[name]
                or download.size != size):
            raise CheckpointMismatch("blob_readback_mismatch")
        payload = download.readall()
        if len(payload) != size or hashlib.sha256(payload).hexdigest() != digest:
            raise CheckpointMismatch("blob_readback_mismatch")
    if inventory(container, ledger, expected) != before:
        raise CheckpointMismatch("inventory_changed")


def reconcile_azure(account, ledger, expected, reader_id, *, container_name="audit-worm", blob_transport=None):
    try:
        from azure.core.exceptions import AzureError, HttpResponseError
    except ModuleNotFoundError:
        raise ObservationError("blob_dependencies_unavailable") from None
    azure_logger = logging.getLogger("azure")
    azure_logger.addHandler(logging.NullHandler())
    azure_logger.propagate = False
    try:
        with azure_blob_container(account, reader_id, container_name=container_name,
                                  blob_transport=blob_transport) as container:
            try:
                reconcile(container, ledger, expected)
            except HttpResponseError as exc:
                if (exc.status_code, getattr(exc, "error_code", None)) == (404, "BlobNotFound"):
                    raise CheckpointMismatch("missing_blob") from None
                raise
    except AzureError:
        raise ObservationError("blob_observation_failed") from None
    except ExportError:
        raise ObservationError("blob_dependencies_unavailable") from None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkpoint", required=True, type=Path)
    parser.add_argument("--checkpoint-sha256", required=True)
    parser.add_argument("--reader-client-id", required=True, type=managed_identity)
    args = parser.parse_args(argv)
    try:
        account, ledger, expected = load_checkpoint(args.checkpoint, args.checkpoint_sha256)
        reconcile_azure(account, ledger, expected, args.reader_client_id)
        status, reason = "healthy", "checkpoint_verified"
    except CheckpointMismatch as exc:
        status, reason = "alert", str(exc)
    except ObservationError as exc:
        status, reason = "invalid", str(exc)
    print(json.dumps({"status": status, "reason": reason}, separators=(",", ":")))
    return {"healthy": 0, "alert": 1, "invalid": 2}[status]


if __name__ == "__main__":
    sys.exit(main())
