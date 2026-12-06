#!/usr/bin/env python3
"""Transfer one synthetic audit batch from a private PostgreSQL lab."""

import argparse
from contextlib import ExitStack, contextmanager
from functools import partial
import hashlib
import json
import logging
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from uuid import UUID


TENANTS = ("edi_tenant_a", "edi_tenant_b")
EVENTS = ("applied", "received", "rejected")
KEY_FIELDS = ("tenant_id", "agreement_id", "message_key", "event")
RECORD_FIELDS = {*KEY_FIELDS, "actor_role", "message_sha256", "occurred_at"}
MESSAGE_KEY = re.compile(r"[A-Za-z0-9_-]{1,64}")
SHA256 = re.compile(r"[0-9a-f]{64}")
UTC = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z")
MAX_RECORDS = 100
MAX_RESPONSE = 64 * 1024
ACCOUNT = re.compile(r"[a-z0-9]{3,24}")
LEDGER_ID = re.compile(r"[0-9a-f]{32}")
ETAG = re.compile(r'"0x[0-9a-fA-F]{1,32}"')
RECORD_NAME = re.compile(r"[a-z0-9][a-z0-9-]*\.json")
TARGET_EXISTS = "SELECT to_regprocedure('edi_p3_audit_export.blob_target()') IS NOT NULL AS bound \\gset\n"
MISSING_BINDING = {"bindingMismatch": True}


class ExportError(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise ExportError(reason)


def matches(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def require_private_directory(mode):
    require(stat.S_ISDIR(mode.st_mode) and mode.st_uid == os.geteuid() and not mode.st_mode & 0o077,
            "directory must be private and owned by the current user")


def encode_batch(batch):
    require(type(batch) is dict and batch.keys() == {"batchId", "records"}, "invalid batch envelope")
    batch_id, rows = batch["batchId"], batch["records"]
    require(type(batch_id) is int and 0 < batch_id < 2**63, "invalid batch ID")
    require(type(rows) is list and 1 <= len(rows) <= MAX_RECORDS, "invalid batch record count")
    previous = None
    for row in rows:
        require(type(row) is dict and row.keys() == RECORD_FIELDS, "unexpected audit fields")
        require(row["tenant_id"] in TENANTS and row["actor_role"] == row["tenant_id"]
                and row["agreement_id"] == "order-v1" and row["event"] in EVENTS
                and matches(MESSAGE_KEY, row["message_key"]) and matches(SHA256, row["message_sha256"]),
                "invalid audit identifiers or digest")
        stamp = row["occurred_at"]
        require(matches(UTC, stamp), "invalid audit timestamp")
        try:
            datetime.fromisoformat(stamp)
        except ValueError:
            raise ExportError("invalid audit timestamp") from None
        key = tuple(row[name] for name in KEY_FIELDS)
        require(previous is None or previous < key, "unordered or duplicate audit record")
        previous = key
    encoded = json.dumps(batch, separators=(",", ":"), sort_keys=True, ensure_ascii=True) + "\n"
    return batch_id, encoded.encode("ascii")


def publish_once(directory, batch_id, payload):
    dir_fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        publish_file(dir_fd, f"batch-{batch_id:019d}.json", payload)
    finally:
        os.close(dir_fd)


def publish_file(dir_fd, name, payload):
    require_private_directory(os.fstat(dir_fd))
    require(matches(RECORD_NAME, name), "invalid sink filename")
    temp = ".batch-tmp-" + secrets.token_hex(16)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    with os.fdopen(os.open(temp, flags, 0o600, dir_fd=dir_fd), "wb") as stream:
        try:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
            try:
                os.link(temp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            except FileExistsError:
                pass
            with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                                   dir_fd=dir_fd), "rb") as stored:
                require(stat.S_ISREG(os.fstat(stored.fileno()).st_mode), "sink entry is not a regular file")
                require(stored.read(len(payload) + 1) == payload, "existing batch differs")
                os.fsync(stored.fileno())
        finally:
            os.unlink(temp, dir_fd=dir_fd)
    os.fsync(dir_fd)


def blob_target(target):
    require(type(target) is dict and target.keys() == {"account", "ledgerId"}
            and matches(ACCOUNT, target["account"]) and matches(LEDGER_ID, target["ledgerId"])
            and target["ledgerId"] != "0" * 32, "invalid audit Blob destination")
    return target["account"], target["ledgerId"]


def managed_identity(value):
    try:
        identity = UUID(value)
    except ValueError:
        raise argparse.ArgumentTypeError("expected a nonzero, canonical managed identity client UUID") from None
    if str(identity) != value or not identity.int:
        raise argparse.ArgumentTypeError("expected a nonzero, canonical managed identity client UUID")
    return value


class BlobSink:
    def __init__(self, ledger_id, writer, reader, azure_error, http_error, content_settings):
        self.ledger_id = ledger_id
        self.writer = writer
        self.reader = reader
        self.azure_error = azure_error
        self.http_error = http_error
        self.content_settings = content_settings

    def publish(self, batch_id, payload):
        self.publish_named(f"batch-{batch_id:019d}.json", payload)

    def publish_named(self, name, payload):
        require(matches(RECORD_NAME, name), "invalid audit Blob filename")
        key = f"{self.ledger_id}/{name}"
        # A create-only writer need not have authorization to PUT an existing name.
        if self.verify(key, payload, allow_missing=True):
            return
        etag = None
        try:
            receipt = self.writer.get_blob_client(key).upload_blob(
                payload, overwrite=False, blob_type="BlockBlob",
                content_settings=self.content_settings, timeout=5,
            )
            etag = receipt.get("etag")
            require(matches(ETAG, etag), "audit Blob creation has no valid ETag")
        except self.http_error as exc:
            require((exc.status_code, getattr(exc, "error_code", None)) in (
                (409, "BlobAlreadyExists"), (412, "ConditionNotMet"),
            ), "audit Blob creation was rejected")
        except self.azure_error:
            raise ExportError("audit Blob creation outcome unknown; retry the same pending batch") from None
        self.verify(key, payload, expected_etag=etag)

    def verify(self, key, payload, *, expected_etag=None, allow_missing=False):
        try:
            download = self.reader.get_blob_client(key).download_blob(
                offset=0, length=len(payload) + 1, max_concurrency=1, timeout=5,
            )
            properties = download.properties
            require(properties.blob_type == "BlockBlob" and matches(ETAG, properties.etag)
                    and (expected_etag is None or properties.etag == expected_etag)
                    and download.size == len(payload) and download.readall() == payload,
                    "existing audit Blob differs from the pending batch")
        except self.http_error as exc:
            if allow_missing and (exc.status_code, getattr(exc, "error_code", None)) == (404, "BlobNotFound"):
                return False
            raise ExportError("independent audit Blob readback failed") from None
        except self.azure_error:
            raise ExportError("independent audit Blob readback failed") from None
        return True


@contextmanager
def azure_blob_container(account, client_id, *, container_name="audit-worm", blob_transport=None):
    try:
        from azure.core.pipeline.transport import RequestsTransport
        from azure.identity import ManagedIdentityCredential
        from azure.storage.blob import BlobServiceClient
    except ModuleNotFoundError:
        raise ExportError("install the pinned audit Blob dependencies") from None

    def transport():
        return RequestsTransport(use_env_settings=False, connection_timeout=4, read_timeout=4)

    with ExitStack() as stack:
        credential = stack.enter_context(ManagedIdentityCredential(
            client_id=client_id, transport=transport(), permit_redirects=False, retry_total=0,
        ))
        service = stack.enter_context(BlobServiceClient(
            f"https://{account}.blob.core.windows.net", credential=credential,
            transport=transport() if blob_transport is None else blob_transport(),
            permit_redirects=False, retry_total=0,
            logging_enable=False,
        ))
        yield service.get_container_client(container_name)


@contextmanager
def azure_blob_sink(target, writer_id, reader_id, *, container_name="audit-worm", blob_transport=None):
    account, ledger_id = blob_target(target)
    with azure_blob_container(account, writer_id, container_name=container_name, blob_transport=blob_transport) as writer, \
            azure_blob_container(account, reader_id, container_name=container_name, blob_transport=blob_transport) as reader:
        from azure.core.exceptions import AzureError, HttpResponseError
        from azure.storage.blob import ContentSettings

        yield BlobSink(ledger_id, writer, reader, AzureError, HttpResponseError,
                       ContentSettings(content_type="application/json"))


class LabLedger:
    def __init__(self, socket, *, username="edi_p3_export_runner"):
        require_private_directory(socket.lstat())
        require(stat.S_ISSOCK((socket / ".s.PGSQL.5432").lstat().st_mode), "expected private PostgreSQL socket")
        psql = shutil.which("psql")
        require(psql is not None, "psql is required")
        self.command = [psql, "-XqAtw", "--host", str(socket.absolute()), "--port", "5432",
                        "--dbname", "edi_p2", "--username", username,
                        "--set", "ON_ERROR_STOP=1"]
        self.target = None

    def query(self, sql, *variables):
        env = {
            "LC_ALL": "C",
            "PGCLIENTENCODING": "UTF8",
            "PGCONNECT_TIMEOUT": "5",
            "PGOPTIONS": "-c statement_timeout=5000 -c client_min_messages=warning",
        }
        try:
            result = subprocess.run(self.command + [arg for var in variables for arg in ("--set", var)] + ["-f", "-"],
                                    input=sql.encode("ascii"), capture_output=True, timeout=10, env=env)
        except subprocess.TimeoutExpired:
            raise ExportError("audit ledger query timed out") from None
        require(result.returncode == 0, "audit ledger query failed")
        require(len(result.stdout) <= MAX_RESPONSE, "audit ledger response exceeded the size limit")
        return result.stdout

    def claim(self):
        # Fence an old local worker against a simultaneous first Blob binding.
        result = self.query(f"""
BEGIN;
SELECT true AS locked FROM pg_advisory_xact_lock(3041702) \\gset
{TARGET_EXISTS}
\\if :bound
SELECT edi_p3_audit_export.blob_target() = :'target'::jsonb AS expected \\gset
\\else
SELECT 'null'::jsonb = :'target'::jsonb AS expected \\gset
\\endif
\\if :expected
SELECT coalesce(edi_p3_audit_export.claim_batch({MAX_RECORDS}), 'null'::jsonb);
\\else
SELECT '{{"bindingMismatch":true}}'::jsonb;
\\endif
COMMIT;
""", f"target={json.dumps(self.target, separators=(',', ':'))}")
        batch = json.loads(result.decode("utf-8"))
        require(batch != MISSING_BINDING, "audit ledger destination changed or local publication is forbidden")
        return batch

    def bind_for_blob(self):
        target = json.loads(self.query(TARGET_EXISTS + """
\\if :bound
SELECT edi_p3_audit_export.blob_target();
\\else
SELECT 'null'::jsonb;
\\endif
""").decode("utf-8"))
        blob_target(target)
        self.target = target
        return target

    def acknowledge(self, batch_id, digest):
        result = self.query("SELECT edi_p3_audit_export.mark_verified(:'batch_id'::bigint, :'digest'::text);",
                            f"batch_id={batch_id}", f"digest={digest}")
        return result == b"t\n"


def transfer_once(ledger, publish, *, encode=encode_batch):
    batch = ledger.claim()
    if batch is None:
        return False
    batch_id, encoded = encode(batch)
    publish(batch_id, encoded)
    digest = hashlib.sha256(encoded).hexdigest()
    require(ledger.acknowledge(batch_id, digest) is True, "audit ledger did not confirm the batch")
    return True


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket", required=True, type=Path)
    sink = parser.add_mutually_exclusive_group(required=True)
    sink.add_argument("--sink", type=Path)
    sink.add_argument("--blob", action="store_true")
    parser.add_argument("--writer-client-id", type=managed_identity)
    parser.add_argument("--reader-client-id", type=managed_identity)
    args = parser.parse_args(argv)
    if args.blob:
        if not args.writer_client_id or not args.reader_client_id or args.writer_client_id == args.reader_client_id:
            parser.error("--blob needs two distinct managed identity client IDs")
    elif args.writer_client_id or args.reader_client_id:
        parser.error("managed identity options require --blob")
    try:
        ledger = LabLedger(args.socket)
        if args.blob:
            azure_logger = logging.getLogger("azure")
            azure_logger.addHandler(logging.NullHandler())
            azure_logger.propagate = False
            with azure_blob_sink(ledger.bind_for_blob(), args.writer_client_id, args.reader_client_id) as blob:
                transferred = transfer_once(ledger, blob.publish)
        else:
            require_private_directory(args.sink.lstat())
            transferred = transfer_once(ledger, partial(publish_once, args.sink))
    except ExportError as exc:
        print(f"P3 audit export stopped: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, RecursionError):
        print("P3 audit export stopped: invalid input or I/O error", file=sys.stderr)
        return 2
    print("P3 audit batch verified and acknowledged" if transferred else "P3 audit: no pending batch")
    return 0


if __name__ == "__main__":
    sys.exit(main())
