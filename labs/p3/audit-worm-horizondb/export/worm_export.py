"""Bounded data-plane adapters for the already-authorized P3 WORM lab."""

import hashlib
import http.client
import importlib.util
import os
import re
import ssl
import stat
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime, formatdate, parsedate_to_datetime
from pathlib import Path
from urllib.parse import quote, urlencode
from uuid import UUID


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).resolve().parents[2] / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_batch = _load("_p3_worm_export_batch", "audit/export/export_batch.py")
_issuer = _load("_p3_worm_checkpoint_issue", "audit/export/checkpoint/issue.py")
_provider = _load("_p3_worm_private_transport", "audit-worm/scripts/probe.py")

WORM, CONTROL = _provider.WORM, _provider.CONTROL
MAX_BATCHES = _issuer.MAX_BATCHES
MAX_BATCH_BYTES = _issuer.MAX_BATCH_BYTES
MAX_LIST_PAGES = 4
MAX_LIST_BYTES = 256 * 1024
MAX_ERROR_BYTES = 16 * 1024
PRIVATE_BLOB_IP = "10.67.0.68"
ACCOUNT = re.compile(r"stp3wormdb[a-z0-9]{13}")
TOKEN = re.compile(r"[A-Za-z0-9._~+/-]{1,12000}={0,2}")
RUN = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}")
POLICY_ETAG = re.compile(r'[\x21-\x7e]{1,128}')
CONTENT_LENGTH = re.compile(r"[0-9]{1,10}")
STORAGE_REQUEST_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
CONTROL_FIRST, CONTROL_SECOND = b'{"control":1}\n', b'{"control":2}\n'
REPLACEMENT = b'{"syntheticRetentionProbe":true}\n'
IMMUTABLE = "BlobImmutableDueToPolicy"


class AuditError(ValueError):
    """A fixed diagnostic code; never contains response data or credentials."""


class _UncertainResponse(AuditError):
    pass


def _require(condition, code):
    if not condition:
        raise AuditError(code)


def _match(pattern, value):
    return _batch.matches(pattern, value)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _target(value):
    try:
        account, ledger = _batch.blob_target(value)
    except _batch.ExportError:
        raise AuditError("invalid_target") from None
    _require(_match(ACCOUNT, account), "invalid_target")
    return account, ledger


def _name(ledger, batch_id):
    return f"{ledger}/batch-{batch_id:019d}.json"


@dataclass(frozen=True)
class Credential:
    client_id: str
    access_token: str = field(repr=False)

    def __post_init__(self):
        try:
            identity = UUID(self.client_id)
        except (ValueError, AttributeError, TypeError):
            raise AuditError("invalid_identity") from None
        _require(identity.int and str(identity) == self.client_id and _match(TOKEN, self.access_token),
                 "invalid_identity")


@dataclass(frozen=True)
class GateReceipt:
    """A caller-attested, already verified ARM policy result, not an authorization mechanism."""

    account: str
    ledger_id: str
    container: str
    state: str
    retention_days: int
    allow_protected_append_writes: bool
    allow_protected_append_writes_all: bool
    policy_etag: str


@dataclass(frozen=True)
class BlobEvidence:
    batch_id: int
    size: int
    sha256: str
    etag: str


@dataclass(frozen=True)
class TransferEvidence:
    blob: BlobEvidence
    outcome: str


@dataclass(frozen=True)
class ProofEvidence:
    blob: BlobEvidence
    checkpoint_sha256: str
    inventory_count: int
    control_overwrite_status: int
    control_delete_status: int
    worm_overwrite_status: int
    worm_delete_status: int
    worm_error_code: str


def _length(header):
    _require(_match(CONTENT_LENGTH, header), "invalid_content_length")
    return int(header)


def _exchange(connection, method, path, headers, body, limit):
    try:
        connection.request(method, path, body=body, headers={"Connection": "close", **headers})
        with connection.getresponse() as raw:
            response = _provider.Response(raw.status, raw.headers, b"")
            length = response.header("Content-Length")
            transfer = response.header("Transfer-Encoding")
            _require(100 <= raw.status <= 599 and response.header("Content-Encoding") in (None, "identity")
                     and response.header("Content-Range") is None, "invalid_http_response")
            cap = limit if 200 <= raw.status < 300 else MAX_ERROR_BYTES
            length = None if length is None else _length(length)
            _require(transfer is None or (transfer.lower() == "chunked" and length is None),
                     "invalid_http_response")
            if method != "HEAD":
                _require(length is None or length <= cap, "response_size_limit")
                response.body = raw.read(cap + 1)
                _require(len(response.body) <= cap and (length is None or len(response.body) == length),
                         "response_size_mismatch")
            return response
    finally:
        connection.close()


def _header(response, name):
    try:
        return response.header(name)
    except _provider.Failure:
        raise AuditError("invalid_http_response") from None


def _xml(response, tag):
    try:
        return _provider.xml(response, tag)
    except (_provider.Failure, ET.ParseError, UnicodeError, RecursionError):
        raise AuditError("invalid_storage_xml") from None


def _element(node, tag):
    try:
        return _provider.element(node, tag)
    except _provider.Failure:
        raise AuditError("invalid_storage_xml") from None


def _text(node, tag):
    try:
        return _provider.text(node, tag)
    except _provider.Failure:
        raise AuditError("invalid_storage_xml") from None


def _status(response, status, code=None):
    if response.status != status or _header(response, "x-ms-error-code") != code:
        return False
    if code is None or not response.body:
        return code is None
    return _text(_xml(response, "Error"), "Code") == code


def _etag(value, *, listed=False):
    if listed and type(value) is str and not value.startswith('"'):
        value = f'"{value}"'
    _require(_match(_batch.ETAG, value), "invalid_blob_etag")
    return value


def _http_utc(value):
    try:
        parsed = parsedate_to_datetime(value)
        if parsed.utcoffset() == timedelta(0) and format_datetime(parsed, usegmt=True) == value:
            return parsed
    except (TypeError, ValueError, OverflowError):
        pass
    raise AuditError("retention_head_time")


class PrivateBlob:
    """Direct HTTPS on the caller-preflighted private IP, retaining public-host SNI."""

    def __init__(self, account, private_ip, *, connection_factory=None):
        _require(_match(ACCOUNT, account) and private_ip == PRIVATE_BLOB_IP, "invalid_private_blob_scope")
        self.account = account
        self._host = f"{account}.blob.core.windows.net"
        self._ip = private_ip
        self._connect = connection_factory or _provider.DirectConnection
        self._context = ssl.create_default_context()
        self._context.minimum_version = ssl.TLSVersion.TLSv1_2

    def _request(self, credential, method, container, name=None, *, body=None, create=False,
                 if_match=None, marker=None, limit=0):
        path = f"/{container}"
        query = {"timeout": 5}
        headers = {"Host": self._host, "Authorization": "Bearer " + credential.access_token,
                   "x-ms-version": _provider.REST_VERSION, "x-ms-date": formatdate(usegmt=True),
                   "Accept-Encoding": "identity"}
        if name is None:
            query.update(restype="container", comp="list", maxresults=MAX_BATCHES + 1,
                         include="snapshots,versions,deleted,uncommittedblobs")
            if marker:
                query["marker"] = marker
            headers["Accept"] = "application/xml"
        else:
            path += "/" + quote(name, safe="/")
        if method == "PUT":
            headers.update({"x-ms-blob-type": "BlockBlob", "Content-Type": "application/json"})
        if create:
            headers["If-None-Match"] = "*"
        if if_match is not None:
            headers["If-Match"] = _etag(if_match)
        try:
            return _exchange(self._connect(self._host, self._ip, 443, self._context),
                             method, path + "?" + urlencode(query), headers, body, limit)
        except (OSError, http.client.HTTPException, _provider.Failure, ValueError):
            raise _UncertainResponse("storage_response_uncertain") from None

    def _read(self, credential, container, name, size, etag):
        response = self._request(credential, "GET", container, name, if_match=etag, limit=size)
        _require(_status(response, 200) and _header(response, "x-ms-blob-type") == "BlockBlob"
                 and _etag(_header(response, "ETag")) == etag
                 and _length(_header(response, "Content-Length")) == len(response.body) == size,
                 "blob_readback_mismatch")
        return response.body

    def _pin(self, credential, container, name, size):
        response = self._request(credential, "HEAD", container, name)
        _require(_status(response, 200) and _header(response, "x-ms-blob-type") == "BlockBlob"
                 and _length(_header(response, "Content-Length")) == size, "blob_pin_failed")
        return _etag(_header(response, "ETag"))

    def retention_baseline(self, reader, target, evidence, activated_at):
        account, ledger = _target(target)
        _require(account == self.account, "invalid_target")
        name = _name(ledger, evidence.batch_id)
        started = datetime.now(timezone.utc)
        response = self._request(reader, "HEAD", WORM, name, if_match=evidence.etag)
        finished = datetime.now(timezone.utc)
        _require(_status(response, 200) and _header(response, "ETag") == evidence.etag
                 and _header(response, "x-ms-blob-type") == "BlockBlob"
                 and _length(_header(response, "Content-Length")) == evidence.size, "retention_head_response")
        fields = ("ETag", "Date", "x-ms-request-id", "x-ms-creation-time", "Last-Modified",
                  "x-ms-immutability-policy-until-date")
        headers = {key: _header(response, key) for key in fields}
        _require(_match(STORAGE_REQUEST_ID, headers["x-ms-request-id"]), "retention_head_request_id")
        created, modified, date = (_http_utc(headers[key]) for key in ("x-ms-creation-time", "Last-Modified", "Date"))
        margin = timedelta(seconds=2)
        _require(started <= finished and started - margin <= date <= finished + margin
                 and activated_at <= created <= modified <= date, "retention_head_time")
        anchor = modified + timedelta(days=1)
        if headers["x-ms-immutability-policy-until-date"] is not None:
            anchor = max(anchor, _http_utc(headers["x-ms-immutability-policy-until-date"]))
        return {"createdAt": created.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "lastModifiedAt": modified.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "deleteNotBefore": (anchor + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "retentionHead": {"blobKey": name, "headers": headers}}

    def _inventory(self, credential, container, sizes):
        found, markers = {}, set()
        marker = None
        for _ in range(MAX_LIST_PAGES):
            response = self._request(credential, "GET", container, marker=marker, limit=MAX_LIST_BYTES)
            _require(_status(response, 200), "inventory_read_failed")
            page = _xml(response, "EnumerationResults")
            _require(page.attrib == {"ServiceEndpoint": f"https://{self._host}/", "ContainerName": container}
                     or page.attrib == {"ServiceEndpoint": f"https://{self._host}", "ContainerName": container},
                     "inventory_scope_mismatch")
            tags = sorted(node.tag for node in page)
            _require(tags in (["Blobs", "MaxResults", "NextMarker"], ["Blobs", "Marker", "MaxResults", "NextMarker"])
                     and ("Marker" not in tags or _text(page, "Marker") == (marker or ""))
                     and _text(page, "MaxResults") == str(MAX_BATCHES + 1), "invalid_inventory_page")
            entries = _element(page, "Blobs")
            _require(not entries.attrib and len(entries) <= MAX_BATCHES + 1, "invalid_inventory_page")
            for entry in entries:
                taglist = sorted(node.tag for node in entry)
                _require(entry.tag == "Blob" and not entry.attrib and taglist in
                         (["Name", "Properties"], ["Name", "OrMetadata", "Properties"]), "unexpected_blob")
                if "OrMetadata" in taglist:
                    _require(not _text(entry, "OrMetadata"), "unexpected_blob")
                name = _text(entry, "Name")
                _require(name in sizes and name not in found, "unexpected_blob")
                props = _element(entry, "Properties")
                _require(not props.attrib and _text(props, "BlobType") == "BlockBlob"
                         and _length(_text(props, "Content-Length")) == sizes[name], "blob_list_mismatch")
                found[name] = _etag(_text(props, "Etag"), listed=True)
            marker = _text(page, "NextMarker")
            if not marker:
                _require(found.keys() == sizes.keys(), "missing_blob")
                return found
            _require(len(marker) <= 2048 and marker not in markers, "invalid_inventory_marker")
            markers.add(marker)
        raise AuditError("inventory_page_limit")


def issue_checkpoint(target, seal_bytes, trusted_seal_sha256, observation_bytes):
    """Issue a checkpoint from externally pinned pledge bytes and a native SQL observation."""
    expected_target = _target(target)
    try:
        _require(type(seal_bytes) is bytes and 0 < len(seal_bytes) <= _issuer.MAX_SEAL_BYTES
                 and _match(_batch.SHA256, trusted_seal_sha256)
                 and _sha(seal_bytes) == trusted_seal_sha256, "seal_digest_mismatch")
        seal = _issuer.parse_json(seal_bytes, _issuer.MAX_SEAL_BYTES, "invalid_seal")
        _require(type(seal) is dict and seal.get("profile") == "stock"
                 and _target(seal.get("target")) == expected_target, "seal_scope_mismatch")
        observation = _issuer.parse_json(observation_bytes, _issuer.MAX_OBSERVATION_BYTES, "invalid_observation")
        return _issuer.issue(seal, observation)
    except _issuer.IssuanceError as exc:
        raise AuditError(str(exc)) from None


class AuditReader:
    """Reconcile the entire dedicated WORM container with only the reader identity."""

    def __init__(self, blob, target, reader):
        self._blob = blob
        self._target = _target(target)
        self._reader = reader
        _require(self._target[0] == blob.account and type(reader) is Credential, "reader_scope_mismatch")

    def _expect(self, checkpoint, trusted_sha256):
        _require(type(checkpoint) is bytes and 0 < len(checkpoint) <= MAX_BATCH_BYTES
                 and _match(_batch.SHA256, trusted_sha256)
                 and _sha(checkpoint) == trusted_sha256, "checkpoint_digest_mismatch")
        try:
            doc = _issuer.parse_json(checkpoint, MAX_BATCH_BYTES, "invalid_checkpoint")
            _require(_issuer.versioned(doc, {"target", "batches"})
                     and _target(doc["target"]) == self._target
                     and type(doc["batches"]) is list and len(doc["batches"]) <= MAX_BATCHES, "invalid_checkpoint")
            rows, previous = {}, 0
            for entry in doc["batches"]:
                _require(_issuer.fields(entry, {"batchId", "size", "sha256"})
                         and _issuer.valid_batch_id(entry["batchId"]) and entry["batchId"] > previous
                         and type(entry["size"]) is int and 0 < entry["size"] < MAX_BATCH_BYTES
                         and _match(_batch.SHA256, entry["sha256"]), "invalid_checkpoint")
                previous = entry["batchId"]
                rows[_name(self._target[1], previous)] = (previous, entry["size"], entry["sha256"])
            return rows
        except _issuer.IssuanceError:
            raise AuditError("invalid_checkpoint") from None

    def _observe(self, expected, *, retain=False):
        sizes = {name: size for name, (_, size, _) in expected.items()}
        before = self._blob._inventory(self._reader, WORM, sizes)
        evidence, bodies = [], {}
        for name, (batch_id, size, sha256) in expected.items():
            payload = self._blob._read(self._reader, WORM, name, size, before[name])
            _require(_sha(payload) == sha256, "blob_digest_mismatch")
            evidence.append(BlobEvidence(batch_id, size, sha256, before[name]))
            if retain:
                bodies[name] = payload
        _require(self._blob._inventory(self._reader, WORM, sizes) == before, "inventory_changed")
        return tuple(evidence), bodies

    def reconcile(self, checkpoint, trusted_sha256):
        return self._observe(self._expect(checkpoint, trusted_sha256))[0]


def _record_intent(directory, target, batch_id, size, digest, recovery_only):
    account, ledger = target
    name = f"{account}-{ledger}-{batch_id:019d}.intent"
    record = f"1 {size} {digest}\n".encode("ascii")
    try:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            owner = os.fstat(fd)
            _require(owner.st_uid == os.geteuid() and stat.S_IMODE(owner.st_mode) == 0o700,
                     "invalid_intent_directory")
            if not recovery_only:
                try:
                    entry = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400, dir_fd=fd)
                except FileExistsError:
                    pass
                else:
                    with os.fdopen(entry, "wb") as stream:
                        stream.write(record)
                        stream.flush()
                        os.fsync(stream.fileno())
                    os.fsync(fd)
                    return True
            entry = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            with os.fdopen(entry, "rb") as stream:
                info = os.fstat(stream.fileno())
                _require(stat.S_ISREG(info.st_mode) and info.st_uid == owner.st_uid
                         and stat.S_IMODE(info.st_mode) == 0o400 and info.st_nlink == 1
                         and stream.read(len(record) + 1) == record, "invalid_write_intent")
            return False
        finally:
            os.close(fd)
    except FileNotFoundError:
        raise AuditError("missing_write_intent") from None
    except OSError:
        raise AuditError("write_intent_io_failed") from None


class LockedExport(AuditReader):
    """Export and probe a separately locked, fenced synthetic lab scope."""

    def __init__(self, blob, target, gate_receipt, *, writer, probe, reader, intent_directory):
        super().__init__(blob, target, reader)
        identities = (writer, probe, reader)
        _require(all(type(c) is Credential for c in identities)
                 and len({c.client_id for c in identities}) == len({c.access_token for c in identities}) == 3,
                 "identities_not_distinct")
        _require(type(gate_receipt) is GateReceipt
                 and (gate_receipt.account, gate_receipt.ledger_id) == self._target
                 and gate_receipt.container == WORM and gate_receipt.state == "Locked"
                 and type(gate_receipt.retention_days) is int and gate_receipt.retention_days == 1
                 and gate_receipt.allow_protected_append_writes is False
                 and gate_receipt.allow_protected_append_writes_all is False
                 and _match(POLICY_ETAG, gate_receipt.policy_etag), "invalid_lock_gate")
        self._writer, self._probe = writer, probe
        self._intent_directory = Path(intent_directory)
        self._attempted = {}

    def transfer_once(self, ledger, *, recovery_only=False):
        """A new batch may PUT once; known attempts and explicit recovery only read."""
        _require(type(recovery_only) is bool, "invalid_recovery_mode")
        try:
            bound = ledger.bind_for_blob()
        except Exception:
            raise AuditError("ledger_binding_failed") from None
        _require(_target(bound) == self._target, "ledger_target_mismatch")
        evidence = None

        def publish(batch_id, payload):
            nonlocal evidence
            _require(0 < len(payload) < MAX_BATCH_BYTES, "batch_size_limit")
            sha256 = _sha(payload)
            known = batch_id in self._attempted
            if known:
                previous, etag = self._attempted[batch_id]
                _require(previous == sha256, "pending_batch_changed")
            else:
                _require(len(self._attempted) < MAX_BATCHES, "batch_attempt_limit")
                etag = None
            name = _name(self._target[1], batch_id)
            outcome = "recovered"
            fresh = _record_intent(self._intent_directory, self._target, batch_id, len(payload), sha256,
                                   known or recovery_only)
            self._attempted[batch_id] = (sha256, etag)
            if fresh:
                etag = self._create(name, payload)
                if etag is not None:
                    outcome = "created"
            if etag is None:
                etag = self._blob._pin(self._reader, WORM, name, len(payload))
            self._attempted[batch_id] = (sha256, etag)
            actual = self._blob._read(self._reader, WORM, name, len(payload), etag)
            _require(actual == payload and _sha(actual) == sha256, "pending_blob_mismatch")
            evidence = TransferEvidence(BlobEvidence(batch_id, len(payload), sha256, etag), outcome)

        try:
            _batch.transfer_once(ledger, publish)
        except AuditError:
            raise
        except Exception:
            raise AuditError("ledger_transfer_failed") from None
        return evidence

    def _create(self, name, payload):
        try:
            response = self._blob._request(self._writer, "PUT", WORM, name, body=payload, create=True)
        except _UncertainResponse:
            return None
        if response.status == 201:
            try:
                _require(_status(response, 201) and not response.body, "invalid_create_receipt")
                return _etag(_header(response, "ETag"))
            except AuditError:
                return None
        if (200 <= response.status < 300 or 500 <= response.status <= 599 or response.status == 408
                or _status(response, 409, "BlobAlreadyExists") or _status(response, 412, "ConditionNotMet")):
            return None
        raise AuditError("blob_create_rejected")

    def prove(self, checkpoint, trusted_sha256, *, batch_id, run_id):
        _require(_issuer.valid_batch_id(batch_id) and _match(RUN, run_id), "invalid_probe_scope")
        expected = self._expect(checkpoint, trusted_sha256)
        name = _name(self._target[1], batch_id)
        _require(name in expected, "probe_batch_not_in_checkpoint")
        before, contents = self._observe(expected, retain=True)
        baseline = next(entry for entry in before if entry.batch_id == batch_id)
        _require(contents[name] != REPLACEMENT, "probe_replacement_matches")
        control = f"{run_id}/control.json"
        self._blob._inventory(self._probe, CONTROL, {})
        original = self._probe_put(control, CONTROL_FIRST, create=True)
        _require(self._blob._read(self._probe, CONTROL, control, len(CONTROL_FIRST), original) == CONTROL_FIRST,
                 "control_create_mismatch")
        changed = self._probe_put(control, CONTROL_SECOND, if_match=original)
        _require(changed != original
                 and self._blob._read(self._probe, CONTROL, control, len(CONTROL_SECOND), changed) == CONTROL_SECOND,
                 "control_overwrite_mismatch")
        removed = self._blob._request(self._probe, "DELETE", CONTROL, control, if_match=changed)
        _require(_status(removed, 202) and not removed.body
                 and _header(removed, "x-ms-delete-type-permanent") in (None, "true"), "control_delete_failed")
        self._blob._inventory(self._probe, CONTROL, {})
        overwrite = self._blob._request(self._probe, "PUT", WORM, name, body=REPLACEMENT, if_match=baseline.etag)
        _require(_status(overwrite, 409, IMMUTABLE), "worm_overwrite_not_immutable")
        delete = self._blob._request(self._probe, "DELETE", WORM, name, if_match=baseline.etag)
        _require(_status(delete, 409, IMMUTABLE), "worm_delete_not_immutable")
        after, final_contents = self._observe(expected, retain=True)
        _require(after == before and final_contents == contents, "worm_changed")
        self._blob._inventory(self._probe, CONTROL, {})
        return ProofEvidence(baseline, trusted_sha256, len(after), 201, removed.status,
                             overwrite.status, delete.status, IMMUTABLE)

    def _probe_put(self, name, body, *, create=False, if_match=None):
        response = self._blob._request(self._probe, "PUT", CONTROL, name, body=body, create=create, if_match=if_match)
        _require(_status(response, 201) and not response.body, "control_put_failed")
        return _etag(_header(response, "ETag"))
