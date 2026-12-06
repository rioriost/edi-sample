"""One non-root P3 apply child with separately authorized DB and Blob read grants."""

from held_writer_leaf import HeldWriterLeaf
from ingest_apply import Outcome, Result, _APPLY_ERRORS, _typed
from watch import check
from writer_credential_channel import BlobReaderCredentialScope, _RAW_READER


class HeldApply(HeldWriterLeaf):
    """Prepare a pinned leaf after release. The caller still owns write admission."""

    def __init__(self, plan_raw, cfg, *, scope, blob_scope, preflight,
                 acquire_writer, acquire_blob_read, uid, cgroup, binary, binary_sha256, ca, work, enroll_leaf=None):
        check(isinstance(blob_scope, BlobReaderCredentialScope) and blob_scope.bound_to(scope)
              and callable(acquire_blob_read), "held-apply-scope")
        super().__init__(plan_raw, cfg, kind="apply", name="edi-p2-apply", scope=scope, preflight=preflight,
                         acquire_writer=acquire_writer, uid=uid, cgroup=cgroup,
                         binary=binary, binary_sha256=binary_sha256, ca=ca, work=work, enroll_leaf=enroll_leaf)
        self._blob_scope, self._acquire_blob_read = blob_scope, acquire_blob_read
        self._apply_args = (cfg["storage_account"], cfg["raw_reader_client_id"])

    def apply(self, key, *, deadline):
        lease = self._lease(key, deadline)
        db = self._writer_grant("db_client_id", lease)
        read_req = self._blob_scope.request(_RAW_READER, lease.until)
        blob = self._grant(lease, read_req, lambda: self._acquire_blob_read(read_req, preflight=self._preflight))
        with self._piped((*self._apply_args, key), self._work, lease, {"db": db, "blob": blob},
                         max_frame=33792) as (_, capture, limit):
            code, out, err = capture.finish(limit)
        if (code, out, err) == (0, b"apply=applied\n", b""):
            return Result("apply", key, Outcome.REPORTED_SUCCESS)
        sqlstate = _typed("apply", key, err, _APPLY_ERRORS) if code == 1 and not out else None
        check(sqlstate is not None, "held-apply-outcome-unknown")
        return Result("apply", key, Outcome.TYPED_ERROR, sqlstate=sqlstate)
