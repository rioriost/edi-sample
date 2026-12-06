#!/usr/bin/env python3
"""Build a self-verifying Run Command script from the fixed notice sample inputs."""

import base64
import gzip
import hashlib
import io
from pathlib import Path
import sys
import tarfile

from notice_guest import configuration, ddl, sql


FILES = (
    "labs/p3/audit-ddl/scripts/guest.py",
    "labs/p3/audit-ddl/scripts/notice_guest.py",
    "labs/p3/audit-ddl/scripts/statements.py",
    "labs/p3/audit/sql-queue/install.sql",
    "labs/p3/audit/sql_queue_notices.py",
    "labs/p3/audit/check_local_reconciliation_heartbeat.py",
    "labs/p3/audit/collect_local_reconciliation.py",
    "labs/p3/audit/evaluate_reconciliation.py",
    "labs/p3/audit/notice_poll_progress.py",
    "labs/p3/audit/read_local_reconciliation_notices.py",
    "labs/p3/audit/stage_local_reconciliation.py",
    "labs/p3/audit/transfer_reconciliation_notices.py",
    *sql.BODIES,
)


def build(config):
    configuration(config)
    if len(config) > 8192:
        raise ValueError("configuration too large")
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name in FILES:
            data = (ddl.ROOT / name).read_bytes()
            entry = tarfile.TarInfo(name)
            entry.mode, entry.size = 0o644, len(data)
            tar.addfile(entry, io.BytesIO(data))
    packed = gzip.compress(buffer.getvalue(), mtime=0)
    payload = base64.b64encode(packed).decode("ascii")
    conf = base64.b64encode(config).decode("ascii")
    return f"""#!/bin/bash
set -euo pipefail
umask 077
ulimit -c 0
/usr/bin/python3 -EsB - <<'PY'
import base64, hashlib, io, os, pathlib, subprocess, tarfile, tempfile
data = base64.b64decode({payload!r}, validate=True)
if hashlib.sha256(data).hexdigest() != {hashlib.sha256(packed).hexdigest()!r}:
    raise SystemExit("P3_NOTICE_SQL_FAIL stage=bundle")
with tempfile.TemporaryDirectory(prefix="edi-notice-bundle-", dir="/var/tmp") as tmp:
    root = pathlib.Path(tmp)
    config = root / "trial.json"
    config.write_bytes(base64.b64decode({conf!r}, validate=True))
    root.chmod(0o711)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        for item, name in zip(tar.getmembers(), {FILES!r}, strict=True):
            if not item.isfile() or item.name != name:
                raise SystemExit("P3_NOTICE_SQL_FAIL stage=bundle")
            out = root / name
            out.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            out.write_bytes(tar.extractfile(item).read())
            out.chmod(0o644)
            parent = out.parent
            while parent != root:
                parent.chmod(0o755)
                parent = parent.parent
    result = subprocess.run(["/usr/bin/python3", "-EsB", str(root / "labs/p3/audit-ddl/scripts/notice_guest.py"),
                             str(config)], timeout=240, env={{"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}})
    raise SystemExit(result.returncode)
PY
"""


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: notice_bundle.py CONFIG_JSON")
    sys.stdout.write(build(Path(sys.argv[1]).read_bytes()))
