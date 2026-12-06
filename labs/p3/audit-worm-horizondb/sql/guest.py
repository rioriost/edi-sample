#!/usr/bin/python3 -I
"""Root-only HorizonDB guest transport and fixed WORM SQL entrypoints."""

import binascii
import fcntl
import hashlib
import importlib.util
import json
import os
import re
import resource
import stat
import sys
from pathlib import Path

HERE = Path(__file__).absolute().parent
ROOT = HERE.parents[3]
CONFIG = Path("/etc/edi-horizondb-p3-audit-worm-db/sql-scope.json")
STATE_DIR = Path("/var/lib/edi-horizondb-p3-audit-worm-db/sql")
CA = Path("/etc/edi-horizondb-p3-ha-pitr/horizondb.pem")
PSQL = "/usr/lib/postgresql/16/bin/psql"
STARTED, VERIFIED, JOURNAL = "install.started.json", "install.verified.json", "install.stages.jsonl"
CODE = (HERE / "guest.py", HERE / "managed.py",
        ROOT / "labs/p3/audit-ddl/scripts/guest.py", ROOT / "labs/p3/audit-ddl/scripts/statements.py",
        ROOT / "labs/p3/audit/export/export_batch.py")
MAX_SQL_RESULT = 256 * 1024
MAX_JOURNAL = 64 * 1024


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(spec.loader.get_source(name), str(path), "exec"), module.__dict__)
    return module


def _trust_dir(path, *, private=False):
    for candidate in (*reversed(path.parents), path):
        info = candidate.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
                or info.st_mode & (0o077 if private and candidate == path else 0o022)):
            raise ValueError()


def _trusted_file(path, bound, *, private=False):
    _trust_dir(path.parent)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        raw = stream.read(bound + 1) if stat.S_ISREG(info.st_mode) else b""
        if (info.st_uid != 0 or info.st_mode & (0o077 if private else 0o022)
                or (private and info.st_nlink != 1) or not 0 < len(raw) <= bound):
            raise ValueError()
        return raw


if __name__ == "__main__":
    try:
        if os.geteuid() != 0 or not sys.flags.isolated:
            raise ValueError()
        for path in CODE:
            _trusted_file(path, 64 * 1024)
    except (OSError, ValueError):
        sys.exit("P3_WORM_SQL_FAIL stage=entrypoint")

managed = _load("_worm_managed_sql", HERE / "managed.py")
# The qualified DDL guest imports its sibling by the fixed name "statements".
# Resolve just that import without adding any search directories or modifying the shared guest.
_missing = object()
_previous = sys.modules.get("statements", _missing)
sys.modules["statements"] = managed._prior
try:
    _prior = _load("_qualified_ddl_guest", ROOT / "labs/p3/audit-ddl/scripts/guest.py")
finally:
    if _previous is _missing:
        del sys.modules["statements"]
    else:
        sys.modules["statements"] = _previous
_batch = _load("_worm_audit_batch", ROOT / "labs/p3/audit/export/export_batch.py")
Failure = _prior.Failure


def _encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")


def _config():
    try:
        config = _prior.parse_json(_trusted_file(CONFIG, 8192, private=True))
        if type(config) is not dict or set(config) != set(managed.FIELDS):
            raise ValueError()
        return managed._config(config)
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        raise Failure("sealed-scope") from None


def _seal(guest):
    try:
        for asset in managed.ASSETS:
            _trusted_file(ROOT / asset, 32768)
        _, stamp, bodies = managed._prepare(guest, ROOT)
        hashes = [hashlib.sha256(_trusted_file(path, 64 * 1024)).hexdigest() for path in CODE]
        return hashlib.sha256(_encoded([stamp, *hashes])).hexdigest(), bodies[-2]
    except (OSError, ValueError, managed.Failure):
        raise Failure("sealed-assets") from None


def _state():
    try:
        _trust_dir(STATE_DIR, private=True)
        fd = os.open(STATE_DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        info = os.fstat(fd)
        if info.st_uid != 0 or info.st_mode & 0o077:
            os.close(fd)
            raise ValueError()
        return fd
    except (OSError, ValueError):
        raise Failure("state-directory") from None


def _create(fd, name, data):
    with os.fdopen(os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=fd), "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    os.fsync(fd)


def _read(fd, name, bound=1024):
    with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd), "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077 or info.st_nlink != 1):
            raise ValueError()
        raw = stream.read(bound + 1)
        if not raw or len(raw) > bound:
            raise ValueError()
        return raw


def _journal(fd, stage, outcome, error=None):
    try:
        payload = {"stage": stage, "outcome": outcome}
        if error is not None:
            payload["error"] = _diagnostic(error)
        with os.fdopen(os.open(JOURNAL, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK,
                              dir_fd=fd), "ab") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077
                    or info.st_nlink != 1 or info.st_size >= MAX_JOURNAL):
                raise ValueError()
            stream.write(_encoded(payload))
            stream.flush()
            os.fsync(stream.fileno())
    except (OSError, ValueError):
        raise Failure(stage, reason="journal") from None


def _diagnostic(error):
    def safe(value):
        return isinstance(value, str) and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", value)

    valid = isinstance(error, (Failure, managed.Failure))
    stage = error.stage if valid and safe(error.stage) else "guest"
    result = {"stage": stage}
    if valid and error.reason and safe(error.reason):
        result["reason"] = error.reason
    if valid and error.sqlstate and re.fullmatch(r"[A-Z0-9]{5}", error.sqlstate):
        result["sqlstate"] = error.sqlstate
    if valid and error.cleanup:
        result["cleanup"] = [s for s in error.cleanup if safe(s)]
    return result


class Guest(_prior.Guest):
    """Trusted adapter for managed.py; each call uses a separate, bounded connection."""

    def __init__(self, config, *, state_fd=None, runtime=False):
        super().__init__(config)
        self._state_fd = state_fd
        self._runtime = runtime
        self._connected = False

    def connect(self):
        try:
            _trust_dir(Path(PSQL).parent)
            binary = os.stat(PSQL, follow_symlinks=False)
            if not stat.S_ISREG(binary.st_mode) or binary.st_uid != 0 or binary.st_mode & 0o022:
                raise ValueError()
            _trust_dir(CA.parent)
            _prior.check_ca(_prior.read_root_file(CA, 16384, private=False))
            status, version, _ = self.run("dependencies", [PSQL, "--version"], timeout=3)
            if status or not re.fullmatch(rb"psql \(PostgreSQL\) 16\.[0-9]+[^\r\n]*\n", version):
                raise ValueError()
        except (OSError, ValueError, binascii.Error):
            raise Failure("dependencies") from None
        status, stdout, _ = self.run("private-dns", ["/usr/bin/getent", "ahostsv4", self.config["writer"]],
                                     timeout=5, cap=4096)
        addresses = {line.split()[0] for line in stdout.splitlines() if line.strip()}
        if status or addresses != {self.config["private_endpoint_ipv4"].encode("ascii")}:
            raise Failure("private-dns")
        self._connected = True

    def _query(self, stage, label, script, database, read_only, rows, cleanup):
        if (not self._connected or label not in managed.LOGIN or database not in ("postgres", managed.DB)
                or (database == "postgres" and label != "bootstrap")
                or (self._runtime and (label not in ("exporter", "reconciler", "checkpoint") or database != managed.DB))):
            raise Failure(stage, reason="actor-scope")
        if label not in self.tokens:
            self.tokens[label] = self.get_token(label)
        role = managed.LOGIN[label]
        env = {
            **_prior.BASE_ENV, "PGHOST": self.config["writer"], "PGHOSTADDR": self.config["private_endpoint_ipv4"],
            "PGDATABASE": database, "PGPORT": "5432", "PGUSER": role, "PGPASSWORD": self.tokens[label],
            "PGSSLMODE": "verify-full", "PGSSLROOTCERT": str(CA), "PGSSLMINPROTOCOLVERSION": "TLSv1.3",
            "PGSSLMAXPROTOCOLVERSION": "TLSv1.3", "PGGSSENCMODE": "disable", "PGCONNECT_TIMEOUT": "3",
            "PGTARGETSESSIONATTRS": "primary", "PGREQUIREAUTH": "password",
            "PGCLIENTENCODING": "UTF8", "PGAPPNAME": "p3-audit-worm-db",
            "PGPASSFILE": "/nonexistent/no-password-file", "PGSSLCERT": "/nonexistent/no-client-cert",
            "PGSSLKEY": "/nonexistent/no-client-key", "PGOPTIONS": _prior.PG_OPTIONS,
        }
        if read_only:
            env["PGOPTIONS"] += " -c default_transaction_read_only=on"
        status, stdout, stderr = self.run(
            stage, [PSQL, "-X", "-w", "-qAt", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose", "-f", "-"],
            env=env, data=("\\conninfo\n" + script).encode("ascii"), timeout=16,
            cap=MAX_SQL_RESULT if self._runtime else _prior.OUTPUT_BOUND, cleanup=cleanup)
        if status:
            states = set(_prior.STATE.findall(stderr))
            raise Failure(stage, reason="postgres" if states or status == 3 else "connection-or-client",
                          sqlstate=next(iter(states)).decode("ascii") if len(states) == 1 else None)
        expected = f'You are connected to database "{database}" as user "{role}" '.encode("ascii")
        if not stdout.startswith(expected):
            raise Failure(stage, reason="session-attestation")
        return _prior.results(stage, stdout, rows)

    def sql(self, stage, label, script, *, database, read_only, rows, cleanup):
        logging_error = None
        if self._state_fd is not None:
            try:
                _journal(self._state_fd, stage, "begin")
            except Failure as error:
                if not cleanup:
                    raise
                logging_error = error
        try:
            response = self._query(stage, label, script, database, read_only, rows, cleanup)
        except BaseException as error:
            if self._state_fd is not None:
                try:
                    _journal(self._state_fd, stage, "failed", error)
                except Failure:
                    pass
            raise
        if self._state_fd is not None:
            _journal(self._state_fd, stage, "completed")
        if logging_error is not None:
            raise logging_error
        return response


def _target(value, config):
    try:
        account, uid = _batch.blob_target(value)
        if account != config["blob_account"]:
            raise ValueError()
        return {"account": account, "ledgerId": uid}
    except (_batch.ExportError, ValueError, KeyError, TypeError):
        raise Failure("ledger-binding") from None


def _install():
    guest = Guest(_config())
    seal, _ = _seal(guest)
    fd = _state()
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            for name in (VERIFIED, JOURNAL):
                try:
                    os.stat(name, dir_fd=fd, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                raise FileExistsError()
            started = {"schemaVersion": 1, "seal": seal}
            _create(fd, STARTED, _encoded(started))
            _create(fd, JOURNAL, b"")
        except OSError:
            raise Failure("install-reservation", reason="existing-or-unavailable") from None
        guest._state_fd = fd
        try:
            _journal(fd, "connect", "begin")
            guest.connect()
            _journal(fd, "connect", "completed")
            target = _target(managed.install(guest, ROOT), guest.config)
            if _seal(guest)[0] != seal:
                raise Failure("sealed-assets", reason="changed")
            _create(fd, VERIFIED, _encoded({**started, "target": target}))
            _journal(fd, "install", "verified")
            return target
        except BaseException as error:
            try:
                _journal(fd, "install", "failed", error)
            except Failure:
                pass
            raise
    finally:
        guest.tokens.clear()
        os.close(fd)


class Installed:
    """Narrow SQL operations for an already verified WORM target."""

    def __init__(self, guest, target, observer):
        self._guest, self._target, self._observer = guest, target, observer
        self._bound, self._failed, self._pending = False, False, None
        self._claims = 0

    def _one(self, stage, label, statement, *, read_only=True):
        value, = managed._sql(self._guest, stage, label, statement, read_only=read_only, rows=1)
        return value

    def bind_for_blob(self):
        if self._failed or self._pending is not None:
            raise Failure("ledger-binding", reason="unresolved-claim")
        self._bound = False
        value = self._one("exporter-binding", "exporter",
                          managed.READ + "SELECT edi_p3_audit_export.blob_target();\n" + managed.COMMIT)
        if _target(value, self._guest.config) != self._target:
            raise Failure("ledger-binding", reason="unexpected-target")
        self._bound = True
        return dict(self._target)

    def _mutation(self, stage, statement):
        # Fence the live destination in the same transaction, before touching the ledger.
        binding = ("edi_p3_audit_export.blob_target() = jsonb_build_object("
                   f"'account', {managed.literal(self._target['account'])}, "
                   f"'ledgerId', {managed.literal(self._target['ledgerId'])})")
        try:
            return self._one(stage, "exporter", "BEGIN ISOLATION LEVEL READ COMMITTED;\n"
                             + managed.guard("pg_try_advisory_xact_lock(3041702)")
                             + managed.guard(binding) + statement + managed.COMMIT, read_only=False)
        except BaseException:
            self._failed = True
            raise

    def claim(self):
        if not self._bound or self._failed or self._pending is not None or self._claims >= 32:
            raise Failure("exporter-claim", reason="unbound-or-unresolved")
        self._claims += 1
        value = self._mutation("exporter-claim", f"SELECT edi_p3_audit_export.claim_batch({_batch.MAX_RECORDS});\n")
        if value is not None:
            try:
                batch_id, body = _batch.encode_batch(value)
                self._pending = (batch_id, hashlib.sha256(body).hexdigest())
            except (_batch.ExportError, TypeError, ValueError):
                self._failed = True
                raise Failure("exporter-claim", reason="result-shape") from None
        return value

    def acknowledge(self, batch_id, digest):
        if self._failed or type(batch_id) is not int or type(digest) is not str or (batch_id, digest) != self._pending:
            raise Failure("exporter-mark", reason="not-current-claim")
        self._pending = None
        marked = self._mutation("exporter-mark",
                                f"SELECT to_json(edi_p3_audit_export.mark_verified({batch_id}, {managed.literal(digest)}));\n")
        if marked is not True:
            self._failed = True
        return marked is True

    def observe(self):
        value = self._one("checkpoint-observation", "checkpoint", self._observer)
        if (type(value) is not dict or set(value) != {"schemaVersion", "targets", "source", "batches", "memberships"}
                or type(value["schemaVersion"]) is not int or value["schemaVersion"] != 1
                or value["targets"] != [self._target]
                or any(type(value[key]) is not list for key in ("source", "batches", "memberships"))):
            raise Failure("checkpoint-observation", reason="unexpected-target-or-shape")
        return value

    def reconciliation_health(self):
        self.observe()
        return self._one("reconciliation-health", "reconciler",
                         managed.READ + "SELECT edi_p3_audit_export.reconciliation_health();\n" + managed.COMMIT)


def open_installed():
    """Open scoped operations only after a same-input verified local install receipt."""
    if os.geteuid() != 0:
        raise Failure("entrypoint")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    guest = Guest(_config(), runtime=True)
    seal, observer = _seal(guest)
    fd = _state()
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            started, verified = (_prior.parse_json(_read(fd, name)) for name in (STARTED, VERIFIED))
            journal = _read(fd, JOURNAL, MAX_JOURNAL)
            if not journal.endswith(b"\n") or _prior.parse_json(journal.splitlines()[-1]) != {
                "stage": "install", "outcome": "verified"
            }:
                raise ValueError()
            if (type(started) is not dict or started != {"schemaVersion": 1, "seal": seal}
                    or type(started["schemaVersion"]) is not int
                    or type(verified) is not dict or set(verified) != {"schemaVersion", "seal", "target"}
                    or type(verified["schemaVersion"]) is not int
                    or verified["schemaVersion"] != 1 or verified["seal"] != seal):
                raise ValueError()
            target = _target(verified["target"], guest.config)
        except (OSError, ValueError, TypeError, KeyError, RecursionError):
            raise Failure("install-receipt", reason="missing-or-mismatched") from None
    finally:
        os.close(fd)
    guest.connect()
    return Installed(guest, target, observer)


def main(argv):
    try:
        if os.geteuid() != 0 or not sys.flags.isolated or argv not in (["install"], ["observe"]):
            raise Failure("arguments")
        os.umask(0o077)
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        if argv == ["install"]:
            result = {"status": "verified", "target": _install()}
        else:
            result = open_installed().observe()
        sys.stdout.buffer.write(_encoded(result))
        return 0
    except (Exception, KeyboardInterrupt) as error:
        sys.stderr.buffer.write(_encoded({"status": "failed", **_diagnostic(error)}))
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
