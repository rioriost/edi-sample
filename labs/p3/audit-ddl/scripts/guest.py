#!/usr/bin/python3
"""Bounded private HorizonDB managed audit DDL verification."""

import base64
import binascii
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import resource
import selectors
import stat
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import urlencode

import statements as sql

ROOT = Path(__file__).resolve().parents[4]
PSQL = "/usr/lib/postgresql/16/bin/psql"
CA = "/etc/edi-horizondb-p3-ha-pitr/horizondb.pem"
LOCK = "/run/lock/edi-horizondb-p3-audit-ddl.lock"
AUDIENCE = "https://ossrdbms-aad.database.windows.net"
SUBNET = ipaddress.IPv4Network("10.65.0.64/26")
FQDN = re.compile(r"azhdp3ddl[a-z0-9]{13}\.rw\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
                  r"\.japaneast\.horizondb\.azure\.com")
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
ZERO_UUID = "00000000-0000-0000-0000-000000000000"
CERT = re.compile(rb"-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=\r\n]+)-----END CERTIFICATE-----")
PINS = {
    "c741f70f4b2a8d88bf2e71c14122ef53ef10eba0cfa5e64cfa20f418853073e0",
    "cb3ccbb76031e5e0138f8dd39a23f9de47ffc35e43c1144cea27d46a5ab1cb5f",
}
BASE_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "HOME": "/nonexistent"}
PG_OPTIONS = ("-c search_path=pg_catalog,pg_temp -c statement_timeout=5000 -c lock_timeout=1500"
              " -c idle_in_transaction_session_timeout=5000 -c client_min_messages=warning"
              " -c synchronous_commit=on -c default_transaction_isolation=read\\ committed")
TLS13 = re.compile(r"SSL connection \(protocol: TLSv1\.3, cipher: [A-Za-z0-9_-]+, compression: off"
                   r"(?:, ALPN: [a-z0-9-]+)?\)")
STATE = re.compile(rb"(?m)^(?:psql:<stdin>:[0-9]+: )?(?:ERROR|FATAL|PANIC):\s+([0-9A-Z]{5}):")
MAX_RUN = 180
OUTPUT_BOUND = 16384


class Failure(Exception):
    def __init__(self, stage, *, reason=None, sqlstate=None):
        super().__init__(stage)
        self.stage, self.reason, self.sqlstate = stage, reason, sqlstate
        self.cleanup = []


class OutputLimit(Exception):
    pass


def parse_json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError()
            result[key] = value
        return result

    def invalid(_value):
        raise ValueError()

    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)


def valid_uuid(value):
    return isinstance(value, str) and UUID.fullmatch(value) and value != ZERO_UUID


def read_root_file(path, bound, *, private):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & (0o077 if private else 0o022):
            raise ValueError()
        data = stream.read(bound + 1)
        if not data or len(data) > bound:
            raise ValueError()
        return data


def config_from_json(raw):
    config = parse_json(raw)
    if not isinstance(config, dict) or set(config) - {"writer", "private_endpoint_ipv4", "tenant_id", "identities", "phase"}:
        raise ValueError()
    writer, address, tenant, identities = (config[key] for key in ("writer", "private_endpoint_ipv4", "tenant_id", "identities"))
    if (not isinstance(writer, str) or not FQDN.fullmatch(writer) or not isinstance(address, str)
            or not valid_uuid(tenant) or not isinstance(identities, dict) or set(identities) != set(sql.LABELS)):
        raise ValueError()
    ip = ipaddress.IPv4Address(address)
    # Azure reserves the first four and last addresses of this IPv4 subnet.
    if not ip in SUBNET or str(ip) != address or not 4 <= int(ip) - int(SUBNET.network_address) < 63:
        raise ValueError()
    used = {tenant}
    for pair in identities.values():
        if not isinstance(pair, dict) or set(pair) != {"client_id", "object_id"}:
            raise ValueError()
        for value in pair.values():
            if not valid_uuid(value) or value in used:
                raise ValueError()
            used.add(value)
    phase = config.setdefault("phase", "preflight")
    if phase not in ("preflight", "apply"):
        raise ValueError()
    return config


def check_ca(raw):
    certificates = CERT.findall(raw)
    if len(certificates) != 2 or CERT.sub(b"", raw).strip():
        raise ValueError()
    pins = {hashlib.sha256(base64.b64decode(b"".join(item.splitlines()), validate=True)).hexdigest()
            for item in certificates}
    if pins != PINS:
        raise ValueError()


def bounded(argv, *, env=BASE_ENV, data=b"", timeout, cap=OUTPUT_BOUND):
    deadline = time.monotonic() + timeout
    with subprocess.Popen(argv, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as process, selectors.DefaultSelector() as selector:
        outputs = [bytearray(), bytearray()]
        for stream, index in ((process.stdout, 0), (process.stderr, 1)):
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, selectors.EVENT_READ, index)
        offset = 0
        if data:
            os.set_blocking(process.stdin.fileno(), False)
            selector.register(process.stdin, selectors.EVENT_WRITE)
        else:
            process.stdin.close()
        try:
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(argv[0], timeout)
                for key, _ in selector.select(remaining):
                    if key.data is None:
                        try:
                            offset += os.write(key.fd, data[offset:offset + 4096])
                        except BlockingIOError:
                            continue
                        except BrokenPipeError:
                            offset = len(data)
                        if offset == len(data):
                            selector.unregister(key.fileobj)
                            key.fileobj.close()
                    else:
                        try:
                            chunk = os.read(key.fd, 4096)
                        except BlockingIOError:
                            continue
                        if not chunk:
                            selector.unregister(key.fileobj)
                            continue
                        outputs[key.data].extend(chunk)
                        if len(outputs[0]) + len(outputs[1]) > cap:
                            raise OutputLimit()
            status = process.wait(timeout=max(0, deadline - time.monotonic()))
        except BaseException:
            if process.poll() is None:
                process.kill()
            raise
        return status, bytes(outputs[0]), bytes(outputs[1])


def token_from_imds(raw, identity, tenant, *, now, audience=AUDIENCE):
    if len(raw) > 32768:
        raise ValueError()
    response = parse_json(raw)
    token = response["access_token"]
    if (not isinstance(token, str) or not 0 < len(token) <= 16000
            or str(response["token_type"]).lower() != "bearer"
            or not re.fullmatch(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){2}", token)):
        raise ValueError()
    payload = token.split(".")[1]
    claims = parse_json(base64.b64decode(payload + "=" * (-len(payload) % 4), altchars=b"-_", validate=True))
    apps = [claims[key] for key in ("appid", "azp") if key in claims]
    if (claims["aud"] != audience or claims["tid"] != tenant or claims["oid"] != identity["object_id"]
            or not apps or any(app != identity["client_id"] for app in apps)
            or ("idtyp" in claims and claims["idtyp"] != "app")
            or type(claims["exp"]) is not int or claims["exp"] <= now + MAX_RUN + 30
            or ("nbf" in claims and (type(claims["nbf"]) is not int or claims["nbf"] > now))):
        raise ValueError()
    return token


class Guest:
    def __init__(self, config, *, deadline=None):
        self.config = config
        self.deadline = time.monotonic() + MAX_RUN if deadline is None else deadline
        self.tokens = {}

    def run(self, stage, argv, *, timeout, env=BASE_ENV, data=b"", cap=OUTPUT_BOUND, cleanup=False):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0 and not cleanup:
            raise Failure(stage, reason="deadline")
        try:
            return bounded(argv, env=env, data=data, timeout=timeout if cleanup else min(timeout, remaining), cap=cap)
        except subprocess.TimeoutExpired:
            raise Failure(stage, reason="timeout") from None
        except OutputLimit:
            raise Failure(stage, reason="output-bound") from None
        except OSError:
            raise Failure(stage, reason="client") from None

    def connect(self):
        try:
            binary = os.stat(PSQL, follow_symlinks=False)
            if not stat.S_ISREG(binary.st_mode) or binary.st_uid != 0 or binary.st_mode & 0o022:
                raise ValueError()
            check_ca(read_root_file(CA, 16384, private=False))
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
        self.tokens = {label: self.get_token(label) for label in sql.LABELS}

    def get_token(self, label):
        return self.acquire_token("imds-" + label, self.config["identities"][label], AUDIENCE)

    def acquire_token(self, stage, identity, audience):
        query = urlencode({"api-version": "2018-02-01", "resource": audience, "client_id": identity["client_id"]})
        status, raw, _ = self.run(stage, [
            "/usr/bin/curl", "--disable", "--silent", "--fail", "--noproxy", "*", "--proto", "=http",
            "--connect-timeout", "3", "--max-time", "8", "--max-filesize", "32768", "--header", "Metadata: true",
            "http://169.254.169.254/metadata/identity/oauth2/token?" + query,
        ], timeout=9, cap=32768)
        try:
            if status:
                raise ValueError()
            return token_from_imds(raw, identity, self.config["tenant_id"], now=time.time(), audience=audience)
        except (ValueError, KeyError, TypeError, binascii.Error, RecursionError):
            raise Failure(stage, reason="claims") from None

    def sql_environment(self, label, *, database=sql.DB, read_only=False):
        env = {
            **BASE_ENV, "PGHOST": self.config["writer"], "PGHOSTADDR": self.config["private_endpoint_ipv4"],
            "PGDATABASE": database, "PGPORT": "5432", "PGUSER": sql.LOGIN[label], "PGPASSWORD": self.tokens[label],
            "PGSSLMODE": "verify-full", "PGSSLROOTCERT": CA, "PGSSLMINPROTOCOLVERSION": "TLSv1.3",
            "PGSSLMAXPROTOCOLVERSION": "TLSv1.3", "PGGSSENCMODE": "disable", "PGCONNECT_TIMEOUT": "3",
            "PGTARGETSESSIONATTRS": "primary", "PGCLIENTENCODING": "UTF8", "PGAPPNAME": "p3-audit-ddl",
            "PGPASSFILE": "/nonexistent/no-password-file", "PGSSLCERT": "/nonexistent/no-client-cert",
            "PGSSLKEY": "/nonexistent/no-client-key",
            "PGOPTIONS": PG_OPTIONS,
        }
        if read_only:
            env["PGOPTIONS"] += " -c default_transaction_read_only=on"
        return env

    def sql(self, stage, label, script, *, database=sql.DB, read_only=False, rows=0, cleanup=False,
            variables=()):
        data = ("\\conninfo\n" + sql.session(label, database) + script).encode("ascii")
        command = [PSQL, "-X", "-w", "-qAt", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose"]
        for key, value in variables:
            command.extend(("-v", f"{key}={value}"))
        status, stdout, stderr = self.run(
            stage, [*command, "-f", "-"], env=self.sql_environment(label, database=database, read_only=read_only),
            data=data, timeout=16, cleanup=cleanup,
        )
        if status:
            states = set(STATE.findall(stderr))
            raise Failure(stage, reason="postgres" if states or status == 3 else "connection-or-client",
                          sqlstate=next(iter(states)).decode("ascii") if len(states) == 1 else None)
        return results(stage, stdout, rows)


def results(stage, stdout, rows):
    try:
        lines = stdout.decode("ascii").splitlines()
        if (len(lines) < 2 or not lines[0].startswith("You are connected to database ")
                or not TLS13.fullmatch(lines[1])):
            raise Failure(stage, reason="tls-attestation")
        if len(lines) != rows + 2:
            raise ValueError()
        return [parse_json(line) for line in lines[2:]]
    except (ValueError, RecursionError):
        raise Failure(stage, reason="result-shape") from None


def stage_guard(guest, stage, predicate, *, database="postgres"):
    guest.sql(stage, "bootstrap", sql.READ + sql.guard(predicate) + sql.COMMIT,
              database=database, read_only=True)


def preflight(guest, stamp):
    stage_guard(guest, "bootstrap-capabilities", "current_setting('transaction_read_only') = 'on'")
    stage_guard(guest, "principal-api", sql.API)
    fresh, = guest.sql(
        "database-state", "bootstrap", sql.READ + f"SELECT to_json(({sql.FRESH}));\n" + sql.COMMIT,
        database="postgres", read_only=True, rows=1)
    if type(fresh) is not bool:
        raise Failure("database-state", reason="result-shape")
    stage_guard(guest, "principal-bindings", sql.bindings(guest.config, fresh=fresh))
    if not fresh:
        stage_guard(guest, "database-provenance", sql.database_attestation(stamp))
        stage_guard(guest, "installed-memberships", sql.memberships(configured=True, leased=False), database=sql.DB)
        stage_guard(guest, "installed-objects", sql.shape(leased=False), database=sql.DB)
    return fresh


def install(guest, stamp, bodies, *, fresh):
    if fresh:
        guest.sql("principal-registration", "bootstrap", sql.registration(guest.config), database="postgres")
        guest.sql("database-create", "bootstrap", sql.create_database(guest.config, stamp), database="postgres")
        guest.sql("manager-runtime-grants", "manager", sql.configure_members(stamp))

    def lease(actor, kind, statement):
        primary = None
        try:
            guest.sql(kind + "-acquire", actor, statement(stamp, True))
            if actor == "bootstrap":
                lease("manager", "owner-lease", sql.role_lease)
            else:
                guest.sql("installer-first-ddl" if fresh else "installer-repeat-ddl",
                          "installer", sql.install(stamp, bodies, fresh=fresh))
        except Failure as error:
            primary = error
            raise
        finally:
            try:
                guest.sql(kind + "-release", actor, statement(stamp, False), cleanup=True)
            except Failure as error:
                if primary is None:
                    raise
                primary.cleanup.append(error.stage)

    lease("bootstrap", "database-lease", sql.database_lease)
    stage_guard(guest, "post-ddl-memberships", sql.memberships(configured=True, leased=False), database=sql.DB)
    stage_guard(guest, "post-ddl-objects", sql.shape(leased=False), database=sql.DB)


def health(guest, source, unassigned, pending, verified):
    result, = guest.sql("reconciliation", "reconciler", sql.READ + sql.HEALTH + sql.COMMIT, read_only=True, rows=1)
    expected = {"schemaVersion": 1, "sourceEvents": source, "unassignedEvents": unassigned,
                "pendingEvents": pending, "verifiedEvents": verified, "inconsistentEvents": 0,
                "orphanedAssignments": 0, "inconsistentBatches": 0}
    if not isinstance(result, dict) or set(result) != {*expected, "oldestUnverifiedEventAtUtc"} or any(
        type(result[key]) is not int or result[key] != value for key, value in expected.items()
    ):
        raise Failure("reconciliation", reason="unexpected-health")
    when = result["oldestUnverifiedEventAtUtc"]
    if ((unassigned or pending) and not utc(when)) or (not (unassigned or pending) and when is not None):
        raise Failure("reconciliation", reason="unexpected-health")
    return result


def utc(value):
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z", value, re.ASCII):
        return False
    try:
        datetime.fromisoformat(value[:-1])
        return True
    except ValueError:
        return False


def tenant(guest, label, *, insert):
    digest = hashlib.sha256(("p3-audit-ddl-synthetic-" + label).encode("ascii")).hexdigest()
    result, = guest.sql("runtime-" + label, label, sql.tenant_row(label, digest, insert=insert),
                        read_only=not insert, rows=1)
    expected = {"tenant_id": sql.LOGIN[label], "agreement_id": "order-v1", "message_key": "p3-audit-ddl-" + label,
                "event": "received", "actor_role": sql.LOGIN[label], "message_sha256": digest}
    if (not isinstance(result, dict) or set(result) != {*expected, "occurred_at"} or not utc(result["occurred_at"])
            or any(result[key] != value for key, value in expected.items())):
        raise Failure("runtime-" + label, reason="unexpected-row")
    return result


def batch_digest(batch, expected_row, expected_id):
    if (not isinstance(batch, dict) or set(batch) != {"batchId", "records"} or type(batch["batchId"]) is not int
            or batch["batchId"] != expected_id or batch["records"] != [expected_row]):
        raise Failure("export-claim", reason="unexpected-batch")
    # Match the existing audit exporter canonical bytes, including the final LF.
    return hashlib.sha256((json.dumps(batch, separators=(",", ":"), sort_keys=True) + "\n").encode("ascii")).hexdigest()


def claim(guest, expected_row, expected_id):
    batch, = guest.sql("export-claim", "exporter", sql.CLAIM, rows=1)
    return batch_digest(batch, expected_row, expected_id)


def mark(guest, digest, *, expect):
    result, = guest.sql("export-mark", "exporter", sql.mark(1, digest), rows=1)
    if result is not expect:
        raise Failure("export-mark", reason="unexpected-digest-state")


def existing_state(guest):
    health_before = health(guest, 2, 0, 1, 1)
    a = tenant(guest, "tenant-a", insert=False)
    b = tenant(guest, "tenant-b", insert=False)
    pending = claim(guest, b, 2)
    verified = batch_digest({"batchId": 1, "records": [a]}, a, 1)
    mark(guest, verified, expect=True)
    mark(guest, "0" * 64, expect=False)
    return health_before, verified, pending


def apply(guest, stamp, bodies, *, fresh):
    if fresh:
        install(guest, stamp, bodies, fresh=True)
        health(guest, 0, 0, 0, 0)
        a = tenant(guest, "tenant-a", insert=True)
        health(guest, 1, 1, 0, 0)
        digest = claim(guest, a, 1)
        health(guest, 1, 0, 1, 0)
        mark(guest, digest, expect=True)
        health(guest, 1, 0, 0, 1)
        b = tenant(guest, "tenant-b", insert=True)
        health(guest, 2, 1, 0, 1)
        claim(guest, b, 2)
    before = existing_state(guest)
    install(guest, stamp, bodies, fresh=False)
    for label in sql.LABELS[1:]:
        guest.sql("denial-" + label, label, sql.negatives(label))
    if existing_state(guest) != before:
        raise Failure("same-input-reapply", reason="state-changed")


def take_lock():
    fd = os.open(LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise ValueError()
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def main(argv):
    try:
        if len(argv) != 1 or not os.path.isabs(argv[0]) or os.geteuid() != 0:
            raise Failure("arguments")
        os.umask(0o077)
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        try:
            config = config_from_json(read_root_file(argv[0], 8192, private=True))
        except (ValueError, KeyError, OSError, TypeError, RecursionError):
            raise Failure("config") from None
        try:
            digest, bodies = sql.load_bodies(ROOT)
        except (OSError, ValueError):
            raise Failure("sql-bodies") from None
        stamp = "p3-audit-ddl-v1:" + hashlib.sha256(json.dumps(
            {key: value for key, value in config.items() if key != "phase"} | {"sql": digest},
            sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()
        try:
            lock = take_lock()
        except (OSError, ValueError):
            raise Failure("guest-lock") from None
        with lock:
            guest = Guest(config)
            guest.connect()
            fresh = preflight(guest, stamp)
            print(f"P3_AUDIT_DDL_PREFLIGHT_PASS state={'fresh' if fresh else 'installed'} identities=7 tls=1.3", flush=True)
            if config["phase"] == "apply":
                apply(guest, stamp, bodies, fresh=fresh)
                print("P3_AUDIT_DDL_APPLY_PASS verified=1 pending=1 reapply=preserved", flush=True)
        return 0
    except Failure as error:
        evidence = f" reason={error.reason}" if error.reason else ""
        if error.sqlstate:
            evidence += f" sqlstate={error.sqlstate}"
        if error.cleanup:
            evidence += f" cleanup={','.join(error.cleanup)}"
        print(f"P3_AUDIT_DDL_FAIL stage={error.stage}{evidence}", flush=True)
    except (Exception, KeyboardInterrupt):
        print("P3_AUDIT_DDL_FAIL stage=guest", flush=True)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
