#!/usr/bin/python3
"""Private SQL-only fixture for the isolated P3 HorizonDB HA/PITR drill."""

import argparse
import base64
import binascii
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import resource
import stat
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from urllib.parse import urlencode

BOOTSTRAP = "id-edi-horizondb-p3-ha-pitr-bootstrap"
AUDIENCE = "https://ossrdbms-aad.database.windows.net"
CA = "/etc/edi-horizondb-p3-ha-pitr/horizondb.pem"
PSQL = "/usr/lib/postgresql/16/bin/psql"
LOCK = "/run/lock/edi-horizondb-p3-ha-pitr.lock"
PINS = {
    "c741f70f4b2a8d88bf2e71c14122ef53ef10eba0cfa5e64cfa20f418853073e0",
    "cb3ccbb76031e5e0138f8dd39a23f9de47ffc35e43c1144cea27d46a5ab1cb5f",
}
BASE_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "HOME": "/nonexistent"}
PE_SUBNET = ipaddress.IPv4Network("10.65.0.64/26")
FQDN = r"{prefix}[a-z0-9]{{13}}\.rw\.[a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])?\.japaneast\.horizondb\.azure\.com"
UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
SECONDS = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
SQL_LIMIT = 8
MAX_START_DELAY = 180
CADENCE = 1
MAX_OPERATIONS = 300
SQLSTATE = re.compile(r"^(?:ERROR|FATAL|PANIC):\s+([0-9A-Z]{5}):")
TRANSIENT_SQLSTATES = {"08000", "08001", "08003", "08006", "08007", "57P01", "57P02", "57P03"}
TRANSPORT_ERRORS = (
    "timeout expired", "connection timed out", "connection refused",
    "connection reset by peer", "server closed the connection unexpectedly",
    "ssl syscall error: eof detected", "ssl syscall error: connection reset by peer",
    "ssl syscall error: connection refused", "ssl syscall error: connection timed out",
    "ssl error: unexpected eof while reading",
    "could not receive data from server: connection reset by peer",
    "could not send data to server: broken pipe", "could not send data to server: connection reset by peer",
    "fatal:  the database system is starting up", "fatal:  the database system is shutting down",
    "fatal:  the database system is in recovery mode",
    "fatal:  terminating connection due to administrator command",
)


class FixtureError(Exception):
    def __init__(self, step, evidence=None):
        super().__init__(step)
        self.step = step
        self.evidence = evidence or {}


class TransientSQL(FixtureError):
    def __init__(self, uncertain):
        super().__init__("sql-transient")
        self.uncertain = uncertain


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise FixtureError("arguments")


def valid_uuid(value):
    return isinstance(value, str) and bool(re.fullmatch(UUID, value)) and value != str(uuid.UUID(int=0))


def valid_endpoint(fqdn, address, *, target=False):
    prefix = "azhdp3restore" if target else "azhdp3ha"
    if not isinstance(fqdn, str) or not re.fullmatch(FQDN.format(prefix=prefix), fqdn):
        return False
    try:
        ip = ipaddress.IPv4Address(address)
        return isinstance(address, str) and str(ip) == address and ip in PE_SUBNET and ip not in (
            PE_SUBNET.network_address, PE_SUBNET.broadcast_address
        )
    except ValueError:
        return False


def utc(value, *, whole=False):
    pattern = SECONDS + ("Z" if whole else r"\.[0-9]{6}Z")
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        raise ValueError()
    return datetime.fromisoformat(value[:-1] + "+00:00")


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def read_root_file(path, limit, *, private=False):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & (0o077 if private else 0o022):
            raise ValueError()
        data = stream.read(limit + 1)
        if not data or len(data) > limit:
            raise ValueError()
        return data


def check_ca(data):
    pem = rb"-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=\r\n]+)-----END CERTIFICATE-----"
    certs = re.findall(pem, data)
    if len(certs) != 2 or re.sub(pem, b"", data).strip():
        raise ValueError()
    if {hashlib.sha256(base64.b64decode(b"".join(cert.splitlines()), validate=True)).hexdigest()
            for cert in certs} != PINS:
        raise ValueError()


def execute(argv, *, env=BASE_ENV, data=None, timeout):
    return subprocess.run(argv, env=env, input=data if data is not None else b"",
                          capture_output=True, timeout=timeout, check=False)


def dependencies():
    try:
        result = execute([PSQL, "--version"], timeout=3)
        if result.returncode or not re.fullmatch(rb"psql \(PostgreSQL\) 16\.[0-9]+[^\r\n]*\n", result.stdout):
            raise ValueError()
        check_ca(read_root_file(CA, 16384))
    except (OSError, ValueError, subprocess.TimeoutExpired):
        raise FixtureError("dependencies-or-ca") from None


def verify_dns(fqdn, expected):
    try:
        result = execute(["/usr/bin/getent", "ahostsv4", fqdn], timeout=5)
        lines = result.stdout.decode("ascii").splitlines()
        if result.returncode or len(result.stdout) > 4096 or {line.split()[0] for line in lines} != {expected}:
            raise ValueError()
    except (OSError, ValueError, IndexError, subprocess.TimeoutExpired):
        raise FixtureError("private-dns") from None


def token_from_imds(raw, client, principal, *, valid_for, now):
    if len(raw) > 32768:
        raise ValueError()
    response = json.loads(raw)
    token = response["access_token"]
    if (response["token_type"].lower() != "bearer" or len(token) > 16000
            or not re.fullmatch(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){2}", token)):
        raise ValueError()
    payload = token.split(".")[1]
    claims = json.loads(base64.b64decode(payload + "=" * (-len(payload) % 4), altchars=b"-_", validate=True))
    apps = [claims[key] for key in ("appid", "azp") if key in claims]
    if (claims["aud"] != AUDIENCE or claims["oid"] != principal or not valid_uuid(claims["tid"])
            or not apps or any(app != client for app in apps)
            or type(claims["exp"]) is not int or claims["exp"] <= now + valid_for
            or ("nbf" in claims and (type(claims["nbf"]) is not int or claims["nbf"] > now))):
        raise ValueError()
    return token


def get_token(args, valid_for):
    query = urlencode({"api-version": "2018-02-01", "resource": AUDIENCE, "client_id": args.client_id})
    try:
        result = execute(
            ["/usr/bin/curl", "--disable", "--silent", "--fail", "--noproxy", "*", "--proto", "=http",
             "--connect-timeout", "3", "--max-time", "8", "--max-filesize", "32768",
             "--header", "Metadata: true", "http://169.254.169.254/metadata/identity/oauth2/token?" + query],
            timeout=9,
        )
        if result.returncode:
            raise ValueError()
        return token_from_imds(result.stdout, args.client_id, args.object_id, valid_for=valid_for, now=time.time())
    except (OSError, ValueError, KeyError, TypeError, AttributeError, binascii.Error, subprocess.TimeoutExpired):
        raise FixtureError("imds-claims") from None


def primary_diagnostics(stderr):
    lines = stderr.decode("ascii", "replace").splitlines()
    primary = []
    startup = bool(lines and lines[0].startswith("psql: error: connection to server "))
    for line in lines:
        if startup and line.startswith("psql: error: connection to server "):
            # libpq can report several addresses/version attempts; every diagnosis must be transient.
            if " failed: " not in line:
                return startup, []
            primary.append(line.split(" failed: ", 1)[1])
        elif line.startswith("psql:<stdin>:"):
            primary.append(re.sub(r"^psql:<stdin>:[0-9]+: ", "", line))
        elif line and not line.startswith(("\t", "DETAIL:", "HINT:", "CONTEXT:", "LOCATION:")):
            primary.append(line)
    return startup, primary


def transient_error(stderr, status, *, watch_write=False):
    """Return whether a narrowly recognized transport failure could have run SQL, or None."""
    startup, primary = primary_diagnostics(stderr)
    if not primary or status not in (1, 2, 3):
        return None
    disconnected = not startup and status == 2 and primary[-1] == "error: connection to server was lost"
    for diagnosis in primary:
        code = SQLSTATE.match(diagnosis)
        if code:
            if code[1] not in TRANSIENT_SQLSTATES and not (watch_write and code[1] == "25006"):
                return None
        elif disconnected and diagnosis in {
            "error: connection to server was lost",
            "WARNING:  57P01: terminating connection due to immediate shutdown command",
        }:
            continue
        elif watch_write and startup and diagnosis == "session is read-only":
            continue
        elif diagnosis.lower().strip() not in TRANSPORT_ERRORS and diagnosis != "connection to server was lost":
            return None
    return not startup


def decode_sql(stdout, count):
    lines = stdout.decode("ascii").splitlines()
    protocols = [line for line in lines if line.startswith(("SSL connection (", "SSL Connection|", "SSL Protocol|"))]
    legacy = len(protocols) == 1 and re.fullmatch(
        r"SSL connection \(protocol: TLSv1\.3, cipher: [A-Za-z0-9_-]+, compression: off(?:, ALPN: [a-z0-9-]+)?\)",
        protocols[0],
    )
    if not legacy and protocols != ["SSL Connection|true", "SSL Protocol|TLSv1.3"]:
        raise FixtureError("client-tls")
    rows = [json.loads(line) for line in lines if line.startswith("{")]
    if len(rows) != count or any(not isinstance(row, dict) for row in rows):
        raise FixtureError("sql-result")
    return rows


class Database:
    def __init__(self, args, token):
        self.env = {
            **BASE_ENV, "PGHOST": args.fqdn, "PGHOSTADDR": args.expected_ip, "PGPORT": "5432",
            "PGDATABASE": "postgres", "PGUSER": BOOTSTRAP, "PGPASSWORD": token,
            "PGPASSFILE": "/nonexistent/no-password-file",
            "PGSSLMODE": "verify-full", "PGSSLROOTCERT": CA, "PGSSLCERT": "/nonexistent/no-client-cert",
            "PGSSLKEY": "/nonexistent/no-client-key", "PGSSLMINPROTOCOLVERSION": "TLSv1.3",
            "PGSSLMAXPROTOCOLVERSION": "TLSv1.3", "PGGSSENCMODE": "disable", "PGCONNECT_TIMEOUT": "3",
            "PGAPPNAME": "p3-ha-pitr-fixture",
            "PGOPTIONS": "-c search_path=pg_catalog -c statement_timeout=5000 -c lock_timeout=1500"
                         " -c idle_in_transaction_session_timeout=5000 -c client_min_messages=warning",
        }

    def sql(self, script, *, rows=1, timeout=SQL_LIMIT, writable=False, watch_write=False, **variables):
        env = self.env.copy()
        if not writable:
            env["PGOPTIONS"] += " -c default_transaction_read_only=on"
        elif watch_write:
            env["PGTARGETSESSIONATTRS"] = "read-write"
        argv = [PSQL, "-X", "-w", "-qAt", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose", "-f", "-"]
        argv += [part for key, value in variables.items() for part in ("-v", f"{key}={value}")]
        try:
            result = execute(argv, env=env, data=(CONNECTION + script).encode("ascii"), timeout=timeout)
            if max(len(result.stdout), len(result.stderr)) > 16384:
                raise FixtureError("sql-output-bound")
            if result.returncode:
                uncertain = transient_error(result.stderr, result.returncode, watch_write=watch_write and writable)
                if uncertain is not None:
                    raise TransientSQL(uncertain)
                startup, diagnoses = primary_diagnostics(result.stderr)
                states = {code[1] for item in diagnoses if (code := SQLSTATE.match(item))}
                phase = "connect" if startup else "statement" if result.stderr.startswith(b"psql:<stdin>:") else "unknown"
                evidence = {"psql_exit": result.returncode, "psql_phase": phase}
                if len(states) == 1:
                    evidence["sqlstate"] = states.pop()
                raise FixtureError("sql-permanent", evidence)
            return decode_sql(result.stdout, rows)
        except subprocess.TimeoutExpired:
            raise TransientSQL(True) from None
        except (OSError, ValueError):
            raise FixtureError("sql-client") from None


CONNECTION = r"""\conninfo
SELECT current_database() = 'postgres'
   AND current_user = 'id-edi-horizondb-p3-ha-pitr-bootstrap'
   AND session_user = current_user AS connected \gset
\if :connected
\else
DO $$ BEGIN RAISE EXCEPTION 'fixture session mismatch'; END $$;
\endif
"""

SEED = r"""
BEGIN;
SET LOCAL synchronous_commit = on;
CREATE SCHEMA p3_ha_fixture;
CREATE TABLE p3_ha_fixture.markers (
    name text PRIMARY KEY CHECK (name IN ('before', 'after')),
    fixture_id uuid NOT NULL,
    observed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE p3_ha_fixture.operations (
    op_id integer PRIMARY KEY CHECK (op_id BETWEEN 1 AND 300),
    fixture_id uuid NOT NULL,
    delta integer NOT NULL CHECK (delta = 1)
);
CREATE TABLE p3_ha_fixture.balance (
    singleton boolean PRIMARY KEY CHECK (singleton),
    total integer NOT NULL CHECK (total BETWEEN 0 AND 300)
);
INSERT INTO p3_ha_fixture.balance VALUES (true, 0);
INSERT INTO p3_ha_fixture.markers (name, fixture_id) VALUES ('before', :'fixture'::uuid);
COMMIT;
"""

ISO = """to_char({} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')"""
ISO_SECOND = """to_char({} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')"""
POINT = f"""
BEGIN READ ONLY;
SELECT json_build_object('post_commit_utc', {ISO.format('clock_timestamp()')});
SELECT pg_sleep(2) \\g /dev/null
SELECT json_build_object('restore_point_utc', {ISO_SECOND.format("date_trunc('second', clock_timestamp())")});
COMMIT;
"""

AFTER = r"""
BEGIN;
SET LOCAL synchronous_commit = on;
SELECT pg_sleep(2) \g /dev/null
WITH stamp AS MATERIALIZED (SELECT clock_timestamp() AS ts)
INSERT INTO p3_ha_fixture.markers (name, fixture_id, observed_at)
SELECT 'after', :'fixture'::uuid, ts FROM stamp WHERE ts > :'point'::timestamptz
RETURNING true AS inserted \gset
COMMIT;
"""

STATE = f"""
BEGIN READ ONLY;
WITH m AS (
    SELECT count(*) FILTER (WHERE name = 'before') AS before_rows,
           count(*) FILTER (WHERE name = 'after') AS after_rows,
           {ISO.format("max(observed_at) FILTER (WHERE name = 'before')")} AS before_utc,
           {ISO.format("max(observed_at) FILTER (WHERE name = 'after')")} AS after_utc,
           count(*) FILTER (WHERE fixture_id <> :'fixture'::uuid) AS wrong_markers
      FROM p3_ha_fixture.markers
), o AS (
    SELECT count(*) AS watch_rows, min(op_id) AS first_id, max(op_id) AS last_id,
           coalesce(sum(delta), 0) AS effect_sum,
           count(*) FILTER (WHERE fixture_id <> :'fixture'::uuid) AS wrong_operations
      FROM p3_ha_fixture.operations
), b AS (
    SELECT count(*) AS balance_rows, coalesce(sum(total), 0) AS balance FROM p3_ha_fixture.balance
)
SELECT row_to_json(s) FROM (
    SELECT m.*, o.*, b.*, before_rows + after_rows + watch_rows AS aggregate_count FROM m, o, b
) AS s;
COMMIT;
"""

OPERATION = rf"""
BEGIN;
SET LOCAL synchronous_commit = on;
SELECT total AS previous FROM p3_ha_fixture.balance WHERE singleton FOR UPDATE \gset
WITH added AS (
    INSERT INTO p3_ha_fixture.operations VALUES (:'op'::integer, :'fixture'::uuid, 1)
    ON CONFLICT (op_id) DO NOTHING RETURNING op_id
), effect AS (
    UPDATE p3_ha_fixture.balance SET total = total + 1
     WHERE singleton AND EXISTS (SELECT FROM added) RETURNING total
)
SELECT (SELECT count(*) FROM added) AS inserted, (SELECT count(*) FROM effect) AS changed \gset
SELECT :inserted = :changed
   AND :previous = :'op'::integer - :inserted
   AND (SELECT total FROM p3_ha_fixture.balance WHERE singleton) = :'op'::integer
   AND count(*) = :'op'::integer AND min(op_id) = 1 AND max(op_id) = :'op'::integer
   AND sum(delta) = :'op'::integer AND bool_and(fixture_id = :'fixture'::uuid) AS verified
  FROM p3_ha_fixture.operations \gset
\if :verified
\else
DO $$ BEGIN RAISE EXCEPTION 'fixture operation invariant'; END $$;
\endif
COMMIT;
SELECT json_build_object('replayed', :inserted = 0, 'success_utc', {ISO.format('clock_timestamp()')});
"""


def expected_counts(operations, after):
    return {"before_rows": 1, "after_rows": int(after), "watch_rows": operations,
            "balance": operations, "aggregate_count": 1 + int(after) + operations}


def verify_state(db, fixture, operations, *, after, before_utc=None, after_utc=None, timeout=SQL_LIMIT,
                 allow_last_unacknowledged=False):
    row, = db.sql(STATE, fixture=fixture, timeout=timeout)
    if allow_last_unacknowledged and operations < MAX_OPERATIONS and row.get("watch_rows") == operations + 1:
        operations += 1
    counts = expected_counts(operations, after)
    want = {**counts, "first_id": 1 if operations else None, "last_id": operations or None,
            "effect_sum": operations, "balance_rows": 1, "wrong_markers": 0, "wrong_operations": 0}
    try:
        for key, value in want.items():
            if type(row[key]) is not type(value) or row[key] != value:
                raise ValueError()
        before = utc(row["before_utc"])
        if before_utc is not None and row["before_utc"] != before_utc:
            raise ValueError()
        if after:
            if utc(row["after_utc"]) <= before or (after_utc is not None and row["after_utc"] != after_utc):
                raise ValueError()
        elif row["after_utc"] is not None:
            raise ValueError()
    except (KeyError, ValueError):
        raise FixtureError("fixture-state") from None
    return {**counts, "before_utc": row["before_utc"], "after_utc": row["after_utc"]}


def seed(db, args):
    fixture = str(uuid.uuid4())
    phase = "seed-preflight"
    try:
        db.sql("", rows=0)
        phase = "seed-create"
        db.sql(SEED, rows=0, writable=True, fixture=fixture)
        phase = "seed-point"
        post_commit, point = db.sql(POINT, rows=2)
        restore_point = point["restore_point_utc"]
        observed = utc(post_commit["post_commit_utc"])
        candidate = utc(restore_point, whole=True)
        if candidate <= observed:
            raise ValueError()
        phase = "seed-after"
        db.sql(AFTER, rows=0, writable=True, fixture=fixture, point=restore_point)
        phase = "seed-reconnect"
        state = verify_state(db, fixture, 0, after=True)
        if not utc(state["before_utc"]) < observed < candidate < utc(state["after_utc"]):
            raise ValueError()
    except (FixtureError, ValueError, KeyError) as error:
        hint = {"cause": error.step} if isinstance(error, FixtureError) else {}
        raise FixtureError(phase, hint) from None
    return {"fixture_id": fixture, "source_fqdn": args.fqdn, "source_ip": args.expected_ip,
            "post_commit_utc": post_commit["post_commit_utc"], "restore_point_utc": restore_point, **state}


def seed_evidence(data, args):
    try:
        row = json.loads(data)
        if (row["status"] != "pass" or row["mode"] != "seed" or type(row["version"]) is not int
                or row["version"] != 1 or row["tls"] != "TLSv1.3" or not valid_uuid(row["fixture_id"])
                or not valid_endpoint(row["source_fqdn"], row["source_ip"])
                or not utc(row["before_utc"]) < utc(row["post_commit_utc"])
                < utc(row["restore_point_utc"], whole=True) < utc(row["after_utc"])):
            raise ValueError()
        for key, value in expected_counts(0, True).items():
            if type(row[key]) is not int or row[key] != value:
                raise ValueError()
        if args.mode in {"watch", "post-failover"} and (row["source_fqdn"], row["source_ip"]) != (
            args.fqdn, args.expected_ip
        ):
            raise ValueError()
        if args.mode == "restore-check" and row["source_ip"] == args.expected_ip:
            raise ValueError()
        return row
    except (KeyError, UnicodeError, ValueError, TypeError):
        raise FixtureError("seed-evidence") from None


def watch(db, args, prior, *, clock=time.monotonic, sleep=time.sleep, wall_now=utc_now):
    fixture = prior["fixture_id"]
    checks = {"before_utc": prior["before_utc"], "after_utc": prior["after_utc"]}
    verify_state(db, fixture, 0, after=True, **checks)
    delay = (utc(args.start_at, whole=True) - utc(wall_now())).total_seconds()
    if not 0 < delay <= MAX_START_DELAY:
        raise FixtureError("watch-start")
    start = clock() + delay
    sleep(delay)
    if clock() - start > 2:
        raise FixtureError("watch-start")
    end = start + args.duration
    write_end = end - SQL_LIMIT - 1
    result = {
        "fixture_id": fixture, "source_fqdn": args.fqdn, "source_ip": args.expected_ip,
        "scheduled_start_utc": args.start_at, "started_utc": wall_now(), "duration_seconds": args.duration,
        "acknowledged_ids": 0, "first_success_utc": None, "last_success_utc": None,
        "outage_observed": False, "max_observed_gap_ms": None,
        "max_ack_interval_ms": None,
        "transient_attempts": 0, "uncertain_attempts": 0, "replay_count": 0,
    }
    last_ack = None
    next_attempt = start
    pending = False
    try:
        while clock() + SQL_LIMIT <= write_end:
            sleep(max(0, next_attempt - clock()))
            attempt = clock()
            if attempt + SQL_LIMIT > write_end:
                break
            next_attempt = attempt + CADENCE
            op = result["acknowledged_ids"] + 1
            try:
                success, = db.sql(OPERATION, writable=True, watch_write=True, fixture=fixture, op=op)
            except TransientSQL as error:
                pending = True
                result["outage_observed"] = True
                result["transient_attempts"] += 1
                result["uncertain_attempts"] += int(error.uncertain)
                continue
            if type(success["replayed"]) is not bool:
                raise ValueError()
            stamp = success["success_utc"]
            utc(stamp)
            ack = clock()
            if last_ack is not None:
                gap = round((ack - last_ack) * 1000)
                result["max_ack_interval_ms"] = max(result["max_ack_interval_ms"] or 0, gap)
                if pending:
                    result["max_observed_gap_ms"] = max(result["max_observed_gap_ms"] or 0, gap)
            pending = False
            last_ack = ack
            result["acknowledged_ids"] = op
            result["replay_count"] += int(success["replayed"])
            if result["first_success_utc"] is None:
                result["first_success_utc"] = stamp
            result["last_success_utc"] = stamp
        if pending or not result["acknowledged_ids"]:
            raise FixtureError("watch-pending" if pending else "watch-no-ack")
        remaining = end - clock()
        if remaining <= 0:
            raise FixtureError("watch-deadline")
        result.update(verify_state(db, fixture, result["acknowledged_ids"], after=True,
                                   timeout=min(SQL_LIMIT, remaining), **checks))
    except (FixtureError, KeyError, ValueError) as error:
        step = error.step if isinstance(error, FixtureError) else "sql-result"
        diagnostics = error.evidence if isinstance(error, FixtureError) else {}
        raise FixtureError(step, {**result, **diagnostics, "finished_utc": wall_now()}) from None
    result["finished_utc"] = wall_now()
    return result


def restore_check(db, args, prior):
    state = verify_state(db, prior["fixture_id"], 0, after=False, before_utc=prior["before_utc"])
    return {"fixture_id": prior["fixture_id"], "source_fqdn": prior["source_fqdn"],
            "target_fqdn": args.fqdn, "target_ip": args.expected_ip,
            "restore_point_utc": prior["restore_point_utc"], **state}


def post_failover(db, args, prior):
    acknowledged = args.acknowledged_ids
    state = verify_state(db, prior["fixture_id"], acknowledged, after=True, before_utc=prior["before_utc"],
                         after_utc=prior["after_utc"], allow_last_unacknowledged=True)
    return {"fixture_id": prior["fixture_id"], "source_fqdn": args.fqdn, "source_ip": args.expected_ip,
            "acknowledged_ids": acknowledged, "unacknowledged_effects": state["watch_rows"] - acknowledged,
            **state}


def arguments(argv):
    parser = Parser(allow_abbrev=False)
    modes = parser.add_subparsers(dest="mode", required=True)
    for mode in ("seed", "watch", "post-failover", "restore-check"):
        sub = modes.add_parser(mode, allow_abbrev=False)
        for field in ("fqdn", "expected-ip", "client-id", "object-id"):
            sub.add_argument("--" + field, required=True)
        if mode != "seed":
            sub.add_argument("--seed-evidence", required=True)
        if mode == "watch":
            sub.add_argument("--start-at", required=True)
            sub.add_argument("--duration", type=int, default=300)
        if mode == "post-failover":
            sub.add_argument("--acknowledged-ids", required=True, type=int)
    args = parser.parse_args(argv)
    if (not valid_endpoint(args.fqdn, args.expected_ip, target=args.mode == "restore-check")
            or not valid_uuid(args.client_id) or not valid_uuid(args.object_id) or args.client_id == args.object_id):
        raise FixtureError("arguments")
    if args.mode == "watch":
        try:
            initial_delay = (utc(args.start_at, whole=True) - utc(utc_now())).total_seconds()
            if not 30 <= args.duration <= 300 or not 0 < initial_delay <= MAX_START_DELAY:
                raise ValueError()
        except ValueError:
            raise FixtureError("arguments") from None
    if args.mode == "post-failover" and not 1 <= args.acknowledged_ids <= MAX_OPERATIONS:
        raise FixtureError("arguments")
    return args


def run(args):
    if os.geteuid() != 0:
        raise FixtureError("root-required")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    try:
        fd = os.open(LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            os.close(fd)
            raise ValueError()
    except (OSError, ValueError):
        raise FixtureError("guest-lock") from None
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise FixtureError("guest-lock") from None
        prior = None
        if args.mode != "seed":
            try:
                prior = seed_evidence(read_root_file(args.seed_evidence, 4096, private=True), args)
            except (OSError, ValueError):
                raise FixtureError("seed-evidence") from None
        dependencies()
        verify_dns(args.fqdn, args.expected_ip)
        valid_for = MAX_START_DELAY + args.duration + 60 if args.mode == "watch" else 120
        db = Database(args, get_token(args, valid_for))
        if args.mode == "seed":
            return seed(db, args)
        if args.mode == "watch":
            return watch(db, args, prior)
        if args.mode == "post-failover":
            return post_failover(db, args, prior)
        return restore_check(db, args, prior)
    finally:
        os.close(fd)


def main(argv):
    evidence = {"version": 1}
    try:
        args = arguments(argv)
        evidence.update(mode=args.mode)
        evidence.update(run(args), status="pass", tls="TLSv1.3")
    except FixtureError as error:
        evidence.update(error.evidence, status="fail", step=error.step)
    except (Exception, KeyboardInterrupt):
        evidence.update(status="fail", step="guest-runtime")
    print(json.dumps(evidence, sort_keys=True, separators=(",", ":")))
    return int(evidence["status"] != "pass")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
