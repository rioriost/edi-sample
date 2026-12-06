#!/usr/bin/python3 -IB
"""One read-only HorizonDB capability observation from the verified lab guest."""

import argparse
import base64
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import resource
import selectors
import signal
import ssl
import stat
import subprocess
import sys
import time
from urllib.parse import urlencode


GROUP = "rg-edi-horizondb-p3-sql-diagnostic"
RUNNER = "vm-edi-horizondb-p3-sql-diagnostic"
LOGIN = "id-edi-horizondb-p3-edi-ha-bootstrap"
AUDIENCE = "https://ossrdbms-aad.database.windows.net"
IMDS_HOST = "169.254.169.254"
LOADER = "/lib64/ld-linux-x86-64.so.2"
CLIENT_DIR = Path(__file__).with_name("client")
CLIENT_FILES = {
    "psql": (0o755, 790104, "df8031178589c31c7bc20aa2adf902e1cc3f0aa9ea12428aa5db3d476cbcac1a"),
    "libpq.so.5": (0o644, 354488, "b4ba0da9e51354cf40a599e787f0942c98fc268cf29b51806c62770d8f2a2a71"),
}
ABSENT = "/nonexistent"
SQL_PIN = "33b6ee8b47bdbb48d337e17774e28ef372246b0f01a604ab84b477826d2ec1e8"
PE_SUBNET = ipaddress.IPv4Network("10.65.0.64/26")
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
FQDN = re.compile(rf"{LABEL}\.rw\.{LABEL}\.japaneast\.horizondb\.azure\.com")
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
SHA = re.compile(r"[a-f0-9]{64}")
CHALLENGE = re.compile(r"[a-f0-9]{32}")
UTC = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
PEM = re.compile(rb"-----BEGIN CERTIFICATE-----\r?\n(?:[A-Za-z0-9+/=]+\r?\n)+-----END CERTIFICATE-----")
RESULT = re.compile(rb"observer-capability-observed owner-bootstrap=[01] owner-catalog=[01]"
                    rb" owner-superuser=[01] public-execute=[01] public-usage=[01]\n")
FIELDS = {"version", "phase", "resource_group", "runner", "writer", "private_endpoint_ipv4",
          "bootstrap_client_id", "bootstrap_object_id", "bootstrap_tenant_id", "database",
          "ca_sha256", "sql_sha256", "not_before", "expires_at"}
SCOPE_LIMIT = SQL_LIMIT = 4096
CA_LIMIT = 16384
IMDS_LIMIT = 32768
IMDS_SECONDS, SQL_SECONDS, RUN_SECONDS = 5, 15, 25
APPROVAL_SECONDS, TOKEN_SECONDS, TOKEN_MARGIN = 15 * 60, 48 * 60 * 60, 30


class Rejected(Exception):
    """Only fixed diagnostics, never the underlying capture or exception."""


def trusted_file(path, limit, *, private=False, mode=None):
    if path.anchor != "/" or ".." in path.parts or not path.name:
        raise ValueError()
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for component in path.parts[1:-1]:
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise ValueError()
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(path.name, flags, dir_fd=fd), "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                    or info.st_mode & (0o077 if private else 0o022) or not 0 < info.st_size <= limit
                    or (mode is not None and stat.S_IMODE(info.st_mode) != mode)):
                raise ValueError()
            raw = stream.read(limit + 1)
            after = os.fstat(stream.fileno())
            if (len(raw) != info.st_size or after.st_size != info.st_size
                    or after.st_mtime_ns != info.st_mtime_ns or after.st_ctime_ns != info.st_ctime_ns):
                raise ValueError()
            return raw
    finally:
        os.close(fd)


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

    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid)


def valid_uuid(value):
    return (isinstance(value, str) and UUID.fullmatch(value)
            and value != "00000000-0000-0000-0000-000000000000")


def stamp(value):
    if not isinstance(value, str) or not UTC.fullmatch(value):
        raise ValueError()
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()


def active(start, finish):
    now = time.time()
    if not start <= now < finish:
        raise Rejected("window")
    return now


def load_scope(args):
    if not SHA.fullmatch(args.scope_sha256) or not SHA.fullmatch(args.ca_sha256) or args.sql_sha256 != SQL_PIN:
        raise ValueError()
    raw = trusted_file(args.scope, SCOPE_LIMIT, private=True)
    if hashlib.sha256(raw).hexdigest() != args.scope_sha256:
        raise ValueError()
    scope = parse_json(raw)
    if (type(scope) is not dict or set(scope) != FIELDS or type(scope["version"]) is not int
            or scope["version"] != 1 or scope["phase"] != "runtime" or scope["resource_group"] != GROUP
            or scope["runner"] != RUNNER or scope["database"] not in ("postgres", "edi_p2")
            or not isinstance(scope["writer"], str) or not FQDN.fullmatch(scope["writer"])
            or not all(valid_uuid(scope[key]) for key in ("bootstrap_client_id", "bootstrap_object_id",
                                                         "bootstrap_tenant_id"))
            or scope["bootstrap_client_id"] == scope["bootstrap_object_id"]
            or scope["ca_sha256"] != args.ca_sha256 or scope["sql_sha256"] != args.sql_sha256):
        raise ValueError()
    address = ipaddress.IPv4Address(scope["private_endpoint_ipv4"])
    # Azure reserves four addresses at the start and the last of the PE subnet.
    if str(address) != scope["private_endpoint_ipv4"] or not 4 <= int(address) - int(PE_SUBNET[0]) < 63:
        raise ValueError()
    start, finish = (stamp(scope[key]) for key in ("not_before", "expires_at"))
    if not 0 < finish - start <= APPROVAL_SECONDS:
        raise ValueError()
    return scope, start, finish


def checked_assets(args):
    sql = trusted_file(args.sql, SQL_LIMIT)
    ca = trusted_file(args.ca, CA_LIMIT)
    if hashlib.sha256(sql).hexdigest() != SQL_PIN or hashlib.sha256(ca).hexdigest() != args.ca_sha256:
        raise ValueError()
    certs = PEM.findall(ca)
    if not certs or PEM.sub(b"", ca).strip(b" \r\n\t"):
        raise ValueError()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cadata=ca.decode("ascii"))
    stats = ctx.cert_store_stats()
    if stats["x509"] != len(certs) or stats["x509_ca"] != len(certs):
        raise ValueError()
    return sql, ca


@contextmanager
def sealed_ca(ca):
    # Pass libpq the exact verified bytes, not a path that could be reopened to different bytes.
    fd = os.memfd_create("horizondb-ca", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        if os.write(fd, ca) != len(ca):
            raise OSError()
        seals = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals)
        yield fd
    finally:
        os.close(fd)


@contextmanager
def http_deadline(seconds):
    def expire(_signum, _frame):
        raise TimeoutError()

    previous = signal.signal(signal.SIGALRM, expire)
    try:
        signal.setitimer(signal.ITIMER_REAL, seconds)
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def imds_get(client_id, seconds):
    query = urlencode({"api-version": "2018-02-01", "client_id": client_id, "resource": AUDIENCE})
    connection = http.client.HTTPConnection(IMDS_HOST, 80, timeout=min(2, seconds))
    with http_deadline(seconds):
        try:
            connection.request("GET", "/metadata/identity/oauth2/token?" + query,
                               headers={"Metadata": "true", "Connection": "close"})
            with connection.getresponse() as response:
                if response.status != 200 or (response.length is not None and not 0 < response.length <= IMDS_LIMIT):
                    raise ValueError()
                length = response.length
                raw = response.read(IMDS_LIMIT + 1)
                if not 0 < len(raw) <= IMDS_LIMIT or (length is not None and len(raw) != length):
                    raise ValueError()
                return raw
        finally:
            connection.close()


def jwt_segment(segment):
    raw = base64.b64decode(segment + "=" * (-len(segment) % 4), altchars=b"-_", validate=True)
    if base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") != segment:
        raise ValueError()
    return raw


def checked_token(raw, scope, *, now, valid_until):
    reply = parse_json(raw)
    token, bearer = reply["access_token"], reply["token_type"]
    if (not isinstance(bearer, str) or bearer.lower() != "bearer" or not isinstance(token, str)
            or len(token) > 16384 or not re.fullmatch(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){2}", token)):
        raise ValueError()
    head, body, signature = map(jwt_segment, token.split("."))
    header, claims = parse_json(head), parse_json(body)
    if type(header) is not dict or header.get("alg") != "RS256" or type(claims) is not dict or not signature:
        raise ValueError()
    tenant = scope["bootstrap_tenant_id"]
    apps = [claims[key] for key in ("appid", "azp") if key in claims]
    if (claims.get("aud") != AUDIENCE or not apps or any(app != scope["bootstrap_client_id"] for app in apps)
            or claims.get("tid") != tenant or claims.get("oid") != scope["bootstrap_object_id"]
            or claims.get("idtyp", "app") != "app"
            or claims.get("iss") not in (f"https://sts.windows.net/{tenant}/",
                                         f"https://login.microsoftonline.com/{tenant}/v2.0")):
        raise ValueError()
    issued, before, expires = (claims.get(key) for key in ("iat", "nbf", "exp"))
    if (any(type(value) is not int for value in (issued, before, expires))
            or not 0 < min(issued, before) <= max(issued, before) <= now < valid_until < expires
            or expires - min(issued, before) > TOKEN_SECONDS):
        raise ValueError()
    return token, expires


def psql_capture(scope, sql, ca_fd, token, deadline):
    environment = {
        "LC_ALL": "C", "HOME": ABSENT, "PGHOST": scope["writer"], "PGHOSTADDR": scope["private_endpoint_ipv4"],
        "PGDATABASE": scope["database"], "PGPORT": "5432", "PGUSER": LOGIN, "PGPASSWORD": token,
        "PGSSLMODE": "verify-full", "PGSSLROOTCERT": f"/proc/self/fd/{ca_fd}",
        "PGSSLMINPROTOCOLVERSION": "TLSv1.3", "PGSSLMAXPROTOCOLVERSION": "TLSv1.3", "PGSSLSNI": "1",
        "PGGSSENCMODE": "disable", "PGCONNECT_TIMEOUT": "3", "PGREQUIREAUTH": "password",
        "PGPASSFILE": f"{ABSENT}/pass", "PGSSLCERT": f"{ABSENT}/cert", "PGSSLKEY": f"{ABSENT}/key",
        "PGCLIENTENCODING": "UTF8", "PGAPPNAME": "edi-p3-sql-diagnostic",
        "PGOPTIONS": ("-c default_transaction_read_only=on -c search_path=pg_catalog,pg_temp "
                      "-c statement_timeout=5000 -c lock_timeout=2000 -c client_min_messages=warning"),
    }
    argv = [LOADER, "--library-path", str(CLIENT_DIR), str(CLIENT_DIR / "psql"),
            "-X", "-w", "-qAt", "-v", "ON_ERROR_STOP=1",
            "-v", f"capability_database={scope['database']}", "-f", "-"]
    if time.monotonic() >= deadline:
        raise TimeoutError()

    with selectors.DefaultSelector() as sel, subprocess.Popen(
        argv, cwd="/", env=environment, pass_fds=(ca_fd,), stdin=subprocess.PIPE,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    ) as process:
        stdout, stderr = bytearray(), bytearray()
        try:
            for pipe, mode, target in ((process.stdin, selectors.EVENT_WRITE, None),
                                       (process.stdout, selectors.EVENT_READ, stdout),
                                       (process.stderr, selectors.EVENT_READ, stderr)):
                os.set_blocking(pipe.fileno(), False)
                sel.register(pipe, mode, target)
            sent = 0
            while sel.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError()
                for key, _ in sel.select(remaining):
                    if key.data is None:
                        sent += os.write(key.fd, sql[sent:])
                        if sent == len(sql):
                            sel.unregister(key.fileobj)
                            key.fileobj.close()
                    else:
                        chunk = os.read(key.fd, 4096)
                        if not chunk:
                            sel.unregister(key.fileobj)
                        key.data.extend(chunk)
                        if len(stdout) + len(stderr) > SQL_LIMIT:
                            raise ValueError()
            code = process.wait(timeout=max(0, deadline - time.monotonic()))
        finally:
            if process.poll() is None:
                process.kill()
    return code, bytes(stdout), bytes(stderr)


def result(capture):
    code, stdout, stderr = capture
    if code != 0 or stderr:
        raise Rejected("sql")
    if stdout == b"observer-capability-session\n":
        raise Rejected("session")
    if stdout == b"observer-capability-profile\n":
        raise Rejected("profile")
    if not RESULT.fullmatch(stdout):
        raise Rejected("sql")
    return stdout


def execute(args):
    try:
        scope, start, finish = load_scope(args)
    except (OSError, ValueError, TypeError, RecursionError):
        raise Rejected("input") from None
    deadline = time.monotonic() + min(RUN_SECONDS, finish - active(start, finish))
    try:
        sql, ca = checked_assets(args)
        with sealed_ca(ca) as ca_fd:
            active(start, finish)
            remaining = min(IMDS_SECONDS, deadline - time.monotonic())
            if remaining <= 0:
                raise Rejected("window")
            try:
                raw = imds_get(scope["bootstrap_client_id"], remaining)
                now = active(start, finish)
                sql_deadline = min(deadline, time.monotonic() + SQL_SECONDS)
                token, expiry = checked_token(raw, scope, now=now,
                                              valid_until=now + SQL_SECONDS + TOKEN_MARGIN)
                del raw
            except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError, RecursionError):
                raise Rejected("imds") from None
            try:
                active(start, finish)
                capture = psql_capture(scope, sql, ca_fd, token, sql_deadline)
                if time.monotonic() >= sql_deadline or active(start, finish) >= expiry:
                    raise Rejected("window")
                return result(capture)
            except (OSError, subprocess.SubprocessError, ValueError):
                raise Rejected("sql") from None
    except (OSError, ValueError):
        raise Rejected("assets") from None


def check_install_assets(args):
    try:
        _, _, finish = load_scope(args)
        if time.time() >= finish:
            raise Rejected("window")
        checked_assets(args)
    except (OSError, ValueError, TypeError, RecursionError):
        raise Rejected("assets") from None


def check_boot_window(args):
    try:
        _, start, finish = load_scope(args)
    except (OSError, ValueError, TypeError, RecursionError):
        raise Rejected("input") from None
    now = time.time()
    if now < start:
        print(f"\np3-sqldiag-early:{args.boot_challenge}", flush=True)
        return 1
    if now >= finish:
        raise Rejected("window")
    return 0


def check_client():
    if set(os.listdir(CLIENT_DIR)) != CLIENT_FILES.keys():
        raise Rejected("client-integrity")
    for name, (mode, size, checksum) in CLIENT_FILES.items():
        raw = trusted_file(CLIENT_DIR / name, size, mode=mode)
        if len(raw) != size or hashlib.sha256(raw).hexdigest() != checksum:
            raise Rejected("client-integrity")


def runtime(*, require_psql=True):
    if (sys.platform != "linux" or not sys.flags.isolated or not sys.dont_write_bytecode
            or os.getresuid() != (0, 0, 0) or os.uname().nodename != RUNNER or os.path.lexists(ABSENT)):
        raise Rejected("runtime")
    trusted_file(Path(__file__), 64 * 1024)
    if require_psql:
        try:
            check_client()
        except (OSError, ValueError):
            raise Rejected("client-integrity") from None
    with open("/proc/swaps", "rb") as swaps:
        if len(swaps.read(4096).splitlines()) != 1:
            raise Rejected("runtime")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


class Parser(argparse.ArgumentParser):
    def error(self, _message):
        raise Rejected("input")


def main(argv=None):
    parser = Parser(description=__doc__, allow_abbrev=False)
    for asset in ("scope", "ca", "sql"):
        parser.add_argument("--" + asset, type=Path, required=True)
        parser.add_argument("--" + asset + "-sha256", required=True)
    parser.add_argument("--boot-challenge")
    check = parser.add_mutually_exclusive_group()
    check.add_argument("--check-install-assets", action="store_true")
    check.add_argument("--check-boot-window", action="store_true")
    try:
        args = parser.parse_args(argv)
        if args.boot_challenge is not None and not CHALLENGE.fullmatch(args.boot_challenge):
            raise Rejected("input")
        runtime(require_psql=not args.check_install_assets)
        if args.check_install_assets:
            if args.boot_challenge is not None:
                raise Rejected("input")
            check_install_assets(args)
            print("p3-sqldiag-assets-verified")
            return 0
        if args.check_boot_window:
            if args.boot_challenge is None:
                raise Rejected("input")
            return check_boot_window(args)
        observed = execute(args)
        if args.boot_challenge is not None:
            observed = f"\np3-sqldiag:{args.boot_challenge} ".encode("ascii") + observed
        sys.stdout.buffer.write(observed)
        sys.stdout.buffer.flush()
        return 0
    except Rejected as error:
        stage = str(error)
    except (Exception, KeyboardInterrupt):
        stage = "runtime"
    if stage in ("session", "profile"):
        print(f"observer-capability-{stage}", file=sys.stderr)
    else:
        print(f"observer-capability-rejected stage={stage}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
