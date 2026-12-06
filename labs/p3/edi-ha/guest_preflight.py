#!/usr/bin/env python3
"""Terminal no-write readiness check for the closed P3 EDI HA tenant-A guest."""

import asyncio
import base64
from contextlib import contextmanager
from datetime import timedelta
import hashlib
import logging
import os
from pathlib import Path
import re
import resource
import socket
import stat
import sys
import time
from urllib.parse import urlencode
import warnings


ROOT = Path("/var/lib/edi-p2-e2e")
SCRIPT = Path("labs/p3/edi-ha/guest_preflight.py")
SHA = re.compile(r"[a-f0-9]{64}")


@contextmanager
def root_directory(path, *, private_from=None):
    """Open each component without following links; no untrusted writers."""
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError()
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    at = Path("/")
    try:
        for part in path.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
            at /= part
            info = os.fstat(fd)
            mode = stat.S_IMODE(info.st_mode)
            if (info.st_uid != 0 or mode & 0o022
                    or (private_from is not None and at.is_relative_to(private_from) and mode != 0o700)):
                raise ValueError()
        yield fd
    finally:
        os.close(fd)


def guest_workspace(script):
    if os.geteuid() != 0 or not script.is_absolute() or tuple(script.parts[-len(SCRIPT.parts):]) != SCRIPT.parts:
        raise ValueError()
    workspace = script.parents[len(SCRIPT.parts) - 1]
    if workspace.name != "workspace" or workspace.parent.parent != ROOT or not SHA.fullmatch(workspace.parent.name):
        raise ValueError()
    with root_directory(script.parent, private_from=ROOT) as fd:
        info = os.stat(script.name, dir_fd=fd, follow_symlinks=False)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) not in (0o400, 0o600)):
            raise ValueError()
    return workspace


if __name__ == "__main__":
    try:
        if not sys.flags.isolated or not sys.dont_write_bytecode:
            raise ValueError()
        _workspace = guest_workspace(Path(__file__))
    except (OSError, ValueError):
        print('{"version":1,"status":"guest-preflight-rejected","step":"workspace"}', flush=True)
        raise SystemExit(1) from None
    # Isolated Python omits the script directory; add it only after the root-owned path check.
    sys.path.insert(0, str(_workspace / SCRIPT.parent))


from arm_observer import SUBSCRIPTION, id_is
from azure_reads import AzureReads, UNSAFE_ENV, _AzureSdk, resolve, validate_config
from p2_evidence import P2
from sql_reads import SqlReads
from watch import GROUP, Parser, SCOPE, check, decode, emit, load_sealed, object_fields, plan_for, same, utc_now, wall_text


VM_ID = (f"/subscriptions/{SUBSCRIPTION}/resourceGroups/{GROUP}"
         "/providers/Microsoft.Compute/virtualMachines/vm-edi-horizondb-p3-edi-ha-a")
DB = P2.DB_RESOURCE
BLOB = "https://storage.azure.com/"
BUS = "https://servicebus.azure.net"
AUDIENCES = {
    "db_client_id": DB,
    "raw_writer_client_id": BLOB,
    "raw_reader_client_id": BLOB,
    "sender_client_id": BUS,
    "receiver_client_id": BUS,
}
BINARIES = ("edi-local-gateway", "edi-p2-apply", "edi-p2-broker", "edi-p2-dispatch")
IMDS = "http://169.254.169.254"
JSON_LIMIT = 8192
JWT_LIMIT = 16384
RESPONSE_LIMIT = 32768
MAX_TOKEN_LIFE = 48 * 60 * 60
TOKEN_MARGIN = 60
MAX_BINARY = 512 * 1024 * 1024


class Failure(Exception):
    pass


def inputs(fd, pin):
    check(isinstance(pin, str) and SHA.fullmatch(pin), "manifest-pin")
    names = ("readiness.json", "plan.json", "p2-config.json")
    raws = {name: load_sealed(name, dir_fd=fd, limit=JSON_LIMIT) for name in names}
    check(P2.digest(raws[names[0]]) == pin, "manifest-pin")
    manifest = decode(raws[names[0]])
    object_fields(manifest, "version", "plan_sha256", "p2_config_sha256", "tenant_id", "identities", "binary_sha256")
    plan_raw, config_raw = (raws[name] for name in names[1:])
    check(type(manifest["version"]) is int and manifest["version"] == 1
          and manifest["plan_sha256"] == P2.digest(plan_raw) and manifest["p2_config_sha256"] == P2.digest(config_raw)
          and P2.uuid_is_canonical(manifest["tenant_id"]), "manifest-binding")

    cfg = decode(config_raw)
    validate_config(cfg)
    plan, times, writer = plan_for(plan_raw, cfg)
    check(plan["version"] == 1, "legacy-preflight-plan")
    check(cfg["tenant"] == "a" and SCOPE.fullmatch(plan["cluster_id"])[2] == SUBSCRIPTION, "tenant-a-scope")

    identities = manifest["identities"]
    object_fields(identities, *AUDIENCES)
    objects = set()
    for key, identity in identities.items():
        object_fields(identity, "client_id", "object_id")
        oid = identity["object_id"]
        check(identity["client_id"] == cfg[key] and P2.uuid_is_canonical(oid) and oid not in objects, "identity-pin")
        objects.add(oid)

    binaries = manifest["binary_sha256"]
    object_fields(binaries, *BINARIES)
    check(all(isinstance(sha, str) and SHA.fullmatch(sha) for sha in binaries.values()), "binary-pin")
    return raws, manifest, plan, cfg, times, writer


def binary_hash(fd, name):
    with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd), "rb") as stream:
        info = os.fstat(stream.fileno())
        mode = stat.S_IMODE(info.st_mode)
        check(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and mode & stat.S_IXUSR
              and not mode & 0o7022 and 0 < info.st_size <= MAX_BINARY, "binary-file")
        digest, left = hashlib.sha256(), info.st_size
        while left:
            chunk = stream.read(min(left, 1024 * 1024))
            check(chunk, "binary-changed")
            digest.update(chunk)
            left -= len(chunk)
        after = os.fstat(stream.fileno())
        check(not stream.read(1) and after.st_size == info.st_size and after.st_mtime_ns == info.st_mtime_ns
              and after.st_ctime_ns == info.st_ctime_ns, "binary-changed")
        return digest.hexdigest()


def imds_json(path, work, *, deadline=None):
    connect, duration, timeout = "2", "5", 6
    if deadline is not None:
        timeout = min(5, deadline - time.monotonic())
        milliseconds = int(timeout * 1000)
        check(milliseconds > 0, "imds-deadline")
        connect = f"{min(2000, milliseconds) / 1000:.3f}"
        duration = f"{milliseconds / 1000:.3f}"
    code, out, err = P2.command([
        "/usr/bin/curl", "--disable", "--silent", "--fail", "--noproxy", "*", "--proto", "=http",
        "--connect-timeout", connect, "--max-time", duration, "--max-filesize", str(RESPONSE_LIMIT),
        "--header", "Metadata: true", "--request", "GET", "--write-out", "\n%{http_code}", IMDS + path,
    ], work, timeout=timeout)
    check(deadline is None or time.monotonic() < deadline, "imds-deadline")
    check(code == 0 and not err and out.endswith(b"\n200") and 4 < len(out) <= RESPONSE_LIMIT + 4, "imds-response")
    reply = decode(out[:-4])
    check(isinstance(reply, dict), "imds-response")
    return reply


def jwt_segment(segment):
    raw = base64.b64decode(segment + "=" * (-len(segment) % 4), altchars=b"-_", validate=True)
    check(base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") == segment, "imds-jwt-encoding")
    return raw


def token_claims(reply, client, principal, tenant, audience, *, now, valid_until):
    token = reply.get("access_token")
    bearer = reply.get("token_type")
    check(isinstance(bearer, str) and bearer.lower() == "bearer" and isinstance(token, str)
          and len(token) <= JWT_LIMIT and re.fullmatch(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){2}", token), "imds-jwt")
    head, body, signature = map(jwt_segment, token.split("."))
    header, claims = decode(head), decode(body)
    check(isinstance(header, dict) and header.get("alg") == "RS256" and signature
          and isinstance(claims, dict), "imds-jwt")
    apps = [claims[key] for key in ("appid", "azp") if key in claims]
    # Data-plane resources accept their documented URI with or without the trailing slash.
    accepted = {audience} if audience == DB else {audience.rstrip("/"), audience.rstrip("/") + "/"}
    check(isinstance(claims.get("aud"), str) and claims["aud"] in accepted
          and claims.get("oid") == principal and claims.get("tid") == tenant
          and claims.get("iss") in (f"https://sts.windows.net/{tenant}/",
                                    f"https://login.microsoftonline.com/{tenant}/v2.0")
          and apps and all(app == client for app in apps), "imds-jwt-identity")
    issued, before, expires = (claims.get(key) for key in ("iat", "nbf", "exp"))
    check(all(type(stamp) is int for stamp in (issued, before, expires))
          and 0 < min(issued, before) <= max(issued, before) <= now < valid_until < expires
          and expires - min(issued, before) <= MAX_TOKEN_LIFE, "imds-jwt-lifetime")
    return token, expires


def imds_token_reply(work, client_id, audience, *, deadline=None):
    query = urlencode({"api-version": "2018-02-01", "client_id": client_id, "resource": audience})
    return imds_json(f"/metadata/identity/oauth2/token?{query}", work, deadline=deadline)


def get_token(work, identity, tenant, audience, valid_until):
    reply = imds_token_reply(work, identity["client_id"], audience)
    return token_claims(reply, identity["client_id"], identity["object_id"], tenant, audience,
                        now=time.time(), valid_until=valid_until)


def verify_vm(work):
    vm = imds_json("/metadata/instance/compute?api-version=2021-02-01", work)
    check(id_is(vm.get("resourceId"), VM_ID) and vm.get("location") == "japaneast", "vm-scope")


class _PinnedToken:
    def __init__(self, audience, access):
        base = audience.rstrip("/")
        self.scopes = {base + "/.default", base + "//.default"}
        self._token, self._expiry = access

    async def get_token(self, *scopes, **_):
        from azure.core.credentials import AccessToken

        check(len(scopes) == 1 and scopes[0] in self.scopes and time.time() + TOKEN_MARGIN < self._expiry,
              "bound-credential")
        return AccessToken(self._token, self._expiry)


async def private_dns(cfg):
    peers = (
        (cfg["db_host"], 5432, cfg["db_ip"]),
        (f"{cfg['storage_account']}.blob.core.windows.net", 443, cfg["blob_ip"]),
        (cfg["bus_host"], 443, cfg["bus_ip"]),
    )
    results = await asyncio.gather(*(resolve(host, port) for host, port, _ in peers))
    check(results == [{(socket.AF_INET, ip)} for _, _, ip in peers], "private-dns")


async def network_checks(plan_raw, cfg, manifest, work, ca, deadline, until, finish, writer):
    step = "vm-scope"
    try:
        async with asyncio.timeout(until - time.monotonic()):
            await asyncio.to_thread(verify_vm, work)
            step = "private-dns"
            await private_dns(cfg)
            step = "imds-claims"
            valid_until = finish.timestamp() + TOKEN_MARGIN
            tokens = await asyncio.gather(*(asyncio.to_thread(
                get_token, work, manifest["identities"][key], manifest["tenant_id"], audience, valid_until,
            ) for key, audience in AUDIENCES.items()))
            tokens = dict(zip(AUDIENCES, tokens, strict=True))

            step = "empty-baseline"
            sql = SqlReads(plan_raw, cfg, ca, work, tokens["db_client_id"][0])
            reads = AzureReads(plan_raw, cfg, resolver=resolve, sdk=_AzureSdk(
                raw_reader=_PinnedToken(BLOB, tokens["raw_reader_client_id"]),
                receiver=_PinnedToken(BUS, tokens["receiver_client_id"]),
            ))
            sql_result, blob, queue = await asyncio.gather(
                asyncio.to_thread(sql.observe, 0, deadline=until),
                reads.blob_inventory(0, deadline=deadline),
                reads.closed_peeks(deadline=deadline),
            )
            result, snapshots = sql_result
            check(result["writer"] == writer and result["db_tls"] == "TLSv1.3" and same(snapshots, {})
                  and same(blob["before"]["items"], []) and same(blob["after"]["items"], [])
                  and blob["before"]["next"] is None and blob["after"]["next"] is None and same(blob["reads"], [])
                  and same(queue["peek"], {"active": [], "dead_letter": []}), "empty-baseline")
            step = "private-dns"
            await private_dns(cfg)
    except Exception:
        raise Failure(step) from None


def preflight(workspace, pin):
    work = workspace / ".p2-guest"
    ca = work / "horizondb.pem"
    step = "inputs"
    try:
        check(os.geteuid() == 0 and not UNSAFE_ENV.intersection(key.lower() for key in os.environ), "environment")
        with root_directory(work, private_from=ROOT) as fd:
            raws, manifest, plan, cfg, (start, request_by, finish), writer = inputs(fd, pin)
            step = "window"
            opened = utc_now()
            deadline = min(request_by, opened + timedelta(seconds=plan["sample_limit_s"]))
            check(start <= opened < deadline, "window")
            until = time.monotonic() + (deadline - opened).total_seconds()
            step = "ca-pins"
            ca_raw = load_sealed(ca.name, dir_fd=fd, limit=16384)
            P2.verify_ca(ca)
            step = "binary-pins"
            with root_directory(workspace / "target/debug") as binary_fd:
                for name, sha in manifest["binary_sha256"].items():
                    check(time.monotonic() < until and binary_hash(binary_fd, name) == sha, "binary-pin")
            step = "window"
            check(utc_now() < deadline and time.monotonic() < until, "window")
            asyncio.run(network_checks(raws["plan.json"], cfg, manifest, work, ca, deadline, until, finish, writer))
            step = "changed-input"
            check(all(load_sealed(name, dir_fd=fd, limit=JSON_LIMIT) == raw for name, raw in raws.items())
                  and load_sealed(ca.name, dir_fd=fd, limit=16384) == ca_raw, "changed-input")
            done = utc_now()
            check(opened <= done < deadline and time.monotonic() < until, "window")
    except Failure:
        raise
    except Exception:
        raise Failure(step) from None
    return {
        "version": 1, "status": "guest-preflight-ok", "run_id": plan["run_id"],
        "plan_sha256": manifest["plan_sha256"], "readiness_sha256": pin,
        "started_utc": wall_text(opened), "finished_utc": wall_text(done),
        "db_tls": "TLSv1.3", "tenant_sql": "empty", "raw_blob": "empty",
        "broker_peeks": {"main": "empty", "dead_letter": "empty"},
    }


def main(workspace, argv=None):
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("readiness_sha256")
    step = "arguments"
    try:
        args = parser.parse_args(argv)
        step = "runtime"
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        logging.disable(logging.CRITICAL)
        warnings.filterwarnings("ignore")
        emit(preflight(workspace, args.readiness_sha256))
        return 0
    except Failure as error:
        step = str(error)
    except (Exception, KeyboardInterrupt):
        pass
    emit({"version": 1, "status": "guest-preflight-rejected", "step": step})
    return 1


if __name__ == "__main__":
    raise SystemExit(main(_workspace))
