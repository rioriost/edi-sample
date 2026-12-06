#!/usr/bin/env python3
"""Collect closure or runtime evidence from one scoped SQL diagnostic boot."""

import argparse
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import re
import subprocess
import time

from read_receipt import LOG_LIMIT, MissingReceipt, check_early_baseline, read_receipt
from verify_azure_readback import (
    ARM_MODEL_LIMIT, EFFECTIVE_LIMIT, ENVIRONMENT, GROUP, NIC, NORMAL_INSTALL_LIMIT, RUNNER, SUB, VM,
    ClosureError, ReadyDrift, check_effective_nsg, compare_ready_state, decode_json, install_receipt, instance_state,
    power_state, read_bounded, read_json, ready_digest, ready_state, require,
)


HERE = Path(__file__).resolve().parent
TENANT = "16b3c013-d300-468d-ac64-7eda0820b6d3"
PREFIX = "AZURE_P3_SQL_DIAGNOSTIC_"
START_MARGIN = 300
STOP_RESERVE = 120
DEALLOCATION_REQUEST_LIMIT = 95
DEALLOCATION_LIMIT = DEALLOCATION_REQUEST_LIMIT + 18
OBSERVATION_LIMIT = 300
UTC = "%Y-%m-%dT%H:%M:%SZ"
DEPLOYMENT_LIMIT = 128 * 1024


def utc(stamp):
    return datetime.fromtimestamp(stamp, timezone.utc).strftime(UTC)


def timestamp(text):
    value = datetime.strptime(text, UTC).replace(tzinfo=timezone.utc).timestamp()
    if utc(value) != text:
        raise ClosureError("noncanonical UTC time")
    return value


def az(*command, target=("--ids", VM), timeout, output="json"):
    try:
        return subprocess.run(
            ["az", *command, "--subscription", SUB, *target, "--only-show-errors", "-o", output],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout,
        ).stdout
    except (OSError, subprocess.SubprocessError) as err:
        raise ClosureError(f"Azure {' '.join(command[:3])} failed ({type(err).__name__})") from None


def ready_reapply(closed, deployments, template_hash, env):
    require(len(deployments) == 2 and deployments[0] != deployments[1]
            and all(re.fullmatch(rf"{ENVIRONMENT}-[0-9]{{10}}", name) for name in deployments),
            "expected distinct original and reapplied azd deployment names")
    require(re.fullmatch(r"[0-9]{1,20}", template_hash), "invalid approved ARM template hash")
    approved_values = {
        "environmentName": ENVIRONMENT, "location": "japaneast", "deploymentStage": "ready",
        "runId": env[PREFIX + "RUN_ID"], "expiresAt": env[PREFIX + "EXPIRES_AT"],
        "sshPublicKey": env[PREFIX + "SSH_PUBLIC_KEY"], "bootstrapPrincipalId": "", "endpointIpv4": "",
    }
    parameters = {key: {"type": "String", "value": value} for key, value in approved_values.items()}
    previous = timestamp(read_bounded(closed / "deallocated-utc", 32).decode("ascii").removesuffix("\n"))
    captures = {}
    for label, name in zip(("ready-applied", "ready-reapplied"), deployments):
        raw = az("deployment", "sub", "show", target=("--name", name), timeout=18)
        require(0 < len(raw) <= DEPLOYMENT_LIMIT, "ready deployment response exceeds limit or is empty")
        deployment = decode_json(raw)
        deployment_id = f"/subscriptions/{SUB}/providers/Microsoft.Resources/deployments/{name}"
        require(deployment["id"].casefold() == deployment_id.casefold() and deployment["name"] == name
                and deployment["location"] == "japaneast", "unexpected ready deployment scope")
        details = deployment["properties"]
        require(details["provisioningState"] == "Succeeded" and details["mode"] == "Incremental",
                "ready deployment must be Incremental and Succeeded")
        require(details["templateHash"] == template_hash and details["parameters"] == parameters,
                "ready deployment template hash or inputs differ")
        applied = datetime.fromisoformat(details["timestamp"])
        require(applied.utcoffset() is not None and previous < applied.timestamp() <= time.time(),
                "ready deployments must follow verified closure in strictly increasing order")
        previous = applied.timestamp()
        captures[f"{label}.json"] = raw
    return captures


def read_current_ready(run_id, vm_id):
    models = {}

    def arm_get(label, resource, version):
        raw = az("rest", "--method", "get",
                 target=("--url", f"https://management.azure.com{resource}?api-version={version}"), timeout=18)
        require(0 < len(raw) <= ARM_MODEL_LIMIT, f"invalid ready {label} readback size")
        models[label] = raw
        return decode_json(raw)

    state = ready_state(arm_get, run_id, vm_id)
    return models, ready_digest(state)


def current_ready_evidence(readbacks, approved_digest, run_id, vm_id):
    require(re.fullmatch(r"[a-f0-9]{64}", approved_digest), "invalid independently approved ready state SHA-256")
    require(compare_ready_state(*readbacks, run_id, vm_id) == approved_digest,
            "independent ready readbacks do not match the approved state digest")
    models, observed = read_current_ready(run_id, vm_id)
    require(observed == approved_digest, "current ARM state does not match the approved ready state")
    captures = {f"ready-current-{label}.json": raw for label, raw in models.items()}
    captures["ready-state-sha256"] = (approved_digest + "\n").encode("ascii")
    return captures


def snapshot_ready(out, run_id, vm_id, identity):
    def require_deallocated():
        raw = az("vm", "get-instance-view", timeout=18)
        require(power_state(raw, vm_id, identity) == "PowerState/deallocated",
                "ready snapshot requires the same deallocated VM throughout")
        return raw

    before = require_deallocated()
    models, digest = read_current_ready(run_id, vm_id)
    after = require_deallocated()
    out.mkdir(mode=0o700)
    pending = out / "pending"
    pending.mkdir(mode=0o700)
    for label, raw in models.items():
        (pending / f"{label}.json").write_bytes(raw)
    (pending / "before.instance.json").write_bytes(before)
    (pending / "after.instance.json").write_bytes(after)
    (pending / "ready-state-sha256").write_text(digest + "\n", encoding="ascii")
    return pending.rename(out / "verified")


def capture(out, not_before, endpoint, challenge, *, vm_id, expires_at=None, identity=None, reapply_evidence=None):
    early = expires_at is None
    require(early == (identity is None), "identity does not match the boot phase")
    close_by = not_before if early else expires_at

    def check_start(now):
        if early:
            require(now + START_MARGIN < not_before, "allow more than five minutes before not_before")
        else:
            require(not_before <= now < close_by - START_MARGIN,
                    "runtime requires an open window with more than five minutes remaining")

    wall, mono = time.time(), time.monotonic()
    check_start(wall)
    out.mkdir(mode=0o700)
    pending = out / "pending"
    pending.mkdir(mode=0o700)
    if reapply_evidence is not None:
        for name, raw in reapply_evidence.items():
            (pending / name).write_bytes(raw)
    cutoff = close_by - STOP_RESERVE
    monotonic_close = mono + (close_by - wall)
    monotonic_cutoff = min(mono + OBSERVATION_LIMIT, monotonic_close - STOP_RESERVE)

    def budget(maximum):
        now = time.time()
        remaining = min(cutoff - now, monotonic_cutoff - time.monotonic())
        require(remaining > 0 and (early or now >= not_before), "observation cutoff reached")
        return min(maximum, remaining)

    def record(event):
        (pending / f"{event}-utc").write_text(utc(time.time()) + "\n", encoding="ascii")

    def await_running():
        last = None
        try:
            while True:
                running = az("vm", "get-instance-view", timeout=budget(18))
                state, _ = instance_state(running, vm_id, identity, allow_transient=True)
                if state == "PowerState/running":
                    budget(1)
                    (pending / "running.json").write_bytes(running)
                    record("running")
                    last = None
                    return
                require(state in (None, "PowerState/deallocated", "PowerState/starting"),
                        "unexpected VM start state")
                last = running, utc(time.time())
                if state is None and not (pending / "start-power-unavailable.json").exists():
                    (pending / "start-power-unavailable.json").write_bytes(running)
                time.sleep(budget(5))
        finally:
            if last is not None:
                raw, stamp = last
                (pending / "start-last-pending.json").write_bytes(raw)
                (pending / "start-last-pending-utc").write_text(stamp + "\n", encoding="ascii")

    def deallocate():
        stop_by = time.monotonic() + DEALLOCATION_LIMIT

        def stop_budget(maximum):
            remaining = stop_by - time.monotonic()
            require(remaining > 0, "VM deallocation unconfirmed at cutoff; do not advance")
            return min(maximum, remaining)

        request_error = None
        try:
            record("deallocate-request")
        finally:
            try:
                az("vm", "deallocate", timeout=stop_budget(DEALLOCATION_REQUEST_LIMIT), output="none")
            except ClosureError as err:
                request_error = err

        while True:
            stopped = az("vm", "get-instance-view", timeout=stop_budget(18))
            state, provisioning = instance_state(stopped, vm_id, identity, allow_transient=True)
            if state == "PowerState/deallocated" and provisioning == "Succeeded":
                stop_budget(1)
                (pending / "deallocated.json").write_bytes(stopped)
                record("deallocated")
                if request_error is not None:
                    raise ClosureError(
                        f"deallocation request uncertain ({request_error}); same VM observed deallocated"
                    ) from request_error
                return
            require(state in (None, "PowerState/starting", "PowerState/running", "PowerState/stopping",
                              "PowerState/stopped", "PowerState/deallocating", "PowerState/deallocated"),
                    "unexpected VM deallocation state")
            time.sleep(stop_budget(4))

    prior = az("vm", "get-instance-view", timeout=budget(18))
    require(power_state(prior, vm_id, identity) == "PowerState/deallocated",
            "diagnostic VM must start deallocated")
    (pending / "before.json").write_bytes(prior)
    previous_log = az("vm", "boot-diagnostics", "get-boot-log", timeout=budget(25), output="tsv")
    require(len(previous_log) <= LOG_LIMIT, "serial baseline exceeds limit")
    (pending / "before.log").write_bytes(previous_log)
    if early:
        check_early_baseline(previous_log)
    else:
        try:
            read_receipt(previous_log, challenge, early=True)
        except ValueError:
            raise ClosureError("runtime baseline must have the exact early receipt and no runtime receipt") from None

    check_start(time.time())
    start_timeout = budget(30)
    record("start-request")
    try:
        az("vm", "start", "--no-wait", timeout=start_timeout, output="none")
        record("start-accepted")
        await_running()

        effective = az("network", "nic", "list-effective-nsg", target=("--ids", NIC), timeout=budget(60))
        require(len(effective) <= EFFECTIVE_LIMIT, "effective NSG response exceeds limit")
        (pending / "effective.json").write_bytes(effective)
        try:
            check_effective_nsg(decode_json(effective), endpoint)
        except (ValueError, KeyError, TypeError, AttributeError):
            raise ClosureError("effective rules differ from the approved closed network profile") from None
        record("effective")
        first_log = pending / "boot-first.log"
        while True:
            log = az("vm", "boot-diagnostics", "get-boot-log", timeout=budget(25), output="tsv")
            require(len(log) <= LOG_LIMIT, "serial boot log exceeds limit")
            try:
                observation = read_receipt(log, challenge, early=early)
            except MissingReceipt:
                if log and not first_log.exists():
                    first_log.write_bytes(log)
                time.sleep(budget(5))
            except ValueError:
                (pending / "boot.log").write_bytes(log)
                raise
            else:
                (pending / "boot.log").write_bytes(log)
                record("receipt")
                break
        confirmed = az("vm", "get-instance-view", timeout=budget(18))
        require(0 < len(confirmed) <= ARM_MODEL_LIMIT, "invalid VM instance view size")
        confirmation = pending / "running-confirmation.json"
        confirmation.write_bytes(confirmed)
        require(power_state(confirmed, vm_id, identity, allow_updating=True) == "PowerState/running",
                "diagnostic VM stopped before readbacks were confirmed")
        confirmation.rename(pending / "running-confirmed.json")
        record("running-confirmed")
        budget(1)
    finally:
        deallocate()

    now = time.time()
    require(now < close_by and time.monotonic() < monotonic_close and (early or now >= not_before),
            "VM deallocation was not verified before not_before" if early
            else "VM deallocation was not verified inside the runtime window")
    if early:
        (pending / "closed-ok").write_text(
            f"p3-sqldiag-closed-ok challenge={challenge} vm-id={vm_id}\n", encoding="ascii")
    else:
        (pending / "observation.txt").write_bytes(observation)
    return pending.rename(out / "verified")


def run(scope_path, scope_pin, env, *, runtime=False, snapshot_out=None, ready_deployments=None,
        ready_template_hash=None, ready_readbacks=None, ready_state_sha256=None):
    require(not (runtime and snapshot_out is not None), "ready snapshot and runtime are mutually exclusive")
    ready_args = (ready_deployments, ready_template_hash, ready_readbacks, ready_state_sha256)
    if runtime:
        require(all(arg is not None for arg in ready_args),
                "runtime requires both ready deployment names, template hash, readbacks and state digest")
    else:
        require(all(arg is None for arg in ready_args), "ready evidence requires --runtime")
    parent = scope_path.parent.resolve(strict=True)
    owner = parent.stat()
    require(owner.st_uid == os.getuid() and not owner.st_mode & 0o077, "use a private scope directory")
    raw = read_bounded(scope_path, 4096)
    require(hashlib.sha256(raw).hexdigest() == scope_pin, "scope digest differs")
    scope = decode_json(raw)
    require(scope["resource_group"] == GROUP and scope["runner"] == RUNNER
            and scope["database"] == "postgres" and scope["phase"] == "runtime"
            and scope["bootstrap_tenant_id"] == TENANT, "unexpected diagnostic scope")
    for field, suffix in (("bootstrap_object_id", "BOOTSTRAP_OBJECT_ID"), ("bootstrap_client_id", "BOOTSTRAP_CLIENT_ID"),
                          ("writer", "WRITER_FQDN"), ("private_endpoint_ipv4", "PE_IPV4")):
        require(scope[field] == env[PREFIX + suffix], f"scope differs from approved {suffix}")
    start = timestamp(scope["not_before"])
    end = timestamp(scope["expires_at"])
    require(0 < end - start <= 900 and end + 3600 <= timestamp(env[PREFIX + "EXPIRES_AT"]),
            "runtime window exceeds the approved bounds")
    challenge = env[PREFIX + "RESULT_CHALLENGE"]
    install_receipt(read_json(Path(env[PREFIX + "INSTALL_RESULT"]), NORMAL_INSTALL_LIMIT), challenge)
    stage = "ready" if runtime or snapshot_out is not None else "closed"
    if stage == "ready":
        closed = parent / "closed-boot" / "verified"
        require(env[PREFIX + "EFFECTIVE_NSG"] == str(closed / "effective.json")
                and env[PREFIX + "CLOSED_BOOT_LOG"] == str(closed / "boot.log"),
                "ready operations must use the same scope directory's verified closure")
    if runtime:
        reapply_evidence = ready_reapply(closed, ready_deployments, ready_template_hash, env)
    if snapshot_out is not None:
        require(snapshot_out.parent.resolve(strict=True) == parent, "ready snapshot must stay in the private scope directory")
    guard = subprocess.run(["bash", HERE / "infra" / "check-scope.sh", f"--verify-{stage}"], env=env,
                           timeout=120, check=True, stdout=subprocess.PIPE, text=True)
    vm_id = guard.stdout.removesuffix("\n")
    identity = scope["bootstrap_object_id"], scope["bootstrap_client_id"]
    if snapshot_out is not None:
        return snapshot_ready(parent / snapshot_out.name, env[PREFIX + "RUN_ID"], vm_id, identity)
    if runtime:
        reapply_evidence.update(current_ready_evidence(ready_readbacks, ready_state_sha256, env[PREFIX + "RUN_ID"], vm_id))
        return capture(parent / "runtime-boot", start, scope["private_endpoint_ipv4"], challenge,
                       vm_id=vm_id, expires_at=end, identity=identity,
                       reapply_evidence=reapply_evidence)
    return capture(parent / "closed-boot", start, scope["private_endpoint_ipv4"], challenge, vm_id=vm_id)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--scope", type=Path, required=True)
    parser.add_argument("--scope-sha256", required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--runtime", action="store_true", help="observe the applied ready VM inside the approved window")
    mode.add_argument("--snapshot-ready", type=Path, metavar="DIRECTORY",
                      help="read the deallocated ready VM's ARM state into a fresh scope subdirectory; never start it")
    parser.add_argument("--ready-deployments", nargs=2, metavar=("APPLIED", "REAPPLIED"),
                        help="subscription deployment names from the two ordered azd ready applies")
    parser.add_argument("--ready-template-hash", help="independently approved ARM template hash for the ready stage")
    parser.add_argument("--ready-readbacks", nargs=2, type=Path, metavar=("BEFORE", "AFTER"),
                        help="independent ready ARM model directories in apply order")
    parser.add_argument("--ready-state-sha256", help="independently approved ready configuration digest")
    args = parser.parse_args()
    os.umask(0o077)
    name = "Ready snapshot" if args.snapshot_ready is not None else "Runtime boot" if args.runtime else "Closed boot"
    try:
        out = run(args.scope, args.scope_sha256, os.environ, runtime=args.runtime, snapshot_out=args.snapshot_ready,
                  ready_deployments=args.ready_deployments, ready_template_hash=args.ready_template_hash,
                  ready_readbacks=args.ready_readbacks, ready_state_sha256=args.ready_state_sha256)
    except FileExistsError:
        parser.exit(1, f"{name} already recorded in the scope directory; do not retry.\n")
    except (ClosureError, ReadyDrift) as err:
        parser.exit(1, f"{name} not qualified: {err}; reconcile VM power before any action.\n")
    except (ValueError, KeyError, TypeError, AttributeError, OSError, subprocess.SubprocessError) as err:
        parser.exit(1, f"{name} not qualified ({type(err).__name__}); reconcile VM power before any action.\n")
    print(f"{name} qualified: {out}")


if __name__ == "__main__":
    main()
