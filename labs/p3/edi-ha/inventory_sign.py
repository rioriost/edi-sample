#!/usr/bin/env python3
"""Sign one independently approved held inventory envelope and optionally encrypt its handoff."""

from contextlib import nullcontext
import os
from pathlib import Path
import subprocess

import inventory
import inventory_transport as transport
from inventory_custody import SIGNATURE_NAMESPACE, SSH_KEYGEN, _custody_request, _verify_signature
from inventory_source import SOURCE_LIMIT, decode_source
from watch import (P2, Parser, Rejected, check, decode, emit, evidence_directory,
                   load_sealed, same, seal_record, time_utc)


def _sign(raw, private_key):
    key = transport.private_key_stamp(private_key, "inventory-sign")
    try:
        result = subprocess.run(
            [SSH_KEYGEN, "-Y", "sign", "-f", private_key, "-n", SIGNATURE_NAMESPACE],
            input=raw, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=P2.CLEAN_ENV,
            cwd="/", start_new_session=True, timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise Rejected("inventory-sign-unavailable") from None
    check(result.returncode == 0 and 0 < len(result.stdout) <= transport.SIGNATURE_LIMIT, "inventory-sign-failed")
    check(transport.private_key_stamp(private_key, "inventory-sign") == key, "inventory-sign-key-changed")
    return result.stdout


def sign_source(plan_raw, cfg, custody_raw, custody_sha256, signers_raw, *,
                kind, sources, private_key, age_tools=None, outbox=None):
    """Seal only bytes pinned by the independent custodian; never access the network."""
    custody, plan, times, writer, signers = _custody_request(
        plan_raw, cfg, custody_raw, custody_sha256, signers_raw,
    )
    check(signers is not None, "custody-signers-required")
    encrypted = "age_recipient" in custody
    check(encrypted == (age_tools is not None) == (outbox is not None), "custody-transport-required")
    check(isinstance(kind, str) and kind in inventory.FILES, "inventory-sign-kind")
    plan_sha256, phase, fence = (custody[name] for name in ("plan_sha256", "phase", "fence"))
    opened, closed = inventory.fence_window(fence, phase, times, plan["sample_limit_s"])
    scope = inventory.scopes(cfg, writer, plan["run_id"], sql_observer=plan["sql_observer"],
                             data_observers=plan["data_observers"])[kind]
    pin = custody["source_sha256"][kind]
    name = f"{kind}.source.json"
    with evidence_directory(sources) as fd, (
        evidence_directory(outbox) if encrypted else nullcontext(fd)
    ) as dst:
        check(not encrypted or not os.path.samestat(os.fstat(fd), os.fstat(dst)), "inventory-transport-outbox")
        raw = load_sealed(name, dir_fd=fd, limit=SOURCE_LIMIT)
        check(P2.digest(raw) == pin, "inventory-sign-source-pin")
        meta, _ = decode_source(raw, plan_sha256=plan_sha256, phase=phase, fence_epoch=fence["epoch"], kind=kind)
        observer = signers[kind]["observer_id"]
        check(meta["observer_id"] == observer and same(meta["scope"], scope)
              and opened <= time_utc(meta["captured_at"]) <= closed, "inventory-sign-source-binding")
        proof_name = f"{kind}.source.age" if encrypted else f"{name}.sig"
        try:
            os.stat(proof_name, dir_fd=dst, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise FileExistsError(proof_name)
        signature = _sign(raw, private_key)
        _verify_signature(raw, signature, signers[kind], observer, kind)
        proof = (transport.encrypt(raw, signature, custody_sha256, custody["age_recipient"], age_tools)
                 if encrypted else signature)
        check(load_sealed(name, dir_fd=fd, limit=SOURCE_LIMIT) == raw, "inventory-sign-source-changed")
        seal_record(dst, proof_name, proof)
    receipt = {"version": 1, "status": "inventory-source-encrypted" if encrypted else "inventory-source-signed",
               "kind": kind, "plan_sha256": plan_sha256, "phase": phase, "fence_epoch": fence["epoch"],
               "observer_id": observer, "custody_sha256": custody_sha256, "signers_sha256": custody["signers_sha256"],
               "source_sha256": pin, "signature_sha256": P2.digest(signature)}
    if encrypted:
        receipt["ciphertext_sha256"] = P2.digest(proof)
    return receipt


def main(argv=None):
    parser = Parser(description=__doc__)
    for name in ("plan", "p2_config", "custody"):
        parser.add_argument(name, type=Path)
    parser.add_argument("custody_sha256")
    parser.add_argument("signers", type=Path)
    parser.add_argument("kind", choices=inventory.FILES)
    parser.add_argument("sources", type=Path)
    parser.add_argument("private_key", type=Path)
    parser.add_argument("--age-bin-dir", type=Path, help="absolute directory containing trusted age")
    parser.add_argument("--outbox", type=Path, help="separate protected directory for ciphertext")
    try:
        args = parser.parse_args(argv)
        os.umask(0o077)
        plan, cfg_raw, custody, signers = (load_sealed(path, limit=8192)
                                          for path in (args.plan, args.p2_config, args.custody, args.signers))
        cfg = P2.config(args.p2_config)
        check(cfg == decode(cfg_raw), "p2-binding")
        emit(sign_source(plan, cfg, custody, args.custody_sha256, signers, kind=args.kind, sources=args.sources,
                         private_key=args.private_key, age_tools=args.age_bin_dir, outbox=args.outbox))
        return 0
    except Rejected as exc:
        emit({"version": 1, "status": "rejected", "step": str(exc)})
    except FileExistsError:
        emit({"version": 1, "status": "rejected", "step": "inventory-sign-exists"})
    except (OSError, ValueError, P2.Failure, RecursionError):
        emit({"version": 1, "status": "rejected", "step": "inventory-sign-input"})
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
