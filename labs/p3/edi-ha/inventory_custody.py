#!/usr/bin/env python3
"""Publish a reconciled held inventory from six independently pinned source envelopes."""

import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

import inventory
import inventory_transport as transport
from inventory_source import SOURCE_LIMIT, decode_source
from watch import P2, Parser, Rejected, check, decode, emit, evidence_directory, load_sealed, object_fields, plan_for, seal_record


SIGNATURE_NAMESPACE = "edi-p3-inventory-v1"
SSH_KEYGEN = "/usr/bin/ssh-keygen"
_ED25519 = re.compile(r"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}")


def _signer_policy(raw, pin, plan_sha256):
    check(type(raw) is bytes and 0 < len(raw) <= 8192
          and inventory.string_matches(inventory.DIGEST, pin) and P2.digest(raw) == pin, "custody-signers-pin")
    policy = decode(raw)
    object_fields(policy, "version", "plan_sha256", "signers")
    check(type(policy["version"]) is int and policy["version"] == 1
          and policy["plan_sha256"] == plan_sha256, "custody-signers-scope")
    signers = policy["signers"]
    object_fields(signers, *inventory.FILES)
    ids, keys = set(), set()
    for signer in signers.values():
        object_fields(signer, "observer_id", "public_key")
        observer, key = signer["observer_id"], signer["public_key"]
        check(P2.uuid_is_canonical(observer) and observer not in ids
              and inventory.string_matches(_ED25519, key) and key not in keys, "custody-signers-identity")
        ids.add(observer)
        keys.add(key)
    return signers


def _verify_signature(raw, signature, signer, observer, kind):
    check(signer["observer_id"] == observer, f"custody-{kind}-signer")
    try:
        with TemporaryDirectory(prefix="edi-inventory-signature-") as work:
            allowed = Path(work) / "allowed"
            proof = Path(work) / "source.sig"
            allowed.write_text(f"{observer} {signer['public_key']}\n", encoding="ascii")
            proof.write_bytes(signature)
            result = subprocess.run(
                [SSH_KEYGEN, "-Y", "verify", "-f", allowed, "-I", observer,
                 "-n", SIGNATURE_NAMESPACE, "-s", proof],
                input=raw, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                cwd=work, env=P2.CLEAN_ENV, timeout=5,
            )
    except (OSError, subprocess.TimeoutExpired):
        raise Rejected(f"custody-{kind}-signature-unavailable") from None
    check(result.returncode == 0, f"custody-{kind}-signature")


def _custody_request(plan_raw, cfg, custody_raw, custody_sha256, signers_raw):
    check(inventory.string_matches(inventory.DIGEST, custody_sha256)
          and P2.digest(custody_raw) == custody_sha256, "custody-pin")
    custody = decode(custody_raw)
    fields = ("version", "plan_sha256", "phase", "fence", "source_sha256")
    check(isinstance(custody, dict), "fields")
    authenticated = "signers_sha256" in custody
    encrypted = "age_recipient" in custody
    object_fields(custody, *fields, *(name for name in ("signers_sha256", "age_recipient") if name in custody))
    check(authenticated == (signers_raw is not None), "custody-signers-required")
    check(not encrypted or (authenticated and inventory.string_matches(transport.AGE_RECIPIENT,
                                                                        custody["age_recipient"])),
          "custody-transport-recipient")
    plan, times, writer = plan_for(plan_raw, cfg)
    plan_sha256 = P2.digest(plan_raw)
    check(plan["version"] == 2 and cfg["tenant"] == "a" and "data_observers" in plan
          and type(custody["version"]) is int and custody["version"] == 1
          and custody["plan_sha256"] == plan_sha256 and custody["phase"] in ("ready", "final"), "custody-scope")
    fence = custody["fence"]
    object_fields(fence, "epoch", "from", "to")
    pins = custody["source_sha256"]
    object_fields(pins, *inventory.FILES)
    check(all(inventory.string_matches(inventory.DIGEST, pin) and pin != "0" * 64 for pin in pins.values())
          and len(set(pins.values())) == len(pins), "custody-source-pins")
    signers = _signer_policy(signers_raw, custody["signers_sha256"], plan_sha256) if authenticated else None
    return custody, plan, times, writer, signers


def publish(plan_raw, cfg, custody_raw, custody_sha256, sources, output, *,
            signers_raw=None, age_tools=None, identity_path=None):
    custody, plan, _, _, signers = _custody_request(plan_raw, cfg, custody_raw, custody_sha256, signers_raw)
    plan_sha256, fence, pins = (custody[name] for name in ("plan_sha256", "fence", "source_sha256"))
    encrypted = "age_recipient" in custody
    check(encrypted == (age_tools is not None) == (identity_path is not None), "custody-transport-required")
    manifest = {"version": plan["version"], "plan_sha256": plan_sha256,
                "phase": custody["phase"], "fence": fence, "sources": {}}
    suffix = "age" if encrypted else "json"
    envelope_names = {kind: f"{kind}.source.{suffix}" for kind in inventory.FILES}
    expected_names = set(envelope_names.values())
    if signers is not None and not encrypted:
        expected_names.update(f"{name}.sig" for name in envelope_names.values())
    artifacts = {}
    with evidence_directory(sources) as fd:
        with os.scandir(fd) as entries:
            check({entry.name for entry in entries} == expected_names, "custody-source-files")
        if encrypted:
            identity = transport.load_identity(identity_path, custody["age_recipient"], age_tools)
        for kind, name in envelope_names.items():
            if encrypted:
                packet = load_sealed(name, dir_fd=fd, limit=transport.PACKET_LIMIT)
                raw, signature = transport.decrypt(packet, custody_sha256, identity, age_tools)
            else:
                raw = load_sealed(name, dir_fd=fd, limit=SOURCE_LIMIT)
            check(P2.digest(raw) == pins[kind], f"custody-{kind}-pin")
            try:
                meta, artifact = decode_source(raw, plan_sha256=plan_sha256, phase=custody["phase"],
                                               fence_epoch=fence["epoch"], kind=kind)
            except Rejected as exc:
                raise Rejected(f"custody-{kind}:{exc}") from None
            if signers is not None:
                if not encrypted:
                    signature = load_sealed(f"{name}.sig", dir_fd=fd, limit=transport.SIGNATURE_LIMIT)
                _verify_signature(raw, signature, signers[kind], meta["observer_id"], kind)
            manifest["sources"][kind] = meta
            artifacts[kind] = artifact

    output.mkdir(mode=0o700)
    pending = output / "pending"
    pending.mkdir(mode=0o700)
    with evidence_directory(output) as parent_fd, evidence_directory(pending) as fd:
        for kind, raw in artifacts.items():
            seal_record(fd, inventory.FILES[kind], raw)
        manifest_raw = P2.json_bytes(manifest)
        seal_record(fd, "manifest.json", manifest_raw)
        receipt = inventory.produce(plan_raw, cfg, fd, P2.digest(manifest_raw))
        os.rename("pending", "verified", src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        os.fsync(parent_fd)
    if signers is not None:
        receipt["provenance"]["source_authentication"] = {
            "scheme": "openssh-ed25519", "custody_sha256": custody_sha256, "signers_sha256": custody["signers_sha256"],
        }
    if encrypted:
        receipt["provenance"]["source_transport"] = {
            "scheme": "age-v1-x25519", "recipient": custody["age_recipient"],
        }
    return receipt


def main(argv=None):
    parser = Parser(description=__doc__)
    parser.add_argument("plan", type=Path)
    parser.add_argument("p2_config", type=Path)
    parser.add_argument("custody", type=Path)
    parser.add_argument("custody_sha256")
    parser.add_argument("sources", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--signers", type=Path, help="sealed observer signer policy pinned by the custody record")
    parser.add_argument("--age-bin-dir", type=Path, help="absolute directory containing trusted age and age-keygen")
    parser.add_argument("--age-identity", type=Path, help="sealed native age identity of the custodian")
    try:
        args = parser.parse_args(argv)
        os.umask(0o077)
        plan = load_sealed(args.plan, limit=8192)
        raw_cfg = load_sealed(args.p2_config, limit=8192)
        cfg = P2.config(args.p2_config)
        check(cfg == decode(raw_cfg), "p2-binding")
        receipt = publish(plan, cfg, load_sealed(args.custody, limit=8192), args.custody_sha256,
                          args.sources, args.output,
                          signers_raw=load_sealed(args.signers, limit=8192) if args.signers is not None else None,
                          age_tools=args.age_bin_dir, identity_path=args.age_identity)
        emit(receipt)
        return 0
    except Rejected as exc:
        emit({"version": 1, "status": "rejected", "step": str(exc)})
    except FileExistsError:
        emit({"version": 1, "status": "rejected", "step": "custody-output-exists"})
    except (OSError, ValueError, P2.Failure, RecursionError):
        emit({"version": 1, "status": "rejected", "step": "custody-input-or-evidence"})
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
