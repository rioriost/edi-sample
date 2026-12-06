#!/usr/bin/env python3
import argparse
import hashlib
import json
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path


UTC = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z")
SHA256 = re.compile(r"[0-9a-f]{64}")
SYSTEMS = ("db", "blob", "audit", "partner")
MAX_BYTES = 2 * 1024 * 1024
RPO_LIMIT = timedelta(minutes=15)
RTO_LIMIT = timedelta(hours=4)
MAX_OBJECTIVE_SECONDS = 2**31 - 1
SOURCE_FIELDS = "incidentUtc routingEpoch checkpoints unknownDeliveries confirmedDeliveries"
MEASURED_SOURCE_FIELDS = SOURCE_FIELDS + " version sourceClosedUtc checkpointCount"
RECONCILIATION_FIELDS = (
    "previousEpoch routingEpoch oldFenceUtc restoreStartedUtc restoreReadyUtc newEgressFencedUtc "
    "reconciledUtc checkpoints heldUnknownDeliveries retainedConfirmedDeliveries"
)


@dataclass(frozen=True)
class ApprovedObjectives:
    sha256: str
    rpo_limit: timedelta
    rto_limit: timedelta


class InvalidEvidence(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise InvalidEvidence(reason)


def fields(value, expected, reason):
    require(type(value) is dict and value.keys() == set(expected.split()), reason)


def timestamp(value):
    require(type(value) is str and UTC.fullmatch(value), "invalid UTC timestamp")
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        raise InvalidEvidence("invalid UTC timestamp") from None


def is_digest(value):
    return type(value) is str and SHA256.fullmatch(value) is not None


def delivery_ids(value):
    require(type(value) is list and all(is_digest(item) for item in value),
            "invalid delivery identifiers")
    ids = set(value)
    require(len(ids) == len(value), "duplicate delivery identifier")
    return ids


def dispatches(value, enabled, ack):
    require(type(value) is list, "unexpected outbound evidence")
    sent = {}
    for row in value:
        fields(row, "deliveryId sentUtc", "outbound evidence must include delivery ID and send time")
        delivery = row["deliveryId"]
        require(is_digest(delivery), "invalid delivery identifiers")
        require(delivery not in sent, "duplicate delivery identifier")
        observed = timestamp(row["sentUtc"])
        require(enabled <= observed <= ack, "outbound attempt outside the enabled resumption window")
        sent[delivery] = observed
    return sent


def checkpoints(values, incident, source=False):
    require(type(values) is list and values, "checkpoint sequence must be nonempty")
    rows = []
    for sequence, value in enumerate(values, 1):
        fields(value, "sequence committedUtc digests", "unexpected checkpoint fields")
        committed = timestamp(value["committedUtc"])
        digests = value["digests"]
        require(type(value["sequence"]) is int and value["sequence"] == sequence
                and (not rows or rows[-1][0] <= committed) and committed <= incident,
                "checkpoints must be contiguous and in pre-incident commit order")
        fields(digests, " ".join(SYSTEMS), "checkpoint must cover DB, Blob, audit and partner evidence")
        require(all(is_digest(digest) for digest in digests.values()), "invalid checkpoint digest")
        rows.append((committed, digests))
    require(not source or rows[-1][0] == incident,
            "source evidence must include the final synthetic checkpoint at the incident boundary")
    return rows


def source_journal(source):
    require(type(source) is dict, "unexpected source evidence fields")
    measured = "version" in source
    fields(source, MEASURED_SOURCE_FIELDS if measured else SOURCE_FIELDS, "unexpected source evidence fields")
    incident = timestamp(source["incidentUtc"])
    closed = None
    if measured:
        require(type(source["version"]) is int and source["version"] == 2, "invalid source evidence version")
        closed = timestamp(source["sourceClosedUtc"])
        require(incident <= closed, "source closure precedes the incident")
    original = checkpoints(source["checkpoints"], incident, source=not measured)
    if measured:
        count = source["checkpointCount"]
        require(type(count) is int and 0 < count == len(original),
                "source checkpointCount must match the complete source journal")
    return incident, closed, original


def reconcile(source, recovery, *, objectives=None, checkpoint_report=None):
    incident, closed, original = source_journal(source)
    if closed is not None:
        require(objectives is not None and checkpoint_report is not None
                and checkpoint_report.get("sourceVersion") == 2,
                "source version 2 requires pinned same-region objectives and all four pinned system readbacks")
    before, previous, after = source["routingEpoch"], recovery["previousEpoch"], recovery["routingEpoch"]
    require(type(before) is type(previous) is type(after) is int and 0 <= before == previous < after,
            "routing epoch did not advance from the source epoch")
    fences = recovery["oldFenceUtc"]
    fields(fences, "ingress writes egress", "all old-cell fences must be recorded")
    fenced = [timestamp(t) for t in fences.values()]
    started, ready, reconciled = (
        timestamp(recovery[k]) for k in ("restoreStartedUtc", "restoreReadyUtc", "reconciledUtc"))
    require(incident <= min(fenced) and max(fenced) <= started <= ready <= reconciled
            and timestamp(recovery["newEgressFencedUtc"]) <= started,
            "restore, fences and reconciliation are out of order")
    if closed is not None:
        require(max(fenced) <= closed <= reconciled,
                "source closure must be between the latest old-cell fence and reconciliation")

    recovered = checkpoints(recovery["checkpoints"], incident)
    require(recovered == original[:len(recovered)],
            "recovered checkpoints do not exactly match the source prefix")
    if checkpoint_report is not None:
        check_readbacks(recovery, checkpoint_report)
    unknown, confirmed = (delivery_ids(source[k]) for k in ("unknownDeliveries", "confirmedDeliveries"))
    held = delivery_ids(recovery["heldUnknownDeliveries"])
    retained = delivery_ids(recovery["retainedConfirmedDeliveries"])
    require(not unknown & confirmed and held == unknown, "UNKNOWN deliveries were not all held")
    require(retained == confirmed, "confirmed deliveries differ from the recovered suppression record")
    rpo = incident - recovered[-1][0]
    report = {
        "recoveredCheckpoints": len(recovered),
        "missingSuffixCheckpoints": len(original) - len(recovered),
        "rpoSeconds": rpo.total_seconds(),
        "rpoTargetMet": rpo <= (RPO_LIMIT if objectives is None else objectives.rpo_limit),
    }
    if objectives is not None:
        report["objectivesSha256"] = objectives.sha256
    if closed is not None:
        report["sourceVersion"] = 2
    return incident, reconciled, held | confirmed, report


def evaluate_pre_resume(source, recovery, *, objectives=None, checkpoint_report=None):
    fields(recovery, RECONCILIATION_FIELDS, "unexpected pre-resume evidence fields")
    _, _, _, report = reconcile(source, recovery, objectives=objectives, checkpoint_report=checkpoint_report)
    return {
        **report,
        "check": "pre-resume-reconciliation",
        "result": "pass" if report["rpoTargetMet"] else "fail",
    }


def evaluate(source, recovery, *, objectives=None, checkpoint_report=None):
    fields(recovery, RECONCILIATION_FIELDS + " newEgressEnabledUtc approvedUtc routedUtc "
           "probeDeliveryId intakeSucceededUtc deliveryAckedUtc emittedDeliveries",
           "unexpected recovery evidence fields")
    incident, reconciled, suppressed, report = reconcile(
        source, recovery, objectives=objectives, checkpoint_report=checkpoint_report)
    approved, routed, enabled, intake, ack = (
        timestamp(recovery[k]) for k in ("approvedUtc", "routedUtc", "newEgressEnabledUtc",
                                         "intakeSucceededUtc", "deliveryAckedUtc"))
    require(reconciled <= approved <= routed <= enabled <= ack and routed <= intake <= ack,
            "reconciliation, approval, routing and resume are out of order")

    emitted = dispatches(recovery["emittedDeliveries"], enabled, ack)
    probe = recovery["probeDeliveryId"]
    require(is_digest(probe) and probe in emitted, "resumption probe missing from outbound evidence")
    require(intake <= emitted[probe], "resumption probe was sent before successful intake")
    require(suppressed.isdisjoint(emitted), "held or already confirmed delivery was emitted")
    rto = ack - incident
    rto_met = rto <= (RTO_LIMIT if objectives is None else objectives.rto_limit)
    return {
        **report,
        "result": "pass" if report["rpoTargetMet"] and rto_met else "fail",
        "rtoSeconds": rto.total_seconds(),
        "rtoTargetMet": rto_met,
    }


def unique_fields(pairs):
    value = {}
    for key, field in pairs:
        require(key not in value, "duplicate JSON field")
        value[key] = field
    return value


def read_bytes(path):
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    require(len(raw) <= MAX_BYTES, "evidence file exceeds the lab size limit")
    return raw


def reject_json_constant(_):
    raise InvalidEvidence("invalid JSON constant")


def decode(raw, *, strict=False):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields,
                      parse_constant=reject_json_constant if strict else None)


def read(path):
    return decode(read_bytes(path))


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def version_one(value):
    return type(value["version"]) is int and value["version"] == 1


def readback_length(raw, expected_sha, system, source_sha, epoch, original):
    require(is_digest(expected_sha) and digest(raw) == expected_sha, f"{system} readback differs from approved bytes")
    readback = decode(raw)
    fields(readback, "version system sourceSha256 routingEpoch checkpoints", f"unexpected {system} readback fields")
    require(version_one(readback) and readback["system"] == system and readback["sourceSha256"] == source_sha
            and type(readback["routingEpoch"]) is int and readback["routingEpoch"] == epoch,
            f"{system} readback does not match the approved source and recovery epoch")
    rows = readback["checkpoints"]
    require(type(rows) is list and len(rows) <= len(original), f"invalid {system} checkpoint count")
    for sequence, row in enumerate(rows, 1):
        fields(row, "sequence digest", f"unexpected {system} checkpoint fields")
        require(type(row["sequence"]) is int and row["sequence"] == sequence,
                f"{system} checkpoints must form a contiguous prefix")
        require(row["digest"] == original[sequence - 1][1][system],
                f"{system} checkpoint differs from the source effect")
    return len(rows)


def derive_checkpoints(source_raw, approval_raw, approval_pin, readbacks):
    require(is_digest(approval_pin) and digest(approval_raw) == approval_pin,
            "checkpoint input approval does not match the independent SHA-256 pin")
    approval = decode(approval_raw)
    fields(approval, "version sourceSha256 routingEpoch readbackSha256", "unexpected checkpoint approval fields")
    require(version_one(approval), "invalid checkpoint approval version")
    source_sha = digest(source_raw)
    require(approval["sourceSha256"] == source_sha, "source evidence differs from the checkpoint approval")
    fields(approval["readbackSha256"], " ".join(SYSTEMS), "approval must pin all four system readbacks")
    require(set(readbacks) == set(SYSTEMS), "all four system readbacks are required")

    source = decode(source_raw)
    _, closed, original = source_journal(source)
    previous, epoch = source["routingEpoch"], approval["routingEpoch"]
    require(type(previous) is type(epoch) is int and 0 <= previous < epoch,
            "checkpoint readbacks require a new routing epoch")
    counts = {
        system: readback_length(readbacks[system], approval["readbackSha256"][system], system,
                                source_sha, epoch, original)
        for system in SYSTEMS
    }
    common = min(counts.values())
    require(common > 0, "no common recovered checkpoint across all four systems")
    report = {
        "sourceSha256": source_sha,
        "checkpointInputApprovalSha256": approval_pin,
        "previousEpoch": previous,
        "routingEpoch": epoch,
        "readbackCounts": counts,
        "checkpoints": source["checkpoints"][:common],
    }
    if closed is not None:
        report["sourceVersion"] = 2
    return report


def add_checkpoint_options(parser, *, required=False):
    parser.add_argument("--checkpoint-approval", type=Path, required=required,
                        help="independent approval of the source and four readbacks")
    parser.add_argument("--checkpoint-approval-sha256", required=required,
                        help="out-of-band SHA-256 of the checkpoint approval")
    for system in SYSTEMS:
        parser.add_argument(f"--{system}", type=Path, required=required, help=f"{system} checkpoint readback")


def load_checkpoints(source_raw, args):
    paths = {system: getattr(args, system) for system in SYSTEMS}
    options = (args.checkpoint_approval, args.checkpoint_approval_sha256, *paths.values())
    if all(option is None for option in options):
        return None
    require(all(option is not None for option in options),
            "checkpoint verification requires the approval, its pin and all four system readbacks")
    return derive_checkpoints(source_raw, read_bytes(args.checkpoint_approval), args.checkpoint_approval_sha256,
                              {system: read_bytes(path) for system, path in paths.items()})


def load_objectives(args, checkpoint_report):
    if args.objectives is None:
        return None
    require(checkpoint_report is not None, "approved objectives require all four pinned system readbacks")
    raw = read_bytes(args.objectives)
    pin = args.objectives_sha256
    require(is_digest(pin) and digest(raw) == pin, "recovery objectives do not match the independent SHA-256 pin")
    objectives = decode(raw, strict=True)
    fields(objectives, "version scope sourceSha256 routingEpoch rpoLimitSeconds rtoLimitSeconds",
           "unexpected recovery objectives fields")
    require(version_one(objectives), "invalid recovery objectives version")
    require(objectives["scope"] == "same-region", "recovery objectives must have same-region scope")
    require(objectives["sourceSha256"] == checkpoint_report["sourceSha256"],
            "recovery objectives do not match the exact source receipt")
    epoch = objectives["routingEpoch"]
    require(type(epoch) is int and epoch == checkpoint_report["routingEpoch"],
            "recovery objectives do not match the recovery routing epoch")
    for key in ("rpoLimitSeconds", "rtoLimitSeconds"):
        seconds = objectives[key]
        require(type(seconds) is int and 0 < seconds <= MAX_OBJECTIVE_SECONDS,
                f"{key} must be an integer from 1 to {MAX_OBJECTIVE_SECONDS}")
    return ApprovedObjectives(pin, timedelta(seconds=objectives["rpoLimitSeconds"]),
                              timedelta(seconds=objectives["rtoLimitSeconds"]))


def check_readbacks(reconciliation, checkpoint_report):
    require(all(reconciliation[key] == checkpoint_report[key]
                for key in ("checkpoints", "previousEpoch", "routingEpoch")),
            "reconciliation does not match the independently read back checkpoint prefix and epoch")


def review_approval(source_raw, reconciliation_raw, approval_raw, approval_pin, checkpoint_report, objectives):
    require(is_digest(approval_pin) and digest(approval_raw) == approval_pin,
            "approval does not match the independent SHA-256 pin")
    approval = decode(approval_raw)
    expected = "sourceSha256 reconciliationSha256 approvedUtc"
    if checkpoint_report is not None:
        expected += " checkpointInputApprovalSha256"
    if objectives is not None:
        expected += " objectivesSha256"
    fields(approval, expected, "approval fields do not match the requested verification mode")
    require(approval["sourceSha256"] == digest(source_raw),
            "source evidence differs from the approved bytes")
    require(approval["reconciliationSha256"] == digest(reconciliation_raw),
            "pre-resume reconciliation differs from the approved bytes")
    if objectives is not None:
        require(approval["objectivesSha256"] == objectives.sha256,
                "recovery objectives differ from the final approval")

    source, reconciliation = decode(source_raw), decode(reconciliation_raw)
    report = evaluate_pre_resume(source, reconciliation, objectives=objectives, checkpoint_report=checkpoint_report)
    require(report["result"] == "pass",
            "approved reconciliation did not meet the pre-resume checks")
    if checkpoint_report is not None:
        require(approval["checkpointInputApprovalSha256"] == checkpoint_report["checkpointInputApprovalSha256"]
                and approval["sourceSha256"] == checkpoint_report["sourceSha256"],
                "checkpoint readbacks differ from the final approval")
    return source, reconciliation, approval, report


def verify_cutover_approval(source_raw, reconciliation_raw, approval_raw, approval_pin, checkpoint_report,
                            *, objectives, current_epoch):
    _, reconciliation, approval, report = review_approval(
        source_raw, reconciliation_raw, approval_raw, approval_pin, checkpoint_report, objectives)
    require(report.get("sourceVersion") == 2, "cutover approval checking requires measured source version 2")
    require(type(current_epoch) is int and current_epoch == reconciliation["previousEpoch"],
            "current routing epoch differs from the approved previous epoch")
    now = datetime.now(timezone.utc)
    require(timestamp(reconciliation["reconciledUtc"]) <= timestamp(approval["approvedUtc"]) <= now,
            "cutover approval must follow reconciliation and not be in the future")
    return {
        **report, **approval,
        "check": "cutover-approval",
        "approvalSha256": approval_pin,
        "checkedUtc": now.isoformat(timespec="microseconds").replace("+00:00", "Z"),
        "previousEpoch": current_epoch,
        "routingEpoch": reconciliation["routingEpoch"],
    }


def verify_approved(source_raw, reconciliation_raw, recovery, approval_raw, approval_pin, checkpoint_report=None,
                    *, objectives=None):
    source, reconciliation, approval, _ = review_approval(
        source_raw, reconciliation_raw, approval_raw, approval_pin, checkpoint_report, objectives)
    result = evaluate(source, recovery, objectives=objectives, checkpoint_report=checkpoint_report)
    require(all(recovery[key] == reconciliation[key] for key in reconciliation),
            "final evidence does not match the approved reconciliation")
    require(recovery["approvedUtc"] == approval["approvedUtc"],
            "final approval time differs from the independent approval")
    if checkpoint_report is not None:
        result["checkpointInputApprovalSha256"] = approval["checkpointInputApprovalSha256"]
    return {**result, "approvalSha256": approval_pin}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Check synthetic or measured P3 recovery evidence offline.",
                                     allow_abbrev=False)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--pre-resume", action="store_true",
                       help="check reconciliation and RPO while egress remains fenced; does not approve cutover")
    modes.add_argument("--check-approval", action="store_true",
                       help="check the pinned measured cutover approval before changing any route")
    parser.add_argument("--current-routing-epoch", type=int,
                        help="independently observed current epoch; required with --check-approval")
    parser.add_argument("--reconciliation", type=Path, help="exact pre-resume receipt reviewed for approval")
    parser.add_argument("--approval", type=Path, help="independent approval of the reconciliation and its inputs")
    parser.add_argument("--approval-sha256", help="out-of-band SHA-256 of the exact approval file bytes")
    add_checkpoint_options(parser)
    parser.add_argument("--objectives", type=Path,
                        help="approved same-region objectives (required for source version 2 with all four readbacks)")
    parser.add_argument("--objectives-sha256", help="out-of-band SHA-256 of the exact objectives file bytes")
    parser.add_argument("source", type=Path)
    parser.add_argument("recovery", type=Path, help="reconciliation before cutover, or final recovery evidence")
    args = parser.parse_args(argv)
    approval_options = (args.reconciliation, args.approval, args.approval_sha256)
    if args.pre_resume:
        if any(option is not None for option in approval_options):
            parser.error("--pre-resume does not accept final approval inputs")
    elif args.check_approval:
        if args.reconciliation is not None:
            parser.error("--check-approval takes the reconciliation as the second positional file")
        if any(option is None for option in (*approval_options[1:], args.current_routing_epoch)):
            parser.error("--check-approval requires --approval, --approval-sha256 and --current-routing-epoch")
    elif any(option is None for option in approval_options):
        parser.error("final verification requires --reconciliation, --approval and --approval-sha256")
    if not args.check_approval and args.current_routing_epoch is not None:
        parser.error("--current-routing-epoch requires --check-approval")
    if (args.objectives is None) != (args.objectives_sha256 is None):
        parser.error("--objectives and --objectives-sha256 must be supplied together")
    try:
        source_raw = read_bytes(args.source)
        checkpoint_report = load_checkpoints(source_raw, args)
        objectives = load_objectives(args, checkpoint_report)
        if args.pre_resume:
            reconciliation_raw = read_bytes(args.recovery)
            reconciliation = decode(reconciliation_raw)
            report = evaluate_pre_resume(decode(source_raw), reconciliation, objectives=objectives,
                                         checkpoint_report=checkpoint_report)
            if report["result"] == "pass":
                report.update(sourceSha256=digest(source_raw), reconciliationSha256=digest(reconciliation_raw))
                if checkpoint_report is not None:
                    report["checkpointInputApprovalSha256"] = checkpoint_report["checkpointInputApprovalSha256"]
        elif args.check_approval:
            report = verify_cutover_approval(source_raw, read_bytes(args.recovery), read_bytes(args.approval),
                                             args.approval_sha256, checkpoint_report, objectives=objectives,
                                             current_epoch=args.current_routing_epoch)
        else:
            report = verify_approved(source_raw, read_bytes(args.reconciliation), read(args.recovery),
                                     read_bytes(args.approval), args.approval_sha256, checkpoint_report,
                                     objectives=objectives)
    except InvalidEvidence as exc:
        print(f"P3 recovery evidence invalid: {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError, RecursionError):
        print("P3 recovery evidence could not be read as JSON", file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True))
    return 0 if report["result"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
