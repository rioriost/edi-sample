"""Adapt pinned Linux cgroup tracepoint evidence offline; never access tracefs.

See PROCESS-FENCE.md for the trusted producer and normalized input contracts.
"""

from datetime import timedelta
import re

from watch import MAX_INPUT, MAX_WINDOW, P2, Rejected, check, decode, object_fields, time_utc, wall_text


_PATH = re.compile(r"(?:/[A-Za-z0-9_][A-Za-z0-9_.@-]*)+")
_DIGEST = re.compile(r"[a-f0-9]{64}")
_IDENTITY = ("host_id", "boot_id", "supervisor_invocation_id", "invocation_id", "cgroup", "kernel_id")
_PROFILE = "linux-cgroup-v2-mkdir-rmdir-v1"
_EVENTS = ("cgroup_mkdir", "cgroup_rmdir")
_MAX_EVENTS = 512
_MAX_ERROR_US = 2000


def _uint(value, minimum, maximum):
    return type(value) is int and minimum <= value <= maximum


def _path(value):
    return isinstance(value, str) and len(value) <= 512 and _PATH.fullmatch(value) is not None


def _utc(value):
    try:
        return time_utc(value)
    except ValueError:
        raise Rejected("timestamp") from None


def _document(raw, pin, limit, kind):
    check(isinstance(raw, bytes) and 0 < len(raw) <= limit, f"{kind}-size")
    check(P2.digest(raw) == pin, f"{kind}-pin")
    try:
        return decode(raw)
    except (ValueError, P2.Failure, RecursionError):
        raise Rejected(f"{kind}-json") from None


def _binding(row):
    object_fields(row, "version", "capture_id", "ownership", *_IDENTITY, "fence_epoch", "ack_sha256",
                  "start_utc", "bound_at", "closed_at", "fenced_at", "observe_through", "inventory_before")
    check(_uint(row["version"], 1, 1)
          and all(P2.uuid_is_canonical(row[key]) for key in (*_IDENTITY[:4], "capture_id", "fence_epoch"))
          and row["invocation_id"] != row["supervisor_invocation_id"]
          and row["ownership"] == "supervisor-exclusive" and _path(row["cgroup"])
          and _uint(row["kernel_id"], 1, 2**64 - 1)
          and isinstance(row["ack_sha256"], str) and _DIGEST.fullmatch(row["ack_sha256"]), "binding")
    start, bound, closed, fenced, through, cutoff = (
        _utc(row[k]) for k in ("start_utc", "bound_at", "closed_at", "fenced_at", "observe_through", "inventory_before")
    )
    check(start <= bound <= closed < fenced <= through < cutoff
          and cutoff - start <= timedelta(seconds=MAX_WINDOW), "binding-window")
    return start, bound, closed, fenced, through, cutoff


def _anchor(row):
    object_fields(row, "boot_ns", "at")
    check(_uint(row["boot_ns"], 0, 2**63 - 1), "trace-clock")
    return row["boot_ns"], _utc(row["at"])


def _continuity(row, binding, start, through, cutoff):
    object_fields(row, "version", "capture_id", "host_id", "boot_id", "profile", "clock", "coverage",
                  "lost_events", "event_count", "stream_sha256", "start", "end", "max_error_us")
    check(_uint(row["version"], 1, 1)
          and all(row[key] == binding[key] for key in ("capture_id", "host_id", "boot_id")), "trace-origin")
    check(row["profile"] == _PROFILE and row["clock"] == "boot", "trace-profile")
    check(row["coverage"] == "continuous-all-v2-mkdir-rmdir"
          and _uint(row["lost_events"], 0, 0) and _uint(row["event_count"], 2, _MAX_EVENTS), "trace-continuity")
    error_us = row["max_error_us"]
    check(_uint(error_us, 1, _MAX_ERROR_US), "trace-clock")
    start_ns, start_at = _anchor(row["start"])
    end_ns, end_at = _anchor(row["end"])
    error = timedelta(microseconds=error_us)
    wall_elapsed = end_at - start_at
    check(start - start_at >= error and end_at - through >= error and cutoff - end_at > error
          and timedelta(0) < wall_elapsed <= timedelta(seconds=MAX_WINDOW + 1)
          and 0 < end_ns - start_ns <= (MAX_WINDOW + 1) * 10**9, "trace-window")
    check(abs((wall_elapsed // timedelta(microseconds=1)) * 1000 - (end_ns - start_ns))
          <= error_us * 1000, "trace-clock")
    return start_ns, end_ns, start_at, error_us


def _subject_events(events, count, binding, start_ns, end_ns):
    check(isinstance(events, list) and len(events) == count, "trace-continuity")
    mkdir_ns = rmdir_ns = None
    last = start_ns
    for seq, row in enumerate(events, 1):
        object_fields(row, "seq", "boot_ns", "event", "root", "level", "id", "path")
        check(_uint(row["seq"], seq, seq), "trace-continuity")
        ns, kind, path, ident = row["boot_ns"], row["event"], row["path"], row["id"]
        check(_uint(ns, last, end_ns) and start_ns < ns < end_ns, "trace-clock")
        last = ns
        check(kind in _EVENTS and _uint(row["root"], 0, 0) and _path(path)
              and _uint(row["level"], path.count("/"), path.count("/"))
              and _uint(ident, 1, 2**64 - 1), "trace-event")
        same_id = ident == binding["kernel_id"]
        same_path = path == binding["cgroup"]
        check(same_id == same_path, "trace-replacement")
        if not same_id:
            continue
        if kind == "cgroup_mkdir":
            check(mkdir_ns is None and rmdir_ns is None, "trace-lifecycle")
            mkdir_ns = ns
        else:
            check(mkdir_ns is not None and rmdir_ns is None and ns > mkdir_ns, "trace-lifecycle")
            rmdir_ns = ns
    check(mkdir_ns is not None and rmdir_ns is not None, "trace-incomplete")
    return mkdir_ns, rmdir_ns


def _utc_bounds(ns, anchor_ns, anchor_at, error_us):
    delta = ns - anchor_ns
    try:
        return (anchor_at + timedelta(microseconds=delta // 1000 - error_us),
                anchor_at + timedelta(microseconds=(delta + 999) // 1000 + error_us))
    except OverflowError:
        raise Rejected("trace-clock") from None


def collect(stream_raw, continuity_raw, binding_raw, *, continuity_sha256, binding_sha256):
    """Return only the v2 cgroup_removal row; pins are from independent custodians."""
    binding = _document(binding_raw, binding_sha256, 8192, "binding")
    continuity = _document(continuity_raw, continuity_sha256, 8192, "continuity")
    start, bound, closed, fenced, through, cutoff = _binding(binding)
    start_ns, end_ns, anchor_at, error_us = _continuity(continuity, binding, start, through, cutoff)
    events = _document(stream_raw, continuity["stream_sha256"], MAX_INPUT, "stream")
    mkdir_ns, rmdir_ns = _subject_events(events, continuity["event_count"], binding, start_ns, end_ns)
    mkdir_min, mkdir_max = _utc_bounds(mkdir_ns, start_ns, anchor_at, error_us)
    rmdir_min, rmdir_max = _utc_bounds(rmdir_ns, start_ns, anchor_at, error_us)
    check(start <= mkdir_min and mkdir_max <= bound and closed <= rmdir_min and rmdir_max <= fenced,
          "trace-fence-window")

    identity = {key: binding[key] for key in _IDENTITY}
    return {
        "ownership": binding["ownership"],
        "bound": {**identity, "at": binding["bound_at"]},
        "removed": {**identity, "at": wall_text(rmdir_max), "operation": "cgroup-v2-rmdir", "result": 0,
                    "fence_epoch": binding["fence_epoch"], "ack_sha256": binding["ack_sha256"]},
    }
