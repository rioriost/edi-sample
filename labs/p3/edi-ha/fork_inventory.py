"""Reconcile a pinned synthetic-host fork trace against an audited task inventory."""

from cgroup_observation import _document, _path, _uint
from watch import MAX_INPUT, check, object_fields


_TID_MAX = 2**31 - 1
_EVENT_LIMIT = 512
_TASK_LIMIT = 256
_NS_MAX = 2**63 - 1


def verify_coverage(stream_raw, expected_tids, *, stream_sha256, cgroup, kernel_id, main_tid,
                    launch_after_ns, bound_before_ns):
    """Return each descendant's kernel fork observation, or reject.

    Requires a separately vouched, uninterrupted initial-namespace trace
    with all cgroup and scheduler fork events before launch through removal.
    The supervisor pins the service main TID and independently brackets the
    launch through its live binding in host boot time. The cgroup must be
    exclusive (no external task attachment, migration, or delegation).
    Numeric TIDs classify neither threads nor process lifetimes; successful
    coverage does not supply reap, manager terminal, or external-write proof.
    """
    check(_path(cgroup) and _uint(kernel_id, 1, 2**64 - 1) and _uint(main_tid, 2, _TID_MAX)
          and _uint(launch_after_ns, 1, _NS_MAX) and _uint(bound_before_ns, launch_after_ns + 1, _NS_MAX),
          "fork-inventory-binding")
    check(isinstance(expected_tids, (set, frozenset)) and len(expected_tids) <= _TASK_LIMIT
          and all(_uint(tid, 2, _TID_MAX) and tid != main_tid for tid in expected_tids), "fork-inventory-expected")
    rows = _document(stream_raw, stream_sha256, MAX_INPUT, "fork-stream")
    check(isinstance(rows, list) and 3 <= len(rows) <= _EVENT_LIMIT, "fork-stream-count")

    seen_tids = set()
    descendants = {}
    created = main_birth = removed = None
    last_ns = last_descendant_ns = 0
    for seq, row in enumerate(rows, 1):
        check(isinstance(row, dict) and _uint(row.get("seq"), seq, seq)
              and _uint(row.get("boot_ns"), max(1, last_ns), _NS_MAX), "fork-stream-order")
        kind, stamp = row.get("event"), row["boot_ns"]
        last_ns = stamp
        if kind in ("cgroup_mkdir", "cgroup_rmdir"):
            object_fields(row, "seq", "boot_ns", "event", "root", "level", "id", "path")
            path, ident = row["path"], row["id"]
            check(_path(path) and _uint(row["root"], 0, 0) and _uint(row["level"], path.count("/"), path.count("/"))
                  and _uint(ident, 1, 2**64 - 1), "fork-stream-cgroup")
            check((path == cgroup) == (ident == kernel_id) and not path.startswith(cgroup + "/"),
                  "fork-inventory-cgroup")
            if ident == kernel_id:
                if kind == "cgroup_mkdir":
                    check(created is None and launch_after_ns < stamp < bound_before_ns, "fork-inventory-cgroup")
                    created = stamp
                else:
                    check(main_birth is not None and removed is None
                          and max(bound_before_ns, last_descendant_ns) < stamp,
                          "fork-inventory-cgroup")
                    removed = stamp
            continue

        check(kind == "sched_process_fork", "fork-stream-event")
        object_fields(row, "seq", "boot_ns", "event", "parent_tid", "child_tid")
        parent, child = row["parent_tid"], row["child_tid"]
        check(_uint(parent, 0, _TID_MAX) and _uint(child, 1, _TID_MAX) and child != parent, "fork-stream-tid")
        if child == main_tid:
            check(parent == 1 and created is not None and created < stamp < bound_before_ns
                  and child not in seen_tids, "fork-inventory-main")
            main_birth = stamp
        elif parent == main_tid or parent in descendants:
            parent_birth = main_birth if parent == main_tid else descendants[parent]["boot_ns"]
            check(parent_birth is not None and parent_birth < stamp and removed is None
                  and child not in seen_tids and len(descendants) < _TASK_LIMIT, "fork-inventory-ancestry")
            descendants[child] = row
            last_descendant_ns = stamp
        elif child in descendants:
            check(False, "fork-inventory-tid-reuse")
        seen_tids.update((parent, child))
    check(removed is not None and descendants.keys() == expected_tids, "fork-inventory-coverage")
    return descendants
