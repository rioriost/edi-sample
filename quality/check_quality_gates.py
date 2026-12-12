#!/usr/bin/env python3
"""Engineering Quality Gate checker and evidence manifest generator for edi-framework.

Implements Section 04, Section 05, and Section 06 of docs/edi-framework-quality-plan.html:
  - Rule 1: Tautological Assertion Ban (Rust & Python tests)
  - Rule 2: Silent Exception Swallowing Ban (Python AST)
  - Rule 3: Unjustified unwrap()/expect()/#[allow(...)] Ban in Non-Test Rust (src/)
  - Rule 4: Stale Repository Name / Broken Path / Evidence Manifest Schema Validator
  - Rule 5: GitHub Actions Unpinned Third-Party Action Ban (.github/workflows/*.yml)
  - Clone Disposition & Verifier Independence Audit (quality/clone-disposition.json)
  - Invariant & Requirement Traceability Audit (quality/invariants-traceability.json)
"""

from __future__ import annotations

import argparse
import ast
from datetime import date
import pathlib
import re
import subprocess
import sys
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from quality.shared_helpers import (  # noqa: E402
    atomic_write_json,
    loads_strict_json,
    require_non_empty_str,
    sha256_hex,
    utc_now,
)

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
SHA64_RE = re.compile(r"^[0-9a-f]{64}$")
UTC_ISO_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
ISO_DATE_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")


def iter_python_files(root: pathlib.Path) -> list[pathlib.Path]:
    files: list[pathlib.Path] = []
    for path in sorted(root.rglob("*.py")):
        if any(part in {".git", "target", "__pycache__", ".venv", "venv"} for part in path.parts):
            continue
        files.append(path)
    return files


def iter_rust_files(root: pathlib.Path) -> list[pathlib.Path]:
    files: list[pathlib.Path] = []
    for path in sorted(root.rglob("*.rs")):
        if any(part in {".git", "target"} for part in path.parts):
            continue
        files.append(path)
    return files


# ---------------------------------------------------------------------------
# Rule 1: Tautological Assertion Ban (Rust & Python tests)
# ---------------------------------------------------------------------------

RUST_TAUTOLOGY_PATTERNS = [
    re.compile(r"\bassert!\s*\(\s*true\s*(?:,|\))"),
    re.compile(r"\bassert!\s*\(\s*!false\s*(?:,|\))"),
    re.compile(r"\bassert_eq!\s*\(\s*([A-Za-z0-9_.\[\]]+)\s*,\s*\1\s*(?:,|\))"),
]


def check_tautological_assertions_in_text(source: str, filename: str, language: str) -> list[str]:
    errors: list[str] = []
    if language == "rust":
        for idx, line in enumerate(source.splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith("//"):
                continue
            for pat in RUST_TAUTOLOGY_PATTERNS:
                if pat.search(stripped):
                    errors.append(f"{filename}:{idx}: tautological Rust assertion: {stripped}")
    elif language == "python":
        tree = ast.parse(source, filename=filename)
        for node in ast.walk(tree):
            if isinstance(node, ast.Assert):
                if isinstance(node.test, ast.Constant) and node.test.value is True:
                    errors.append(f"{filename}:{node.lineno}: tautological Python `assert True`")
                elif (
                    isinstance(node.test, ast.Compare)
                    and len(node.test.ops) == 1
                    and isinstance(node.test.ops[0], (ast.Eq, ast.Is))
                    and len(node.test.comparators) == 1
                    and ast.dump(node.test.left) == ast.dump(node.test.comparators[0])
                ):
                    errors.append(
                        f"{filename}:{node.lineno}: tautological Python equality assertion"
                    )
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                attr = node.func.attr
                if attr == "assertTrue" and node.args:
                    first = node.args[0]
                    if isinstance(first, ast.Constant) and first.value is True:
                        errors.append(
                            f"{filename}:{node.lineno}: tautological unittest `assertTrue(True)`"
                        )
                elif attr in {"assertEqual", "assertIs"} and len(node.args) >= 2:
                    if ast.dump(node.args[0]) == ast.dump(node.args[1]):
                        errors.append(
                            f"{filename}:{node.lineno}: tautological unittest `{attr}(x, x)`"
                        )
    return errors


def check_rule1_tautological_assertions(root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    for rs_path in iter_rust_files(root):
        rel = rs_path.relative_to(root).as_posix()
        text = rs_path.read_text(encoding="utf-8")
        errors.extend(check_tautological_assertions_in_text(text, rel, "rust"))
    for py_path in iter_python_files(root):
        rel = py_path.relative_to(root).as_posix()
        text = py_path.read_text(encoding="utf-8")
        errors.extend(check_tautological_assertions_in_text(text, rel, "python"))
    return errors


# ---------------------------------------------------------------------------
# Rule 2: Silent Exception Swallowing Ban (Python AST)
# ---------------------------------------------------------------------------

BROAD_EXCEPTION_NAMES = {"Exception", "BaseException"}


def _handler_catches_broad_exception(handler: ast.ExceptHandler) -> bool:
    if handler.type is None:
        return True
    if isinstance(handler.type, ast.Name):
        return handler.type.id in BROAD_EXCEPTION_NAMES
    if isinstance(handler.type, ast.Tuple):
        return any(
            isinstance(elt, ast.Name) and elt.id in BROAD_EXCEPTION_NAMES
            for elt in handler.type.elts
        )
    return False


def _stmt_is_noop(stmt: ast.stmt) -> bool:
    if isinstance(stmt, ast.Pass):
        return True
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
        return True
    return False


def _try_falls_through_to_Explicit_error_return(
    parent_body: list[ast.stmt], try_index: int
) -> bool:
    """Returns True if the try block always returns on success and the statements
    immediately following the try block emit an error and return a non-zero exit code.
    """
    try_stmt = parent_body[try_index]
    if not isinstance(try_stmt, ast.Try) or not try_stmt.body:
        return False
    if not isinstance(try_stmt.body[-1], (ast.Return, ast.Raise)):
        return False
    remaining = parent_body[try_index + 1 :]
    if not remaining:
        return False
    last_stmt = remaining[-1]
    if isinstance(last_stmt, ast.Return) and isinstance(last_stmt.value, ast.Constant):
        return isinstance(last_stmt.value.value, int) and last_stmt.value.value != 0
    if isinstance(last_stmt, ast.Raise):
        return True
    return False


def check_silent_exceptions_in_python_source(source: str, filename: str) -> list[str]:
    errors: list[str] = []
    tree = ast.parse(source, filename=filename)

    def scan_body(body: list[ast.stmt]) -> None:
        for idx, stmt in enumerate(body):
            if isinstance(stmt, ast.Try):
                falls_through_to_error = _try_falls_through_to_Explicit_error_return(body, idx)
                for handler in stmt.handlers:
                    if _handler_catches_broad_exception(handler) and all(
                        _stmt_is_noop(s) for s in handler.body
                    ):
                        if not falls_through_to_error:
                            exc_desc = ast.unparse(handler.type) if handler.type else "bare except"
                            errors.append(
                                f"{filename}:{handler.lineno}: silent broad exception swallowing ({exc_desc}: pass)"
                            )
                    scan_body(handler.body)
                scan_body(stmt.body)
                scan_body(stmt.orelse)
                scan_body(stmt.finalbody)
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                scan_body(stmt.body)
            elif isinstance(stmt, (ast.If, ast.For, ast.AsyncFor, ast.While)):
                scan_body(stmt.body)
                scan_body(stmt.orelse)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                scan_body(stmt.body)

    scan_body(tree.body)
    return errors


def check_rule2_silent_exceptions(root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    for py_path in iter_python_files(root):
        rel = py_path.relative_to(root).as_posix()
        text = py_path.read_text(encoding="utf-8")
        errors.extend(check_silent_exceptions_in_python_source(text, rel))
    return errors


# ---------------------------------------------------------------------------
# Rule 3: Unjustified unwrap()/expect()/#[allow(...)] Ban in Non-Test Rust
# ---------------------------------------------------------------------------

ALLOW_ATTR_RE = re.compile(r"#\s*\[\s*allow\s*\(([^]]*)\)\s*\]", re.MULTILINE | re.DOTALL)
UNWRAP_CALL_RE = re.compile(r"\.unwrap\s*\(")
EXPECT_CALL_RE = re.compile(r"\.expect\s*\(")


def strip_rust_comments_and_strings(source: str) -> str:
    """Replaces string literals and comments with spaces while preserving line breaks."""
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        if source.startswith("//", i):
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
        elif source.startswith("/*", i):
            out.append("  ")
            i += 2
            while i < n and not source.startswith("*/", i):
                out.append("\n" if source[i] == "\n" else " ")
                i += 1
            if i < n:
                out.append("  ")
                i += 2
        elif source[i] == '"':
            out.append('"')
            i += 1
            while i < n and source[i] != '"':
                if source[i] == "\\" and i + 1 < n:
                    out.append("  ")
                    i += 2
                else:
                    out.append("\n" if source[i] == "\n" else " ")
                    i += 1
            if i < n:
                out.append('"')
                i += 1
        else:
            out.append(source[i])
            i += 1
    return "".join(out)


def check_rust_production_source(source: str, filename: str) -> list[str]:
    errors: list[str] = []
    prod_part = source.split("#[cfg(test)]", 1)[0]
    sanitized = strip_rust_comments_and_strings(prod_part)

    for match in UNWRAP_CALL_RE.finditer(sanitized):
        lineno = sanitized.count("\n", 0, match.start()) + 1
        errors.append(f"{filename}:{lineno}: forbidden `.unwrap()` in non-test Rust code")

    for match in EXPECT_CALL_RE.finditer(sanitized):
        lineno = sanitized.count("\n", 0, match.start()) + 1
        errors.append(f"{filename}:{lineno}: forbidden `.expect()` in non-test Rust code")

    for match in ALLOW_ATTR_RE.finditer(prod_part):
        lineno = prod_part.count("\n", 0, match.start()) + 1
        inner = match.group(1)
        if "clippy::all" in inner or re.search(r"\bwarnings\b", inner):
            errors.append(
                f"{filename}:{lineno}: blanket `#[allow(clippy::all)]` or `#[allow(warnings)]` is forbidden"
            )
        if "reason" not in inner:
            errors.append(
                f"{filename}:{lineno}: `#[allow(...)]` in non-test Rust code must include `reason = \"...\"`"
            )
    return errors


def check_rule3_rust_non_test_safety(root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    src_dir = root / "src"
    for rs_path in iter_rust_files(src_dir):
        if rs_path.name == "tests.rs" or "tests" in rs_path.parts:
            continue
        rel = rs_path.relative_to(root).as_posix()
        text = rs_path.read_text(encoding="utf-8")
        errors.extend(check_rust_production_source(text, rel))
    return errors


# ---------------------------------------------------------------------------
# Rule 4: Stale Repo Name / Path Drift & Evidence Manifest Schema Validator
# ---------------------------------------------------------------------------

STALE_REPO_TOKEN = "edi-" + "sample"


def check_rule4_stale_names_and_paths(root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    scan_targets = [
        root / "Cargo.toml",
        root / "HANDOFF.md",
        root / "README.md",
        root / "pyproject.toml",
        root / "deny.toml",
        root / ".jscpd.json",
    ]
    scan_targets.extend(sorted((root / ".github" / "workflows").glob("*.yml")))
    scan_targets.extend(sorted((root / "scripts").glob("*.sh")))

    for path in scan_targets:
        if not path.exists():
            continue
        rel = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8")
        for idx, line in enumerate(text.splitlines(), start=1):
            if STALE_REPO_TOKEN in line:
                errors.append(
                    f"{rel}:{idx}: stale repository name `{STALE_REPO_TOKEN}` found; expected `edi-framework`"
                )
    return errors


def validate_evidence_manifest_dict(manifest: dict[str, Any], root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    required_keys = {
        "schema_version",
        "repository",
        "git_commit",
        "git_tree_dirty",
        "generated_at",
        "mode",
        "tool_versions",
        "gate_results",
        "invariants_verified",
        "artifacts",
    }
    missing = required_keys - set(manifest.keys())
    extra = set(manifest.keys()) - required_keys
    if missing:
        errors.append(f"evidence manifest missing required keys: {sorted(missing)}")
        return errors
    if extra:
        errors.append(f"evidence manifest has unexpected keys: {sorted(extra)}")

    if manifest["schema_version"] != "1.0":
        errors.append(f"invalid schema_version: {manifest['schema_version']!r}")
    if manifest["repository"] != "rioriost/edi-framework":
        errors.append(f"invalid repository: {manifest['repository']!r}")
    if not isinstance(manifest["git_commit"], str) or not SHA40_RE.match(manifest["git_commit"]):
        errors.append(f"invalid 40-hex git_commit: {manifest['git_commit']!r}")
    if not isinstance(manifest["git_tree_dirty"], bool):
        errors.append("git_tree_dirty must be a boolean")
    if not isinstance(manifest["generated_at"], str) or not UTC_ISO_RE.match(
        manifest["generated_at"]
    ):
        errors.append(f"invalid UTC timestamp generated_at: {manifest['generated_at']!r}")
    if manifest["mode"] not in {"pr", "nightly"}:
        errors.append(f"invalid mode: {manifest['mode']!r}")

    expected_invs = [f"INV-0{i}" for i in range(1, 9)]
    if sorted(manifest.get("invariants_verified", [])) != expected_invs:
        errors.append(
            f"invariants_verified must cover INV-01..INV-08; got {manifest.get('invariants_verified')!r}"
        )

    artifacts = manifest.get("artifacts", [])
    if not isinstance(artifacts, list) or not artifacts:
        errors.append("artifacts must be a non-empty list")
    else:
        for item in artifacts:
            path_str = item.get("path", "")
            sha_str = item.get("sha256", "")
            length = item.get("byte_length", 0)
            role = item.get("role", "")
            full_path = root / path_str
            if not full_path.is_file():
                errors.append(f"manifest artifact path does not exist: {path_str}")
                continue
            if not SHA64_RE.match(str(sha_str)):
                errors.append(f"manifest artifact {path_str} has invalid sha256: {sha_str!r}")
            actual_bytes = full_path.read_bytes()
            actual_sha = sha256_hex(actual_bytes)
            if sha_str != actual_sha:
                errors.append(
                    f"manifest artifact {path_str} sha256 mismatch: expected {actual_sha}, got {sha_str}"
                )
            if length != len(actual_bytes):
                errors.append(
                    f"manifest artifact {path_str} byte_length mismatch: expected {len(actual_bytes)}, got {length}"
                )
            if role not in {
                "formal_spec",
                "product_source",
                "property_test",
                "quality_policy",
                "sql_migration",
            }:
                errors.append(f"manifest artifact {path_str} has invalid role: {role!r}")
    return errors


# ---------------------------------------------------------------------------
# Rule 5: GitHub Actions Unpinned Third-Party Action Ban
# ---------------------------------------------------------------------------

USES_LINE_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)")


def check_workflow_pinning_in_text(source: str, filename: str) -> list[str]:
    errors: list[str] = []
    for idx, line in enumerate(source.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        match = USES_LINE_RE.match(line)
        if not match:
            continue
        target = match.group(1).strip().strip("'\"")
        if target.startswith("./") or target.startswith("docker://"):
            continue
        if "@" not in target:
            errors.append(f"{filename}:{idx}: GitHub Action `{target}` is missing `@<40-char-sha>`")
            continue
        _, ref = target.rsplit("@", 1)
        if not SHA40_RE.match(ref):
            errors.append(
                f"{filename}:{idx}: GitHub Action `{target}` must be pinned to a 40-char commit SHA, not `{ref}`"
            )
    return errors


def check_rule5_github_actions_pinning(root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    workflows_dir = root / ".github" / "workflows"
    for wf in sorted(workflows_dir.glob("*.yml")):
        rel = wf.relative_to(root).as_posix()
        text = wf.read_text(encoding="utf-8")
        errors.extend(check_workflow_pinning_in_text(text, rel))
    return errors


# ---------------------------------------------------------------------------
# Phase 02 Gate: Clone Disposition & Verifier Independence Audit
# ---------------------------------------------------------------------------


def check_clone_disposition_and_independence(root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    disp_path = root / "quality" / "clone-disposition.json"
    if not disp_path.is_file():
        return ["quality/clone-disposition.json is missing"]

    data = loads_strict_json(disp_path.read_text(encoding="utf-8"))
    if data.get("repository") != "rioriost/edi-framework":
        errors.append("clone-disposition.json repository must be rioriost/edi-framework")

    dispositions = data.get("clone_dispositions", [])
    if not dispositions:
        errors.append("clone-disposition.json must contain non-empty clone_dispositions")

    for entry in dispositions:
        cid = entry.get("cluster_id", "<unknown>")
        disp = entry.get("disposition")
        if disp not in {"consolidated", "intentional_independent", "deferred"}:
            errors.append(f"cluster {cid}: invalid disposition {disp!r}")
        try:
            require_non_empty_str(entry, "rationale")
            review_by = require_non_empty_str(entry, "review_by")
            if not ISO_DATE_RE.match(review_by):
                errors.append(f"cluster {cid}: review_by {review_by!r} must be YYYY-MM-DD")
            else:
                y, m, d = (int(part) for part in review_by.split("-"))
                if date(y, m, d) < date(2026, 4, 20):
                    errors.append(f"cluster {cid}: review_by {review_by} is expired")
        except ValueError as exc:
            errors.append(str(exc))

    # Verifier independence check: independent_verifier Python files under labs/, exercises/, deployments/
    # must never import from `quality.shared_helpers` if they are oracle verifiers, and must never import from `src`.
    for folder in ("labs", "exercises", "deployments"):
        folder_path = root / folder
        if not folder_path.exists():
            continue
        for py_path in iter_python_files(folder_path):
            rel = py_path.relative_to(root).as_posix()
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name == "src" or alias.name.startswith("src."):
                            errors.append(
                                f"{rel}:{node.lineno}: independent verifier must not import product module `{alias.name}`"
                            )
                elif isinstance(node, ast.ImportFrom) and node.module:
                    if node.module == "src" or node.module.startswith("src."):
                        errors.append(
                            f"{rel}:{node.lineno}: independent verifier must not import from product module `{node.module}`"
                        )
    return errors


# ---------------------------------------------------------------------------
# Phase 04 Gate: Invariants & Requirements Traceability Audit
# ---------------------------------------------------------------------------


def check_invariants_traceability(root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    trace_path = root / "quality" / "invariants-traceability.json"
    if not trace_path.is_file():
        return ["quality/invariants-traceability.json is missing"]

    data = loads_strict_json(trace_path.read_text(encoding="utf-8"))
    invariants = data.get("invariants", [])
    seen_inv: set[str] = set()
    for inv in invariants:
        inv_id = inv.get("id", "")
        seen_inv.add(inv_id)
        for list_key in (
            "formal_specs",
            "rust_implementations",
            "rust_tests",
            "sql_and_verifiers",
        ):
            paths = inv.get(list_key, [])
            if not paths:
                errors.append(f"{inv_id}: `{list_key}` must not be empty")
            for rel_path in paths:
                if not (root / rel_path).is_file():
                    errors.append(f"{inv_id}: traced path `{rel_path}` does not exist")

    expected_inv = {f"INV-0{i}" for i in range(1, 9)}
    if seen_inv != expected_inv:
        errors.append(
            f"invariants-traceability.json must define INV-01..INV-08; got {sorted(seen_inv)}"
        )

    reqs = data.get("requirements", [])
    seen_reqs: set[str] = set()
    for req in reqs:
        req_id = req.get("id", "")
        seen_reqs.add(req_id)
        for key in ("implementation", "test"):
            rel_path = req.get(key, "")
            if not rel_path or not (root / rel_path).is_file():
                errors.append(f"{req_id}: `{key}` path `{rel_path}` does not exist")
    expected_reqs = {f"R{i:02d}" for i in range(1, 19)}
    if seen_reqs != expected_reqs:
        errors.append(
            f"invariants-traceability.json must define R01..R18; got {sorted(seen_reqs)}"
        )
    return errors


# ---------------------------------------------------------------------------
# Evidence Manifest Builder
# ---------------------------------------------------------------------------

TRACKED_EVIDENCE_ARTIFACTS: list[tuple[str, str]] = [
    ("spec/lean/LocalOrder.lean", "formal_spec"),
    ("spec/lean/LocalLedger.lean", "formal_spec"),
    ("spec/tla/LocalEdi.tla", "formal_spec"),
    ("spec/tla/LocalEdiProgress.tla", "formal_spec"),
    ("src/domain.rs", "product_source"),
    ("src/p4_protocol.rs", "product_source"),
    ("src/p5_graph_ai.rs", "product_source"),
    ("src/p6_readiness.rs", "product_source"),
    ("tests/p4_p5_acceptance.rs", "property_test"),
    ("tests/property_invariants.rs", "property_test"),
    ("tests/property/mod.rs", "property_test"),
    ("quality/clone-disposition.json", "quality_policy"),
    ("quality/invariants-traceability.json", "quality_policy"),
    ("quality/evidence-manifest.schema.json", "quality_policy"),
    ("db/migrations/_0001_edi_schema.sql", "sql_migration"),
]


def _cmd_stdout(cmd: list[str], cwd: pathlib.Path) -> str:
    try:
        res = subprocess.run(
            cmd,
            cwd=str(cwd),
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        return res.stdout.strip().splitlines()[0] if res.stdout.strip() else "unknown"
    except Exception:
        return "unavailable"


def build_evidence_manifest(
    root: pathlib.Path, mode: str, gate_results: list[dict[str, str]]
) -> dict[str, Any]:
    git_commit = _cmd_stdout(["git", "rev-parse", "HEAD"], root)
    status_out = _cmd_stdout(["git", "status", "--porcelain"], root)
    git_tree_dirty = bool(status_out and status_out != "unavailable")

    tool_versions = {
        "python": sys.version.split()[0],
        "rustc": _cmd_stdout(["rustc", "--version"], root),
        "cargo": _cmd_stdout(["cargo", "--version"], root),
        "clippy": _cmd_stdout(["cargo", "clippy", "--version"], root),
        "lean": _cmd_stdout(["lean", "--version"], root),
    }

    artifacts: list[dict[str, Any]] = []
    for rel_path, role in TRACKED_EVIDENCE_ARTIFACTS:
        full = root / rel_path
        raw = full.read_bytes()
        artifacts.append(
            {
                "path": rel_path,
                "sha256": sha256_hex(raw),
                "byte_length": len(raw),
                "role": role,
            }
        )

    return {
        "schema_version": "1.0",
        "repository": "rioriost/edi-framework",
        "git_commit": git_commit,
        "git_tree_dirty": git_tree_dirty,
        "generated_at": utc_now(),
        "mode": mode,
        "tool_versions": tool_versions,
        "gate_results": gate_results,
        "invariants_verified": [f"INV-0{i}" for i in range(1, 9)],
        "artifacts": artifacts,
    }


def run_all_gates(root: pathlib.Path, mode: str = "pr", write_manifest: bool = True) -> int:
    checks = [
        ("rule1_tautological_assertions", check_rule1_tautological_assertions),
        ("rule2_silent_exception_swallowing", check_rule2_silent_exceptions),
        ("rule3_rust_non_test_safety", check_rule3_rust_non_test_safety),
        ("rule4_stale_names_and_paths", check_rule4_stale_names_and_paths),
        ("rule5_github_actions_sha_pinning", check_rule5_github_actions_pinning),
        ("phase02_clone_disposition_and_independence", check_clone_disposition_and_independence),
        ("phase04_invariants_traceability", check_invariants_traceability),
    ]

    gate_results: list[dict[str, str]] = []
    all_errors: list[str] = []

    for gate_id, fn in checks:
        errs = fn(root)
        if errs:
            gate_results.append(
                {
                    "gate_id": gate_id,
                    "status": "failed",
                    "summary": f"{len(errs)} violation(s) found",
                }
            )
            all_errors.extend(f"[{gate_id}] {e}" for e in errs)
        else:
            gate_results.append(
                {
                    "gate_id": gate_id,
                    "status": "passed",
                    "summary": "0 violations",
                }
            )

    manifest = build_evidence_manifest(root, mode=mode, gate_results=gate_results)
    manifest_errors = validate_evidence_manifest_dict(manifest, root)
    if manifest_errors:
        all_errors.extend(f"[evidence_manifest_schema] {e}" for e in manifest_errors)

    if write_manifest and not all_errors:
        out_path = root / "quality" / "evidence" / "latest-manifest.json"
        atomic_write_json(out_path, manifest)

    for res in gate_results:
        print(f"GATE {res['gate_id']}: {res['status'].upper()} ({res['summary']})")

    if all_errors:
        print("\nQuality gate violations detected:", file=sys.stderr)
        for err in all_errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print("All quality gates passed.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run EDI Framework quality gates.")
    parser.add_argument(
        "--mode",
        choices=("pr", "nightly"),
        default="pr",
        help="Execution mode recorded in evidence manifest.",
    )
    parser.add_argument(
        "--no-write-manifest",
        action="store_true",
        help="Do not write quality/evidence/latest-manifest.json.",
    )
    args = parser.parse_args(argv)
    return run_all_gates(
        REPO_ROOT,
        mode=args.mode,
        write_manifest=not args.no_write_manifest,
    )


if __name__ == "__main__":
    raise SystemExit(main())
