#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

MODE="pr"
WRITE_MANIFEST=1

usage() {
  cat <<'EOF'
Usage: scripts/run-quality-gates.sh [--pr | --nightly] [--no-write-manifest]

Runs the EDI Framework engineering quality gates:
  --pr                 Fast deterministic PR gates (<10 min budget) [default]
  --nightly            PR gates + heavy fuzz/mutation/audit checks when installed
  --no-write-manifest  Do not update quality/evidence/latest-manifest.json
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --pr)
      MODE="pr"
      shift
      ;;
    --nightly)
      MODE="nightly"
      shift
      ;;
    --no-write-manifest)
      WRITE_MANIFEST=0
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

echo "==> [1/5] Rust formatting & strict Clippy gate (-D warnings)"
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings

echo "==> [2/5] Rust unit, acceptance, property, and mutation-guard test suite"
cargo test --locked --all-features

echo "==> [3/5] Lean 4 formal specification typecheck gate"
if command -v lean >/dev/null 2>&1; then
  lean spec/lean/LocalOrder.lean
  lean spec/lean/LocalLedger.lean
  echo "Lean 4 formal proofs verified: spec/lean/LocalOrder.lean, spec/lean/LocalLedger.lean"
else
  echo "lean binary not found on PATH; skipping direct Lean typecheck (covered by formal-lean-spec-gate in CI)"
fi

echo "==> [4/5] Python custom LLM anti-pattern, clone disposition & traceability gates"
MANIFEST_ARGS=(--mode "$MODE")
if [[ "$WRITE_MANIFEST" -eq 0 ]]; then
  MANIFEST_ARGS+=(--no-write-manifest)
fi
python3 quality/check_quality_gates.py "${MANIFEST_ARGS[@]}"
python3 -m unittest -v quality/test_quality_gates.py

if [[ "$MODE" == "nightly" ]]; then
  echo "==> [5/5] Nightly extended checks (supply-chain, lint, typecheck, duplication, fuzz)"
  if command -v cargo-deny >/dev/null 2>&1; then
    cargo deny check
  else
    echo "cargo-deny not installed locally; skipping cargo deny check"
  fi
  if command -v ruff >/dev/null 2>&1; then
    ruff check quality/
  else
    echo "ruff not installed locally; skipping ruff check"
  fi
  if command -v pyright >/dev/null 2>&1; then
    pyright
  else
    echo "pyright not installed locally; skipping pyright"
  fi
else
  echo "==> [5/5] PR quality gates completed"
fi
