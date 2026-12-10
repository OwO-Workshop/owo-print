#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd -- "$ROOT_DIR"

echo "==> Checking verbatim 201-line Apache-2.0 LICENSE"
if grep -q "certain conditions" LICENSE; then
  echo "ERROR: LICENSE contains mutated GPL wording" >&2
  exit 1
fi
if [ "$(wc -l < LICENSE | tr -d ' ')" -ne 201 ]; then
  echo "ERROR: LICENSE must be verbatim 201-line official Apache-2.0 text" >&2
  exit 1
fi

echo "==> Running ADR-0001 override ratchet gate"
python3 scripts/check-override-ratchet.py

echo "==> Running ADR-0002 privacy leak gate"
if git grep -nE '(/Users/[a-zA-Z0-9._-]+/|/Volumes/[a-zA-Z0-9._-]+/|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.[0-9]+\.[0-9]+|BEGIN .* PRIVATE KEY|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|sk-ant-[A-Za-z0-9]{10,}|sk-proj-[A-Za-z0-9]{10,})' -- ':!scripts/ci.sh' ':!.owo-spec/**'; then
  echo "ERROR: ADR-0002 privacy leak detected!" >&2
  exit 1
fi

echo "==> Checking scripts/uninstall.sh (Bash 3.2 syntax + dry-run)"
/bin/bash -n scripts/uninstall.sh
UNINSTALL_DRY_RUN_HOME="$(mktemp -d)"
trap 'rm -rf -- "$UNINSTALL_DRY_RUN_HOME"' EXIT
env -u OWO_CONFIG_DIR OWO_PRINT_HOME="$UNINSTALL_DRY_RUN_HOME" /bin/bash scripts/uninstall.sh --dry-run >/dev/null
env -u OWO_CONFIG_DIR OWO_PRINT_HOME="$UNINSTALL_DRY_RUN_HOME" /bin/bash scripts/uninstall.sh --purge-data --dry-run >/dev/null

echo "==> Running cargo fmt --check (workspace crates; .owo-spec is read-only synced)"
cargo fmt -p owo-print-core -p owo-print-bambu -p owo-print-slicer -p owo-print-cli -- --check

echo "==> Running cargo clippy --workspace --all-targets -- -D warnings"
cargo clippy --workspace --all-targets -- -D warnings

echo "==> Running cargo test --workspace --locked"
cargo test --workspace --locked

echo "==> Running cargo deny check (advisories, bans, licenses, sources)"
if command -v cargo-deny >/dev/null 2>&1 && [ -f "deny.toml" ]; then
  cargo deny check
else
  echo "cargo-deny not installed in PATH; skipping local deny check (enforced in CI when installed)"
fi

echo "==> All CI checks passed"
