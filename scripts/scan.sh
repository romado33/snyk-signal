#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# scan.sh — Runs all Snyk scan types against target-app and saves outputs
# Usage: ./scripts/scan.sh [path-to-target] [project-name]
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

TARGET="${1:-./target-app}"
PROJECT="${2:-snyk-signal-demo}"
OUT_DIR="./samples/snyk-outputs"

mkdir -p "$OUT_DIR"

echo ""
echo "╔══════════════════════════════════════════╗"
echo "║         Snyk Signal — Running Scans      ║"
echo "╚══════════════════════════════════════════╝"
echo "  Target:  $TARGET"
echo "  Project: $PROJECT"
echo "  Output:  $OUT_DIR"
echo ""

if [ -z "${SNYK_TOKEN:-}" ]; then
  echo "❌ SNYK_TOKEN is not set. Run: export SNYK_TOKEN=your_token_here"
  exit 1
fi

snyk auth "$SNYK_TOKEN" --quiet

# ── 1. Open Source (dependency) scan ────────────────────────────────────────
echo "▶ Snyk Open Source scan…"
snyk test "$TARGET" \
  --json \
  --project-name="$PROJECT" \
  > "$OUT_DIR/snyk-oss.json" 2>/dev/null || true
echo "  ✅ Saved: $OUT_DIR/snyk-oss.json"

# ── 2. Code (SAST) scan ─────────────────────────────────────────────────────
echo "▶ Snyk Code scan…"
snyk code test "$TARGET" \
  --sarif \
  > "$OUT_DIR/snyk-code.json" 2>/dev/null || true
echo "  ✅ Saved: $OUT_DIR/snyk-code.json"

# ── 3. IaC scan (if any IaC files present) ─────────────────────────────────
IaC_FILES=$(find "$TARGET" -name "*.yml" -o -name "*.yaml" -o -name "*.tf" 2>/dev/null | head -1)
if [ -n "$IaC_FILES" ]; then
  echo "▶ Snyk IaC scan…"
  snyk iac test "$TARGET" \
    --json \
    > "$OUT_DIR/snyk-iac.json" 2>/dev/null || true
  echo "  ✅ Saved: $OUT_DIR/snyk-iac.json"
else
  echo "  ⏭  No IaC files found, skipping IaC scan."
fi

echo ""
echo "✅ Scans complete. Files written to $OUT_DIR"
echo "   Now open http://localhost:8000 to view the dashboard."
echo ""
