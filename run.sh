#!/usr/bin/env bash
#
# Local AI Security Agent — one-command runner.
#
#   ./run.sh <repo-path>                         # scan with sensible defaults
#   ./run.sh <repo-path> [flags for final.reporter]   # full control
#
# Examples:
#   ./run.sh /path/to/code
#   ./run.sh /path/to/code --model qwen2.5-coder:3b --sleep 1      # laptop-friendly
#   ./run.sh /path/to/code --env agent                            # enable library scanner
#
# Everything runs locally via Ollama. Nothing leaves the machine.

set -euo pipefail

# --- resolve to this script's directory so it works from anywhere ------------
cd "$(dirname "$(readlink -f "$0")")"

REPO="${1:-}"
if [ -z "$REPO" ]; then
  echo "Usage: ./run.sh <repo-path> [extra flags for final.reporter]"
  echo "  e.g. ./run.sh /path/to/code --model qwen2.5-coder:3b --sleep 1 --env agent"
  exit 1
fi
shift

# --- conda env (override with AGENT_CONDA_ENV) -------------------------------
CONDA_ENV="${AGENT_CONDA_ENV:-agent}"
if command -v conda >/dev/null 2>&1; then
  # shellcheck disable=SC1091
  source "$(conda info --base)/etc/profile.d/conda.sh"
  conda activate "$CONDA_ENV" 2>/dev/null || echo "note: conda env '$CONDA_ENV' not found; using current Python"
fi

# --- sanity: is Ollama up? ---------------------------------------------------
if ! curl -s --max-time 3 localhost:11434/api/tags >/dev/null 2>&1; then
  echo "⚠  Ollama does not seem to be running at localhost:11434."
  echo "   Start it in another terminal:  ollama serve"
  exit 1
fi

# --- defaults only when the user passed no extra flags -----------------------
if [ "$#" -eq 0 ]; then
  set -- --model "${AGENT_MODEL:-qwen2.5-coder:7b}" --full --out reports
fi

echo "▶ scanning: $REPO"
python -m final.reporter "$REPO" "$@"

echo ""
echo "✓ done.  Report: reports/report.md   Findings: reports/findings.json"
