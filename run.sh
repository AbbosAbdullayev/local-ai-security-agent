#!/usr/bin/env bash
# One-command runner for the security agent.  Usage: ./run.sh <repo-path> [extra flags]
set -euo pipefail

cd "$(dirname "$(readlink -f "$0")")"

REPO="${1:-}"
if [ -z "$REPO" ]; then
  echo "Usage: ./run.sh <repo-path> [extra flags]"
  exit 1
fi
shift

CONDA_ENV="${AGENT_CONDA_ENV:-agent}"
if command -v conda >/dev/null 2>&1; then
  source "$(conda info --base)/etc/profile.d/conda.sh"
  conda activate "$CONDA_ENV" 2>/dev/null || echo "note: conda env '$CONDA_ENV' not found; using current Python"
fi

if ! curl -s --max-time 3 localhost:11434/api/tags >/dev/null 2>&1; then
  echo "Ollama not running at localhost:11434 — start it with: ollama serve"
  exit 1
fi

# apply defaults only when no extra flags were passed
if [ "$#" -eq 0 ]; then
  set -- --model "${AGENT_MODEL:-qwen2.5-coder:7b}" --full --out reports
fi

echo "▶ scanning: $REPO"
python3 -m final.reporter "$REPO" "$@"
echo "✓ done."
