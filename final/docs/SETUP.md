# Setup — running on a fresh machine

The agent has **no pip dependencies** — `final/` uses only the Python standard library.

```bash
git clone <repo-url> && cd local-ai-security-agent
```

Then set up three external pieces, all local:

## 1. Python 3.10+
Any recent CPython. (Developed on 3.13.)

## 2. Ollama + a local model
```bash
# install Ollama (https://ollama.com), then:
ollama serve &                       # runs the local model server on localhost:11434
ollama pull qwen2.5-coder:7b         # default model
ollama pull qwen2.5-coder:3b         # optional: lighter/faster, gentler on a laptop GPU
```

## 3. Opengrep (the multi-language parser / engine)
A single local binary (no telemetry). Download the release binary for your platform from
<https://github.com/opengrep/opengrep>, then point the agent at it:
```bash
export OPENGREP_BIN=/path/to/opengrep      # or just add `opengrep` to your PATH
```

## Run
```bash
./run.sh <repo-path>                        # one command, sensible defaults
# or:
python3 -m final.reporter <repo-path> --full --model qwen2.5-coder:7b
```
`run.sh` activates the conda env `agent` if it exists; otherwise it just uses your current
Python — no conda required.

## Notes
- **`--env <conda-env>`** enables the library scanner (finds hidden sinks like
  `YOLO()→torch.load`). It reads the *target repo's* installed libraries, so point it at the
  environment where that repo's dependencies live.
- **`--sleep N`** pauses N seconds after each LLM call — use it on a GPU-limited laptop.
- **Config/IaC scanning** (part of `--full`) is optional: it needs the community rule packs
  under `benchmark/community_rules/`, which aren't shipped. Without them, the secrets and
  model-pickle checks still run.
- **Everything is local:** the model runs in Ollama, the parser is a local binary, and no
  data leaves the machine. Dependency-CVE / git-history scanners that would upload data to
  third parties are deliberately excluded.
