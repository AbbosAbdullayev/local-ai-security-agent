# Local AI Security Agent Case Study

A security agent that reads a codebase and finds vulnerabilities using a **local** model
(Ollama) — **everything runs offline; nothing leaves the machine.**


## Architecture

```mermaid
flowchart TD
    repo["Target repository"] --> extract["Parsing &amp; function extraction"]
    extract --> scan["LLM function scan"]
    repo --> library["Library scanner · hidden sinks"]
    repo --> helpers["Deterministic checks · secrets, models, config"]
    scan --> merge["Merge &amp; deduplicate by weakness"]
    library --> merge
    helpers --> merge
    merge -->|Needs verification| verify["Skeptical LLM verification"]
    merge -->|Helper-proven findings| report["Report · findings, fixes, coverage"]
    verify --> report

    classDef stage fill:#e8f2fd,stroke:#bcd7f0,stroke-width:1px,color:#15559e;
    class repo,extract,scan,library,helpers,merge,verify,report stage;
```

- **Parsing** — Opengrep splits the source (any language) into functions and module-level code.
- **Scanning** — the LLM reviews each function; `--env` adds library analysis (hidden sinks like `YOLO()→torch.load`), and `--full` adds deterministic checks (secrets, model files, config/IaC).
- **Merge & deduplication** — candidates for the same `(file, CWE)` collapse into one weakness *before* the costly verify; every contributing source is kept for provenance.
- **Verification** — a skeptical second LLM pass drops false alarms; secrets/crypto and helper-proven findings bypass the reachability check (type-aware).
- **Reporting** — findings with evidence and fixes, a *findings-by-source* table, coverage limits, and a **PASS / FAIL / INCOMPLETE** gate (a PASS never means "secure").

Parsing, library analysis, deterministic checks, merging, and reporting run on the CPU; only the scan and verification stages use the local LLM.

---

## Quick start

Simplest — one command (handles the conda env, checks Ollama, uses sensible defaults):
```bash
./run.sh <repo-path>
./run.sh <repo-path> --model qwen2.5-coder:3b --sleep 1   # low gpu RAM friendly (8GB)
./run.sh <repo-path> --env agent                          # enable the library scanner
```

Or call the module directly:
```bash
conda activate agent
# full agent: LLM-per-function (any language) + library scanner (hidden sinks) + helpers
python -m final.reporter <repo> --model qwen2.5-coder:7b --env <conda-env> --full
# lighter / gentler on a lower GPU
python -m final.reporter <repo> --model qwen2.5-coder:3b --full --sleep 1
```

Prereq: `ollama serve` running locally with `qwen2.5-coder:7b` (or `:3b`) pulled.

Output → `reports/report.md` (human) and `reports/findings.json` (machine, in the
reporting shape Safia's email asks for: description · affected · steps · impact · evidence
· recommendation · methodology).

---

## Read next

- **[`final/docs/CASE_STUDY_TRACK.md`](final/docs/CASE_STUDY_TRACK.md)** — the thinking
  journey: what I reviewed, the papers behind it, what I tried and **rejected** (and a failed
  experiment I learned from), how I merged, and the final contribution.
- **[`final/docs/DECISIONS.md`](final/docs/DECISIONS.md)** — architecture, step-by-step file
  map, how to run, output formats, and results (time distribution, per-source contribution,
  recall/precision across independent datasets).

---

## Repository layout

```
final/            ← THE AGENT (self-contained) + final/docs/ (the two write-ups)
benchmark/        ← test repo + measured results
*.pdf             ← the case study
```

Default model `qwen2.5-coder:7b` (local). `--env` enables the library scanner; `--full`
adds the deterministic helpers; `--sleep N` paces LLM calls for GPU-limited laptops.

**Local-only:** the model runs in Ollama (`localhost`), the parser is a local Opengrep
binary, and scanners that would upload data to third parties are deliberately excluded.
