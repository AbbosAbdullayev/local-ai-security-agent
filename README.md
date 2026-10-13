# Local AI Security Agent — Safia ML Engineer Case Study

A security agent that reads a codebase and finds vulnerabilities using a **local** model
(Ollama) — **everything runs offline; nothing leaves the machine.**

> The case study's real question isn't *"can it find vulnerabilities?"* but
> *"how do you make an AI reason like a useful security-focused coding agent?"*
> My answer: **cheap exact tools find and contextualise candidates; the local LLM judges
> and explains; and the agent is always honest about what it did not check.**

The shipped agent is the **`final/`** package.

---

## Quick start

Simplest — one command (handles the conda env, checks Ollama, uses sensible defaults):
```bash
./run.sh <repo-path>
./run.sh <repo-path> --model qwen2.5-coder:3b --sleep 1   # laptop-friendly
./run.sh <repo-path> --env agent                          # also enable the library scanner
```

Or call the module directly:
```bash
conda activate agent
# full agent: LLM-per-function (any language) + library scanner (hidden sinks) + helpers
python -m final.reporter <repo> --model qwen2.5-coder:7b --env <conda-env> --full
# lighter / gentler on a laptop GPU
python -m final.reporter <repo> --model qwen2.5-coder:3b --full --sleep 1
```

Prereq: `ollama serve` running locally with `qwen2.5-coder:7b` (or `:3b`) pulled.

Output → `reports/report.md` (human) and `reports/findings.json` (machine, in the
reporting shape Safia's email asks for: description · affected · steps · impact · evidence
· recommendation · methodology).

---

## What it does (in one picture)

```
repo → [B1] Opengrep parses any language → functions
         ├─ [B2] LLM reads each function  ────────────┐
         ├─ library scanner → hidden sinks (YOLO→torch.load)
         └─ helpers: secrets · model-pickle (no execute) · config
                     │  merge + DEDUP by weakness  (saves GPU: verify once per weakness)
                     ▼
         [B3] skeptic LLM verify → drop false alarms
                     ▼
         report + "findings by source" + coverage limits + PASS/FAIL/INCOMPLETE gate
```

- **Multi-language** (C/C++/Java/JS/Python) — the LLM needs no per-language rules.
- **Library scanner** recovers hidden sinks the LLM alone misses (measured on a real UAV repo).
- **Merge+dedup before verify** — the same weakness is never sent to the LLM twice.
- **Honest** — evidence levels, coverage limits, and a gate where PASS never means "secure".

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
