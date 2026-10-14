# Local AI Security Agent Case Study

A security agent that reads a codebase and finds vulnerabilities using a **local** model
(Ollama) — **everything runs offline; nothing leaves the machine.**


## Architecture

![Architecture of the local AI security agent](architecture.png)

- **Extract** — Opengrep splits the source (any language) into functions and module-level code.
- **Scanning** — the LLM reviews each function; `--env` adds library analysis , and `--full` adds deterministic checks (secrets, model files, config/IaC).
- **Merge & deduplication** — candidates for the same `(file, CWE)` collapse into one weakness *before* the costly verify; every contributing source is kept for provenance.
- **Verification** — a skeptical second LLM pass drops false alarms; secrets/crypto and helper-proven findings bypass the reachability check (type-aware).
- **Report** — findings with evidence and fixes, a *findings-by-source* table, coverage limits, and a **PASS / FAIL / INCOMPLETE** gate (a PASS never means "secure").

Extraction, library analysis, deterministic checks, merging, and reporting run on the CPU; oThe scan and verification stages use the local LLM.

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

## Results

*Measured on local repositories and independent open-source datasets. Full detail and
reasoning are in [`final/docs/DECISIONS.md`](final/docs/DECISIONS.md).*

**Where the time goes** (~30 units, representative)

| Stage | Share | Note |
|---|---:|---|
| Parse (CPU) | ~5 % | Opengrep |
| LLM scan | ~65 % | one call per function — the dominant cost |
| Verify (LLM) | ~30 % | skeptic pass on survivors |

The LLM is ~95 % of wall-clock, so the biggest wins are **not sending it redundant work**
(the pre-verify dedup) and **capping its output** (which also fixed GPU overheating).

**Who found what** (per source, on two local repos)

| Repo | LLM scan | Library scanner (hidden sinks) | Helpers | Dedup saved |
|---|---:|---:|---:|---:|
| uav | 11 | **4** (hidden `YOLO()→torch.load` sinks) | 0 | **4 verify calls** |
| test_repo | 16 | 0 | 3 | 0 |

**Detection quality** (independent datasets)

| Dataset | Lang | Setup | Recall | Precision | Specificity |
|---|---|---|---:|---:|---:|
| Our paired set | Py | 3B + helpers | **100 %** | 93 % | 92 % |
| SecurityEval (independent) | Py | 3B | **98 %** | — | — *(no safe samples)* |
| CASTLE (independent) | C | 3B | **87 %** | 61 % | 17 % |
| CASTLE (independent) | C | 7B | 56 % | 56 % | **69 %** |
| uav (baseline) | Py | library scanner | **4/4 hidden unsafe-load sites** | — | vs SonarQube 1/4, Bandit 1/4, Semgrep-CE 0/4 |

**Reading it:** broad recall (98 % Python, 87 % C) where rule-based tools score 0–14 %; the
library scanner catches hidden sinks no general tool matched; **3B favours recall, 7B favours
precision** (the model is an operating-point choice, not a strict winner). The 100 % on our own
paired set is a sanity check — the independent SecurityEval / CASTLE numbers are the honest
generalization signal.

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
final/            ← THE AGENT (self-contained) + final/docs/ (write-ups + architecture)
benchmark/        ← test repo + measured results
run.sh            ← one-command runner
README.md         ← this file
```

Default model `qwen2.5-coder:7b` (local). `--env` enables the library scanner; `--full`
adds the deterministic helpers; `--sleep N` paces LLM calls for GPU-limited laptops.

**Local-only:** the model runs in Ollama (`localhost`), the parser is a local Opengrep
binary, and scanners that would upload data to third parties are deliberately excluded.
