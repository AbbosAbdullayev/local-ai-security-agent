# Local AI Security Agent Case Study

A security agent that reads a codebase and finds vulnerabilities, security and potential
risks using a **local** model (Ollama).

- everything runs offline
- nothing leaves the machine


## Architecture

<p align="center">
  <img src="architecture.png" alt="Architecture of the local AI security agent" width="70%">
</p>

- **Extract** — Opengrep splits the source into functions (any language).
- **Scanning** — the LLM reads each function and flags risks (`--env` and `--full` add library and config checks).
- **Merge & deduplication** — the same weakness from several sources is kept once.
- **Verification** — a skeptical second LLM pass drops false alarms.
- **Report** — findings with fixes, coverage limits, and a PASS / FAIL / INCOMPLETE gate.

**Usage**
- **CPU** — parsing · library scan · helpers · merge · report
- **LLM / GPU** — function scan · verify pass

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

Output → `reports/report.md` (human-readable) and `reports/findings.json` (machine-readable).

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

> - **The LLM is ~95 % of the runtime.** Biggest wins: skipping duplicate work (dedup) and capping its output (which also stopped the GPU overheating).

**Who found what** (per source, on two local repos)

| Repo | LLM scan | Library scanner (hidden sinks) | Helpers | Dedup saved |
|---|---:|---:|---:|---:|
| uav | 11 | **4** (hidden `YOLO()→torch.load` sinks) | 0 | **4 verify calls** |
| test_repo | 16 | 0 | 3 | 0 |

**Detection quality** (independent datasets)

| Dataset | Lang | Setup | Recall | Precision | Specificity |
|---|:---:|:---:|:---:|:---:|:---:|
| Evaluation set | Py | 3B + helpers | **100 %** | 93 % | 92 % |
| [SecurityEval](https://huggingface.co/datasets/s2e-lab/SecurityEval) | Py | 3B | **98 %** | — | — *(no safe samples)* |
| [CASTLE](https://github.com/CASTLE-Benchmark/CASTLE-Benchmark) | C | 3B | **87 %** | 61 % | 17 % |
| [CASTLE](https://github.com/CASTLE-Benchmark/CASTLE-Benchmark) | C | 7B | 56 % | 56 % | **69 %** |
| uav (baseline) | Py | library scanner | **4/4 hidden unsafe-load sites** | — | vs SonarQube 1/4, Bandit 1/4, Semgrep-CE 0/4 |

**Reading it:** high recall across languages where rule-based tools score 0–14 %; 3B favours
recall, 7B favours precision. Full analysis in [DECISIONS.md](final/docs/DECISIONS.md).

---

## Output format

`findings.json` — one record per finding:

```json
{
  "description":        "what the weakness is",
  "affected":           "path/file.py:line",
  "cwe":                "CWE-502",
  "severity":           "high",
  "steps_to_reproduce": "a safe trigger, e.g. load a crafted .pt checkpoint",
  "impact":             "what an attacker gains",
  "evidence":           { "code": "...", "evidence_level": "flow-supported",
                          "source": "llm-scan", "verifier": "reachable — ..." },
  "recommendation":     "the fix",
  "methodology":        "Opengrep parse + qwen2.5-coder:7b (local) + verify",
  "kept":               true
}
```

---

## Repository layout

```
final/            ← THE AGENT (self-contained) + final/docs/ (write-ups + architecture)
benchmark/        ← test repo + measured results
run.sh            ← one-command runner
README.md         ← this file
```

**Local-only:** the model runs in Ollama (`localhost`), the parser is a local Opengrep
binary, and scanners that would upload data to third parties are deliberately excluded.

Deeper docs → [how it was built](final/docs/CASE_STUDY_TRACK.md) · [architecture & results](final/docs/DECISIONS.md)
