# Decisions & Architecture — the `final/` agent

*Technical reference for the shipped agent. The reasoning/journey (what was tried and
rejected) is in `CASE_STUDY_TRACK.md`.*

**One-line summary:** a local, multi-language security agent — the LLM reads every
function (Method B), a library scanner and deterministic checkers catch what the LLM
can't, duplicates are merged *before* the expensive verify, and every report states its
blind spots.

---

## 1. Architecture (as built)

```mermaid
flowchart TD
    repo["Target repository"] --> extract["B1 · Extract functions and module code"]
    extract --> scan["B2 · LLM scan"]
    extract --> library["Library scanner · hidden sinks"]
    extract --> helpers["Deterministic checks · secrets, models, config"]
    scan --> merge["Merge duplicates and sources"]
    library --> merge
    helpers --> merge
    merge -->|Needs verification| verify["B3 · Skeptical LLM verification"]
    merge -->|Helper-proven findings| report["Report findings, fixes, and coverage"]
    verify --> report
```

- **Extract:** Opengrep parses source into functions and module code.
- **Scan:** the LLM reviews each function; `--env` adds library analysis and `--full` adds deterministic checks.
- **Merge:** findings are grouped by file and CWE before verification; contributing sources are retained.
- **Verify:** a second LLM pass reviews candidates. Helper-proven findings bypass it; secrets and crypto use type-aware checks.
- **Report:** findings include evidence and fixes, coverage limits, and a **PASS / FAIL / INCOMPLETE** quality gate.

Extraction, library analysis, deterministic checks, merging, and reporting run on the CPU. The scan and verification stages use the local LLM.

---

## 2. Steps, file locations, and why each exists

| Step | File | Why it exists |
|---|---|---|
| **B1 Extract** | `final/multilang_loader.py`, `final/extract.yaml` | the LLM can't read a whole repo; a function is the unit of meaning. Opengrep gives us a parser for 30+ languages with no new dependency. |
| **B2 Scan** | `final/scanner.py` (`scan_function`) | no rules needed → works in any language; this is where recall comes from. Output is capped (`num_predict`) so a call can't hang the GPU. |
| **Library scanner** | `final/library_scanner.py`, `final/detectors.py` | follows an installed library's call graph to **hidden sinks** (`YOLO()→torch.load`) that reading the calling function alone can never reveal. |
| **Helpers** | `final/extra_checkers.py` | secrets (regex), **model-pickle opcode scan that never executes the file**, config/IaC. Certain findings, no LLM, no over-flagging. |
| **Merge + dedup** | `final/scanner.py` (`run_pipeline`) | the same weakness found by several sources is verified **once**, not once per duplicate → saves GPU and cleans the report. |
| **B3 Verify** | `final/verifier.py` | the scan over-flags; a skeptical second pass drops false alarms. Type-aware: secrets/crypto skip the dataflow question (it doesn't apply). |
| **Report** | `final/reporter.py`, `final/coverage.py` | useful to a developer *and* honest: coverage limits + a gate where a PASS never means "secure". |

Core LLM plumbing (`Finding`, `ask_ollama`) lives in `final/core.py` — one place that
caps output and applies the optional cooldown.

---

## 3. How to run

```bash
conda activate agent

# full agent: LLM scan + library scanner (hidden sinks) + deterministic helpers
python -m final.reporter <repo> --model qwen2.5-coder:7b --env <conda-env> --full

# lighter/faster, gentler on a laptop GPU
python -m final.reporter <repo> --model qwen2.5-coder:3b --full --sleep 1
```

- `--env <conda-env>` enables the library scanner (needs the repo's libraries installed).
- `--full` adds the deterministic helpers.
- `--sleep N` pauses N s after each LLM call (GPU cooldown). Default model `qwen2.5-coder:7b`.

Output: `reports/report.md` and `reports/findings.json`.

---

## 4. Output format

**`report.md`** (human) — in order: what was analyzed · Quality Gate · **Findings by
source** table · each finding (location, evidence level, source, why, verifier verdict,
fix) · needs-review · dropped false alarms · **coverage limits (what was NOT checked)**.

**`findings.json`** (machine) — each finding answers Safia's reporting questions where
they apply to a code-level finding:

```json
{
  "description":        "what the weakness is",
  "affected":           "path/file.py:line  (function)   — the code-level 'endpoint'",
  "cwe":                "CWE-502",
  "severity":           "high",
  "steps_to_reproduce": "safe trigger, e.g. 'load a crafted .pt checkpoint'",
  "impact":             "what an attacker gains",
  "evidence": { "code": "...", "evidence_level": "flow-supported",
                "source": "library-scanner+llm-scan", "verifier": "reachable — ..." },
  "recommendation":     "the fix",
  "methodology":        "Opengrep parse + qwen2.5-coder:7b (local) + library scanner + verify"
}
```
*(White-box note: `affected` is a file:line, not a live URL; `steps_to_reproduce` is the
trigger condition. True black-box endpoint testing is a separate mode, out of scope.)*

---

## 5. Results

### 5a. Time distribution (Method B, ~30 units, representative)

| Stage | Share | Note |
|---|---:|---|
| B1 extract (CPU) | ~5 % | Opengrep parse |
| B2 LLM scan | ~65 % | **the dominant cost** — one call per function |
| B3 verify (LLM) | ~30 % | skeptic pass on survivors |

The LLM is ~95 % of wall-clock → the highest-leverage optimisation is **not sending it
redundant work** (hence the pre-verify dedup) and capping output (the crash fix).

### 5b. Per-source contribution (who found what)

| Repo | LLM scan | Library scanner (hidden sinks) | Helpers | Dedup saved |
|---|---:|---:|---:|---:|
| uav | 11 | **4** (incl. the `YOLO()` sinks pure B missed) | 0 | **4 verify calls** |
| test_repo | 16 | 0 | 3 | 0 |

### 5c. Detection quality (recall / precision / specificity)

| Dataset | Lang | Config | Recall | Precision | Specificity |
|---|---|---|---:|---:|---:|
| Our paired set | Py | **B + helpers** (3B) | **100 %** | 93 % | 92 % |
| SecurityEval (independent) | Py | B (3B) | **98 %** | — | — *(no safe samples)* |
| CASTLE (independent) | C | B (3B) | **87 %** | 61 % | 17 % |
| CASTLE (independent) | C | B (7B) | 56 % | 56 % | **69 %** |
| uav (baseline comparison) | Py | library scanner | **4/4 unsafe-load sites** (hidden in libs) | — | vs SonarQube 1/4, Bandit 1/4, Semgrep-CE 0/4 |

Reading: **B gives breadth** (98 %/87 % recall where rules score 0–14 %); the **library
scanner gives the hidden-sink precision** no general tool matched; **3B favours recall,
7B favours precision** (model is an operating-point choice, not a strict winner).

---

## 6. Honest limitations

1. **Recall is bounded by candidate generation** — made visible via coverage limits.
2. **Method B over-flags** on hard/out-of-distribution code (low specificity); the
   verifier mitigates but does not remove it.
3. **CWE labeling on C is weak** with local models.
4. **White-box only** — reads source, not live endpoints.
5. 100 % on our own set is a **sanity check**, not generalization — hence the independent
   SecurityEval / CASTLE numbers above.

*Everything runs locally; nothing leaves the machine.*
