# Case Study Track — how I approached the problem

*Written for Safia's reviewers. This is the thinking journey: what I tried, what the
evidence said, what I rejected, and why the final agent looks the way it does. The
technical reference (architecture, numbers, how to run) is in `DECISIONS.md`.*

---

## 1. How I framed the problem

The case study's real question is not *"can an LLM find bugs?"* but *"how do you make an
AI reason like a useful security-focused coding agent?"* I read that as three obligations:

1. **Find real weaknesses** across languages and vulnerability types (not just one niche).
2. **Be trustworthy** — a local 7B model hallucinates, so the agent must *verify* and must
   be **honest about what it did not check**.
3. **Run locally and safely** — everything on one laptop, no data leaving the machine.

My guiding principle, which every decision below serves:

> **Cheap, exact tools find and contextualise candidates; the local LLM judges and
> explains them; and the agent always states its blind spots.**

I started from Python + ML deserialization (pickle/`torch.load`) as a concrete beachhead,
then deliberately generalised to any language and any weakness class.

---

## 2. Architectures I reviewed (and the research behind them)

I built and measured **three** approaches rather than guessing which was best.

| Approach | Idea | Research grounding |
|---|---|---|
| **Method A** | hand rules + a **library scanner** that follows a library's call graph to hidden sinks (`YOLO()→torch.load`) | CodeQL/Semgrep/Bandit (rules); OpenAnt (call-graph decomposition) |
| **Method B** | LLM reads **every function** — no rules, any language | IRIS (LLM extends the spec); OpenAnt (unified IR, language-agnostic prompt) |
| **OpenAnt-style** | a funnel: reachability filter → exposure classify → detect → verify | OpenAnt (TASE 2025) |

**Papers / sources that shaped specific decisions:**
- **OpenAnt** — pipeline shape, call-graph decomposition, unified IR, the (safe) dynamic-verification idea.
- **IRIS** (ICLR 2025) — "the LLM extends the checklist; the engine still does the finding."
- **MAVUL** (arXiv 2510.00317) — analyst + reviewer roles, and the warning that **local/open models fail at free tool-calling** → my agent keeps the LLM on a short leash.
- **PrimeVul** (arXiv 2403.18624) — benchmarks massively overstate results → I built my own paired set *and* tested on **independent** datasets.
- **SecLLMHolmes** (IEEE S&P 2024) — LLMs are non-deterministic and reason unfaithfully → temperature 0, a skeptic verifier, and "rules/scanners for recall."
- **Tools:** Opengrep (local, telemetry-free engine + multi-language parser); SonarQube / Bandit / Semgrep-community as baselines; MITRE CWE as the taxonomy.

---

## 3. What I tried, and what the evidence said

**Model choice — measured, not assumed.** `llama3.2` collapsed to **0 % recall** as a judge;
`qwen3:8b` was accurate but **8× slower** (its "thinking" mode emits huge output).
`qwen2.5-coder:7b` matched accuracy at 8× the speed → **selected**. A lighter
`qwen2.5-coder:3b` is the safe/fast option for GPU-limited runs.

**Method A — precise but narrow.** On a paired Python set it scored **100 % / 100 % / 100 %**,
and on a real UAV repo its library scanner found **all 4 unsafe-load sites (3 hidden inside
`YOLO()→torch.load`)** that SonarQube, Bandit and Semgrep-community missed (1/4, 1/4, 0/4) —
the project's clearest differentiator. **But** it is Python-only: **0 % recall on C** (CASTLE) and **14 %** on a
broad-CWE Python set (SecurityEval), because its rules cover ~8 of ~69 CWEs.

**Method B — broad but noisy.** It needs no rules and works on any language Opengrep parses.
On independent data it reached **98 % recall** (SecurityEval, Python) and **87 %** (CASTLE, C) —
where Method A scored 0 %. The honest cost: it **over-flags** (17 % specificity on CASTLE's
non-vulnerable samples) and labels CWEs poorly on C.

**OpenAnt-style — rejected, with a measured reason.** Its reachability filter is meant to cut
cost, but on our targets it **silently dropped real vulnerabilities**: a recall **ceiling of
90 %** on SecurityEval (vs Method B's 98 %) and it dropped a SQL-injection on our own set.
Its depth-3 dependency inlining *increased* tokens by 162 %. Good for huge server codebases;
**wrong for a recall-first, any-language agent**. I kept only its vocabulary ideas.

*(A failed-experiment I learned from: I first fed the LLM unbounded output. It rambled ~60 s
per call and the sustained GPU load kept powering the laptop off. The cause was a missing
`num_predict` cap — a software bug, not hardware. Capping output fixed it, ~60 s → ~2 s/call.)*

---

## 4. How I merged the pieces into the final agent

The two methods are **complementary**, so the winner combines them:

- **Method B is the engine** — language-agnostic, high recall (matches the "any software"
  goal).
- **The library scanner is attached** — it recovers Method B's biggest blind spot. Measured:
  wiring it into Method B on uav recovered **4 CWE-502 hidden sinks that pure Method B missed.**
- **Deterministic helpers are attached** — secrets, a model-pickle **opcode scanner that never
  executes the file**, and config/IaC checks. These are certain and add no over-flagging.

Each finding is then **verified** by a skeptic LLM pass, tagged with an **evidence level**, and
the report ends with **coverage limits** and a **Pass / Fail / Incomplete** gate (a pass never
means "secure").

---

## 5. The final contribution — removing double-scanned vulnerabilities

Combining three candidate sources (LLM + library scanner + helpers) means the **same weakness
can be flagged several times**. Left alone, each duplicate would be sent to the expensive LLM
verify step — wasted GPU, the exact resource that limits a local agent.

So I added a **merge + dedup by weakness** step **before** the LLM verify: candidates sharing
`(file, CWE)` are collapsed to **one** unit, a weakness already proven by a certain helper
**skips verify entirely**, and the merged provenance makes a multi-source finding *stronger*,
not duplicated. Measured on uav, this **skipped 4 redundant verify calls** — on a laptop GPU,
the difference between a scan that finishes and one that overheats. Every report now carries a
**"Findings by source"** table so the provenance and the saving are explicit.

This is the same principle SonarQube/CodeQL/Semgrep/OpenAnt use (merge by location + weakness),
placed where it matters most for a *local* agent: **don't send the model redundant work.**

---

## 6. Honest limitations (stated on purpose)

- **Recall is bounded by candidate generation** (shared by all SAST). The report's coverage
  limits make this visible, not silent.
- **Method B over-flags** — precision/specificity drop on hard, out-of-distribution code; the
  verifier helps but does not erase it.
- **CWE labeling is weak on C** with local models.
- **White-box only.** The agent reads source; the optional black-box testing of live apps
  (Safia's second email) is a different mode I scoped out.
- The 100 % on our own paired set is a **sanity check, not a generalization claim** — which is
  exactly why the independent SecurityEval and CASTLE tests are reported alongside it.
