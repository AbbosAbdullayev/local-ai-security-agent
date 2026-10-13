"""
REPORT (no AI) + entry point for the Method B pipeline.

Runs Method B (+ deterministic helpers) and writes:
  <out>/report.md      - for humans (findings by source, severity, file:line, why, fix)
  <out>/findings.json  - for machines
Plus a Quality Gate: ❌ FAIL / ⚠️ INCOMPLETE / ✅ PASS (a PASS is never "secure").

Run:  python -m final.reporter <repo> [--model qwen2.5-coder:7b] [--env <conda-env>]
                                       [--full] [--sleep N] [--out reports]
"""
import argparse
import json
import os
from dataclasses import asdict

from final.core import DEFAULT_MODEL, Finding

SEV_ORDER = {"high": 0, "medium": 1, "low": 2}
LABEL_ICON = {"vulnerable": "🔴", "hotspot": "🟡", "safe": "🟢"}


def quality_gate(kept: list[Finding], incomplete: bool = False) -> tuple[str, str]:
    """Three outcomes (not two):
      FAIL       - a finding met the failure policy (a high-severity vulnerability)
      INCOMPLETE - no failing finding, BUT the review scope was not complete
                   (languages/files not analyzed) -> cannot claim 'pass'
      PASS       - no finding met the failure policy WITHIN the completed scope
                   (never means 'the code is secure')
    """
    blockers = [f for f in kept if f.label == "vulnerable" and f.severity == "high"]
    if blockers:
        return "FAIL", f"{len(blockers)} high-severity vulnerability(ies) found"
    if incomplete:
        return "INCOMPLETE", "no failing findings, but part of the codebase was not analyzed"
    if kept:
        return "PASS", "no high-severity findings within the completed review scope (review the rest)"
    return "PASS", "no findings within the completed review scope (not a proof of security)"


GATE_ICON = {"PASS": "✅ PASS", "FAIL": "❌ FAIL", "INCOMPLETE": "⚠️ INCOMPLETE"}


def evidence_level(f: Finding) -> str:
    """How much did we actually establish? (derived, no extra LLM calls)
      source-fact  : a dangerous operation is present (a rule/scanner matched)
      flow         : untrusted input appears to reach it (verifier: reachable)
      unresolved   : could not confirm reachability (needs review / uncertain)
    Finding a dangerous API call only establishes 'source-fact'.
    """
    if f.label == "hotspot" or f.verdict in ("uncertain", "not-dataflow", ""):
        return "unresolved" if f.label == "hotspot" else "source-fact"
    if f.verdict == "reachable":
        return "flow-supported"
    if f.verdict == "confirmed-by-tool":
        return "source-fact (deterministic)"
    return "source-fact"


# CWE -> (how it could be triggered safely, what the attacker gains). Generic, honest
# templates for the weakness classes this agent commonly reports. Unknown CWEs fall back
# to the model's own explanation.
_CWE_INFO = {
    "502": ("Supply a crafted serialized object / model checkpoint to the load path.",
            "Arbitrary code execution when the object is deserialized."),
    "78":  ("Pass attacker-controlled input into the command string.",
            "Arbitrary OS command execution."),
    "89":  ("Submit input containing SQL syntax to the query.",
            "Unauthorized read/modification of the database."),
    "94":  ("Supply attacker-controlled code to the eval/exec sink.",
            "Arbitrary code execution."),
    "22":  ("Supply a path containing '../' traversal sequences.",
            "Read or write files outside the intended directory."),
    "798": ("Extract the hardcoded secret from the source or artifact.",
            "Credential disclosure / unauthorized access."),
    "295": ("Intercept the connection and present a forged certificate.",
            "Man-in-the-middle interception of traffic."),
    "327": ("Attack the weak algorithm (e.g. collision / brute force).",
            "Cryptographic protection can be broken."),
    "328": ("Produce a hash collision for the weak hash.",
            "Integrity/identity protection can be bypassed."),
}


def _cwe_num(cwe: str) -> str:
    import re
    m = re.search(r"(\d+)", str(cwe or ""))
    return m.group(1) if m else ""


def _safia_record(f: Finding, model: str) -> dict:
    """Map a Finding to the reporting shape Safia's email asks for (code-level)."""
    repro, impact = _CWE_INFO.get(_cwe_num(f.cwe),
                                  (f.why or "See description.",
                                   f"{f.severity.title()}-severity security weakness."))
    return {
        "description": f.why or f.rule_id,
        "affected": f"{f.file}:{f.line}",
        "cwe": f.cwe,
        "severity": f.severity,
        "steps_to_reproduce": repro,
        "impact": impact,
        "evidence": {
            "code": f.code,
            "evidence_level": evidence_level(f),
            "source": f.source or "llm-scan",
            "verifier": f"{f.verdict} — {f.verifier_note}".strip(" —"),
        },
        "recommendation": f.fix or "See CWE guidance for this weakness class.",
        "methodology": f"Opengrep parse + {model} (local, via Ollama) + "
                       f"library scanner + skeptic verify",
        "kept": f.kept,
    }


def write_json(findings: list[Finding], path: str, model: str = "") -> None:
    """Machine-readable findings in Safia's reporting shape (kept findings first)."""
    ordered = [f for f in findings if f.kept] + [f for f in findings if not f.kept]
    with open(path, "w") as f:
        json.dump([_safia_record(x, model) for x in ordered], f, indent=2)


def write_markdown(findings: list[Finding], repo: str, model: str, path: str,
                   method: str = "a", full: bool = False, prov_stats: dict | None = None) -> None:
    from final.coverage import coverage_report, gaps
    kept = sorted([f for f in findings if f.kept],
                  key=lambda f: (SEV_ORDER.get(f.severity, 3), f.file, f.line))
    dropped = [f for f in findings if not f.kept]
    needs_review = gaps(kept)
    scanned, limits = coverage_report(repo, method, full)
    # "Incomplete" if any code language present was not analyzed by this method
    incomplete = any("NOT analyzed by this method" in l for l in limits)
    status, reason = quality_gate(kept, incomplete)

    lines = [
        f"# Security report — `{os.path.basename(os.path.normpath(repo))}`",
        "",
        f"- Scanned: `{repo}`",
        f"- Method: **{method.upper()}** ({'rules + library scanner' if method == 'a' else 'LLM-per-function, multi-language'})",
        f"- Model: `{model}` (local, via Ollama)",
        f"- Candidates analyzed: {len(findings)} · kept: {len(kept)} · dropped as false alarms: {len(dropped)}",
        "",
        "## What was analyzed",            # A1: map
    ] + [f"- {s}" for s in scanned] + [
        "",
        f"## Quality Gate: {GATE_ICON.get(status, status)}",
        f"_{reason}_",
        "",
    ]
    if prov_stats:                         # Method B + helpers: where findings came from
        bs = prov_stats.get("by_source", {})
        lines += [
            "## Findings by source",
            "",
            "| Source | Kept findings |",
            "|---|---:|",
            f"| LLM function scanner | {bs.get('llm-scan', 0)} |",
            f"| Library scanner (hidden sinks) | {bs.get('library-scanner', 0)} |",
            f"| Deterministic helpers (secrets/model/config) | {bs.get('helper', 0)} |",
            f"| **Total kept** | **{prov_stats.get('kept', 0)}** |",
            "",
            f"_Confirmed by more than one source: {prov_stats.get('confirmed_by_multiple', 0)}. "
            f"Merge+dedup by weakness skipped {prov_stats.get('dedup_skipped_verify', 0)} "
            f"redundant LLM verify call(s) (GPU saved)._",
            "",
        ]
    lines += [
        "## Findings",
        "",
    ]
    if not kept:
        lines.append("_No security findings._")
    for i, f in enumerate(kept, 1):
        lines += [
            f"### {i}. {LABEL_ICON.get(f.label)} {f.label.upper()} — {f.cwe} ({f.severity})",
            f"- **Location:** `{f.file}:{f.line}`",
            f"- **Evidence level:** {evidence_level(f)}",
            f"- **Rule:** `{f.rule_id}` · **Source:** {f.source or 'llm-scan'} · **Data origin:** {f.data_origin}",
            f"- **Why:** {f.why}",
            f"- **Verifier:** {f.verdict} — {f.verifier_note}",
            f"- **Fix:** {f.fix}",
            "",
        ]
    if needs_review:                       # A3: gaps the agent could not confirm
        lines += ["## Needs review (agent was unsure)", ""]
        for f in needs_review:
            lines.append(f"- `{f.file}:{f.line}` ({f.cwe}) — {f.why}")
        lines.append("")
    if dropped:
        lines += ["## Dropped as false alarms (for transparency)", ""]
        for f in dropped:
            lines.append(f"- `{f.file}:{f.line}` ({f.rule_id}) — {f.verifier_note or f.why}")
        lines.append("")
    lines += ["## Coverage limits (what was NOT checked)", ""]   # A6: coverage limits
    lines += [f"- {l}" for l in limits]
    lines.append("")
    with open(path, "w") as f:
        f.write("\n".join(lines))


def generate_report(repo: str, model: str = DEFAULT_MODEL, library_site: str | None = None,
                    out_dir: str = "reports", full: bool = False) -> list[Finding]:
    """Run Method B (+ helpers) with merge+dedup before the LLM verify, write the report."""
    from final.scanner import run_pipeline
    certain = None
    if full:  # secrets + model-pickle + config: certain, no LLM
        from final.extra_checkers import scan_directory
        certain = scan_directory(repo)
        print(f"Directory checkers produced {len(certain)} certain finding(s)")
    findings, prov_stats = run_pipeline(repo, model, verify=True,
                                        certain=certain, library_site=library_site)
    os.makedirs(out_dir, exist_ok=True)
    write_json(findings, os.path.join(out_dir, "findings.json"), model)
    write_markdown(findings, repo, model, os.path.join(out_dir, "report.md"), "b", full, prov_stats)
    return findings


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Method B security report")
    ap.add_argument("folder")
    ap.add_argument("--model", default=DEFAULT_MODEL)
    ap.add_argument("--env", dest="library_site",
                    help="conda env name / site-packages path; enables the library scanner (hidden sinks)")
    ap.add_argument("--full", action="store_true",
                    help="also run the deterministic helpers (secrets, model-pickle, config/IaC)")
    ap.add_argument("--out", default="reports")
    ap.add_argument("--sleep", type=float, default=0.0,
                    help="seconds to pause after each LLM call (GPU cooldown)")
    args = ap.parse_args()

    if args.sleep:
        import final.core as _core
        _core.LLM_SLEEP = args.sleep
        print(f"LLM cooldown: {args.sleep}s between calls")

    findings = generate_report(args.folder, args.model, args.library_site, args.out, args.full)
    kept = [f for f in findings if f.kept]
    from final.coverage import coverage_report
    _, limits = coverage_report(args.folder, "b", args.full)
    incomplete = any("NOT analyzed by this method" in l for l in limits)
    status, reason = quality_gate(kept, incomplete)
    print(f"Analyzed {len(findings)} candidates · kept {len(kept)}")
    print(f"Quality Gate: {GATE_ICON.get(status, status)} ({reason})")
    print(f"Report written to {args.out}/report.md and {args.out}/findings.json")
