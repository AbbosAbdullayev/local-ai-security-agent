"""
The verifier: a skeptical second pass over each finding. The scan can be over-eager,
so here we ask the opposite question — "can untrusted data really reach this?" — to
drop the false alarms. reachable -> keep · not_reachable -> drop · uncertain -> keep
for a human to check.
"""
from final.core import DEFAULT_MODEL, Finding, ask_ollama
from final.context import Package

PROMPT = """You are a skeptical senior reviewer. Another reviewer flagged this code
as a possible security problem. Your job is to CHALLENGE that claim and decide if
untrusted data can REALLY reach the dangerous operation.

Claim:
  problem : {cwe} at {file}:{line}
  reason  : {why}
  data origin (static analysis): {data_origin}

CODE:
```python
{code}
```

Think like an attacker's opponent:
  - If the dangerous value is a FIXED constant written in the code, or clearly a
    trusted local file, then untrusted data does NOT reach it -> not_reachable.
  - If an outsider could control the data (a downloaded/opened file's contents, a
    user argument pointing at an untrusted file, the network) -> reachable.
  - If you genuinely cannot tell from this code -> uncertain.

Answer ONLY with JSON:
{{"verdict":"reachable|not_reachable|uncertain","note":"<one short sentence why>"}}
"""


# Vulnerability types that are NOT about data flow: the "can untrusted data reach
# this line?" question does not apply. A hardcoded secret is a problem no matter
# what; weak crypto / debug / trust_remote_code are config smells, not data sinks.
NON_DATAFLOW_RULES = {
    "hardcoded-secret", "secret-key-format", "weak-hash", "debug-enabled",
    "trust-remote-code", "tls-verify-disabled",
}

# The same idea, keyed by CWE. The function-scan findings all carry
# rule_id="llm-function-scan", so matching by rule name alone would miss them — yet the
# LLM still reports secrets / weak crypto / disabled TLS. Matching by CWE keeps those out
# of the reachability check, which would otherwise wrongly drop them as "not reachable".
# Code-execution CWEs (94, 502, 78/89/22) are deliberately NOT here — those ARE data-flow.
NON_DATAFLOW_CWES = {
    "CWE-798",  # hardcoded credentials
    "CWE-259",  # hardcoded password
    "CWE-321",  # hardcoded crypto key
    "CWE-327",  # broken/weak crypto
    "CWE-328",  # weak hash
    "CWE-295",  # improper certificate validation (TLS verify disabled)
    "CWE-489",  # debug/active code left enabled
}


def _is_non_dataflow(finding: Finding) -> bool:
    return (finding.rule_id in NON_DATAFLOW_RULES
            or str(finding.cwe).upper() in NON_DATAFLOW_CWES)


def verify(pkg: Package, finding: Finding, model: str = DEFAULT_MODEL) -> Finding:
    # a finding already marked safe needs no second check
    if finding.label == "safe":
        finding.verdict = "not_reachable"
        finding.kept = False
        return finding

    # Non-data-flow findings: skip the reachability challenge (it does not apply).
    # keep the scan's verdict; these are always worth flagging.
    if _is_non_dataflow(finding):
        finding.verdict = "not-dataflow"
        finding.verifier_note = "config/secret issue - reachability check does not apply; kept"
        finding.kept = True
        return finding

    prompt = PROMPT.format(
        cwe=finding.cwe, file=finding.file, line=finding.line, why=finding.why,
        data_origin=finding.data_origin, code=pkg.context_code[:4000],
    )
    ans = ask_ollama(prompt, model)
    verdict = str(ans.get("verdict", "uncertain")).lower()
    if verdict not in ("reachable", "not_reachable", "uncertain"):
        verdict = "uncertain"

    finding.verdict = verdict
    finding.verifier_note = str(ans.get("note", "")).strip()
    if verdict == "not_reachable":
        finding.kept = False                 # dropped as a false alarm
        finding.label = "safe"
    elif verdict == "uncertain":
        finding.label = "hotspot"            # keep, but needs review
        finding.kept = True
    else:  # reachable
        finding.label = "vulnerable"
        finding.kept = True
    return finding


# The verifier is invoked by run_pipeline; it has no standalone CLI.
