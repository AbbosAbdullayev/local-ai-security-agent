"""
STEP 5 - AI double-check (the verifier).

Input : a Finding from Step 4 + its code
Output: the same Finding, now with a skeptical second opinion:
        verdict = reachable | not_reachable | uncertain
        kept    = True  -> keep it
                  False -> drop it (false alarm)

Why: the analyst (Step 4) can be over-eager. Here we ask the OPPOSITE question
on purpose - "argue AGAINST this finding" - so false alarms get removed.
A tool that cries wolf gets ignored.

Mapping:
  reachable      -> keep, label stays vulnerable
  not_reachable  -> DROP (it was a false alarm)
  uncertain      -> keep but mark as hotspot (a human should check)

Run alone:  python -m final.verifier <repo> --env <env-name> [--model qwen3:8b]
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

# Same idea, keyed by CWE. This matters for Method B: its findings all carry
# rule_id="llm-function-scan" (so NON_DATAFLOW_RULES never matches), yet the LLM
# still reports secrets / weak crypto / disabled TLS. Without this, those would be
# pushed through the reachability check and could be dropped as "not reachable"
# (a false negative). Matching by CWE makes the skip work for BOTH methods.
# NB: code-execution CWEs (94 injection, 502 deserialization, 78/89/22) are
# deliberately NOT here - those ARE data-flow questions.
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
    # "safe" findings from Step 4 need no second check
    if finding.label == "safe":
        finding.verdict = "not_reachable"
        finding.kept = False
        return finding

    # Non-data-flow findings: skip the reachability challenge (it does not apply).
    # Keep the analyst's verdict; these are "always worth flagging".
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


# The verifier is invoked by final.scanner.run_pipeline (the Method B pipeline);
# it has no standalone CLI in the final package.
