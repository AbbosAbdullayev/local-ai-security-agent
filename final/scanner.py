"""
METHOD B - LLM function scanner  (the multi-language bonus method).

METHOD A (base):  Opengrep rules + library scanner  ->  candidates   [Python]
METHOD B (bonus): ALL functions + LLM reads each one ->  candidates   [any language]

Why: Method A can only find what its rules describe, and its rules are Python-only.
Method B needs no rules at all - the LLM reads each function and decides. Opengrep
supplies the functions, so it works in C, C++, Java, JavaScript and Python.

Flow:
  B1  extract every function      (Opengrep, multi-language)      [no LLM]
  B2  LLM reads each function     -> candidate findings           [LLM]
  B3  verifier drops false alarms (SAME as Method A's Step 5)     [LLM]
  B4  report                      (SAME as Method A's Step 6)

Run alone:  python -m final.scanner <repo> --model qwen3:8b
"""
import argparse
import os

from final.core import Finding, ask_ollama
from final.loader import Function
from final.multilang_loader import extract_functions

PROMPT = """You are a security code reviewer. Read ONE function and decide whether it
contains a security vulnerability.

File: {file}   Function: {name}   Language: {lang}

```
{code}
```

Look for: untrusted data reaching a dangerous operation (running commands or code,
deserializing data, unsafe memory copies, SQL built by string concatenation, file
paths from input), hardcoded secrets, and disabled security checks.

Be strict. Ordinary safe code must be reported as "none". Do not invent problems.

Answer ONLY with JSON:
{{"vulnerable": true|false,
  "cwe": "CWE-<number>" or "",
  "severity": "low|medium|high",
  "line_hint": <line number inside the shown code, 1-based, or 0>,
  "why": "<one short sentence>",
  "fix": "<one short sentence>"}}
"""

EXT_LANG = {".py": "Python", ".c": "C", ".h": "C", ".cpp": "C++", ".cc": "C++",
            ".java": "Java", ".js": "JavaScript", ".ts": "TypeScript", ".go": "Go"}


def _lang(path: str) -> str:
    import os
    return EXT_LANG.get(os.path.splitext(path)[1].lower(), "unknown")


def scan_function(fn: Function, model: str) -> Finding | None:
    """Ask the LLM about one function. Returns a Finding or None."""
    ans = ask_ollama(PROMPT.format(file=fn.file, name=fn.name, lang=_lang(fn.file),
                                   code=fn.code[:4000]), model)
    if not ans or not ans.get("vulnerable"):
        return None
    try:
        hint = int(ans.get("line_hint") or 0)
    except (TypeError, ValueError):
        hint = 0
    line = fn.start_line + max(hint - 1, 0) if hint else fn.start_line
    return Finding(
        file=fn.file, line=min(line, fn.end_line), cwe=str(ans.get("cwe", "") or "unknown"),
        rule_id="llm-function-scan", label="vulnerable",
        severity=str(ans.get("severity", "medium")).lower(), confidence=0.0,
        why=str(ans.get("why", "")).strip(), fix=str(ans.get("fix", "")).strip(),
        data_origin=f"LLM function scan ({_lang(fn.file)}, no rules used)",
        code=fn.code[:600],
    )


def _norm_cwe(cwe: str) -> str:
    import re
    m = re.search(r"(\d+)", str(cwe or ""))
    return f"CWE-{int(m.group(1))}" if m else "?"


def _weakness_key(f: Finding, repo: str) -> tuple:
    """Dedup/merge key = (file, weakness type). Two candidates for the same CWE in
    the same file are treated as ONE weakness, so the expensive verify runs once."""
    try:
        rel = os.path.relpath(f.file, repo)
    except ValueError:
        rel = f.file
    return (rel, _norm_cwe(f.cwe))


def _library_candidates(repo: str, site: str) -> list:
    """Run the library scanner -> Opengrep candidates for hidden sinks (e.g.
    YOLO()->torch.load). Returned as (Function, Finding) to feed the same verify."""
    from final.library_scanner import scan as lib_scan
    from final.detectors import run_engine
    rules_path = os.path.join("data", "library_rules.yaml")
    os.makedirs("data", exist_ok=True)
    try:
        syms = lib_scan(repo, site, rules_path)
    except Exception:
        return []
    if not syms:
        return []
    out = []
    for c in run_engine(repo, [rules_path], engine="opengrep"):
        fn = Function(file=c.file, name="<lib-sink>", start_line=c.line,
                      end_line=c.end_line, code=c.code)
        f = Finding(file=c.file, line=c.line, cwe=c.cwe, rule_id=c.rule_id,
                    label="vulnerable", severity=c.severity, confidence=0.0,
                    why=c.message, fix="", data_origin="library scanner (hidden sink)",
                    code=c.code[:600],
                    source="library-scanner")
        out.append((fn, f))
    return out


def scan_repo(repo: str, model: str = "qwen2.5-coder:7b", verify: bool = True) -> list[Finding]:
    """METHOD B entry point (backward compatible): returns the findings list only."""
    findings, _ = run_pipeline(repo, model, verify=verify)
    return findings


def run_pipeline(repo: str, model: str = "qwen2.5-coder:7b", verify: bool = True,
                 certain: list | None = None, library_site: str | None = None):
    """METHOD B + helpers, with MERGE+DEDUP BY WEAKNESS *before* the LLM verify (B3).

    Candidate sources (all tagged with provenance):
      - llm-scan       : the LLM read each function              (needs verify)
      - library-scanner: hidden sinks via the call graph         (needs verify)
      - helper         : secrets / model-pickle / config checks  (CERTAIN, no verify)

    Duplicates across sources for the same (file, CWE) are collapsed to ONE unit, so
    the GPU verify runs once per weakness, never once per duplicate. A weakness already
    established by a CERTAIN helper skips verify entirely. Returns (findings, stats).
    """
    from final.context import Package
    from final.verifier import verify as verify_finding
    from collections import Counter

    certain = list(certain or [])
    for c in certain:
        c.source = c.source or "helper"

    functions = extract_functions(repo)
    print(f"Method B: extracted {len(functions)} functions (multi-language)")
    llm = []
    for fn in functions:
        f = scan_function(fn, model)
        if f:
            f.source = "llm-scan"
            llm.append((fn, f))
    lib = _library_candidates(repo, library_site) if library_site else []
    print(f"Method B: LLM flagged {len(llm)} · library scanner {len(lib)} · "
          f"certain helpers {len(certain)}")

    certain_keys = {_weakness_key(c, repo) for c in certain}
    to_verify: dict = {}       # weakness key -> (fn, finding)
    prov: dict = {}            # weakness key -> set of sources
    skipped = merged = 0
    for fn, f in llm + lib:
        k = _weakness_key(f, repo)
        prov.setdefault(k, set()).add(f.source)
        if k in certain_keys:          # a certain checker already proved it
            skipped += 1               # -> skip the LLM verify (saves GPU)
            continue
        if k in to_verify:             # another source already queued this weakness
            merged += 1                # -> verify once, not twice
            continue
        to_verify[k] = (fn, f)

    out = []
    for k, (fn, f) in to_verify.items():
        f.source = "+".join(sorted(prov[k]))
        if verify:
            pkg = Package(candidate=None, function=fn, data_origin=f.data_origin,
                          context_code=fn.code)
            out.append(verify_finding(pkg, f, model))
        else:
            out.append(f)
    for c in certain:                  # annotate provenance on certain findings
        c.source = "+".join(sorted({"helper"} | prov.get(_weakness_key(c, repo), set())))
    findings = out + certain

    kept = [f for f in findings if f.kept]
    by_source = Counter()
    for f in kept:
        bucket = ("helper" if "helper" in f.source
                  else "library-scanner" if "library-scanner" in f.source
                  else "llm-scan")
        by_source[bucket] += 1
    stats = {
        "candidates": len(llm) + len(lib) + len(certain),
        "verify_calls": len(to_verify),
        "dedup_skipped_verify": skipped + merged,  # verify calls we did NOT make
        "by_source": dict(by_source),
        "confirmed_by_multiple": sum(1 for f in kept if "+" in f.source),
        "kept": len(kept),
    }
    print(f"Method B: dedup saved {skipped + merged} verify call(s); "
          f"verified {len(to_verify)}; kept {len(kept)}")
    return findings, stats


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="METHOD B: LLM function scanner (multi-language)")
    ap.add_argument("repo")
    ap.add_argument("--model", default="qwen2.5-coder:7b")
    ap.add_argument("--no-verify", action="store_true", help="skip the skeptic pass")
    args = ap.parse_args()

    results = scan_repo(args.repo, args.model, verify=not args.no_verify)
    kept = [f for f in results if f.kept]
    for f in results:
        flag = "" if f.kept else "  (dropped by verifier)"
        print(f"\n{'🔴' if f.kept else '🟢'} {f.severity:6} {f.cwe:10} {f.file}:{f.line}{flag}")
        print(f"   why: {f.why}")
        if f.kept:
            print(f"   fix: {f.fix}")
    print(f"\nMethod B kept {len(kept)} of {len(results)} findings.")
