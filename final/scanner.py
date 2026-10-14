"""
The core of the agent. Opengrep extracts every function, the LLM reads each one and
flags anything risky, candidates from all sources are merged, and a skeptic pass drops
the false alarms. Needs no rules, so it works across languages.
"""
import argparse
import os
import time

from final.core import Finding, ask_ollama, banner, fmt_duration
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
    """Convenience entry point: returns just the findings list."""
    findings, _ = run_pipeline(repo, model, verify=verify)
    return findings


def run_pipeline(repo: str, model: str = "qwen2.5-coder:7b", verify: bool = True,
                 certain: list | None = None, library_site: str | None = None,
                 full: bool = False):
    """Run the whole pipeline and return (findings, stats).

    Three candidate sources, each tagged with provenance: the LLM function scan, the
    library scanner (hidden sinks), and the certain helpers (secrets/model/config).
    Candidates for the same (file, CWE) are merged to ONE unit BEFORE the verify step,
    so the GPU verifies each weakness once. Helper-proven weaknesses skip verify.
    """
    from final.context import Package
    from final.verifier import verify as verify_finding
    from final.extra_checkers import scan_directory
    from collections import Counter

    # ---- Stage 1: parse ----
    banner("Stage 1 · Parse")
    t = time.perf_counter()
    functions = extract_functions(repo)
    print(f"  code parsing: {len(functions)} functions + module code   {fmt_duration(time.perf_counter() - t)}")

    # ---- Stage 2: scan (LLM + library + deterministic helpers) ----
    banner("Stage 2 · Scan")

    def _row(n, name, count, label, secs, note=""):
        print(f"  {n}. {name:<22}{count:>4} {label:<15}{fmt_duration(secs):>7}{note}")

    t = time.perf_counter()
    llm = []
    for fn in functions:
        f = scan_function(fn, model)
        if f:
            f.source = "llm-scan"
            llm.append((fn, f))
    _row(1, "LLM function scan", len(llm), "flagged", time.perf_counter() - t)

    t = time.perf_counter()
    lib = _library_candidates(repo, library_site) if library_site else []
    _row(2, "Library scanner", len(lib), "hidden sink(s)", time.perf_counter() - t,
         "" if library_site else "   (--env off)")

    t = time.perf_counter()
    if certain is None:
        certain = scan_directory(repo) if full else []
    certain = list(certain)
    for c in certain:
        c.source = c.source or "helper"
    _row(3, "Deterministic helpers", len(certain), "certain", time.perf_counter() - t,
         "" if full else "   (--full off)")

    # ---- Stage 3: merge duplicates before the expensive verify ----
    banner("Stage 3 · Merge + Dedup")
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
    total = len(llm) + len(lib)
    note = f"  ({skipped} already proven by a helper)" if skipped else ""
    print(f"  scan found {total} candidate(s) · removed {skipped + merged} duplicate(s) "
          f"→ {len(to_verify)} to verify{note}")

    # ---- Stage 4: skeptic verify ----
    banner("Stage 4 · Verify")
    t = time.perf_counter()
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
    dropped = sum(1 for f in out if not f.kept)
    if verify:
        print(f"  {len(to_verify)} checked · {dropped} dropped as false alarm(s)   {fmt_duration(time.perf_counter() - t)}")
    else:
        print("  verification skipped (--no-verify)")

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
    return findings, stats


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="LLM function scanner (multi-language)")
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
    print(f"\nKept {len(kept)} of {len(results)} findings.")
