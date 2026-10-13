"""
Multi-language function extractor  (STEP 1 for METHOD B).

Method A's loader.py uses Python `ast`, so it only handles Python.
Here we reuse OPENGREP as the parser instead: it already contains parsers for
30+ languages, so we get C, C++, Java, JavaScript and Python with no new
dependency and no tree-sitter.

Output is the SAME `Function` object Method A uses, so Steps 3-6 work unchanged
(this is OpenAnt's "unified intermediate representation" idea).

Run alone:  python -m final.multilang_loader <repo>
"""
import argparse
import json
import os
import subprocess

from final.detectors import OPENGREP_BIN
from final.loader import Function

EXTRACT_RULES = os.path.join(os.path.dirname(__file__), "extract.yaml")
MAX_FN_LINES = 200          # skip enormous functions (they blow up the prompt)


def extract_functions(repo: str) -> list[Function]:
    """Parse every supported language with Opengrep -> list of Function."""
    cmd = [OPENGREP_BIN, "scan", "--json", "-q", "--disable-version-check",
           "--config", EXTRACT_RULES, repo]
    out = subprocess.run(cmd, capture_output=True, text=True)
    try:
        results = json.loads(out.stdout).get("results", [])
    except json.JSONDecodeError:
        return []

    functions, seen = [], set()
    for r in results:
        rule = r["check_id"].split(".")[-1]
        if not rule.startswith("fn-"):          # ignore the call-* rules here
            continue
        path = r["path"]
        start, end = r["start"]["line"], r["end"]["line"]
        key = (path, start, end)
        if key in seen or (end - start) > MAX_FN_LINES:
            continue
        seen.add(key)
        name = r["extra"].get("metavars", {}).get("$F", {}).get("abstract_content", "?").strip()
        try:
            lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
        except OSError:
            continue
        functions.append(Function(file=path, name=name, start_line=start,
                                  end_line=end, code="\n".join(lines[start - 1:end])))

    functions += _module_level_code(repo, functions)
    return sorted(functions, key=lambda f: (f.file, f.start_line))


def _module_level_code(repo: str, functions: list[Function]) -> list[Function]:
    """Code OUTSIDE any function still matters - most ML scripts are top-level
    (e.g. `model = torch.load(path)` at the file root). Mirrors Method A's
    `<module>` handling so script code is not invisible."""
    from final.loader import SKIP_DIRS
    covered: dict[str, set[int]] = {}
    for f in functions:
        covered.setdefault(f.file, set()).update(range(f.start_line, f.end_line + 1))

    exts = {".py", ".c", ".h", ".cpp", ".cc", ".java", ".js", ".ts"}
    out = []
    paths = [repo] if os.path.isfile(repo) else []
    if not paths:
        for root, dirs, names in os.walk(repo):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            paths += [os.path.join(root, n) for n in names
                      if os.path.splitext(n)[1].lower() in exts]

    for path in paths:
        try:
            lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
        except OSError:
            continue
        done = covered.get(path, set())
        rest = [(i, l) for i, l in enumerate(lines, 1)
                if i not in done and l.strip() and not l.strip().startswith(("#", "//"))]
        if not rest:
            continue
        out.append(Function(file=path, name="<module>", start_line=rest[0][0],
                            end_line=rest[-1][0],
                            code="\n".join(l for _, l in rest[:MAX_FN_LINES])))
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Multi-language function extractor (Method B Step 1)")
    ap.add_argument("repo")
    args = ap.parse_args()
    fns = extract_functions(args.repo)
    for f in fns:
        print(f"{f.file}:{f.start_line}-{f.end_line}  {f.name}")
    print(f"\nTotal: {len(fns)} functions")
