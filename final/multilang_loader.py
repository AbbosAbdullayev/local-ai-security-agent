"""
Function extractor. Opengrep already ships parsers for 30+ languages, so we use it
to turn every function — plus any top-level script code — into a Function record.
That gives us C, C++, Java, JavaScript and Python with no extra dependency.
"""
import argparse
import json
import os
import subprocess

from final.detectors import OPENGREP_BIN, opengrep_available
from final.loader import Function

EXTRACT_RULES = os.path.join(os.path.dirname(__file__), "extract.yaml")
MAX_FN_LINES = 200          # skip enormous functions (they blow up the prompt)


def extract_functions(repo: str) -> list[Function]:
    """Parse the repo with Opengrep and return one Function per function found."""
    if not opengrep_available():
        print("  ⚠  Opengrep not found — function parsing and the LLM scan are disabled; "
              "only the deterministic helpers (secrets/model/config) will run.")
        print("     Install Opengrep (a single local binary) or set OPENGREP_BIN for full "
              "coverage. See SETUP.md.")
        return []
    cmd = [OPENGREP_BIN, "scan", "--json", "-q", "--disable-version-check",
           "--config", EXTRACT_RULES, repo]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True)
    except (FileNotFoundError, OSError):
        return []
    try:
        results = json.loads(out.stdout).get("results", [])
    except json.JSONDecodeError:
        return []

    functions, seen = [], set()
    for r in results:
        rule = r["check_id"].split(".")[-1]
        if not rule.startswith("fn-"):          # only the function rules here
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
    """Capture code outside any function (e.g. `model = torch.load(path)` at a script's
    top level) as a <module> pseudo-function, so script-style code is still reviewed."""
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
    ap = argparse.ArgumentParser(description="Multi-language function extractor")
    ap.add_argument("repo")
    args = ap.parse_args()
    fns = extract_functions(args.repo)
    for f in fns:
        print(f"{f.file}:{f.start_line}-{f.end_line}  {f.name}")
    print(f"\nTotal: {len(fns)} functions")
