"""
STEP 2 booster - Library scanner (automatic, no AI).

Problem: our base rules only know a fixed list of dangerous calls. They miss
sinks HIDDEN inside libraries, e.g. ultralytics.YOLO("x.pt") secretly calls
torch.load(weights_only=False). Adding every library name by hand does not scale.

Solution (OpenAnt-style call-graph following, pointed at libraries):
  1. See which library symbols the repo uses        (e.g. YOLO from ultralytics)
  2. Read that library's own source on disk
  3. Follow the call graph from the symbol
  4. If it reaches a known dangerous loader -> auto-generate a rule for the symbol
No manual per-name rules; a new library is handled by reading it.

Run alone:
  python -m final.library_scanner <repo> --site <target-env site-packages>
"""
import argparse
import ast
import os
from dataclasses import dataclass, field

from final.loader import find_python_files

# Dangerous loader calls, as they appear literally in library source.
SINK_CALLS = {
    "torch.load", "pickle.load", "pickle.loads", "dill.load", "joblib.load",
    "marshal.load", "yaml.unsafe_load", "_pickle.load",
}
# torch.load is only unsafe when weights_only is NOT True
SAFE_IF = {"torch.load": ("weights_only", True)}

MAX_NODES = 4000   # bound the search so a big library can't run forever


@dataclass
class FuncDef:
    name: str
    node: ast.AST
    calls: set[str] = field(default_factory=set)      # names called in the body
    self_calls: set[str] = field(default_factory=set)  # self.method(...) names
    has_sink: bool = False


@dataclass
class ClassDef:
    name: str
    bases: list[str]
    methods: dict[str, FuncDef]


def _call_name(node: ast.Call) -> str | None:
    try:
        return ast.unparse(node.func)
    except Exception:
        return None


def _is_unsafe_sink(call: ast.Call, name: str) -> bool:
    """Is this call a dangerous loader (accounting for safe keywords)?"""
    base = name if name in SINK_CALLS else next((s for s in SINK_CALLS if name.endswith(s.split(".")[-1])), None)
    if base is None:
        return False
    if base in SAFE_IF:
        kw, safe_val = SAFE_IF[base]
        for k in call.keywords:
            if k.arg == kw and isinstance(k.value, ast.Constant) and k.value.value == safe_val:
                return False  # weights_only=True -> safe
    return True


def index_package(pkg_dir: str) -> tuple[dict[str, list[FuncDef]], dict[str, ClassDef]]:
    """Read every .py file in the library and index its functions and classes."""
    funcs: dict[str, list[FuncDef]] = {}
    classes: dict[str, ClassDef] = {}

    for path in find_python_files(pkg_dir):
        try:
            tree = ast.parse(open(path, encoding="utf-8", errors="replace").read())
        except SyntaxError:
            continue

        def make_func(node) -> FuncDef:
            fd = FuncDef(node.name, node)
            for n in ast.walk(node):
                if isinstance(n, ast.Call):
                    cn = _call_name(n)
                    if not cn:
                        continue
                    if cn.startswith("self."):
                        fd.self_calls.add(cn.split(".", 1)[1].split(".")[0])
                    else:
                        fd.calls.add(cn.split(".")[-1])  # short name
                    if _is_unsafe_sink(n, cn):
                        fd.has_sink = True
            return fd

        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                methods = {}
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        fd = make_func(item)
                        methods[item.name] = fd
                        funcs.setdefault(item.name, []).append(fd)
                bases = [ast.unparse(b).split(".")[-1] for b in node.bases]
                classes[node.name] = ClassDef(node.name, bases, methods)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                funcs.setdefault(node.name, []).append(make_func(node))
    return funcs, classes


def _method_in_class_tree(classes, cls_name, method, seen) -> FuncDef | None:
    """Find a method in a class or its base classes."""
    if cls_name in seen:
        return None
    seen.add(cls_name)
    cls = classes.get(cls_name)
    if not cls:
        return None
    if method in cls.methods:
        return cls.methods[method]
    for base in cls.bases:
        found = _method_in_class_tree(classes, base, method, seen)
        if found:
            return found
    return None


def reaches_sink(symbol: str, funcs, classes) -> bool:
    """Does calling `symbol` eventually reach a dangerous loader?"""
    # Seeds: if symbol is a class, start from __init__ of it and its bases.
    seeds: list[FuncDef] = []
    if symbol in classes:
        init = _method_in_class_tree(classes, symbol, "__init__", set())
        if init:
            seeds.append(init)
        # also any method the class defines (loading can happen in _load etc.)
        seeds += list(classes[symbol].methods.values())
    seeds += funcs.get(symbol, [])
    if not seeds:
        return False

    # BFS over the call graph (short-name resolution, bounded).
    stack, visited = list(seeds), set(id(s) for s in seeds)
    owner = _owning_class(symbol, classes)
    count = 0
    while stack and count < MAX_NODES:
        count += 1
        fd = stack.pop()
        if fd.has_sink:
            return True
        targets = set(fd.calls)
        for m in fd.self_calls:  # self.method -> resolve in the class tree
            md = _method_in_class_tree(classes, owner, m, set()) if owner else None
            if md:
                targets.add(md.name)
        for name in targets:
            for nxt in funcs.get(name, []):
                if id(nxt) not in visited:
                    visited.add(id(nxt))
                    stack.append(nxt)
    return False


def _owning_class(symbol, classes):
    return symbol if symbol in classes else None


def find_used_symbols(repo: str) -> dict[str, set[str]]:
    """Which library + imported names does the repo use? e.g. {'ultralytics': {'YOLO'}}"""
    used: dict[str, set[str]] = {}
    for path in find_python_files(repo):
        try:
            tree = ast.parse(open(path, encoding="utf-8", errors="replace").read())
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                for a in node.names:
                    used.setdefault(top, set()).add(a.name)
            elif isinstance(node, ast.Import):
                for a in node.names:
                    used.setdefault(a.name.split(".")[0], set())
    return used


def resolve_site(env_or_path: str | None) -> str | None:
    """Turn a conda ENV NAME or a path into a site-packages folder.
    '--env uav' is far easier to type than the full site-packages path."""
    if not env_or_path:
        return None
    if os.path.isdir(env_or_path) and env_or_path.endswith("site-packages"):
        return env_or_path
    # Try as a conda env name under the user's miniconda/anaconda
    import glob
    home = os.path.expanduser("~")
    for conda in ("miniconda3", "anaconda3", "miniconda", "anaconda"):
        pattern = os.path.join(home, conda, "envs", env_or_path, "lib", "python3.*", "site-packages")
        hits = [p for p in glob.glob(pattern) if os.path.isdir(p)]
        if hits:  # several python3.* may exist; pick the one with the most packages
            return max(hits, key=lambda p: len(os.listdir(p)))
    if os.path.isdir(env_or_path):  # a plain directory path
        return env_or_path
    return None


def locate_package(top: str, site: str | None) -> str | None:
    """Find a library's source folder in the given site-packages (or sys.path)."""
    search = [site] if site else []
    import sys
    search += [p for p in sys.path if p]
    for base in search:
        cand = os.path.join(base, top)
        if os.path.isdir(cand):
            return cand
    return None


def make_rule(symbol: str) -> dict:
    return {
        "id": f"lib-unsafe-load-{symbol}",
        "languages": ["python"],
        "severity": "WARNING",
        "message": f"{symbol}() loads a pickle-based file internally (reaches an unsafe loader); a malicious file can run hidden code.",
        "metadata": {"cwe": "CWE-502", "category": "library-sink", "discovered": "library-scanner"},
        "pattern-either": [{"pattern": f"{symbol}(...)"}, {"pattern": f"$OBJ.{symbol}(...)"}],
    }


def scan(repo: str, site: str | None, out_path: str) -> list[str]:
    """Main entry: repo -> list of unsafe library symbols -> rule file."""
    site = resolve_site(site)  # accept an env name or a path
    used = find_used_symbols(repo)
    unsafe = []
    for top, symbols in used.items():
        if not symbols:
            continue
        pkg = locate_package(top, site)
        if not pkg:
            continue
        funcs, classes = index_package(pkg)
        for sym in symbols:
            if sym in funcs or sym in classes:
                if reaches_sink(sym, funcs, classes):
                    unsafe.append(sym)
    import json
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    json.dump({"rules": [make_rule(s) for s in sorted(set(unsafe))]}, open(out_path, "w"), indent=2)
    return sorted(set(unsafe))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Library scanner: auto-find hidden library sinks")
    ap.add_argument("repo")
    ap.add_argument("--site", help="conda env NAME (e.g. 'uav') or a site-packages path")
    ap.add_argument("--out", default="data/library_rules.yaml")
    args = ap.parse_args()
    result = scan(args.repo, args.site, args.out)
    if result:
        print("Unsafe library symbols found (reach a pickle-based loader):")
        for s in result:
            print(f"  {s}()  -> CWE-502")
        print(f"\n{len(result)} rules written to {args.out}")
    else:
        print("No unsafe library symbols found.")
