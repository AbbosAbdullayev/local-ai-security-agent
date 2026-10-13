"""
Directory-wide checkers (the non-code branches of the router).

These cover findings that live OUTSIDE source code. They are "certain" findings
(a real secret, a dangerous pickle opcode), so they skip the AI judge (Steps 4-5)
and go straight to the report.

Branches here (all offline, no downloads):
  1. secret_scan   - secrets in ANY text file (yaml, cfg, env, ini, sh, txt...)
  2. model_scan    - dangerous opcodes in model files (.pt/.pkl/.pth) WITHOUT
                     executing them (uses pickletools, a disassembler)

Run alone:  python -m final.extra_checkers <repo>
"""
import argparse
import io
import os
import pickletools
import re
import zipfile

from final.core import Finding
from final.loader import find_python_files  # reused only for SKIP_DIRS logic
from final.loader import SKIP_DIRS

# ---- which files to read as text (skip big binaries/media) ----
BINARY_EXT = {".png", ".jpg", ".jpeg", ".bmp", ".gif", ".mp4", ".mkv", ".avi",
              ".onnx", ".rknn", ".pt", ".pth", ".pkl", ".h5", ".bin", ".cache",
              ".zip", ".tar", ".gz", ".so", ".o", ".pyc", ".odt", ".pdf", ".model"}
MODEL_EXT = {".pt", ".pth", ".pkl", ".pickle", ".bin"}
MAX_TEXT_BYTES = 1_000_000  # don't read huge text files

# ---- secret patterns ----
KEY_PATTERNS = [
    ("AWS access key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("OpenAI-style key", re.compile(r"sk-[A-Za-z0-9_-]{20,}")),
    ("GitHub token", re.compile(r"ghp_[A-Za-z0-9]{36}")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("Slack token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
]
# name = "value"  assignments in configs/code
ASSIGN = re.compile(
    r"""(?i)(password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)\s*[:=]\s*["']?([^\s"'#]{6,})""")
PLACEHOLDER = re.compile(r"(?i)^(changeme|xxx+|your[-_].*|<.*>|\*+|none|null|test|example|\$\{.*\}|%.*%)$")

# ---- dangerous pickle GLOBALs ----
# Any function from these modules is a red flag (they exist to run commands/code).
DANGEROUS_MODULES = {"os", "posix", "nt", "subprocess", "socket", "pty",
                     "commands", "runpy", "ctypes"}
# From builtins, only these specific functions are dangerous (not e.g. 'set').
DANGEROUS_BUILTINS = {"eval", "exec", "execfile", "compile", "open", "__import__",
                      "getattr", "breakpoint", "input", "memoryview"}


def _iter_files(repo: str):
    from final.loader import MEDIA_DIRS
    skip = SKIP_DIRS | MEDIA_DIRS           # also skip image/dataset folders
    for root, dirs, names in os.walk(repo):
        dirs[:] = [d for d in dirs if d not in skip]
        for n in names:
            yield os.path.join(root, n)


def _mk(file, line, cwe, rule, sev, why, fix) -> Finding:
    """A directory finding is already certain -> kept, confirmed, no AI needed."""
    return Finding(file=file, line=line, cwe=cwe, rule_id=rule, label="vulnerable",
                   severity=sev, confidence=1.0, why=why, fix=fix,
                   data_origin="found by a directory checker (no LLM)",
                   verdict="confirmed-by-tool", verifier_note="deterministic checker",
                   kept=True)


# ------------------------------------------------------------------ secrets
def secret_scan(repo: str) -> list[Finding]:
    findings = []
    for path in _iter_files(repo):
        ext = os.path.splitext(path)[1].lower()
        if ext in BINARY_EXT:
            continue
        try:
            if os.path.getsize(path) > MAX_TEXT_BYTES:
                continue
            text = open(path, encoding="utf-8", errors="replace").read()
        except (OSError, UnicodeError):
            continue
        for i, line in enumerate(text.splitlines(), 1):
            for name, pat in KEY_PATTERNS:
                if pat.search(line):
                    findings.append(_mk(path, i, "CWE-798", "secret-key-format", "high",
                                        f"Looks like a real {name} committed in the repo.",
                                        "Remove the secret, rotate it, and load it from an env var or a secrets manager."))
            m = ASSIGN.search(line)
            if m and not PLACEHOLDER.match(m.group(2)):
                findings.append(_mk(path, i, "CWE-798", "hardcoded-secret", "high",
                                    f"Hardcoded {m.group(1).lower()} value in {os.path.basename(path)}.",
                                    "Move it to an environment variable or a secrets manager."))
    return findings


# ------------------------------------------------------------------ model files
def _flag_global(module_path: str, func: str, bad: set) -> None:
    module = module_path.split(".")[0]
    if module in DANGEROUS_MODULES:
        bad.add(f"{module_path}.{func}".rstrip("."))
    elif module in ("builtins", "__builtin__") and func in DANGEROUS_BUILTINS:
        bad.add(f"{module}.{func}")


def _scan_pickle_bytes(data: bytes) -> set[str]:
    """Disassemble pickle bytecode (NO execution) and collect DANGEROUS globals.
    Handles GLOBAL (old: 'module\\nfunc') and STACK_GLOBAL (new: two strings pushed
    just before it). Returns a set of 'module.func' strings that could run code."""
    bad = set()
    recent_strings = []  # track the last string values pushed onto the stack
    try:
        for op, arg, _ in pickletools.genops(io.BytesIO(data)):
            name = op.name
            if name == "GLOBAL" and isinstance(arg, str):
                parts = arg.replace("\n", " ").split(" ")
                _flag_global(parts[0], parts[1] if len(parts) > 1 else "", bad)
            elif name == "STACK_GLOBAL":
                if len(recent_strings) >= 2:
                    _flag_global(recent_strings[-2], recent_strings[-1], bad)
            elif "UNICODE" in name or "STRING" in name:  # a string was pushed
                if isinstance(arg, str):
                    recent_strings.append(arg)
    except Exception:
        pass
    return bad


def model_scan(repo: str) -> list[Finding]:
    findings = []
    for path in _iter_files(repo):
        if os.path.splitext(path)[1].lower() not in MODEL_EXT:
            continue
        bad = set()
        try:
            if zipfile.is_zipfile(path):                 # .pt is a zip of tensors + a pickle
                with zipfile.ZipFile(path) as z:
                    for member in z.namelist():
                        if member.endswith((".pkl", ".pickle")) or "data.pkl" in member:
                            bad |= _scan_pickle_bytes(z.read(member))
            else:                                        # raw .pkl / old .pt
                bad |= _scan_pickle_bytes(open(path, "rb").read())
        except Exception:
            continue
        if bad:
            findings.append(_mk(path, 0, "CWE-502", "malicious-model-file", "high",
                                f"Model file runs dangerous code when loaded (pickle calls: {', '.join(sorted(bad))}). "
                                f"This is a poisoned checkpoint.",
                                "Do NOT load this file. Delete it and obtain the model from a trusted source; prefer safetensors."))
    return findings


# ------------------------------------------------------------------ config / IaC
# Community rule dirs (no download; cloned once under benchmark/). Infra misconfig.
_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COMMUNITY_RULES = os.path.join(_REPO_ROOT, "benchmark", "community_rules", "semgrep-rules")
CONFIG_RULE_DIRS = ["dockerfile", "generic/dockerfile", "bash", "terraform"]


def config_scan(repo: str) -> list[Finding]:
    """Scan Dockerfiles / shell / Terraform for misconfigurations, using the
    community rule packs via our existing engine. Needs no new download."""
    from final.detectors import run_engine
    rule_paths = [os.path.join(COMMUNITY_RULES, d) for d in CONFIG_RULE_DIRS]
    rule_paths = [p for p in rule_paths if os.path.isdir(p)]
    if not rule_paths:
        return []  # community rules not present -> skip quietly
    try:
        candidates = run_engine(repo, rule_paths, engine="opengrep")
    except Exception:
        return []
    out = []
    for c in candidates:
        label = "vulnerable" if c.severity == "high" else "hotspot"
        cwe = c.cwe[0] if isinstance(c.cwe, list) and c.cwe else (c.cwe if isinstance(c.cwe, str) else "config")
        out.append(Finding(file=c.file, line=c.line, cwe=cwe, rule_id=c.rule_id,
                           label=label, severity=c.severity, confidence=0.9,
                           why=c.message, fix="See the rule guidance for the secure setting.",
                           data_origin="config/IaC checker (community rules)",
                           verdict="confirmed-by-rule", verifier_note="deterministic rule",
                           kept=True))
    return out


def scan_directory(repo: str, include_config: bool = True) -> list[Finding]:
    """Run all directory-wide (non-code) checkers."""
    out = secret_scan(repo) + model_scan(repo)
    if include_config:
        out += config_scan(repo)
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Directory-wide checkers (secrets, model files)")
    ap.add_argument("folder")
    args = ap.parse_args()
    results = scan_directory(args.folder)
    for f in results:
        loc = f"{f.file}:{f.line}" if f.line else f.file
        print(f"🔴 {f.severity:4} {f.cwe:8} {f.rule_id:22} {loc}")
        print(f"     {f.why}")
    print(f"\nTotal directory findings: {len(results)}")
