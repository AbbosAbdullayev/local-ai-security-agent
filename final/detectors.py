"""
STEP 2 - Find risky spots (candidates).

Runs a rule engine locally with our rule files and returns a list of candidates.
Which engine is used is chosen with --engine:
    semgrep    Semgrep Community Edition (own conda env, metrics off)
    opengrep   Opengrep, open fork of Semgrep (single binary, no telemetry,
               cross-function taint inside a file with --taint-intrafile)
Which rules are used is chosen with --rules:
    base       our hand-written rules (security_agent/rules/base.yaml)
    suggested  rules suggested by the local LLM for this repo (rule_suggester.py)
    both       base + suggested

Run alone:  python -m final.detectors <folder> --engine opengrep --rules both
"""
import json
import os
import subprocess
from dataclasses import dataclass

# Opengrep is a single binary (checksum-verified download from its GitHub release).
# Method B uses it only as the engine for the library scanner's generated rules.
OPENGREP_BIN = os.getenv("OPENGREP_BIN", "/home/abo/.local/opt/opengrep/opengrep")
SEVERITY = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}


@dataclass
class Candidate:
    file: str
    line: int
    end_line: int
    rule_id: str
    cwe: str
    severity: str      # high / medium / low
    message: str
    code: str          # the flagged lines
    rule_source: str   # "base" or "ai-suggested"
    in_test: bool      # found in a test file -> lower priority later


def read_lines(path: str, start: int, end: int) -> str:
    with open(path, encoding="utf-8", errors="replace") as f:
        lines = f.read().splitlines()
    return "\n".join(lines[start - 1:end])


def run_engine(folder: str, rule_files: list[str], engine: str = "opengrep") -> list[Candidate]:
    """Run Opengrep offline (local binary, no telemetry) and convert JSON -> Candidates."""
    cmd = [OPENGREP_BIN, "scan", "--json", "--quiet",
           "--disable-version-check",     # Opengrep has no metrics at all
           "--taint-intrafile"]           # follow data across functions in a file
    for rf in rule_files:
        cmd += ["--config", rf]           # local rule files only
    # Skip large data/media folders so we never walk thousands of images.
    from final.loader import MEDIA_DIRS
    for d in MEDIA_DIRS:
        cmd += ["--exclude", d]
    cmd.append(folder)

    env = {**os.environ, "SEMGREP_ENABLE_VERSION_CHECK": "0", "SEMGREP_SEND_METRICS": "off"}
    out = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if out.returncode not in (0, 1):      # 1 = "findings exist", still OK
        try:  # the engine puts its error messages inside the JSON output
            errors = [e.get("message", "") for e in json.loads(out.stdout).get("errors", [])]
        except json.JSONDecodeError:
            errors = []
        raise RuntimeError(f"{engine} failed: {'; '.join(errors) or out.stderr.strip()}")

    candidates = []
    for r in json.loads(out.stdout).get("results", []):
        rule_id = r["check_id"].split(".")[-1]
        meta = r["extra"].get("metadata", {})
        path, start, end = r["path"], r["start"]["line"], r["end"]["line"]
        candidates.append(Candidate(
            file=path, line=start, end_line=end, rule_id=rule_id,
            cwe=meta.get("cwe", "unknown"),
            severity=SEVERITY.get(r["extra"]["severity"], "low"),
            message=r["extra"]["message"],
            code=read_lines(path, start, end),  # read ourselves, works offline
            rule_source=("ai-suggested" if rule_id.startswith("ai-suggested")
                         else "library" if rule_id.startswith("lib-unsafe-load") else "base"),
            in_test="test" in os.path.basename(path).lower() or "/tests/" in path,
        ))
    return sorted(candidates, key=lambda c: (c.file, c.line))


# Method B uses run_engine only via the library scanner (to run its auto-generated
# rules). The Method-A rule-selection entry point (find_candidates) is not included.
