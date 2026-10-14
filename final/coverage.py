"""
Coverage reporting: say what was looked at and, honestly, what was not.
Turns the usual static-analysis blind spot into a visible statement. No LLM, just counting.
"""
import os
from collections import Counter

from final.loader import MEDIA_DIRS, SKIP_DIRS

EXT_LANG = {".py": "Python", ".c": "C", ".h": "C", ".cpp": "C++", ".cc": "C++",
            ".cxx": "C++", ".java": "Java", ".js": "JavaScript", ".ts": "TypeScript",
            ".go": "Go", ".rb": "Ruby", ".php": "PHP", ".cs": "C#", ".rs": "Rust"}

# Languages we can parse and scan (the Opengrep parsers we rely on).
SUPPORTED_LANGS = {"Python", "C", "C++", "Java", "JavaScript"}


def survey(repo: str) -> dict:
    """Walk the repo once and summarise what is there."""
    by_lang = Counter()
    other_files = 0
    skipped_media = set()
    if os.path.isfile(repo):
        paths = [repo]
    else:
        paths = []
        for root, dirs, names in os.walk(repo):
            for d in list(dirs):
                if d in MEDIA_DIRS:
                    skipped_media.add(d)
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS and d not in MEDIA_DIRS]
            paths += [os.path.join(root, n) for n in names]
    for p in paths:
        lang = EXT_LANG.get(os.path.splitext(p)[1].lower())
        if lang:
            by_lang[lang] += 1
        else:
            other_files += 1
    return {"by_lang": dict(by_lang), "other_files": other_files,
            "skipped_media": sorted(skipped_media)}


def coverage_report(repo: str, full: bool) -> list[str]:
    """Build the 'what I checked / could not check' lines for the report."""
    s = survey(repo)
    present = s["by_lang"]
    covered = {l: n for l, n in present.items() if l in SUPPORTED_LANGS}
    uncovered = {l: n for l, n in present.items() if l not in SUPPORTED_LANGS}

    lines = []
    if covered:
        lines.append("Analyzed: " + ", ".join(f"{n} {l}" for l, n in sorted(covered.items())))
    if full:
        lines.append("Also scanned all text files for secrets, model files (.pt/.pkl), "
                     "and Dockerfile/Terraform/shell for misconfigurations.")
    # the honest part: what was NOT analysed
    limits = []
    from final.detectors import opengrep_available
    if not opengrep_available():
        limits.append("Source code was NOT analyzed: Opengrep not found, so parsing and the "
                      "code scan were skipped (only secrets/model/config helpers ran). "
                      "Install Opengrep for a real code review.")
    if uncovered:
        limits.append("Code present but NOT analyzed (no parser for these languages): "
                      + ", ".join(f"{n} {l}" for l, n in sorted(uncovered.items())))
    if s["skipped_media"]:
        limits.append("Skipped data/media folders (no source code): "
                      + ", ".join(s["skipped_media"]))
    if s["other_files"]:
        limits.append(f"{s['other_files']} non-code file(s) not analyzed for code vulnerabilities.")
    limits.append("Detection is bounded by what the model flags: a weakness it misses "
                  "will not appear. Absence of findings is NOT proof of safety.")
    return lines, limits


def gaps(findings) -> list:
    """Findings the agent flagged as unsure (shown under 'needs review')."""
    return [f for f in findings if getattr(f, "label", "") == "hotspot" and f.kept]
