"""
Coverage & limits reporting  (transparency: A1 map + A6 coverage limits).

The agent should say not only WHAT it found, but WHAT IT LOOKED AT and WHAT IT
COULD NOT CHECK. This turns the recall limit (shared by all SAST) into an honest,
visible statement instead of silence. No LLM, no new dependency - just counting.
"""
import os
from collections import Counter

from final.loader import MEDIA_DIRS, SKIP_DIRS

EXT_LANG = {".py": "Python", ".c": "C", ".h": "C", ".cpp": "C++", ".cc": "C++",
            ".cxx": "C++", ".java": "Java", ".js": "JavaScript", ".ts": "TypeScript",
            ".go": "Go", ".rb": "Ruby", ".php": "PHP", ".cs": "C#", ".rs": "Rust"}

# What each method can actually analyse today.
METHOD_A_LANGS = {"Python"}                                   # our rules are Python-only
METHOD_B_LANGS = {"Python", "C", "C++", "Java", "JavaScript"}  # Opengrep parsers we use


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


def coverage_report(repo: str, method: str, full: bool) -> list[str]:
    """Human-readable 'what I checked / could not check' lines."""
    s = survey(repo)
    can = METHOD_A_LANGS if method == "a" else METHOD_B_LANGS
    present = s["by_lang"]
    covered = {l: n for l, n in present.items() if l in can}
    uncovered = {l: n for l, n in present.items() if l not in can}

    lines = []
    if covered:
        lines.append("Analyzed: " + ", ".join(f"{n} {l}" for l, n in sorted(covered.items())))
    if full:
        lines.append("Also scanned all text files for secrets, model files (.pt/.pkl), "
                     "and Dockerfile/Terraform/shell for misconfigurations.")
    # the honest part: what was NOT analysed
    limits = []
    if uncovered:
        limits.append("Code present but NOT analyzed by this method: "
                      + ", ".join(f"{n} {l}" for l, n in sorted(uncovered.items()))
                      + (" (Method A has no rules for these; try --method b)"
                         if method == "a" else ""))
    if s["skipped_media"]:
        limits.append("Skipped data/media folders (no source code): "
                      + ", ".join(s["skipped_media"]))
    if s["other_files"]:
        limits.append(f"{s['other_files']} non-code file(s) not analyzed for code vulnerabilities.")
    limits.append("Detection is bounded by the rules/scanner (Method A) or the model "
                  "(Method B): a weakness with no matching rule or that the model misses "
                  "will not appear. Absence of findings is NOT proof of safety.")
    return lines, limits


def gaps(findings) -> list:
    """A3: spots the agent could not fully confirm (flagged 'needs review')."""
    return [f for f in findings if getattr(f, "label", "") == "hotspot" and f.kept]
