"""
The Finding record and the one function that calls the local model.
Every request goes through ask_ollama, so output limits and throttling live in one place.
"""
import json
import os
import time
import urllib.request
from dataclasses import dataclass

# Local Ollama endpoint; override with OLLAMA_URL if the server runs elsewhere.
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434/api/generate")
DEFAULT_MODEL = "qwen2.5-coder:7b"

# Optional cooldown (seconds) after every LLM call; set via --sleep or AGENT_LLM_SLEEP.
LLM_SLEEP = float(os.getenv("AGENT_LLM_SLEEP", "0") or 0)


def banner(title: str) -> None:
    """Print a stage separator line in the terminal."""
    print(f"\n// ---------- {title} ---------- //")


def fmt_duration(sec: float) -> str:
    """Human-readable elapsed time: '2.1s' or '2m 22s'."""
    if sec < 60:
        return f"{sec:.1f}s"
    m, s = divmod(int(round(sec)), 60)
    return f"{m}m {s:02d}s"


@dataclass
class Finding:
    file: str
    line: int
    cwe: str
    rule_id: str
    label: str          # vulnerable | hotspot | safe
    severity: str
    confidence: float
    why: str
    fix: str
    data_origin: str
    # filled by the verifier
    verdict: str = ""          # reachable | not_reachable | uncertain
    verifier_note: str = ""
    kept: bool = True          # False = dropped as a false alarm
    source: str = ""           # provenance: llm-scan | library-scanner | helper (+merged)
    code: str = ""             # the flagged snippet (evidence)


def ask_ollama(prompt: str, model: str) -> dict:
    # Ask the local model once and parse its JSON answer.
    # num_predict caps the output: without it the model can ramble for ~60s a call and
    # overheat the GPU over a long run. keep_alive keeps it loaded between calls.
    body = json.dumps({"model": model, "prompt": prompt, "stream": False,
                       "format": "json", "keep_alive": "10m",
                       "options": {"temperature": 0, "seed": 0, "num_predict": 256}}).encode()
    req = urllib.request.Request(OLLAMA_URL, data=body,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=600) as resp:
        text = json.loads(resp.read())["response"]
    if LLM_SLEEP:
        time.sleep(LLM_SLEEP)            # GPU cooldown between inferences
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return {}
    return {str(k).strip().lower(): v for k, v in data.items()} if isinstance(data, dict) else {}
