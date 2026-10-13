"""
Core LLM helpers for Method B: the Finding record + the local-model call.

Every LLM request in the pipeline routes through ask_ollama, so output capping and
throttling live in one place.
"""
import json
import os
import time
import urllib.request
from dataclasses import dataclass

OLLAMA_URL = "http://localhost:11434/api/generate"  # local only
DEFAULT_MODEL = "qwen2.5-coder:7b"

# Optional cooldown (seconds) after every LLM call; set via --sleep or AGENT_LLM_SLEEP.
LLM_SLEEP = float(os.getenv("AGENT_LLM_SLEEP", "0") or 0)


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
    # num_predict caps OUTPUT tokens: without it a local model can ramble ~60s/call and
    # peg the GPU across hundreds of calls (overheat/shutdown). keep_alive keeps the
    # model resident so we don't pay a reload per call.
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
