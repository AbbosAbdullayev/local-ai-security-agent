# Baseline comparison — uav repo (real-world test)

Ground truth (manual review): 4 real unsafe-model-load spots (CWE-502)
  model_load.py:9       torch.load(weights_only=False)   [CLI path]
  convert_onnx.py:23    YOLO(args.pt_model)              [CLI path]    <- hidden in library
  convert_rknn.py:3     YOLO("...pt")                    [fixed, low]  <- hidden in library
  rknn_export_int8.py:3 YOLO("...pt")                    [fixed, low]  <- hidden in library

| Tool | Real CWE-502 found | Hidden YOLO sinks | Other/noise | Explains + fix | Local |
|------|:---:|:---:|---|:---:|:---:|
| **Our agent (qwen3:8b)** | **4/4** (3 kept, 2 low dropped by AI) | ✅ all 3 | 0 security noise | ✅ per-finding why+fix | ✅ |
| SonarQube Community | 1/4 (torch.load, rule S6985) | ❌ missed | 1 benign random + 9 code-smells | rule text | ✅(server) |
| Bandit | 1/4 (torch.load, B614) | ❌ missed | 0 | rule text | ✅ |
| Community rules (semgrep-rules/python) | 0/4 | ❌ missed | 16 code-style only | rule text | ✅ |

## Conclusion
Every general SAST tool catches only the LITERAL torch.load and MISSES the
library-hidden sink (YOLO -> torch.load). None read library internals.
Our library-scanner discovers it automatically, the AI explains it and filters
low-risk fixed-path cases. This is the agent's real-world advantage on ML/CV code.

## How each was run (all local)
- Our agent: python -m security_agent.reporter <repo> --env uav --model qwen3:8b
- SonarQube: docker sonarqube:community + sonar-scanner-cli (API: issues + hotspots)
- Bandit:    conda env 'baselines' -> bandit -r <repo>
- Community: opengrep --config benchmark/community_rules/semgrep-rules/python
