# Method statistics — `test_repo`

- Model: `qwen2.5-coder:7b` (local, via Ollama)
- Repo: `benchmark/test_repo`
- Generated: 2026-10-13 00:14

## 1. Per-step timing

### Method A — rules + library scanner

| Step | Time (s) | Share | Per candidate |
|---|---:|---:|---:|
| 1-3  Read + Find candidates + Context  (no LLM) |    2.6 |  7.2% | 0.15s |
| 4    Judge        (LLM, per candidate) |   25.0 | 69.0% | 1.47s |
| 5    Verify       (LLM, per candidate) |    8.6 | 23.8% | 0.51s |
| **TOTAL** | **  36.2** | **100%** | — |

_17 candidate(s) examined · LLM stages = 100% of the time._

### Method B — LLM reads every function

| Step | Time (s) | Share | Per function |
|---|---:|---:|---:|
| B1   Extract functions  (Opengrep, no LLM) |    2.7 |  5.4% | 0.09s |
| B2   LLM reads each function  (LLM) |   31.8 | 65.1% | 1.06s |
| B3   Verify  (LLM, per flagged function) |   14.4 | 29.5% | 0.48s |
| **TOTAL** | **  48.9** | **100%** | — |

_30 function(s) examined · LLM stages = 100% of the time._

## 2. What each method found

_Raw kept-finding counts across all files (volume view). For scored precision/recall against ground truth, see `evaluate.py`._

| | Method A | Method B |
|---|---:|---:|
| Units examined | 17 candidates | 30 functions |
| Flagged by LLM | 17 | 22 |
| Kept (real findings) | **17** | **22** |
| Dropped as false alarm | 0 | 0 |
| Total time | 36.2s | 48.9s |

## 3. Kept findings by CWE

| CWE | Method A | Method B |
|---|---:|---:|
| CWE-22 | 4 | 1 |
| CWE-278 | 0 | 1 |
| CWE-295 | 1 | 0 |
| CWE-327 | 1 | 1 |
| CWE-400 | 0 | 5 |
| CWE-502 | 5 | 4 |
| CWE-78 | 1 | 5 |
| CWE-798 | 1 | 1 |
| CWE-89 | 1 | 1 |
| CWE-94 | 3 | 3 |

## 4. Kept findings by severity

| Severity | Method A | Method B |
|---|---:|---:|
| high | 12 | 21 |
| medium | 5 | 1 |
| low | 0 | 0 |

## 5. Overlap (matched by file + CWE)

- Found by **both** methods: 9
- **Method A only**: 8
- **Method B only**: 12

**A only:**
- `safe/dill_load.py` (CWE-22)
- `safe/exec_config.py` (CWE-22)
- `safe/unsafe_yaml.py` (CWE-22)
- `vuln/dill_load.py` (CWE-502)
- `vuln/tls_disabled.py` (CWE-295)
- `vuln/unsafe_numpy.py` (CWE-502)
- `vuln/unsafe_torch.py` (CWE-502)
- `vuln/unsafe_yaml.py` (CWE-502)

**B only:**
- `safe/code_eval.py` (CWE-78)
- `safe/dill_load.py` (CWE-502)
- `safe/exec_config.py` (CWE-78)
- `safe/unsafe_numpy.py` (CWE-400)
- `safe/unsafe_pickle.py` (CWE-502)
- `safe/unsafe_torch.py` (CWE-400)
- `safe/unsafe_yaml.py` (CWE-78)
- `vuln/dill_load.py` (CWE-400)
- `vuln/tls_disabled.py` (CWE-278)
- `vuln/unsafe_numpy.py` (CWE-400)
- `vuln/unsafe_torch.py` (CWE-400)
- `vuln/unsafe_yaml.py` (CWE-78)

---

_A examines only the candidates its rules/scanner surface (fewer units, precise). B reads every function (many units, broad, slower). Timing is dominated by the local LLM in both methods._
