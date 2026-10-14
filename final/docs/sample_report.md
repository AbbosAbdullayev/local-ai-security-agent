<!--
Sample output from a real run on a local test repo (a UAV/RKNN model-deployment project):
  python3 -m final.reporter /path/to/uav --full --env agent --model qwen2.5-coder:3b --sleep 1
Paths are sanitized. The library scanner found the 4 hidden YOLO()->torch.load sinks a
per-function read would miss; merge+dedup skipped 4 redundant verify calls; the lighter 3B
model gives rougher CWE labels (see DECISIONS.md).
-->

# Security report — `uav`

- Scanned: `/path/to/uav`
- Approach: the LLM reads each function; every finding is verified before reporting
- Model: `qwen2.5-coder:3b` (local, via Ollama)
- Candidates analyzed: 15 · kept: 15 · dropped as false alarms: 0

## What was analyzed
- Analyzed: 16 Python
- Also scanned all text files for secrets, model files (.pt/.pkl), and Dockerfile/Terraform/shell for misconfigurations.

## Quality Gate: ❌ FAIL
_1 high-severity vulnerability(ies) found_

## Findings by source

| Source | Kept findings |
|---|---:|
| LLM function scanner | 11 |
| Library scanner (hidden sinks) | 4 |
| Deterministic helpers (secrets/model/config) | 0 |
| **Total kept** | **15** |

_Confirmed by more than one source: 0. Merge+dedup by weakness skipped 4 redundant LLM verify call(s) (GPU saved)._

## Findings

### 1. 🔴 VULNERABLE — CWE-20 (high)
- **Location:** `/path/to/uav/hybrid_quantization.py:17`
- **Evidence level:** flow-supported
- **Rule:** `llm-function-scan` · **Source:** llm-scan · **Data origin:** LLM function scan (Python, no rules used)
- **Why:** The function reads a configuration file from a hardcoded path without any validation or sanitization.
- **Verifier:** reachable — The configuration file path is hardcoded in the code, which is a potential security risk if the path is controlled by an attacker.
- **Fix:** Validate and sanitize the CONFIG_PATH before opening the file.

### 2. 🔴 VULNERABLE — CWE-502 (medium)
- **Location:** `/path/to/uav/convert_onnx.py:23`
- **Evidence level:** flow-supported
- **Rule:** `lib-unsafe-load-YOLO` · **Source:** library-scanner · **Data origin:** library scanner (hidden sink)
- **Why:** YOLO() loads a pickle-based file internally (reaches an unsafe loader); a malicious file can run hidden code.
- **Verifier:** reachable — The `YOLO()` function loads a pickle-based file internally, which can be controlled by an attacker if they have access to the file.
- **Fix:** 

### 3. 🔴 VULNERABLE — CWE-78 (medium)
- **Location:** `/path/to/uav/convert_rknn.py:1`
- **Evidence level:** flow-supported
- **Rule:** `llm-function-scan` · **Source:** llm-scan · **Data origin:** LLM function scan (Python, no rules used)
- **Why:** Untrusted data (file path) reaching a dangerous operation (running commands)
- **Verifier:** reachable — The 'data' parameter in the model.export() function can be controlled by the user or an attacker, potentially leading to untrusted data reaching the dangerous operation.
- **Fix:** Use a secure method to handle file paths, such as using a library like `pathlib`.

### 4. 🔴 VULNERABLE — CWE-502 (medium)
- **Location:** `/path/to/uav/convert_rknn.py:3`
- **Evidence level:** flow-supported
- **Rule:** `lib-unsafe-load-YOLO` · **Source:** library-scanner · **Data origin:** library scanner (hidden sink)
- **Why:** YOLO() loads a pickle-based file internally (reaches an unsafe loader); a malicious file can run hidden code.
- **Verifier:** reachable — The model path is a string that can be controlled by the user or an attacker.
- **Fix:** 

### 5. 🔴 VULNERABLE — CWE-204 (medium)
- **Location:** `/path/to/uav/hybrid_quantization.py:60`
- **Evidence level:** flow-supported
- **Rule:** `llm-function-scan` · **Source:** llm-scan · **Data origin:** LLM function scan (Python, no rules used)
- **Why:** The function uses user-provided file paths without proper validation or sanitization.
- **Verifier:** reachable — The function uses user-provided file paths without proper validation or sanitization.
- **Fix:** Validate and sanitize the file paths before using them in the RKNN library.

### 6. 🔴 VULNERABLE — CWE-78 (medium)
- **Location:** `/path/to/uav/onnx_inference_fp16.py:42`
- **Evidence level:** flow-supported
- **Rule:** `llm-function-scan` · **Source:** llm-scan · **Data origin:** LLM function scan (Python, no rules used)
- **Why:** The function uses cv2.copyMakeBorder with a hardcoded color value.
- **Verifier:** reachable — The color value is hardcoded in the code, so it is not influenced by untrusted data.
- **Fix:** Use a variable to store the color value instead.

### 7. 🔴 VULNERABLE — CWE-502 (medium)
- **Location:** `/path/to/uav/rknn-model-deployment/scripts/convert_to_onnx.py:23`
- **Evidence level:** flow-supported
- **Rule:** `lib-unsafe-load-YOLO` · **Source:** library-scanner · **Data origin:** library scanner (hidden sink)
- **Why:** YOLO() loads a pickle-based file internally (reaches an unsafe loader); a malicious file can run hidden code.
- **Verifier:** reachable — The `YOLO` function loads a pickle-based file internally, which can be controlled by an attacker.
- **Fix:** 

### 8. 🔴 VULNERABLE — CWE-20 (medium)
- **Location:** `/path/to/uav/rknn-model-deployment/scripts/hybrid_quantization.py:15`
- **Evidence level:** flow-supported
- **Rule:** `llm-function-scan` · **Source:** llm-scan · **Data origin:** LLM function scan (Python, no rules used)
- **Why:** The function reads a configuration file from a hardcoded path without any validation.
- **Verifier:** reachable — The configuration file path is hardcoded and not validated, allowing an attacker to control the file path.
- **Fix:** Validate the path to ensure it is within a safe directory.

### 9. 🔴 VULNERABLE — CWE-204 (medium)
- **Location:** `/path/to/uav/rknn-model-deployment/scripts/hybrid_quantization.py:61`
- **Evidence level:** flow-supported
- **Rule:** `llm-function-scan` · **Source:** llm-scan · **Data origin:** LLM function scan (Python, no rules used)
- **Why:** Hardcoded file paths from input
- **Verifier:** reachable — The code uses untrusted data (file paths) directly from the input parameter `weights`.
- **Fix:** Use parameterized queries or a secure library for file operations

### 10. 🔴 VULNERABLE — CWE-78 (medium)
- **Location:** `/path/to/uav/rknn-model-deployment/scripts/onnx_inference_fp16.py:42`
- **Evidence level:** flow-supported
- **Rule:** `llm-function-scan` · **Source:** llm-scan · **Data origin:** LLM function scan (Python, no rules used)
- **Why:** The function uses cv2.copyMakeBorder with a color parameter that is hardcoded.
- **Verifier:** reachable — The color parameter in cv2.copyMakeBorder is hardcoded and not controlled by untrusted data.
- **Fix:** Remove the hardcoded color parameter and use a secure method to set the border color.

### 11. 🔴 VULNERABLE — CWE-78 (medium)
- **Location:** `/path/to/uav/rknn-model-deployment/scripts/rknn_inference.py:43`
- **Evidence level:** flow-supported
- **Rule:** `llm-function-scan` · **Source:** llm-scan · **Data origin:** LLM function scan (Python, no rules used)
- **Why:** The function uses cv2.copyMakeBorder with a hardcoded color value (114, 114, 114), which could be a security risk if the color is not validated or sanitized.
- **Verifier:** reachable — The color value (114, 114, 114) is hardcoded in the code and is not controlled by untrusted data.
- **Fix:** Validate and sanitize the color value before using it in cv2.copyMakeBorder.

### 12. 🔴 VULNERABLE — CWE-78 (medium)
- **Location:** `/path/to/uav/rknn_export_int8.py:1`
- **Evidence level:** flow-supported
- **Rule:** `llm-function-scan` · **Source:** llm-scan · **Data origin:** LLM function scan (Python, no rules used)
- **Why:** Untrusted data (file path) reaching a dangerous operation (file export)
- **Verifier:** reachable — The file path '/path/to/uav/data/uav.yaml' is provided as an argument to the `data` parameter of the `export` method, which is untrusted data.
- **Fix:** Validate and sanitize the file path before using it in the export function.

### 13. 🔴 VULNERABLE — CWE-502 (medium)
- **Location:** `/path/to/uav/rknn_export_int8.py:3`
- **Evidence level:** flow-supported
- **Rule:** `lib-unsafe-load-YOLO` · **Source:** library-scanner · **Data origin:** library scanner (hidden sink)
- **Why:** YOLO() loads a pickle-based file internally (reaches an unsafe loader); a malicious file can run hidden code.
- **Verifier:** reachable — The model path is a string that can be controlled by the user or an attacker.
- **Fix:** 

### 14. 🔴 VULNERABLE — CWE-78 (medium)
- **Location:** `/path/to/uav/rknn_inference.py:43`
- **Evidence level:** flow-supported
- **Rule:** `llm-function-scan` · **Source:** llm-scan · **Data origin:** LLM function scan (Python, no rules used)
- **Why:** The function uses cv2.copyMakeBorder with user-provided input (new_shape) to create a border around the resized image. This can lead to buffer overflows if the input is not properly validated.
- **Verifier:** reachable — The `new_shape` parameter is user-provided and can be controlled by an attacker.
- **Fix:** Validate and sanitize the input to new_shape to prevent buffer overflows.

### 15. 🔴 VULNERABLE — CWE-78 (medium)
- **Location:** `/path/to/uav/rknn_inference_int8.py:44`
- **Evidence level:** flow-supported
- **Rule:** `llm-function-scan` · **Source:** llm-scan · **Data origin:** LLM function scan (Python, no rules used)
- **Why:** Untrusted data (new_shape) is used in a dangerous operation (cv2.resize)
- **Verifier:** reachable — The `new_shape` parameter is not a fixed constant or a trusted local file. It is a user-provided argument that can be controlled by an attacker.
- **Fix:** Validate and sanitize new_shape to prevent malicious input

## Coverage limits (what was NOT checked)

- Skipped data/media folders (no source code): frames, images
- 963 non-code file(s) not analyzed for code vulnerabilities.
- Detection is bounded by what the model flags: a weakness it misses will not appear. Absence of findings is NOT proof of safety.
