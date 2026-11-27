# ScamShield AI — Message ML v4 Final Technical Validation Report

## 1. Files Modified & Added
- [backend/app/ml/features.py](file:///d:/HACKATHON/backend/app/ml/features.py): Updated `preprocess_message_text` to reuse `extract_urls_from_text` so `https://`, `http://`, `www.`, bare domains (`domain.com`, `domain.com/path`), and multiple URLs are normalized cleanly while excluding emails, ordinary words, decimals, and trailing punctuation.
- [backend/ml_training/prepare_datasets_v4.py](file:///d:/HACKATHON/backend/ml_training/prepare_datasets_v4.py): Expanded deduplication to check supplementary rows against `real_train`, `real_val`, `test.csv`, and `eval_transactional_calibration.csv` (exact + template skeleton), recording per-source removal counts.
- [backend/ml_training/train_message_model_v4.py](file:///d:/HACKATHON/backend/ml_training/train_message_model_v4.py):
  - Fixed `LinearSVC` convergence (`max_iter=10000`, `tol=1e-4`) and recorded `convergence_warnings` / `converged_cleanly` during training.
  - Added `compute_multiclass_metrics` with one-vs-rest PR-AUC (`pr_auc_ovr_macro`, `pr_auc_ovr_weighted`, `per_class_pr_auc`), documented multiclass Brier score (`mean_i sum_k (p_{i,k} - y_{i,k})^2`), probability shape/class alignment validation, and missing-class handling.
- [backend/tests/test_message_v4_technical_fixes.py](file:///d:/HACKATHON/backend/tests/test_message_v4_technical_fixes.py): Added unit tests for bare-domain preprocessing, metric calculation & validation, and dedup/template grouping.
- [backend/tests/test_ml_integration.py](file:///d:/HACKATHON/backend/tests/test_ml_integration.py) & [backend/tests/test_unified_ml_risk_fusion.py](file:///d:/HACKATHON/backend/tests/test_unified_ml_risk_fusion.py): Updated expected `model_version` to `message-ml-v4.1.0`.
- Production artifacts: `message_model.joblib` (`2,830,936` bytes, `message-ml-v4.1.0`), with `v4.0.0` backed up in `backend/app/ml/artifacts/backup_v4_0_0_pre_fix/` and `v3.0.0` in `backup_v3_0_0/`.

---

## 2. Convergence Verification
| Candidate Model | `v4.0.0` Warnings | `v4.1.0` Warnings | `converged_cleanly` | `val_v4` Macro-F1 (Before → After) | `val_v4` Log-Loss (Before → After) |
|---|---|---|---|---|---|
| `logistic_regression` | `0` | **`0`** | `true` | `0.9777` → `0.9767` | `0.1258` → `0.1288` |
| `linear_svc` (Selected) | `3` (`Liblinear failed to converge`) | **`0`** | **`true`** | `0.9781` → **`0.9810`** | `0.0891` → `0.0894` |
| `random_forest` | `0` | **`0`** | `true` | `0.9731` → `0.9727` | `0.0819` → `0.0818` |

---

## 3. Deduplication Statistics (`prepare_datasets_v4.py`)
- `real_train_rows`: `7,283` | `real_val_rows`: `910` | `real_test_untouched_rows`: `911` | `eval_transactional_untouched_rows`: `42`
- `supplementary_added_total`: `252`
- `supplementary_excluded_leakage_or_dup`: `18` (`vs_test_or_eval: 0`, `vs_real_train_or_val: 0`, `internal_duplicates: 18`)
- `train_v4_rows`: `7,494` (`Legitimate: 4,203` [including `173` with URLs], `Phishing: 1,804`, `Spam: 1,487`)
- `val_v4_rows`: `951` (`Legitimate: 538`, `Phishing: 229`, `Spam: 184`)

---

## 4. Before / After Evaluation Results (`message-ml-v4.0.0` vs `message-ml-v4.1.0`)

### A. Untouched Real-World Held-Out Test (`test.csv`, `n=911`)
| Metric | `v3.0.0` | `v4.0.0` | `v4.1.0` |
|---|---|---|---|
| Accuracy | `0.9737` | `0.9802` | **`0.9791`** |
| Macro Precision / Recall | `0.9637 / 0.9620` | `0.9739 / 0.9717` | **`0.9732 / 0.9702`** |
| Macro-F1 / Weighted-F1 | `0.9628 / 0.9736` | `0.9728 / 0.9802` | **`0.9716 / 0.9791`** |
| Log-Loss | `0.0906` | `0.0985` | **`0.0986`** |
| Multiclass Brier Score | N/A | N/A | **`0.0388`** |
| OVR PR-AUC (Macro / Weighted) | N/A | N/A | **`0.9920 / 0.9943`** (`Legit: 0.9986, Phish: 0.9925, Spam: 0.9849`) |
| Weighted OVR ROC-AUC | `0.9962` | `0.9976` | **`0.9977`** |
| Confusion Matrix (`[Legit, Phish, Spam]`) | `[[502,2,0],[1,212,9],[2,10,173]]` | `[[503,1,0],[2,212,8],[2,5,178]]` | **`[[503,1,0],[3,211,8],[2,5,178]]`** |

### B. Separate Synthetic Defensive Transactional Set (`eval_transactional_calibration.csv`, `n=42`)
*(Note: Synthetic defensive examples; kept strictly separate from real-world `test.csv`.)*
- Accuracy: **`0.9286`** (vs `0.5476` in `v3.0.0`)
- Macro-F1 / Weighted-F1: **`0.8956 / 0.9309`**
- Log-Loss / Multiclass Brier: **`0.3869 / 0.1944`**
- OVR PR-AUC (Macro / Weighted): **`0.9308 / 0.9603`**
- `transactional_safe_url` accuracy: **`1.0000` (12/12)** (up from `0.9167` in `v4.0.0` and `0.1667` in `v3.0.0`)
- Confusion Matrix (`[Legit, Phish, Spam]`): `[[21, 0, 1], [0, 13, 1], [1, 0, 5]]`

---

## 5. Verification Summary
- **Unit & Integration Tests:** `pytest -v` executed across the entire backend suite (including `test_message_v4_technical_fixes.py`).
- **Runtime Model Version:** `GET /api/health` verified `message-ml-v4.1.0` and `url-ml-v4.0.0` loaded at runtime.
- **Remaining Limitations:** `eval_transactional_calibration.csv` (`n=42`) is a small synthetic defensive suite and not a substitute for a large real-world carrier SMS transactional dataset; `v4.1.0` supports 3 classes (`Legitimate`, `Phishing`, `Spam`) with `Scam` merged into `Phishing`.
