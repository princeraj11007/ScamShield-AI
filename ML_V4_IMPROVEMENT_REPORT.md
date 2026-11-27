# ScamShield AI — ML v4.0.0 Improvement, Dataset Expansion & Calibration Report

## 1. Initial Model Audit (v3.0.0 Baseline)
- **URL ML (`url-ml-v3.0.0`):** Calibrated `LogisticRegression` with `char_wb` (3–5) TF-IDF (`max_features=8000`) + 15 lexical features, `class_weight="balanced"`, `random_seed=42`.
- **Message ML (`message-ml-v3.0.0`):** Calibrated `LogisticRegression` with word (1–2) + char_wb (3–5) TF-IDF, `random_seed=42`.
- **Identified Root Causes:**
  1. **Message `__url__` Training Bias:** In `backend/data/processed/messages/train.csv`, only **3 / 4,033 (`0.07%`)** `Legitimate` messages contained URLs vs. **248 / 1,774 (`13.98%`)** `Phishing` and **207 / 1,476 (`14.02%`)** `Spam`. Collapsing all URLs into `__url__` caused `message-ml-v3.0.0` to classify benign transactional messages with safe URLs as `Phishing` (`16.67%` accuracy on `transactional_safe_url`).
  2. **URL Generalization Gap:** On unseen domains (`test.csv`, `n=30,023`), `url-ml-v3.0.0` achieved `0.8403` accuracy and `0.7383` phishing recall (`FNR = 0.2617`), and on `test_phreshphish_unseen.csv` (`n=36,607`), `0.8747` accuracy and `0.8109` phishing recall.

## 2. Dataset Sources, Licenses & Leakage Prevention
### Real-World Datasets (Untouched Held-Out Test Sets Preserved)
| Dataset | Task | License / Source | Usage |
|---|---|---|---|
| UCI SMS Spam Collection | Message | CC BY 4.0 (`archive.ics.uci.edu/dataset/228`) | Real train/val/test |
| Mendeley Balanced Spam & Smishing (10,191) | Message | CC BY 4.0 (`data.mendeley.com/datasets/vmg875v4xs/1`) | Real train/val/test |
| Mishra & Soni SMS Phishing (5,971) | Message | CC BY 4.0 (`data.mendeley.com/datasets/f45bkkt8pr`) | Real train/val/test |
| LegitPhish | URL | CC BY 4.0 (`data.mendeley.com/datasets/hx4m73v2sf/2`) | Real train/val/test |
| PhreshPhish | URL | CC BY 4.0 (`huggingface.co/datasets/phreshphish/phreshphish`) | Real train/val/test + time-separated unseen |
| PhishTank (`online-valid.csv`, verified) | URL | PhishTank (`phishtank.org`) | Real train/val/test |

### Supplementary Defensive Corpora (Strictly Separated from Real Test Sets)
- **Message v4 Expansion (`backend/ml_training/prepare_datasets_v4.py`):** Added `252` curated transactional/promotional/scam messages (`18` duplicates/near-duplicates excluded) split via `StratifiedGroupKFold` by template skeleton into `train_v4.csv` (`7,494` rows: `4,203` Legitimate including `173` with URLs, `1,804` Phishing, `1,487` Spam) and `val_v4.csv` (`951` rows: `538` Legitimate, `229` Phishing, `184` Spam). Zero overlap with `test.csv` (`911` real-world rows) or `eval_transactional_calibration.csv` (`42` defensive eval rows).
- **URL Splits:** `train.csv` (`240,179`), `val.csv` (`30,022`), `test.csv` (`30,023` unseen domains), `test_phreshphish_unseen.csv` (`36,607` time-separated), `benchmark_synthetic.csv` (`100` supplementary).

## 3. Feature Engineering & Training Configurations
- **Message ML v4 (`backend/ml_training/train_message_model_v4.py`):**
  - `preprocess_message_text` ([features.py](file:///d:/HACKATHON/backend/app/ml/features.py)) preserves scheme hints (`__url_https__`, `__url_http__`, `__url_other__`) without leaking raw URLs.
  - Added 10 deterministic message-level features (`extract_message_lexical_matrix`: `has_https_url`, `has_http_url`, `has_ip_url`, `has_shortener`, credential/urgency/prize/transactional keyword counts, exclamation count, uppercase ratio) + word (1–2, `14,000`) + char_wb (3–5, `12,000`) TF-IDF.
  - Compared `LogisticRegression`, `LinearSVC`, and `RandomForestClassifier` (all calibrated with `CalibratedClassifierCV(cv=3, method="sigmoid")`, `random_seed=42`).
  - **Selected:** `linear_svc` (`val` Macro-F1 `0.9781`, Log-loss `0.0891`, duration `28.37s`, model size `2,830,152` bytes, RSS `236.8 MB`).
- **URL ML v4 (`backend/ml_training/train_url_model_v4.py`):**
  - `char_wb` (3–5, `12,000`) + delimiter-token TF-IDF (`1–2`, `6,000`) + 15 lexical features (`StandardScaler`).
  - Compared `LogisticRegression` (`46.75s`), `LinearSVC` (`46.16s`), and `RandomForestClassifier` (`52.37s`), all calibrated with `CalibratedClassifierCV(cv=3, method="sigmoid")`.
  - **Selected:** `logistic_regression` (`val` Macro-F1 `0.9634`, Brier `0.0386`, model size `1,068,672` bytes, RSS `753.28 MB`). Threshold sweep on `val.csv` selected `0.50` (`FPR = 0.0181 <= 0.04`).

## 4. Before-and-After Comparison Tables

### Message ML (`message-ml-v3.0.0` vs `message-ml-v4.0.0`)
| Evaluation Set | Metric | v3.0.0 | v4.0.0 | Delta |
|---|---|---|---|---|
| Real Held-Out (`test.csv`, `n=911`) | Accuracy | `0.9737` | **`0.9802`** | `+0.0065` |
| Real Held-Out (`test.csv`, `n=911`) | Macro-F1 | `0.9628` | **`0.9728`** | `+0.0100` |
| Real Held-Out (`test.csv`, `n=911`) | Legitimate Recall | `0.9960` | **`0.9980`** | `+0.0020` |
| Real Held-Out (`test.csv`, `n=911`) | Phishing F1 | `0.9507` | **`0.9636`** | `+0.0129` |
| Real Held-Out (`test.csv`, `n=911`) | Spam F1 | `0.9428` | **`0.9596`** | `+0.0168` |
| Defensive Transactional (`n=42`) | Accuracy | `0.5476` | **`0.9286`** | `+0.3810` |
| Defensive Transactional (`n=42`) | Macro-F1 | `0.5211` | **`0.9097`** | `+0.3886` |
| Defensive Transactional (`n=42`) | Log-Loss | `2.9275` | **`0.3472`** | `-2.5803` |
| Defensive Transactional (`n=42`) | `transactional_safe_url` Acc | `0.1667` (2/12) | **`0.9167`** (11/12) | `+0.7500` |

- **v4.0.0 Confusion Matrix on `test.csv` (`[Legitimate, Phishing, Spam]`):** `[[503, 1, 0], [2, 212, 8], [2, 5, 178]]`
- **v4.0.0 Confusion Matrix on `eval_transactional_calibration.csv` (`[Legitimate, Phishing, Spam]`):** `[[20, 1, 1], [0, 14, 0], [1, 0, 5]]`

### URL ML (`url-ml-v3.0.0` vs `url-ml-v4.0.0`)
| Evaluation Set | Metric | v3.0.0 | v4.0.0 | Delta |
|---|---|---|---|---|
| Unseen Domains (`test.csv`, `n=30,023`) | Accuracy | `0.8403` | **`0.8460`** | `+0.0057` |
| Unseen Domains (`test.csv`, `n=30,023`) | Macro-F1 | `0.8403` | **`0.8459`** | `+0.0056` |
| Unseen Domains (`test.csv`, `n=30,023`) | Phishing Precision | `0.9794` | **`0.9852`** | `+0.0058` |
| Unseen Domains (`test.csv`, `n=30,023`) | Phishing Recall | `0.7383` | **`0.7437`** | `+0.0054` |
| Unseen Domains (`test.csv`, `n=30,023`) | FPR | `0.0211` | **`0.0152`** | `-0.0059` |
| Unseen Domains (`test.csv`, `n=30,023`) | Brier Score | `0.1278` | **`0.1233`** | `-0.0045` |
| Time-Separated PhreshPhish (`n=36,607`) | Accuracy | `0.8747` | **`0.9138`** | `+0.0391` |
| Time-Separated PhreshPhish (`n=36,607`) | Macro-F1 | `0.8747` | **`0.9138`** | `+0.0391` |
| Time-Separated PhreshPhish (`n=36,607`) | Phishing Recall | `0.8109` | **`0.8748`** | `+0.0639` |
| Time-Separated PhreshPhish (`n=36,607`) | FPR / FNR | `0.0520 / 0.1891` | **`0.0413 / 0.1252`** | `-0.0107 / -0.0639` |
| Time-Separated PhreshPhish (`n=36,607`) | ROC-AUC / PR-AUC | `0.9628 / 0.9702` | **`0.9764 / 0.9814`** | `+0.0136 / +0.0112` |
| Supplementary Synthetic (`n=100`) | Accuracy / FPR | `0.7700 / 0.5750` | **`0.8300 / 0.4250`** | `+0.0600 / -0.1500` |

- **v4.0.0 Confusion Matrix on `test.csv` (`n=30,023`):** `TN=12,540`, `FP=193`, `FN=4,432`, `TP=12,858`
- **v4.0.0 Confusion Matrix on `test_phreshphish_unseen.csv` (`n=36,607`):** `TN=16,313`, `FP=702`, `FN=2,452`, `TP=17,140`

## 5. Promotion Decision & Rollback Instructions
- **Decision:** Promoted both `message-ml-v4.0.0` and `url-ml-v4.0.0` to production (`backend/app/ml/artifacts/message_model.joblib` and `url_model.joblib`) after verifying improvements on both untouched real-world held-out sets and the defensive transactional benchmark.
- **Backup & Rollback:** Previous `v3.0.0` artifacts are preserved in `backend/app/ml/artifacts/backup_v3_0_0/`:
  ```powershell
  Copy-Item -Force backend\app\ml\artifacts\backup_v3_0_0\* backend\app\ml\artifacts\
  ```

## 6. Files Modified & Created
- [backend/app/ml/features.py](file:///d:/HACKATHON/backend/app/ml/features.py)
- [backend/ml_training/prepare_datasets_v4.py](file:///d:/HACKATHON/backend/ml_training/prepare_datasets_v4.py)
- [backend/ml_training/train_message_model_v4.py](file:///d:/HACKATHON/backend/ml_training/train_message_model_v4.py)
- [backend/ml_training/train_url_model_v4.py](file:///d:/HACKATHON/backend/ml_training/train_url_model_v4.py)
- [backend/app/ml/artifacts/message_model.joblib](file:///d:/HACKATHON/backend/app/ml/artifacts/message_model.joblib) & `message_model_meta.json` (`message-ml-v4.0.0`)
- [backend/app/ml/artifacts/url_model.joblib](file:///d:/HACKATHON/backend/app/ml/artifacts/url_model.joblib) & `url_model_meta.json` (`url-ml-v4.0.0`)
- [backend/tests/test_ml_integration.py](file:///d:/HACKATHON/backend/tests/test_ml_integration.py) & [backend/tests/test_unified_ml_risk_fusion.py](file:///d:/HACKATHON/backend/tests/test_unified_ml_risk_fusion.py)
- [frontend/src/components/DetectionResultCard.jsx](file:///d:/HACKATHON/frontend/src/components/DetectionResultCard.jsx) (resolved merge conflict)

## 7. Remaining Limitations
- The supplementary transactional corpus (`252` rows) is curated defensive text rather than a newly collected public SMS corpus; real-world SMS distributions vary by carrier and region.
- On `test.csv` (`30,023` unseen domains), `url-ml-v4.0.0` still has `FNR=0.2563` on brand-new domains with neutral lexical structure (where rule-based / threat-intel / isolated inspection layers remain essential).
