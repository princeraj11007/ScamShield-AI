# ScamShield AI — Message ML v4 Technical Code Audit (Read-Only)

**Audit Classification Legend:** `VERIFIED` | `PARTIALLY VERIFIED` | `NOT IMPLEMENTED` | `NEEDS INVESTIGATION`

---

## 1. Files Inspected & Responsibilities

| File Path | Responsibility | Status |
|---|---|---|
| [backend/ml_training/prepare_datasets.py](file:///d:/HACKATHON/backend/ml_training/prepare_datasets.py) | Real-world ingestion, cleaning, dedup, and `StratifiedGroupKFold` splitting (`train.csv`, `val.csv`, `test.csv`) | `VERIFIED` |
| [backend/ml_training/prepare_datasets_v4.py](file:///d:/HACKATHON/backend/ml_training/prepare_datasets_v4.py) | Expands `train.csv`/`val.csv` into `train_v4.csv`/`val_v4.csv` with curated transactional/scam corpus while keeping `test.csv` untouched | `VERIFIED` |
| [backend/ml_training/train_message_model_v4.py](file:///d:/HACKATHON/backend/ml_training/train_message_model_v4.py) | Feature pipeline, 3-candidate training/calibration, validation selection, held-out test & transactional eval, serialization | `VERIFIED` |
| [backend/app/ml/features.py](file:///d:/HACKATHON/backend/app/ml/features.py) | `preprocess_message_text` (scheme-aware URL tokens) + `extract_message_lexical_matrix` (10 deterministic message features) | `VERIFIED` |
| [backend/app/ml/predictor.py](file:///d:/HACKATHON/backend/app/ml/predictor.py) | `MLModelRegistry` singleton loader, caching, structured logging, `predict_message_ml` | `VERIFIED` |
| [backend/app/services/risk_scorer.py](file:///d:/HACKATHON/backend/app/services/risk_scorer.py) | `compute_message_ml_contribution`, `detect_message_scam_signals`, `fuse_message_and_url_risk` | `VERIFIED` |
| [backend/app/api/routes.py](file:///d:/HACKATHON/backend/app/api/routes.py) | `/api/scan/message`, `/api/scan/message-image`, `/api/ml/predict/message`, `/api/health` | `VERIFIED` |
| [backend/app/ml/artifacts/message_model_meta.json](file:///d:/HACKATHON/backend/app/ml/artifacts/message_model_meta.json) | Production metadata for `message-ml-v4.0.0` (`2,830,152` bytes `message_model.joblib`) | `VERIFIED` |
| [backend/data/processed/messages/v4_dataset_stats.json](file:///d:/HACKATHON/backend/data/processed/messages/v4_dataset_stats.json) | Split row counts, class distributions, and excluded leakage count | `VERIFIED` |

---

## 2. Training Pipeline & Verified Code Excerpts

1. **Datasets loaded (`train_message_model_v4.py#L119-L122`):**
   ```python
   X_train, y_train, _ = _load_split("train_v4.csv")
   X_val, y_val, _ = _load_split("val_v4.csv")
   X_test, y_test, s_test = _load_split("test.csv")
   X_eval, y_eval, c_eval = _load_split("eval_transactional_calibration.csv")
   ```
   - `VERIFIED`: Untouched real-world `test.csv` (`911` rows) and `eval_transactional_calibration.csv` (`42` rows) are loaded strictly for post-selection evaluation.

2. **Preprocessing fitted only on training folds (`train_message_model_v4.py#L53-L85`, `L185`):**
   - `FeatureUnion` combines `word_tfidf` (`ngram_range=(1, 2)`, `max_features=14000`), `char_tfidf` (`analyzer="char_wb"`, `ngram_range=(3, 5)`, `max_features=12000`), and `msg_lexical` (`FunctionTransformer(extract_message_lexical_matrix)` → `StandardScaler()`).
   - `pipe.fit(X_train, y_train)` fits TF-IDF vocabularies and `StandardScaler` exclusively on `X_train` (and `CalibratedClassifierCV(cv=3)` calibrates inside `X_train`). `VERIFIED`.

3. **Candidate comparison & validation-based selection (`train_message_model_v4.py#L124-L196`):**
   - Trains `logistic_regression`, `linear_svc`, and `random_forest`, then selects via `val_v4.csv`:
     ```python
     best_name = max(
         val_results,
         key=lambda k: (val_results[k]["macro_f1"], -val_results[k]["log_loss"]),
     )
     ```
   - `VERIFIED`: `test.csv` is never used during model or hyperparameter selection.

4. **Serialization (`train_message_model_v4.py#L210-L235`):**
   - Saves `message_model_v4_candidate.joblib` and `message_model_v4_candidate_meta.json`, which were promoted to `message_model.joblib` (`2,830,152` bytes) and `message_model_meta.json`, with `v3.0.0` preserved in `backup_v3_0_0/`. `VERIFIED`.

---

## 3. Dataset Audit

- **Real-World Sources & Licenses (documented in `backend/data/README.md`):**
  - UCI SMS Spam Collection (`CC BY 4.0`)
  - Mendeley Balanced Spam & Smishing Dataset (`CC BY 4.0`, `10,191` raw rows)
  - Mishra & Soni SMS Phishing Dataset (`CC BY 4.0`, `5,971` raw rows)
- **Split Sizes & Class Distribution (`v4_dataset_stats.json`):**
  - `train_v4.csv`: `7,494` rows (`Legitimate: 4,203`, `Phishing: 1,804`, `Spam: 1,487`), including `173` `Legitimate` messages containing URLs (up from `3 / 4,033` in `v3.0.0`).
  - `val_v4.csv`: `951` rows (`Legitimate: 538`, `Phishing: 229`, `Spam: 184`).
  - `test.csv` (real-world untouched): `911` rows (`Legitimate: 504`, `Phishing: 222`, `Spam: 185`).
  - `eval_transactional_calibration.csv` (synthetic defensive eval, kept separate): `42` rows (`Legitimate: 22`, `Phishing: 14`, `Spam: 6`).
- **Real vs. Supplementary Separation:** `VERIFIED` — `252` supplementary rows (`transactional_benign_v4` + `scam_phishing_v4`) were added ONLY to `train_v4.csv` and `val_v4.csv`; `18` duplicate/template-overlapping rows were excluded (`prepare_datasets_v4.py#L145-L152`). `test.csv` contains zero synthetic rows.
- **`__url__` Placeholder Bias Investigation:** `VERIFIED` — `preprocess_message_text` (`features.py#L93-L107`) now distinguishes `__url_https__`, `__url_http__`, and `__url_other__` instead of collapsing all URLs into `__url__`, and `train_v4.csv` now contains `173` legitimate URL messages.

---

## 4. Model & Evaluation Audit

- **Algorithms Implemented (`train_message_model_v4.py#L124-L179`):**
  1. `LogisticRegression(C=2.0, max_iter=1200, class_weight="balanced", random_state=42)`
  2. `LinearSVC(C=0.5, class_weight="balanced", random_state=42)` **(Selected: `val` Macro-F1 `0.9781`, Log-loss `0.0891`)**
  3. `RandomForestClassifier(n_estimators=200, max_depth=40, class_weight="balanced_subsample", random_state=42)`
- **Probability Calibration:** `CalibratedClassifierCV(..., cv=3, method="sigmoid")` (`calibrated_probabilities: true`). `VERIFIED`.
- **Metrics Calculated (`train_message_model_v4.py#L88-L111`):**
  - Accuracy, Macro Precision, Macro Recall, Macro-F1, Weighted-F1, Per-Class Precision/Recall/F1 (`classification_report`), Confusion Matrix, Log Loss, Weighted OVR ROC-AUC: `VERIFIED` (computed on `val_v4.csv`, untouched `test.csv`, and `eval_transactional_calibration.csv`).
  - **PR-AUC & Brier Score:** `NOT IMPLEMENTED` in `train_message_model_v4.py` (only implemented in `train_url_model_v4.py`).

---

## 5. Leakage Risks

- `VERIFIED`: `test.csv` and `eval_transactional_calibration.csv` are excluded from `train_v4.csv` and `val_v4.csv` by both exact normalized key (`_norm_key`) and template skeleton (`_template_group`, `prepare_datasets_v4.py#L137-L150`).
- `VERIFIED`: Supplementary corpus rows are split between `train_v4.csv` and `val_v4.csv` using `StratifiedGroupKFold(n_splits=6)` grouped by `_template_group` (`prepare_datasets_v4.py#L155-L158`).
- `PARTIALLY VERIFIED`: `prepare_datasets_v4.py` checks `supplementary` against `real_test + eval_rows`, but does not explicitly deduplicate `supplementary` against `real_train + real_val` (low risk since `real_train` had only 3 Legitimate URL rows).

---

## 6. Runtime Integration Audit

- **Model Loading & Caching (`predictor.py#L45-L68`, `L121-L136`):**
  - `MLModelRegistry._load_model("message")` loads `backend/app/ml/artifacts/message_model.joblib` (`message-ml-v4.0.0`) lazily once into `self._cache["message"]` under `threading.Lock()`. `VERIFIED`.
- **Call Chain (`routes.py` → `predictor.py` → `risk_scorer.py`):**
  1. `POST /api/scan/message` (`routes.py#L293-L377`) calls `analyze_message_urls(payload.message)` and `ml_msg_pred = predict_message_ml(payload.message)` (`routes.py#L309`).
  2. `predict_message_ml` calls `model.predict([text])[0]` and `model.predict_proba([text])[0]` (`predictor.py#L91-L103`), returning actual calibrated probabilities.
  3. `fuse_message_and_url_risk(...)` (`risk_scorer.py#L179-L277`) combines `analysis.overall_risk_score` and `ml_msg_pred` into `combined_risk_score`, `risk_level`, `message_risk_score`, `url_risk_score`, and `evidence_summary`.
  4. Unavailable models return `MLPredictionResult(available=False, prediction="Model unavailable")` and `fuse_message_and_url_risk` returns `Unavailable` for no-URL messages rather than `Safe`. `VERIFIED`.

---

## 7. Bugs, Weaknesses & Recommended Corrections

| Finding | Classification | Location | Recommendation |
|---|---|---|---|
| `Liblinear failed to converge` warning during `LinearSVC` 3-fold calibration | `VERIFIED` | [train_message_model_v4.py#L149](file:///d:/HACKATHON/backend/ml_training/train_message_model_v4.py#L149) | Increase `LinearSVC(..., max_iter=5000)` in future retraining |
| `PR-AUC` and multiclass `Brier score` not computed in message training script | `NOT IMPLEMENTED` | [train_message_model_v4.py#L88-L111](file:///d:/HACKATHON/backend/ml_training/train_message_model_v4.py#L88-L111) | Add per-class/macro PR-AUC and multiclass Brier score to `_evaluate_multiclass` |
| `_URL_IN_MSG_RE` in `features.py` ignores bare domains (`bit.ly/x`) without `http(s)://` or `www.` | `VERIFIED` | [features.py#L16](file:///d:/HACKATHON/backend/app/ml/features.py#L16) | Align bare-domain matching in `preprocess_message_text` in a future v5 retraining |
| `Scam` label is supported in `risk_scorer.py` (`L146`) but `v4.0.0` has 3 classes (`Legitimate`, `Phishing`, `Spam`) | `VERIFIED` | [message_model_meta.json#L13-L17](file:///d:/HACKATHON/backend/app/ml/artifacts/message_model_meta.json#L13-L17) | Expected behavior (`Scam` datasets merged into `Phishing` in `v3`/`v4`) |
| `prepare_datasets_v4.py` does not check `supplementary` vs `real_train`/`real_val` for cross-dedup | `PARTIALLY VERIFIED` | [prepare_datasets_v4.py#L137-L152](file:///d:/HACKATHON/backend/ml_training/prepare_datasets_v4.py#L137-L152) | Add `real_train + real_val` keys to `seen_supp` check in future runs |
