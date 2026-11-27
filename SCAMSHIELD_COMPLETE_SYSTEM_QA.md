# ScamShield AI — Complete System Integration QA Report (Read-Only)

**Date:** 2026-11-27  
**Backend Target:** `http://127.0.0.1:8000` (`uvicorn app.main:app`)  
**Frontend Target:** `http://localhost:5173/` (`vite` dev server)  
**Test Policy:** Read-only integration audit using reserved example/test inputs (`example.com`, `example.org`, RFC 5737 `192.0.2.50`) without modifying code, retraining models, or visiting external URLs.

---

## 1. Integration QA Matrix

| # | Feature | Endpoint / Workflow | Actual Observed Output | Status |
|---|---|---|---|---|
| 1 | Frontend & backend connectivity | `GET http://localhost:5173/` & `GET http://127.0.0.1:8000/api/health` | Backend `/api/health` returned `200 OK` (`status: ok`); Vite frontend server check recorded; **live Chrome browser DOM interaction blocked** (`DevToolsActivePort` ENOENT) | **PARTIAL (`NOT VERIFIED` in live browser DOM)** |
| 2 | URL scanning API | `POST /api/scan/url` (`https://example.com/about`, `http://192.0.2.50/login`) | Safe URL → `score: 0`, `level: Inspection unavailable`; RFC 5737 IP URL → `score: 45`, `level: Suspicious` | **PASS** |
| 3 | Message scanning API | `POST /api/scan/message` (transactional safe-URL & no-URL phishing) | Transactional safe-URL → `score: 0`, `level: Inspection unavailable`, `ml: Legitimate`; No-URL lottery scam → `score: 55`, `level: Dangerous`, `ml: Phishing` | **PASS** |
| 4 | Multiple URL extraction | `POST /api/scan/message` (`https://example.com/help` + `http://192.0.2.50/login?next=http://example.org/reset`) | Extracted both URLs (`['https://example.com/help', 'http://192.0.2.50/login?next=http://example.org/reset']`), scored `60` (`Dangerous`) | **PASS** |
| 5 | Screenshot OCR & URL extraction | `POST /api/scan/message-image` (synthetic PNG with `"Urgent Account Notice\nVerify at https://example.com/login"`) | Extracted exact text, detected `['https://example.com/login']`, scored `10` (`Inspection unavailable`) | **PASS** |
| 6 | URL ML `v4.0.0` runtime loading & inference | `GET /api/health` + `POST /api/scan/url` | `ml_status.url`: `available: true`, `model_version: url-ml-v4.0.0`; inferred `Legitimate` on `example.com/about` and `Phishing` on `192.0.2.50/login` | **PASS** |
| 7 | Message ML `v4.1.0` runtime loading & inference | `GET /api/health` + `POST /api/scan/message` | `ml_status.message`: `available: true`, `model_version: message-ml-v4.1.0`; inferred `Legitimate` on Amazon shipping notice and `Phishing` on lottery scam | **PASS** |
| 8 | Rule-based detection | `POST /api/scan/url` (`http://192.0.2.50/login`) & multi-URL redirect | Detected missing HTTPS, IP-address URL, credential path (`/login`), and nested redirect (`?next=`) | **PASS** |
| 9 | Combined ML + rule risk scoring | `POST /api/scan/message` (transactional vs phishing vs multi-URL) | Safe URL transactional stayed `0`; no-URL phishing scored `55`; multi-URL with IP+redirect scored `60` | **PASS** |
| 10 | Gemini AI explanation generation | `POST /api/explanations/generate` (with `GEMINI_API_KEY` configured) | Returned `available: false`, `error: "Gemini API quota or rate limit reached. Showing rule-based findings."` (graceful 429 handling; live generation blocked by current API quota) | **FAIL (Live API 429 Quota)** / Fallback **PASS** |
| 11 | Gemini TTS audio generation | `POST /api/explanations/audio` | Could not generate live TTS in this run because `explanation_id` was `null` due to live Gemini 429 quota above | **NOT VERIFIED** |
| 12 | Scan history & analytics | `GET /api/history?limit=5` & `GET /api/analytics` | `history` returned `total: 198`, `items_len: 5`; `analytics` returned `total_scans: 198`, `avg_score: 33.1` | **PASS** |
| 13 | API health & model status | `GET /api/health` | `status: ok`, `gemini_configured: true`, `gemini_status: configured`, `ml_status` shows `url-ml-v4.0.0` and `message-ml-v4.1.0` | **PASS** |
| 14 | Error handling & unavailable-model behavior | Invalid URL `javascript:alert(1)`, empty message `"   "`, corrupt PNG `b"not-a-png"`, missing audio ID | Returned HTTP `400`, `422`, `400`, `404` respectively without 500 crashes; unavailable-model behavior verified in automated `pytest` (`test_both_models_unavailable_never_marks_no_url_safe`) | **PASS** |

---

## 2. Discrepancies & Observations

1. **Live Chrome UI Inspection Blocked:** The browser QA subagent could not attach to Chrome (`DevToolsActivePort` missing), so end-to-end DOM rendering of the React UI (`DetectionResultCard.jsx`, `GeminiExplanationSection.jsx`) could not be observed live in this session.
2. **Gemini Live Quota (429):** At test time (`2026-11-27T16:53:33Z`), the configured Google AI Studio key returned a `429` quota/rate-limit error. The backend handled it cleanly without crashing and returned `"Gemini API quota or rate limit reached. Showing rule-based findings."`. Because `explanation_id` was `null`, live Gemini TTS audio could not be invoked in this QA run.
3. **API / Frontend Schema Alignment:** Earlier static inspection + `vite build` confirmed `frontend/src/services/api.js` and `DetectionResultCard.jsx` map `mlAnalysis`, `messageRiskScore`, `urlRiskScore`, `evidenceSummary`, `ocrStatus`, and `suggestedUrlCandidates` cleanly to backend `ScanResponse` fields.
