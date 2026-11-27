import { useEffect, useState } from 'react'
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  Edit3,
  Globe,
  Link2,
  MessageSquareWarning,
  Image as ImageIcon,
  ShieldAlert,
  Bug,
  ArrowRightLeft,
  FileWarning,
  Search,
  Cpu,
  Languages,
  Download,
  FileText,
} from 'lucide-react'
import {
  EmptyState,
  LoadingState,
  RiskScoreDisplay,
  StatusBadge,
} from './ui/StatusPrimitives.jsx'
import GeminiExplanationSection from './GeminiExplanationSection.jsx'
import { downloadScanReport } from '../services/api.js'

const LANG_OPTIONS = [
  { id: 'en', label: 'English' },
  { id: 'hi', label: 'हिंदी' },
  { id: 'hinglish', label: 'Hinglish' },
]

function formatTimestamp(isoString) {
  if (!isoString) return ''
  try {
    return new Date(isoString).toLocaleString(undefined, {
      dateStyle: 'medium',
      timeStyle: 'short',
    })
  } catch {
    return isoString
  }
}

function FindingCategorySection({ title, icon: Icon, items, emptyLabel = 'Not detected' }) {
  return (
    <div className="rounded-lg border border-[#1E293B] bg-[#090D14] p-3.5">
      <div className="flex items-center justify-between gap-2">
        <span className="inline-flex items-center gap-2 text-xs font-semibold text-[#F1F5F9]">
          <Icon className="h-3.5 w-3.5 text-[#38BDF8]" />
          {title}
        </span>
        {items.length === 0 && <StatusBadge label={emptyLabel} />}
      </div>

      {items.length > 0 && (
        <div className="mt-2.5 space-y-2">
          {items.map((item, idx) => (
            <div
              key={`${item.rule_id}-${idx}`}
              className="rounded-md border border-[#1E293B] bg-[#111B2A] p-2.5 text-xs"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-[#F1F5F9]">{item.rule_name}</span>
                <div className="flex items-center gap-1.5">
                  {item.score_contribution > 0 && (
                    <span className="rounded border border-[#F59E0B]/30 bg-[#F59E0B]/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#FCD34D]">
                      +{item.score_contribution} pts
                    </span>
                  )}
                  <StatusBadge label={item.detection_status} />
                </div>
              </div>
              {item.evidence && (
                <p className="mt-1 break-all font-mono text-[11px] text-[#94A3B8]">
                  {item.evidence}
                </p>
              )}
              <p className="mt-1 text-[11px] leading-relaxed text-[#94A3B8]">
                {item.explanation}
              </p>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

/**
 * Structured dark-mode detection results card with SAFE / SUSPICIOUS / MALICIOUS verdict.
 */
export default function DetectionResultCard({
  scanResult,
  isScanning,
  apiError,
  activeMode,
  defaultLanguage = 'en',
  defaultExpandTechnical = false,
  onReviewExtractedText,
  onOpenReport,
  onToast,
}) {
  const [selectedLang, setSelectedLang] = useState(defaultLanguage)
  const [showTechnical, setShowTechnical] = useState(defaultExpandTechnical)
  const [showUrls, setShowUrls] = useState(false)

  useEffect(() => {
    setSelectedLang(defaultLanguage)
  }, [defaultLanguage])

  useEffect(() => {
    setShowTechnical(defaultExpandTechnical)
  }, [defaultExpandTechnical, scanResult?.scanId])

  if (isScanning) {
    return (
      <LoadingState
        message={
          activeMode === 'url'
            ? 'Analyzing URL structure and threat signals...'
            : 'Inspecting message content and embedded links...'
        }
        subtext="Read-only evaluation in progress; submitted links are never executed."
      />
    )
  }

  if (apiError) {
    return (
      <div
        role="alert"
        className="rounded-xl border border-[#EF4444]/35 bg-[#1B1116] p-4"
      >
        <div className="flex items-start gap-3">
          <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-[#EF4444]" />
          <div>
            <h3 className="text-sm font-semibold text-[#FCA5A5]">Analysis Failed</h3>
            <p className="mt-1 text-xs leading-relaxed text-[#FCA5A5]/90">{apiError}</p>
          </div>
        </div>
      </div>
    )
  }

  if (!scanResult) {
    return (
      <EmptyState
        icon={Search}
        title="No Active Scan"
        description={
          activeMode === 'url'
            ? 'Enter a URL above to evaluate domain reputation, redirects, and phishing indicators.'
            : 'Paste a message or upload a screenshot above to extract and analyze embedded URLs.'
        }
      />
    )
  }

  const isUrlResult = scanResult.scanType === 'url'
  const isImageResult = scanResult.scanType === 'message-image'
  const domainIntel = scanResult.domainIntelligence
  const localizedBundle =
    scanResult.multilingualExplanations?.[selectedLang] ||
    scanResult.multilingualExplanations?.en ||
    null

  const handleExport = async (format) => {
    if (!scanResult.scanId) return
    try {
      await downloadScanReport(scanResult.scanId, format)
      onToast?.({
        type: 'success',
        message: `Downloaded ${format.toUpperCase()} report for Scan #${scanResult.scanId}.`,
      })
    } catch (err) {
      onToast?.({
        type: 'error',
        message: err.message || `Failed to export ${format.toUpperCase()} report.`,
      })
    }
  }

  return (
    <div className="space-y-5 rounded-xl border border-[#1E293B] bg-[#111B2A] p-6 sm:p-7">
      {/* Header metadata + Export + Language switcher */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#1E293B] pb-4">
        <div className="flex flex-wrap items-center gap-2">
          <span className="inline-flex items-center gap-1.5 rounded-md border border-[#1E293B] bg-[#172335] px-2.5 py-1 text-xs font-medium text-[#F1F5F9]">
            {isUrlResult ? (
              <Link2 className="h-3.5 w-3.5 text-[#38BDF8]" />
            ) : isImageResult ? (
              <ImageIcon className="h-3.5 w-3.5 text-[#818CF8]" />
            ) : (
              <MessageSquareWarning className="h-3.5 w-3.5 text-[#38BDF8]" />
            )}
            {isUrlResult ? 'URL Scan' : isImageResult ? 'Image OCR Scan' : 'Message Scan'}
          </span>
          <StatusBadge label={scanResult.inspectionStatus} />
          <StatusBadge label={scanResult.reputationStatus} />
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs text-[#94A3B8]">
          <div
            role="group"
            aria-label="Explanation language"
            className="inline-flex items-center gap-1 rounded-md border border-[#1E293B] bg-[#090D14] p-0.5"
          >
            <Languages className="ml-1.5 h-3.5 w-3.5 text-[#64748B]" />
            {LANG_OPTIONS.map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setSelectedLang(opt.id)}
                className={`rounded px-2 py-0.5 text-[11px] font-medium transition-colors duration-150 ${
                  selectedLang === opt.id
                    ? 'bg-[#172335] text-[#38BDF8]'
                    : 'text-[#94A3B8] hover:text-[#F1F5F9]'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          {scanResult.scanId && (
            <div className="inline-flex items-center gap-1.5">
              {onOpenReport && (
                <button
                  type="button"
                  onClick={() => onOpenReport(scanResult.scanId)}
                  className="inline-flex items-center gap-1 rounded-md border border-[#1E293B] bg-[#172335] px-2.5 py-1 text-[11px] font-medium text-[#F1F5F9] transition-colors duration-150 hover:border-[#38BDF8]/40"
                >
                  <FileText className="h-3 w-3 text-[#38BDF8]" />
                  Report
                </button>
              )}
              <button
                type="button"
                onClick={() => handleExport('pdf')}
                className="inline-flex items-center gap-1 rounded-md border border-[#38BDF8]/30 bg-[#38BDF8]/10 px-2.5 py-1 text-[11px] font-medium text-[#7DD3FC] transition-colors duration-150 hover:bg-[#38BDF8]/20"
              >
                <Download className="h-3 w-3" />
                PDF
              </button>
              <button
                type="button"
                onClick={() => handleExport('json')}
                className="inline-flex items-center gap-1 rounded-md border border-[#1E293B] bg-[#172335] px-2.5 py-1 text-[11px] font-medium text-[#F1F5F9] transition-colors duration-150 hover:border-[#38BDF8]/40"
              >
                <Download className="h-3 w-3" />
                JSON
              </button>
            </div>
          )}

          {scanResult.scannedAt && (
            <span className="inline-flex items-center gap-1 text-[11px] text-[#64748B]">
              <Clock className="h-3 w-3" />
              {formatTimestamp(scanResult.scannedAt)}
            </span>
          )}
        </div>
      </div>

      {/* Primary Security Verdict & Risk Score */}
      <div className="grid gap-4 rounded-lg border border-[#1E293B] bg-[#090D14] p-4 sm:grid-cols-3 sm:items-center">
        <div className="sm:col-span-1 sm:border-r sm:border-[#1E293B] sm:pr-4">
          <RiskScoreDisplay score={scanResult.riskScore} level={scanResult.riskLevel} />
        </div>

        <div className="space-y-2 sm:col-span-2">
          <div className="flex flex-wrap items-center gap-2">
            <StatusBadge label={scanResult.riskLevel} size="lg" verdict />
            {scanResult.riskLevel === 'No strong indicators detected' && (
              <span className="text-[11px] text-[#64748B]">
                No strong indicators detected
              </span>
            )}
            {scanResult.messageRiskScore !== null && (
              <span className="rounded border border-[#263449] bg-[#111C30] px-2 py-0.5 text-[10px] font-medium text-[#94A3B8]">
                Message ML Score: {scanResult.messageRiskScore}/100
              </span>
            )}
            {scanResult.urlRiskScore !== null && (
              <span className="rounded border border-[#263449] bg-[#111C30] px-2 py-0.5 text-[10px] font-medium text-[#94A3B8]">
                URL Analysis Score: {scanResult.urlRiskScore}/100
              </span>
            )}
          </div>
          <p className="text-xs leading-relaxed text-[#F1F5F9]">
            {localizedBundle?.summary || scanResult.evidenceSummary || scanResult.inspectionNote}
          </p>
          {scanResult.explanation && scanResult.explanation !== scanResult.inspectionNote && (
            <p className="text-xs leading-relaxed text-[#94A3B8]">{scanResult.explanation}</p>
          )}
        </div>
      </div>

      {/* Machine Learning Layer Summary (Always Visible) */}
      <div className="rounded-lg border border-[#263449] bg-[#0B1120] p-3.5 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="inline-flex items-center gap-1.5 font-semibold text-[#F1F5F9]">
            <Cpu className="h-3.5 w-3.5 text-[#3B82F6]" />
            Machine Learning Analysis
          </span>
          <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-[#94A3B8]">
            {scanResult.mlAnalysis?.model_version && (
              <span className="rounded border border-[#263449] bg-[#111C30] px-2 py-0.5 text-[10px] text-[#93C5FD]">
                {scanResult.mlAnalysis.model_version}
              </span>
            )}
            <span>{scanResult.mlAnalysis?.available ? 'Available' : 'Unavailable'}</span>
          </div>
        </div>
        {scanResult.mlAnalysis?.available ? (
          <p className="mt-1.5 text-[#CBD5E1]">
            Prediction: <strong className="text-[#F1F5F9]">{scanResult.mlAnalysis.prediction}</strong>
            {scanResult.mlAnalysis.confidence !== null && (
              <span className="ml-1 text-[#94A3B8]">
                ({Math.round(scanResult.mlAnalysis.confidence * 100)}% confidence)
              </span>
            )}
            {typeof scanResult.mlAnalysis.score_contribution === 'number' &&
              scanResult.mlAnalysis.score_contribution > 0 && (
                <span className="ml-2 text-[#93C5FD]">
                  +{scanResult.mlAnalysis.score_contribution} risk contribution
                </span>
              )}
          </p>
        ) : (
          <p className="mt-1.5 text-[#FCD34D]">
            ML model unavailable for this scan; rule-based scoring remains active.
          </p>
        )}
      </div>

      {/* OCR Extracted Text Review */}
      {isImageResult && (
        <div className="space-y-2.5 rounded-lg border border-[#1E293B] bg-[#090D14] p-4 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-semibold text-[#F1F5F9]">OCR Extracted Text</span>
              <span className="rounded border border-[#1E293B] bg-[#111B2A] px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-[#7DD3FC]">
                {scanResult.extractedText ? 'OCR Completed' : 'No Text Detected'}
              </span>
              {scanResult.ocrConfidence !== null && (
                <span className="font-normal text-[#94A3B8]">
                  ({Math.round(scanResult.ocrConfidence * 100)}% confidence)
                </span>
              )}
              <span className="text-[11px] text-[#64748B]">
                {scanResult.detectedUrls.length}{' '}
                {scanResult.detectedUrls.length === 1 ? 'URL' : 'URLs'} detected
              </span>
            </div>
            {scanResult.extractedText && onReviewExtractedText && (
              <button
                type="button"
                onClick={() => onReviewExtractedText(scanResult.extractedText)}
                className="inline-flex items-center gap-1 font-medium text-[#38BDF8] hover:text-[#7DD3FC]"
              >
                <Edit3 className="h-3 w-3" />
                Edit as Text
              </button>
            )}
          </div>
          {scanResult.lowOcrConfidenceWarning && (
            <p className="rounded border border-[#F59E0B]/30 bg-[#F59E0B]/10 px-2.5 py-1.5 text-[11px] text-[#FCD34D]">
              {scanResult.lowOcrConfidenceWarning}
            </p>
          )}
          <p className="whitespace-pre-wrap break-words rounded border border-[#1E293B] bg-[#111B2A] p-3 font-mono text-[11px] text-[#CBD5E1]">
            {scanResult.extractedText || 'No readable text was detected in the uploaded image.'}
          </p>
          {scanResult.detectedUrls.length > 0 ? (
            <div className="space-y-1.5">
              <p className="text-[11px] font-semibold text-[#F1F5F9]">
                Detected URLs ({scanResult.detectedUrls.length})
              </p>
              <ul className="space-y-1">
                {(scanResult.urlResults.length > 0
                  ? scanResult.urlResults
                  : scanResult.detectedUrls.map((u) => ({ url: u }))
                ).map((item, idx) => (
                  <li
                    key={`${item.url}-${idx}`}
                    className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#1E293B] bg-[#111B2A] px-2.5 py-1.5 font-mono text-[11px] text-[#7DD3FC]"
                  >
                    <span className="break-all">{item.url}</span>
                    {typeof item.risk_score === 'number' && (
                      <span className="font-sans text-[10px] font-semibold text-[#94A3B8]">
                        {item.risk_score}/100 ({item.risk_level})
                        {item.ml_analysis?.available &&
                          ` · ML: ${item.ml_analysis.prediction}${
                            typeof item.ml_analysis.confidence === 'number'
                              ? ` (${Math.round(item.ml_analysis.confidence * 100)}%)`
                              : ''
                          }`}
                      </span>
                    )}
                  </li>
                ))}
              </ul>
            </div>
          ) : (
            <p className="text-[11px] text-[#94A3B8]">
              No URL detected. URL-based risk assessment is unavailable.
            </p>
          )}
          {scanResult.suggestedUrlCandidates?.length > 0 && (
            <div className="rounded border border-[#F59E0B]/30 bg-[#F59E0B]/10 p-2.5 text-[11px] text-[#FCD34D]">
              <p className="font-semibold">Possible OCR URL Corrections (Review Only):</p>
              <ul className="mt-1 space-y-1 font-mono">
                {scanResult.suggestedUrlCandidates.map((cand, idx) => (
                  <li key={`${cand.original}-${idx}`}>
                    {cand.original} → <span className="underline">{cand.suggested}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}

      {/* Detected URLs Summary for Typed Messages */}
      {!isImageResult && scanResult.scanType === 'message' && scanResult.detectedUrls.length > 0 && (
        <div className="space-y-2 rounded-lg border border-[#1E293B] bg-[#090D14] p-4 text-xs">
          <p className="font-semibold text-[#F1F5F9]">
            Extracted URLs ({scanResult.detectedUrls.length})
          </p>
          <ul className="space-y-1.5">
            {(scanResult.urlResults.length > 0
              ? scanResult.urlResults
              : scanResult.detectedUrls.map((u) => ({ url: u }))
            ).map((item, idx) => (
              <li
                key={`${item.url}-${idx}`}
                className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#1E293B] bg-[#111B2A] px-3 py-2 font-mono text-[11px] text-[#7DD3FC]"
              >
                <span className="break-all">{item.url}</span>
                {typeof item.risk_score === 'number' && (
                  <span className="font-sans text-[10px] font-semibold text-[#94A3B8]">
                    {item.risk_score}/100 ({item.risk_level})
                  </span>
                )}
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* Detection Reasons & Recommendations */}
      <div className="grid gap-4 lg:grid-cols-2">
        <div className="rounded-lg border border-[#1E293B] bg-[#090D14] p-4">
          <h3 className="text-[11px] font-semibold uppercase tracking-wider text-[#94A3B8]">
            Detection Reasons
          </h3>
          {scanResult.detectedIndicators.length === 0 ? (
            <p className="mt-2.5 flex items-center gap-2 text-xs text-[#86EFAC]">
              <CheckCircle2 className="h-4 w-4 shrink-0 text-[#22C55E]" />
              No strong phishing or malware indicators detected in completed checks.
            </p>
          ) : (
            <ul className="mt-2.5 space-y-2">
              {scanResult.detectedIndicators.map((ind, idx) => (
                <li
                  key={`${ind}-${idx}`}
                  className="rounded-md border border-[#1E293B] bg-[#111B2A] p-2.5 text-xs"
                >
                  <p className="font-semibold text-[#F1F5F9]">{ind}</p>
                  {(localizedBundle?.explanations?.[idx] || scanResult.explanations?.[idx]) && (
                    <p className="mt-1 text-[11px] leading-relaxed text-[#94A3B8]">
                      {localizedBundle?.explanations?.[idx] || scanResult.explanations[idx]}
                    </p>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="rounded-lg border border-[#1E293B] bg-[#090D14] p-4">
          <h3 className="text-[11px] font-semibold uppercase tracking-wider text-[#94A3B8]">
            Recommended Actions
          </h3>
          <ul className="mt-2.5 list-disc space-y-1.5 pl-4 text-xs text-[#94A3B8]">
            {(localizedBundle?.recommendations?.length
              ? localizedBundle.recommendations
              : scanResult.recommendations
            ).map((rec, idx) => (
              <li key={`${rec}-${idx}`} className="leading-relaxed">
                {rec}
              </li>
            ))}
          </ul>
        </div>
      </div>

      {/* Gemini AI Explanation + TTS Audio */}
      <GeminiExplanationSection
        scanResult={scanResult}
        selectedLang={selectedLang}
        onSelectLang={setSelectedLang}
      />

      {/* Expandable Technical Details */}
      <div className="overflow-hidden rounded-lg border border-[#1E293B] bg-[#090D14]">
        <button
          type="button"
          onClick={() => setShowTechnical((v) => !v)}
          aria-expanded={showTechnical}
          className="flex w-full items-center justify-between px-4 py-3 text-left text-xs font-semibold text-[#F1F5F9] transition-colors duration-150 hover:bg-[#172335]"
        >
          <span>Technical Analysis Details (ML, Reputation &amp; Rules)</span>
          {showTechnical ? (
            <ChevronUp className="h-4 w-4 text-[#94A3B8]" />
          ) : (
            <ChevronDown className="h-4 w-4 text-[#94A3B8]" />
          )}
        </button>

        {showTechnical && (
          <div className="space-y-3 border-t border-[#1E293B] bg-[#111B2A] p-4">
            <div className="grid gap-3 md:grid-cols-2">
              <div className="rounded-lg border border-[#1E293B] bg-[#090D14] p-3.5 text-xs">
                <div className="flex items-center justify-between">
                  <span className="inline-flex items-center gap-1.5 font-semibold text-[#F1F5F9]">
                    <Cpu className="h-3.5 w-3.5 text-[#38BDF8]" />
                    ML Model Prediction
                  </span>
                  <span className="font-mono text-[11px] text-[#64748B]">
                    {scanResult.mlAnalysis?.available ? 'Active' : 'Unavailable'}
                  </span>
                </div>
                {scanResult.mlAnalysis?.available ? (
                  <p className="mt-2 text-[#F1F5F9]">
                    Prediction: <strong>{scanResult.mlAnalysis.prediction}</strong>{' '}
                    {scanResult.mlAnalysis.confidence !== null && (
                      <span className="text-[#94A3B8]">
                        ({Math.round(scanResult.mlAnalysis.confidence * 100)}% confidence)
                      </span>
                    )}
                  </p>
                ) : (
                  <p className="mt-2 text-[#94A3B8]">
                    ML model unavailable for this scan; rule-based scoring remains active.
                  </p>
                )}
              </div>

              <div className="rounded-lg border border-[#1E293B] bg-[#090D14] p-3.5 text-xs">
                <div className="flex items-center justify-between">
                  <span className="inline-flex items-center gap-1.5 font-semibold text-[#F1F5F9]">
                    <Globe className="h-3.5 w-3.5 text-[#818CF8]" />
                    Domain Reputation
                  </span>
                  <StatusBadge label={scanResult.reputationStatus} />
                </div>
                <p className="mt-2 text-[#94A3B8]">
                  Provider:{' '}
                  <strong className="text-[#F1F5F9]">
                    {domainIntel?.provider_name || 'unconfigured'}
                  </strong>
                  {domainIntel?.note ? ` — ${domainIntel.note}` : ''}
                </p>
              </div>
            </div>

            <div className="grid gap-3 md:grid-cols-2">
              <FindingCategorySection
                title="Phishing Indicators"
                icon={ShieldAlert}
                items={scanResult.phishingIndicators}
              />
              <FindingCategorySection
                title="Malware & Reputation"
                icon={Bug}
                items={scanResult.malwareIndicators}
                emptyLabel={
                  scanResult.reputationStatus === 'Check unavailable'
                    ? 'Check unavailable'
                    : 'Not detected'
                }
              />
              <FindingCategorySection
                title="Redirect Indicators"
                icon={ArrowRightLeft}
                items={scanResult.redirectIndicators}
              />
              <FindingCategorySection
                title="Download & File Signals"
                icon={FileWarning}
                items={scanResult.fileDownloadIndicators}
              />
            </div>

            {scanResult.urlResults.length > 0 && (
              <div className="rounded-lg border border-[#1E293B] bg-[#090D14] p-3.5 text-xs">
                <button
                  type="button"
                  onClick={() => setShowUrls((v) => !v)}
                  className="flex w-full items-center justify-between font-semibold text-[#F1F5F9]"
                >
                  <span>Inspected URLs ({scanResult.urlResults.length})</span>
                  {showUrls ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
                </button>
                {showUrls && (
                  <ul className="mt-2.5 space-y-2">
                    {scanResult.urlResults.map((u, idx) => (
                      <li
                        key={`${u.url}-${idx}`}
                        className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#1E293B] bg-[#111B2A] p-2"
                      >
                        <span className="break-all font-mono text-[11px] text-[#F1F5F9]">
                          {u.url}
                        </span>
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-[11px] text-[#94A3B8]">
                            {u.risk_score}/100
                          </span>
                          <StatusBadge label={u.risk_level} />
                        </div>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )}
          </div>
        )}
      </div>

      <p className="text-[11px] leading-relaxed text-[#64748B]">{scanResult.disclaimer}</p>
    </div>
  )
}
