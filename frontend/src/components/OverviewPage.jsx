import { useEffect, useState } from 'react'
import { History, ShieldAlert, ArrowRight, Link2, MessageSquareWarning } from 'lucide-react'
import ScannerPanel from './ScannerPanel.jsx'
import DetectionResultCard from './DetectionResultCard.jsx'
import { StatusBadge } from './ui/StatusPrimitives.jsx'
import { fetchHistory } from '../services/api.js'

/**
 * Minimal cybersecurity workspace with central scanner/results and preserved right-side panel.
 */
export default function OverviewPage({
  scannerProps,
  scanResult,
  isScanning,
  apiError,
  defaultLanguage,
  defaultExpandTechnical,
  onReviewExtractedText,
  onNavigate,
  onOpenReport,
  onToast,
}) {
  const [recentScans, setRecentScans] = useState([])
  const [recentTotal, setRecentTotal] = useState(0)

  useEffect(() => {
    let cancelled = false
    fetchHistory({ limit: 5, offset: 0 })
      .then((data) => {
        if (!cancelled) {
          setRecentScans(data.items || [])
          setRecentTotal(data.total || 0)
        }
      })
      .catch(() => {
        // Keep overview non-blocking if history fetch fails
      })
    return () => {
      cancelled = true
    }
  }, [scanResult])

  const flaggedCount = recentScans.filter(
    (s) => s.risk_level === 'Dangerous' || s.risk_level === 'Suspicious',
  ).length

  return (
    <div className="grid gap-7 lg:grid-cols-12 lg:items-start">
      {/* Main Scanning Workspace */}
      <div className="min-w-0 space-y-7 lg:col-span-8">
        <ScannerPanel {...scannerProps} showModeTabs />

        <DetectionResultCard
          scanResult={scanResult}
          isScanning={isScanning}
          apiError={apiError}
          activeMode={scannerProps.activeMode}
          defaultLanguage={defaultLanguage}
          defaultExpandTechnical={defaultExpandTechnical}
          onReviewExtractedText={onReviewExtractedText}
          onOpenReport={onOpenReport}
          onToast={onToast}
        />
      </div>

      {/* Preserved Right-Side Panel: Session Overview & Recent Scans */}
      <aside aria-label="Session overview and recent scans" className="min-w-0 space-y-6 lg:col-span-4">
        <div className="rounded-xl border border-[#1E293B] bg-[#111B2A] p-5 sm:p-6">
          <div className="flex items-center gap-2 border-b border-[#1E293B] pb-3">
            <ShieldAlert className="h-4 w-4 text-[#38BDF8]" />
            <h3 className="text-xs font-semibold uppercase tracking-wider text-[#F1F5F9]">
              Session Overview
            </h3>
          </div>

          <div className="mt-4 grid grid-cols-2 gap-3 text-center">
            <div className="rounded-lg border border-[#1E293B] bg-[#090D14] p-3">
              <p className="font-mono text-2xl font-bold text-[#F1F5F9]">{recentTotal}</p>
              <p className="mt-0.5 text-[11px] text-[#94A3B8]">Saved Scans</p>
            </div>
            <div className="rounded-lg border border-[#1E293B] bg-[#090D14] p-3">
              <p className="font-mono text-2xl font-bold text-[#F59E0B]">{flaggedCount}</p>
              <p className="mt-0.5 text-[11px] text-[#94A3B8]">Flagged (Recent 5)</p>
            </div>
          </div>

          <button
            type="button"
            onClick={() => onNavigate('analytics')}
            className="mt-4 inline-flex w-full items-center justify-center gap-1.5 rounded-lg border border-[#1E293B] bg-[#172335] py-2 text-xs font-medium text-[#F1F5F9] transition-colors duration-150 hover:border-[#38BDF8]/40 hover:bg-[#1E2D44]"
          >
            Open Full Analytics
            <ArrowRight className="h-3.5 w-3.5 text-[#38BDF8]" />
          </button>
        </div>

        <div className="rounded-xl border border-[#1E293B] bg-[#111B2A] p-4 sm:p-5">
          <div className="flex items-center justify-between border-b border-[#1E293B] pb-3">
            <div className="flex items-center gap-2">
              <History className="h-4 w-4 text-[#818CF8]" />
              <h3 className="text-xs font-semibold uppercase tracking-wider text-[#F1F5F9]">
                Recent Scans ({recentTotal})
              </h3>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('history')}
              className="inline-flex items-center gap-1 text-xs font-medium text-[#38BDF8] transition-colors duration-150 hover:text-[#7DD3FC]"
            >
              View All
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>

          {recentScans.length === 0 ? (
            <p className="py-6 text-center text-xs text-[#64748B]">
              No saved scans yet. Completed URL and message scans appear here automatically.
            </p>
          ) : (
            <ul className="mt-1 divide-y divide-[#1E293B]">
              {recentScans.map((item) => (
                <li
                  key={item.id}
                  className="py-2.5 text-xs"
                >
                  <button
                    type="button"
                    onClick={() => onOpenReport(item.id)}
                    className="group flex w-full items-center justify-between gap-2 text-left"
                  >
                    <div className="flex min-w-0 flex-1 items-center gap-2">
                      {item.scan_type === 'url' ? (
                        <Link2 className="h-3.5 w-3.5 shrink-0 text-[#64748B] transition-colors group-hover:text-[#38BDF8]" />
                      ) : (
                        <MessageSquareWarning className="h-3.5 w-3.5 shrink-0 text-[#64748B] transition-colors group-hover:text-[#38BDF8]" />
                      )}
                      <span className="truncate font-mono text-[11px] text-[#F1F5F9] transition-colors group-hover:text-[#38BDF8]">
                        {item.input_text}
                      </span>
                    </div>
                    <span className="shrink-0 font-mono text-[11px] text-[#64748B]">
                      {item.risk_score}/100
                    </span>
                  </button>
                  <div className="mt-1.5 flex items-center justify-end">
                    <StatusBadge label={item.risk_level} verdict />
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>
      </aside>
    </div>
  )
}
