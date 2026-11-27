import {
  ShieldCheck,
  ShieldAlert,
  ShieldX,
  HelpCircle,
  Info,
  Lock,
  Loader2,
  CheckCircle2,
  AlertTriangle,
  X,
} from 'lucide-react'

const VERDICT_MAP = {
  Safe: 'SAFE',
  'No strong indicators detected': 'SAFE',
  Suspicious: 'SUSPICIOUS',
  Dangerous: 'MALICIOUS',
}

const BADGE_STYLES = {
  Dangerous: 'border-[#EF4444]/35 bg-[#EF4444]/10 text-[#FCA5A5]',
  MALICIOUS: 'border-[#EF4444]/35 bg-[#EF4444]/10 text-[#FCA5A5]',
  Suspicious: 'border-[#F59E0B]/35 bg-[#F59E0B]/10 text-[#FCD34D]',
  SUSPICIOUS: 'border-[#F59E0B]/35 bg-[#F59E0B]/10 text-[#FCD34D]',
  'No strong indicators detected': 'border-[#22C55E]/35 bg-[#22C55E]/10 text-[#86EFAC]',
  Safe: 'border-[#22C55E]/35 bg-[#22C55E]/10 text-[#86EFAC]',
  SAFE: 'border-[#22C55E]/35 bg-[#22C55E]/10 text-[#86EFAC]',
  'Not detected': 'border-[#22C55E]/30 bg-[#22C55E]/10 text-[#86EFAC]',
  Completed: 'border-[#22C55E]/30 bg-[#22C55E]/10 text-[#86EFAC]',
  Detected: 'border-[#EF4444]/35 bg-[#EF4444]/10 text-[#FCA5A5]',
  Informational: 'border-[#38BDF8]/35 bg-[#38BDF8]/10 text-[#7DD3FC]',
  'Blocked for safety': 'border-[#F59E0B]/35 bg-[#F59E0B]/10 text-[#FCD34D]',
  'Inspection unavailable': 'border-[#1E293B] bg-[#172335] text-[#94A3B8]',
  'Check unavailable': 'border-[#1E293B] bg-[#172335] text-[#94A3B8]',
  Unavailable: 'border-[#1E293B] bg-[#172335] text-[#94A3B8]',
}

const SCORE_COLORS = {
  Dangerous: { text: 'text-[#EF4444]', bar: 'bg-[#EF4444]' },
  Suspicious: { text: 'text-[#F59E0B]', bar: 'bg-[#F59E0B]' },
  'No strong indicators detected': { text: 'text-[#22C55E]', bar: 'bg-[#22C55E]' },
  Safe: { text: 'text-[#22C55E]', bar: 'bg-[#22C55E]' },
  'Inspection unavailable': { text: 'text-[#94A3B8]', bar: 'bg-[#64748B]' },
  Unavailable: { text: 'text-[#94A3B8]', bar: 'bg-[#64748B]' },
}

export function getVerdictLabel(level) {
  if (level === 'Unavailable') return 'No URL Detected'
  return VERDICT_MAP[level] || level
}

/**
 * Security status badge with semantic icon and restrained dark-theme tint.
 */
export function StatusBadge({ label, size = 'sm', verdict = false }) {
  const displayLabel = verdict ? getVerdictLabel(label) : label === 'Unavailable' ? 'No URL Detected' : label
  const style = BADGE_STYLES[displayLabel] || BADGE_STYLES[label] || BADGE_STYLES['Check unavailable']
  const sizeClass =
    size === 'lg'
      ? 'px-3.5 py-1.5 text-xs font-semibold tracking-wider'
      : size === 'md'
        ? 'px-3 py-1 text-xs font-semibold'
        : 'px-2.5 py-0.5 text-[11px] font-medium'

  let Icon = HelpCircle
  if (label === 'Dangerous' || label === 'Detected' || displayLabel === 'MALICIOUS') {
    Icon = ShieldX
  } else if (label === 'Suspicious' || label === 'Blocked for safety' || displayLabel === 'SUSPICIOUS') {
    Icon = ShieldAlert
  } else if (
    label === 'No strong indicators detected' ||
    label === 'Safe' ||
    label === 'Not detected' ||
    label === 'Completed' ||
    displayLabel === 'SAFE'
  ) {
    Icon = ShieldCheck
  } else if (label === 'Informational') {
    Icon = Info
  }

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border transition-colors duration-150 ${sizeClass} ${style}`}
    >
      <Icon className="h-3.5 w-3.5 shrink-0" />
      <span>{displayLabel}</span>
    </span>
  )
}

/**
 * 0-100 risk score display with restrained progress bar.
 */
export function RiskScoreDisplay({ score, level, label = 'Risk Score' }) {
  const hasScore = score !== null && score !== undefined
  const palette = SCORE_COLORS[level] || SCORE_COLORS['Inspection unavailable']

  return (
    <div>
      <p className="text-[11px] font-semibold uppercase tracking-wider text-[#64748B]">
        {label}
      </p>
      {hasScore ? (
        <>
          <div className="mt-1.5 flex items-baseline gap-1.5">
            <span className={`font-mono text-3xl font-bold tracking-tight ${palette.text}`}>
              {score}
            </span>
            <span className="font-mono text-xs font-medium text-[#64748B]">/ 100</span>
          </div>
          <div
            role="progressbar"
            aria-valuenow={score}
            aria-valuemin={0}
            aria-valuemax={100}
            aria-label={label}
            className="mt-2.5 h-1.5 w-full overflow-hidden rounded-full bg-[#172335]"
          >
            <div
              className={`h-full rounded-full transition-all duration-300 ${palette.bar}`}
              style={{ width: `${score}%` }}
            />
          </div>
        </>
      ) : (
        <p className="mt-1.5 text-sm font-semibold text-[#94A3B8]">
          Assessment Unavailable
        </p>
      )}
    </div>
  )
}

/**
 * Reusable dark-mode empty state.
 */
export function EmptyState({ icon: Icon = Lock, title, description, action }) {
  return (
    <div className="flex flex-col items-center justify-center rounded-xl border border-[#1E293B] bg-[#111B2A] px-6 py-12 text-center">
      <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-[#1E293B] bg-[#172335] text-[#64748B]">
        <Icon className="h-5 w-5" />
      </div>
      <h3 className="mt-3.5 text-sm font-semibold text-[#F1F5F9]">{title}</h3>
      {description && (
        <p className="mt-1.5 max-w-md text-xs leading-relaxed text-[#94A3B8]">
          {description}
        </p>
      )}
      {action && <div className="mt-4">{action}</div>}
    </div>
  )
}

/**
 * Clean loading skeleton and spinner state.
 */
export function LoadingState({ message = 'Loading...', subtext }) {
  return (
    <div
      role="status"
      aria-live="polite"
      className="rounded-xl border border-[#1E293B] bg-[#111B2A] p-6"
    >
      <div className="flex items-center gap-3">
        <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-[#38BDF8]/25 bg-[#38BDF8]/10">
          <Loader2 className="h-4 w-4 animate-spin text-[#38BDF8]" />
        </div>
        <div>
          <p className="text-sm font-medium text-[#F1F5F9]">{message}</p>
          {subtext && <p className="mt-0.5 text-xs text-[#94A3B8]">{subtext}</p>}
        </div>
      </div>
      <div className="mt-5 space-y-2.5">
        <div className="h-2.5 w-3/4 animate-pulse rounded bg-[#172335]" />
        <div className="h-2.5 w-1/2 animate-pulse rounded bg-[#172335]" />
        <div className="h-2.5 w-2/3 animate-pulse rounded bg-[#172335]" />
      </div>
    </div>
  )
}

/**
 * Accessible dark-mode toast notification banner.
 */
export function ToastBanner({ toast, onDismiss }) {
  if (!toast) return null
  const isError = toast.type === 'error'
  return (
    <div
      role="status"
      aria-live="polite"
      className={`fixed right-4 bottom-4 z-50 flex max-w-sm items-center gap-2.5 rounded-xl border px-4 py-3 text-xs font-medium shadow-xl ${
        isError
          ? 'border-[#EF4444]/40 bg-[#1B1116] text-[#FCA5A5]'
          : 'border-[#1E293B] bg-[#172335] text-[#F1F5F9]'
      }`}
    >
      {isError ? (
        <AlertTriangle className="h-4 w-4 shrink-0 text-[#EF4444]" />
      ) : (
        <CheckCircle2 className="h-4 w-4 shrink-0 text-[#22C55E]" />
      )}
      <span className="flex-1">{toast.message}</span>
      <button
        type="button"
        onClick={onDismiss}
        aria-label="Dismiss notification"
        className="rounded p-0.5 text-[#94A3B8] transition-colors duration-150 hover:text-[#F1F5F9]"
      >
        <X className="h-3.5 w-3.5" />
      </button>
    </div>
  )
}
