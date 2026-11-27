import { useEffect } from 'react'
import {
  Shield,
  History,
  BarChart3,
  FileText,
  Settings,
  ShieldCheck,
  X,
} from 'lucide-react'

export const NAV_ITEMS = [
  { id: 'overview', label: 'Threat Scanner', icon: Shield },
  { id: 'history', label: 'Scan History', icon: History },
  { id: 'analytics', label: 'Analytics', icon: BarChart3 },
  { id: 'reports', label: 'Reports', icon: FileText },
  { id: 'settings', label: 'Settings', icon: Settings },
]

/**
 * Collapsible slide-in navigation drawer controlled by the header hamburger menu.
 */
export default function Sidebar({
  activePage,
  onNavigate,
  onGoHome,
  isOpen,
  onClose,
}) {
  useEffect(() => {
    if (!isOpen) return
    const handleKeyDown = (event) => {
      if (event.key === 'Escape') {
        onClose?.()
      }
    }
    window.addEventListener('keydown', handleKeyDown)
    return () => window.removeEventListener('keydown', handleKeyDown)
  }, [isOpen, onClose])

  return (
    <div
      className={`fixed inset-0 z-50 transition-visibility duration-200 ${
        isOpen ? 'pointer-events-auto visible' : 'pointer-events-none invisible'
      }`}
      aria-hidden={!isOpen}
    >
      {/* Subtle dark backdrop overlay */}
      <div
        onClick={onClose}
        className={`fixed inset-0 bg-[#090D14]/75 backdrop-blur-[2px] transition-opacity duration-200 ease-out ${
          isOpen ? 'opacity-100' : 'opacity-0'
        }`}
      />

      {/* Slide-in sidebar panel */}
      <aside
        aria-label="Primary navigation drawer"
        className={`relative z-10 flex h-full w-68 max-w-[82vw] flex-col border-r border-[#1E293B] bg-[#0B111B] shadow-2xl transition-transform duration-200 ease-out ${
          isOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="flex h-16 items-center justify-between border-b border-[#1E293B] px-4">
          <button
            type="button"
            onClick={() => {
              onGoHome?.()
              onClose?.()
            }}
            className="flex items-center gap-2.5 text-left transition-opacity duration-150 hover:opacity-90"
          >
            <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-[#38BDF8]/30 bg-[#38BDF8]/10">
              <ShieldCheck className="h-4 w-4 text-[#38BDF8]" />
            </div>
            <div>
              <span className="text-sm font-semibold tracking-tight text-[#F1F5F9]">
                ScamShield <span className="text-[#38BDF8]">AI</span>
              </span>
              <p className="text-[11px] text-[#64748B]">Security Workspace</p>
            </div>
          </button>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close navigation menu"
            className="rounded-lg border border-transparent p-1.5 text-[#94A3B8] transition-colors duration-150 hover:border-[#1E293B] hover:bg-[#172335] hover:text-[#F1F5F9]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <nav aria-label="Primary navigation" className="flex-1 space-y-1 overflow-y-auto px-3 py-4">
          <p className="px-3 pb-2 text-[10px] font-semibold uppercase tracking-wider text-[#64748B]">
            Navigation
          </p>
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon
            const isActive = activePage === item.id
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  onNavigate(item.id)
                  onClose?.()
                }}
                className={`flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-left text-xs font-medium transition-colors duration-150 ${
                  isActive
                    ? 'bg-[#38BDF8]/12 text-[#F1F5F9] ring-1 ring-[#38BDF8]/30'
                    : 'text-[#94A3B8] hover:bg-[#172335]/80 hover:text-[#F1F5F9]'
                }`}
              >
                <Icon
                  className={`h-4 w-4 shrink-0 ${
                    isActive ? 'text-[#38BDF8]' : 'text-[#64748B]'
                  }`}
                />
                <span>{item.label}</span>
              </button>
            )
          })}
        </nav>

        <div className="border-t border-[#1E293B] px-4 py-3.5 text-[11px] text-[#64748B]">
          <p className="font-medium text-[#94A3B8]">Read-Only Threat Engine</p>
          <p className="mt-0.5 leading-relaxed">
            Links and messages are inspected defensively without execution.
          </p>
        </div>
      </aside>
    </div>
  )
}
