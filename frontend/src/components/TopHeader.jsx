import { Menu, ShieldCheck } from 'lucide-react'
import { NAV_ITEMS } from './Sidebar.jsx'

/**
 * Minimal cybersecurity top header with hamburger menu and branding.
 */
export default function TopHeader({
  activePage,
  isMenuOpen,
  onToggleMenu,
  onGoHome,
}) {
  const currentItem = NAV_ITEMS.find((item) => item.id === activePage) || NAV_ITEMS[0]

  return (
    <header className="sticky top-0 z-30 border-b border-[#1E293B] bg-[#090D14]/95 backdrop-blur-sm">
      <div className="mx-auto flex h-18 max-w-7xl items-center justify-between gap-4 px-5 sm:px-8">
        <div className="flex min-w-0 items-center gap-3.5">
          <button
            type="button"
            onClick={onToggleMenu}
            aria-label={isMenuOpen ? 'Close navigation menu' : 'Open navigation menu'}
            aria-expanded={isMenuOpen}
            className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-[#1E293B] bg-[#111B2A] text-[#94A3B8] transition-colors duration-150 hover:border-[#38BDF8]/40 hover:bg-[#172335] hover:text-[#F1F5F9]"
          >
            <Menu className="h-4.5 w-4.5" />
          </button>

          <button
            type="button"
            onClick={onGoHome}
            className="flex min-w-0 items-center gap-3 text-left transition-opacity duration-150 hover:opacity-90"
          >
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-[#38BDF8]/30 bg-[#38BDF8]/10">
              <ShieldCheck className="h-4.5 w-4.5 text-[#38BDF8]" />
            </div>
            <div className="min-w-0">
              <div className="flex items-center gap-2.5">
                <span className="text-base font-bold tracking-tight text-[#F1F5F9]">
                  ScamShield <span className="text-[#38BDF8]">AI</span>
                </span>
                {activePage !== 'overview' && (
                  <>
                    <span className="hidden text-[#1E293B] sm:inline">/</span>
                    <span className="hidden text-xs font-semibold text-[#94A3B8] sm:inline">
                      {currentItem.label}
                    </span>
                  </>
                )}
              </div>
              <p className="hidden truncate text-xs font-medium text-[#64748B] sm:block">
                Scam &amp; Phishing Threat Intelligence
              </p>
            </div>
          </button>
        </div>
      </div>
    </header>
  )
}
