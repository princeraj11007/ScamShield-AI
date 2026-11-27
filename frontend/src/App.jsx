import { useCallback, useEffect, useState } from 'react'
import Sidebar from './components/Sidebar.jsx'
import TopHeader from './components/TopHeader.jsx'
import OverviewPage from './components/OverviewPage.jsx'
import ScanHistoryPage from './components/ScanHistoryPage.jsx'
import AnalyticsPage from './components/AnalyticsPage.jsx'
import ReportsPage from './components/ReportsPage.jsx'
import SettingsPage from './components/SettingsPage.jsx'
import { ToastBanner } from './components/ui/StatusPrimitives.jsx'
import {
  API_BASE_URL,
  fetchHealthCheck,
  scanMessage,
  scanMessageImage,
  scanUrl,
} from './services/api.js'

const PREFS_STORAGE_KEY = 'scamshield_prefs_v1'
const DEFAULT_PREFS = {
  defaultLanguage: 'en',
  defaultInspectWebsite: false,
  defaultExpandTechnical: false,
}

function loadPreferences() {
  try {
    const raw = localStorage.getItem(PREFS_STORAGE_KEY)
    if (!raw) return DEFAULT_PREFS
    return { ...DEFAULT_PREFS, ...JSON.parse(raw) }
  } catch {
    return DEFAULT_PREFS
  }
}

/**
 * Root cybersecurity workspace shell for ScamShield AI.
 */
export default function App() {
  const [preferences, setPreferences] = useState(loadPreferences)
  const [activePage, setActivePage] = useState('overview')
  const [sidebarOpen, setSidebarOpen] = useState(false)
  const [selectedReportId, setSelectedReportId] = useState(null)
  const [toast, setToast] = useState(null)

  const [activeMode, setActiveMode] = useState('url')
  const [inputValue, setInputValue] = useState('')
  const [selectedImage, setSelectedImage] = useState(null)
  const [imagePreviewUrl, setImagePreviewUrl] = useState('')
  const [validationError, setValidationError] = useState('')
  const [isScanning, setIsScanning] = useState(false)
  const [apiError, setApiError] = useState('')
  const [scanResult, setScanResult] = useState(null)

  const [healthState, setHealthState] = useState({
    status: 'loading',
    data: null,
    error: null,
  })

  const showToast = useCallback((nextToast) => {
    setToast(nextToast)
  }, [])

  useEffect(() => {
    if (!toast) return
    const timer = setTimeout(() => setToast(null), 4000)
    return () => clearTimeout(timer)
  }, [toast])

  const updatePreferences = (patch) => {
    setPreferences((prev) => {
      const next = { ...prev, ...patch }
      try {
        localStorage.setItem(PREFS_STORAGE_KEY, JSON.stringify(next))
      } catch {
        // Ignore storage quota errors
      }
      return next
    })
    showToast({ type: 'success', message: 'Settings saved.' })
  }

  const resetPreferences = () => {
    setPreferences(DEFAULT_PREFS)
    try {
      localStorage.removeItem(PREFS_STORAGE_KEY)
    } catch {
      // Ignore storage errors
    }
    showToast({ type: 'success', message: 'Settings reset to defaults.' })
  }

  const checkBackendHealth = useCallback(async (signal) => {
    setHealthState((prev) => ({ ...prev, status: 'loading', error: null }))
    try {
      const data = await fetchHealthCheck(signal)
      setHealthState({ status: 'connected', data, error: null })
    } catch (err) {
      if (err.name === 'AbortError') return
      setHealthState({
        status: 'disconnected',
        data: null,
        error: err.message || 'Unable to reach backend API',
      })
    }
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    checkBackendHealth(controller.signal)
    return () => controller.abort()
  }, [checkBackendHealth])

  useEffect(() => {
    return () => {
      if (imagePreviewUrl) {
        URL.revokeObjectURL(imagePreviewUrl)
      }
    }
  }, [imagePreviewUrl])

  const clearSelectedImage = () => {
    if (imagePreviewUrl) {
      URL.revokeObjectURL(imagePreviewUrl)
    }
    setSelectedImage(null)
    setImagePreviewUrl('')
  }

  const handleSelectImage = (file) => {
    clearSelectedImage()
    setSelectedImage(file)
    setImagePreviewUrl(URL.createObjectURL(file))
    setValidationError('')
    setApiError('')
  }

  const handleNavigate = (pageId) => {
    if (isScanning) return
    setActivePage(pageId)
    window.scrollTo({ top: 0, behavior: 'smooth' })
  }

  const handleOpenReport = (scanId) => {
    setSelectedReportId(scanId)
    handleNavigate('reports')
  }

  const handleModeChange = (mode) => {
    if (isScanning) return
    setActiveMode(mode)
    setInputValue('')
    clearSelectedImage()
    setValidationError('')
    setApiError('')
    setScanResult(null)
  }

  const handleInputChange = (value) => {
    setInputValue(value)
    if (validationError) setValidationError('')
    if (apiError) setApiError('')
  }

  const handleReviewExtractedText = (text) => {
    clearSelectedImage()
    setActiveMode('message')
    setInputValue(text)
    setValidationError('')
    setApiError('')
    window.scrollTo({ top: 0, behavior: 'smooth' })
  }

  const handleScan = async () => {
    if (isScanning) return

    if (activeMode === 'message' && selectedImage) {
      setValidationError('')
      setApiError('')
      setIsScanning(true)
      setScanResult(null)
      try {
        const result = await scanMessageImage(
          selectedImage,
          preferences.defaultInspectWebsite,
        )
        setScanResult(result)
      } catch (err) {
        setApiError(
          err.message ||
            'Failed to process the uploaded image. Please check if the API is running.',
        )
      } finally {
        setIsScanning(false)
      }
      return
    }

    const trimmed = inputValue.trim()
    if (!trimmed) {
      setValidationError(
        activeMode === 'url'
          ? 'Please enter a URL to inspect.'
          : 'Please enter a message or upload an image to inspect.',
      )
      return
    }

    const maxLength = activeMode === 'url' ? 2048 : 5000
    if (trimmed.length > maxLength) {
      setValidationError(
        `${activeMode === 'url' ? 'URL' : 'Message'} cannot exceed ${maxLength} characters.`,
      )
      return
    }

    setValidationError('')
    setApiError('')
    setIsScanning(true)
    setScanResult(null)

    try {
      const result =
        activeMode === 'url'
          ? await scanUrl(trimmed, preferences.defaultInspectWebsite)
          : await scanMessage(trimmed, preferences.defaultInspectWebsite)
      setScanResult(result)
    } catch (err) {
      setApiError(
        err.message ||
          'Failed to reach the backend scanner. Please check if the API is running.',
      )
    } finally {
      setIsScanning(false)
    }
  }

  const handleClear = () => {
    setInputValue('')
    clearSelectedImage()
    setValidationError('')
    setApiError('')
    setScanResult(null)
  }

  const scannerProps = {
    activeMode,
    onModeChange: handleModeChange,
    inputValue,
    onInputChange: handleInputChange,
    selectedImage,
    imagePreviewUrl,
    onSelectImage: handleSelectImage,
    onRemoveImage: clearSelectedImage,
    validationError,
    onValidationError: setValidationError,
    isScanning,
    onScan: handleScan,
    onClear: handleClear,
  }

  const renderPage = () => {
    if (activePage === 'history') {
      return (
        <ScanHistoryPage
          onNavigate={handleNavigate}
          onOpenReport={handleOpenReport}
          onToast={showToast}
        />
      )
    }

    if (activePage === 'analytics') {
      return <AnalyticsPage onNavigate={handleNavigate} />
    }

    if (activePage === 'reports') {
      return (
        <ReportsPage
          selectedScanId={selectedReportId}
          onSelectScanId={setSelectedReportId}
          onNavigate={handleNavigate}
          onToast={showToast}
        />
      )
    }

    if (activePage === 'settings') {
      return (
        <SettingsPage
          preferences={preferences}
          onUpdatePreferences={updatePreferences}
          onResetPreferences={resetPreferences}
          healthState={healthState}
          apiBaseUrl={API_BASE_URL}
        />
      )
    }

    return (
      <OverviewPage
        scannerProps={scannerProps}
        scanResult={scanResult}
        isScanning={isScanning}
        apiError={apiError}
        defaultLanguage={preferences.defaultLanguage}
        defaultExpandTechnical={preferences.defaultExpandTechnical}
        onReviewExtractedText={handleReviewExtractedText}
        onNavigate={handleNavigate}
        onOpenReport={handleOpenReport}
        onToast={showToast}
      />
    )
  }

  return (
    <div className="flex min-h-screen flex-col bg-[#090D14] text-[#F1F5F9]">
      <Sidebar
        activePage={activePage}
        onNavigate={handleNavigate}
        onGoHome={() => handleNavigate('overview')}
        isOpen={sidebarOpen}
        onClose={() => setSidebarOpen(false)}
      />

      <TopHeader
        activePage={activePage}
        isMenuOpen={sidebarOpen}
        onToggleMenu={() => setSidebarOpen((v) => !v)}
        onGoHome={() => handleNavigate('overview')}
      />

      <main className="mx-auto w-full max-w-7xl flex-1 px-5 py-8 sm:px-8">
        {renderPage()}
      </main>

      <footer className="border-t border-[#1E293B] bg-[#0B111B] px-4 py-3.5 text-[11px] text-[#64748B] sm:px-6">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-2">
          <span>ScamShield AI — Defensive Scam &amp; Phishing Detection</span>
          <span className="font-mono">API: {API_BASE_URL || 'Local Proxy (/api)'}</span>
        </div>
      </footer>

      <ToastBanner toast={toast} onDismiss={() => setToast(null)} />
    </div>
  )
}
