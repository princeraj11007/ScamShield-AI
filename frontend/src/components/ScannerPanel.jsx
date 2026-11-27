import { useRef, useState } from 'react'
import {
  Link2,
  MessageSquareWarning,
  Search,
  Trash2,
  AlertCircle,
  Loader2,
  Upload,
  Image as ImageIcon,
  X,
  ShieldCheck,
} from 'lucide-react'

const ALLOWED_IMAGE_TYPES = ['image/jpeg', 'image/png', 'image/webp']
const ALLOWED_IMAGE_EXTS = ['.jpg', '.jpeg', '.png', '.webp']
const MAX_IMAGE_BYTES = 5 * 1024 * 1024

/**
 * Minimal, focused cybersecurity scanner workspace supporting URL, Message, and Screenshot OCR.
 */
export default function ScannerPanel({
  activeMode,
  showModeTabs = true,
  onModeChange,
  inputValue,
  onInputChange,
  selectedImage,
  imagePreviewUrl,
  onSelectImage,
  onRemoveImage,
  validationError,
  onValidationError,
  isScanning = false,
  onScan,
  onClear,
}) {
  const isUrlMode = activeMode === 'url'
  const maxLength = isUrlMode ? 2048 : 5000
  const fileInputRef = useRef(null)
  const [isDragging, setIsDragging] = useState(false)
  const [messageInputTab, setMessageInputTab] = useState(
    selectedImage ? 'image' : 'text',
  )

  const handleSubmit = (event) => {
    event.preventDefault()
    onScan()
  }

  const validateAndAcceptFile = (file) => {
    if (!file) return
    const lowerName = file.name.toLowerCase()
    const hasValidExt = ALLOWED_IMAGE_EXTS.some((ext) => lowerName.endsWith(ext))
    const hasValidMime = !file.type || ALLOWED_IMAGE_TYPES.includes(file.type)

    if (!hasValidExt || !hasValidMime) {
      onValidationError?.(
        'Unsupported image format. Please upload a JPG, JPEG, PNG, or WEBP screenshot.',
      )
      return
    }

    if (file.size > MAX_IMAGE_BYTES) {
      onValidationError?.('Image size exceeds the 5 MB limit.')
      return
    }

    setMessageInputTab('image')
    onSelectImage?.(file)
  }

  const handleFileChange = (event) => {
    const file = event.target.files?.[0]
    validateAndAcceptFile(file)
    event.target.value = ''
  }

  const handleDrop = (event) => {
    event.preventDefault()
    setIsDragging(false)
    if (isScanning) return
    const file = event.dataTransfer?.files?.[0]
    validateAndAcceptFile(file)
  }

  return (
    <section
      aria-label="Threat Scanner"
      className="rounded-xl border border-[#1E293B] bg-[#111B2A] p-6 sm:p-7"
    >
      {/* Top Bar: Workspace label + Segmented Mode Switcher */}
      <div className="mb-6 flex flex-col gap-4 border-b border-[#1E293B] pb-5 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-lg font-bold tracking-tight text-[#F1F5F9]">
            Threat Analysis Workspace
          </h2>
          <p className="mt-1 text-xs font-medium text-[#94A3B8]">
            {isUrlMode
              ? 'Submit a URL to inspect domain reputation, redirects, and phishing signals.'
              : 'Analyze suspicious emails, SMS messages, or screenshots for embedded threats.'}
          </p>
        </div>

        {showModeTabs && (
          <div
            role="tablist"
            aria-label="Scanner mode"
            className="inline-grid grid-cols-2 rounded-lg border border-[#1E293B] bg-[#090D14] p-1 sm:shrink-0"
          >
            <button
              type="button"
              role="tab"
              aria-selected={isUrlMode}
              disabled={isScanning}
              onClick={() => onModeChange('url')}
              className={`inline-flex items-center justify-center gap-1.5 rounded-md px-3.5 py-1.5 text-xs font-medium transition-all duration-150 ${
                isUrlMode
                  ? 'bg-[#172335] text-[#38BDF8] ring-1 ring-[#38BDF8]/30'
                  : 'text-[#94A3B8] hover:text-[#F1F5F9]'
              }`}
            >
              <Link2 className="h-3.5 w-3.5" />
              URL Scanner
            </button>

            <button
              type="button"
              role="tab"
              aria-selected={!isUrlMode}
              disabled={isScanning}
              onClick={() => onModeChange('message')}
              className={`inline-flex items-center justify-center gap-1.5 rounded-md px-3.5 py-1.5 text-xs font-medium transition-all duration-150 ${
                !isUrlMode
                  ? 'bg-[#172335] text-[#38BDF8] ring-1 ring-[#38BDF8]/30'
                  : 'text-[#94A3B8] hover:text-[#F1F5F9]'
              }`}
            >
              <MessageSquareWarning className="h-3.5 w-3.5" />
              Message Scanner
            </button>
          </div>
        )}
      </div>

      {/* Sub-toggle for Message Scanner: Text vs Screenshot OCR */}
      {!isUrlMode && (
        <div className="mb-4 flex items-center justify-between gap-2">
          <div className="inline-flex rounded-lg border border-[#1E293B] bg-[#090D14] p-1 text-xs">
            <button
              type="button"
              disabled={isScanning}
              onClick={() => {
                setMessageInputTab('text')
                if (selectedImage) onRemoveImage?.()
              }}
              className={`rounded-md px-3 py-1 font-medium transition-colors duration-150 ${
                messageInputTab === 'text'
                  ? 'bg-[#172335] text-[#F1F5F9] ring-1 ring-[#1E293B]'
                  : 'text-[#94A3B8] hover:text-[#F1F5F9]'
              }`}
            >
              Message Text
            </button>
            <button
              type="button"
              disabled={isScanning}
              onClick={() => setMessageInputTab('image')}
              className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1 font-medium transition-colors duration-150 ${
                messageInputTab === 'image'
                  ? 'bg-[#172335] text-[#F1F5F9] ring-1 ring-[#1E293B]'
                  : 'text-[#94A3B8] hover:text-[#F1F5F9]'
              }`}
            >
              <ImageIcon className="h-3.5 w-3.5 text-[#818CF8]" />
              Screenshot OCR
            </button>
          </div>
        </div>
      )}

      <form onSubmit={handleSubmit} noValidate>
        {isUrlMode ? (
          <div>
            <label
              htmlFor="scanner-input"
              className="mb-2 block text-xs font-medium text-[#94A3B8]"
            >
              Target URL
            </label>
            <div className="relative">
              <Link2 className="pointer-events-none absolute top-1/2 left-3.5 h-4 w-4 -translate-y-1/2 text-[#64748B]" />
              <input
                id="scanner-input"
                type="text"
                maxLength={maxLength}
                value={inputValue}
                disabled={isScanning}
                onChange={(e) => onInputChange(e.target.value)}
                placeholder="Enter a URL to analyze (e.g., https://example.com/login)"
                className="w-full rounded-lg border border-[#1E293B] bg-[#090D14] py-3 pr-4 pl-10 font-mono text-sm text-[#F1F5F9] placeholder-[#64748B] transition-colors duration-150 focus:border-[#38BDF8] focus:outline-none disabled:opacity-60"
              />
            </div>
          </div>
        ) : messageInputTab === 'text' && !selectedImage ? (
          <div>
            <label
              htmlFor="scanner-input"
              className="mb-2 block text-xs font-medium text-[#94A3B8]"
            >
              Message, Email, or SMS Content
            </label>
            <textarea
              id="scanner-input"
              rows={5}
              maxLength={maxLength}
              value={inputValue}
              disabled={isScanning}
              onChange={(e) => onInputChange(e.target.value)}
              placeholder="Paste suspicious messages, emails, or SMS content to inspect for phishing links and social engineering indicators..."
              className="w-full resize-y rounded-lg border border-[#1E293B] bg-[#090D14] px-4 py-3 text-sm text-[#F1F5F9] placeholder-[#64748B] transition-colors duration-150 focus:border-[#38BDF8] focus:outline-none disabled:opacity-60"
            />
          </div>
        ) : (
          <div>
            {!selectedImage ? (
              <div
                onDragOver={(e) => {
                  e.preventDefault()
                  setIsDragging(true)
                }}
                onDragLeave={() => setIsDragging(false)}
                onDrop={handleDrop}
                className={`flex flex-col items-center justify-center rounded-lg border border-dashed px-4 py-8 text-center transition-colors duration-150 ${
                  isDragging
                    ? 'border-[#38BDF8] bg-[#38BDF8]/8'
                    : 'border-[#1E293B] bg-[#090D14] hover:border-[#38BDF8]/40'
                }`}
              >
                <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-[#1E293B] bg-[#111B2A] text-[#38BDF8]">
                  <Upload className="h-5 w-5" />
                </div>
                <p className="mt-3 text-xs text-[#F1F5F9]">
                  Drag &amp; drop a screenshot (JPG, PNG, WEBP — max 5 MB), or{' '}
                  <button
                    type="button"
                    disabled={isScanning}
                    onClick={() => fileInputRef.current?.click()}
                    className="font-semibold text-[#38BDF8] underline underline-offset-2 transition-colors hover:text-[#7DD3FC]"
                  >
                    browse files
                  </button>
                </p>
                <p className="mt-1 text-[11px] text-[#64748B]">
                  Extracts text locally via OCR and inspects any URLs found inside the image.
                </p>
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".jpg,.jpeg,.png,.webp,image/jpeg,image/png,image/webp"
                  onChange={handleFileChange}
                  aria-label="Upload screenshot or image for OCR"
                  className="hidden"
                />
              </div>
            ) : (
              <div className="flex flex-col gap-3 rounded-lg border border-[#1E293B] bg-[#090D14] p-3.5 sm:flex-row sm:items-center">
                {imagePreviewUrl && (
                  <img
                    src={imagePreviewUrl}
                    alt="Uploaded screenshot preview"
                    className="h-24 w-36 shrink-0 rounded-md border border-[#1E293B] bg-[#111B2A] object-contain"
                  />
                )}
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2 text-xs font-semibold text-[#F1F5F9]">
                    <ImageIcon className="h-4 w-4 shrink-0 text-[#38BDF8]" />
                    <span className="truncate">{selectedImage.name}</span>
                  </div>
                  <p className="mt-1 text-[11px] text-[#94A3B8]">
                    {(selectedImage.size / 1024).toFixed(1)} KB • Ready for OCR &amp; URL analysis
                  </p>
                  <div className="mt-2.5 flex flex-wrap gap-2">
                    <button
                      type="button"
                      disabled={isScanning}
                      onClick={() => fileInputRef.current?.click()}
                      className="rounded-md border border-[#1E293B] bg-[#172335] px-2.5 py-1 text-[11px] font-medium text-[#F1F5F9] transition-colors duration-150 hover:border-[#38BDF8]/40"
                    >
                      Replace
                    </button>
                    <button
                      type="button"
                      disabled={isScanning}
                      onClick={onRemoveImage}
                      className="inline-flex items-center gap-1 rounded-md border border-[#EF4444]/30 bg-[#EF4444]/10 px-2.5 py-1 text-[11px] font-medium text-[#FCA5A5] transition-colors duration-150 hover:bg-[#EF4444]/20"
                    >
                      <X className="h-3 w-3" />
                      Remove
                    </button>
                    <input
                      ref={fileInputRef}
                      type="file"
                      accept=".jpg,.jpeg,.png,.webp,image/jpeg,image/png,image/webp"
                      onChange={handleFileChange}
                      aria-label="Replace screenshot or image for OCR"
                      className="hidden"
                    />
                  </div>
                </div>
              </div>
            )}
          </div>
        )}

        {/* Validation error & character counter */}
        <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
          {validationError ? (
            <span className="inline-flex items-center gap-1.5 font-medium text-[#FCA5A5]">
              <AlertCircle className="h-3.5 w-3.5 text-[#EF4444]" />
              {validationError}
            </span>
          ) : (
            <span className="inline-flex items-center gap-1.5 text-[11px] text-[#64748B]">
              <ShieldCheck className="h-3.5 w-3.5 text-[#64748B]" />
              {isUrlMode
                ? 'Static read-only analysis — submitted links are never visited or executed.'
                : 'Extracts embedded links and evaluates phishing & social engineering signals.'}
            </span>
          )}
          {(isUrlMode || (messageInputTab === 'text' && !selectedImage)) && (
            <span className="font-mono text-[11px] text-[#64748B]">
              {inputValue.length} / {maxLength}
            </span>
          )}
        </div>

        {/* Actions */}
        <div className="mt-5 flex flex-wrap items-center justify-between gap-3 border-t border-[#1E293B] pt-4">
          <button
            type="submit"
            disabled={isScanning}
            className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-[#38BDF8] px-5 py-2.5 text-sm font-semibold text-[#090D14] transition-all duration-150 hover:bg-[#7DD3FC] disabled:cursor-not-allowed disabled:opacity-60 sm:w-auto"
          >
            {isScanning ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" />
                {selectedImage && !isUrlMode ? 'Running OCR & Analyzing...' : 'Analyzing...'}
              </>
            ) : (
              <>
                <Search className="h-4 w-4" />
                {isUrlMode
                  ? 'Scan URL'
                  : selectedImage
                    ? 'Extract & Analyze Image'
                    : 'Analyze Message'}
              </>
            )}
          </button>

          {(inputValue.length > 0 || (!isUrlMode && selectedImage)) && (
            <button
              type="button"
              disabled={isScanning}
              onClick={onClear}
              className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-[#1E293B] bg-[#172335] px-3.5 py-2 text-xs font-medium text-[#94A3B8] transition-colors duration-150 hover:border-[#38BDF8]/30 hover:text-[#F1F5F9] disabled:opacity-60"
            >
              <Trash2 className="h-3.5 w-3.5" />
              Clear
            </button>
          )}
        </div>
      </form>
    </section>
  )
}
