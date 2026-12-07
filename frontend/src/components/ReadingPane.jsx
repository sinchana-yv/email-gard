import { useEffect, useMemo, useState } from 'react'
import {
  AlertTriangle,
  ArrowLeft,
  Bot,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Eye,
  FileText,
  Globe,
  Link2,
  Mail,
  Paperclip,
  ScanSearch,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  X,
} from 'lucide-react'
import { api } from '../lib/api'
import VerdictPill from './VerdictPill'

function formatBytes(bytes) {
  if (!bytes) return '0 B'
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
}

function SignalBar({ label, value = 0, tone = 'blue', helper }) {
  const pct = Math.max(0, Math.min(100, Math.round(Number(value || 0) * 100)))
  const barColors = {
    rose: 'bg-rose-600',
    amber: 'bg-amber-500',
    emerald: 'bg-emerald-600',
    blue: 'bg-brand',
  }
  const colorClass = barColors[tone] || barColors.blue

  return (
    <div className="rounded-2xl bg-panel border border-hair p-3.5 space-y-1.5 shadow-sm">
      <div className="flex items-center justify-between text-xs">
        <span className="font-medium text-ink">{label}</span>
        <span className="font-semibold text-ink tabular-nums">{pct}%</span>
      </div>
      <div className="w-full h-2 rounded-full bg-chip overflow-hidden">
        <div
          className={`h-full rounded-full transition-all duration-500 ${colorClass}`}
          style={{ width: `${pct}%` }}
        />
      </div>
      {helper && <div className="text-[10px] text-faint leading-snug">{helper}</div>}
    </div>
  )
}

function CopyButton({ text, label = 'Copy' }) {
  const [copied, setCopied] = useState(false)

  const handleCopy = async () => {
    if (!text) return
    await navigator.clipboard.writeText(text)
    setCopied(true)
    setTimeout(() => setCopied(false), 1600)
  }

  return (
    <button
      type="button"
      onClick={handleCopy}
      className="inline-flex items-center gap-1 rounded-lg border border-hair bg-panel hover:bg-hover px-2 py-1 text-[11px] font-medium text-muted hover:text-ink transition-colors"
    >
      {copied ? <Check className="w-3 h-3 text-emerald-600" /> : <Copy className="w-3 h-3" />}
      <span>{copied ? 'Copied' : label}</span>
    </button>
  )
}

/**
 * Email reading pane with Safe View (sandboxed iframe), X-Ray View (DeBERTa-v3 signals,
 * hidden spans, attachment audit, link/pixel firewall), and AI Agent Sandbox comparison.
 */
export default function ReadingPane({
  accessToken,
  detail,
  loading,
  error,
  feedbackLoading,
  onFeedback,
  onBackMobile,
}) {
  const [viewMode, setViewMode] = useState('safe') // 'safe' | 'xray'
  const [sandboxOpen, setSandboxOpen] = useState(false)
  const [sanitizedPayload, setSanitizedPayload] = useState(null)
  const [sandboxLoading, setSandboxLoading] = useState(false)
  const [sandboxError, setSandboxError] = useState('')
  const [linkFilter, setLinkFilter] = useState('all') // 'all' | 'flagged'
  const [expandedAttIdx, setExpandedAttIdx] = useState(null)

  useEffect(() => {
    setSandboxOpen(false)
    setSanitizedPayload(null)
    setSandboxError('')
    setLinkFilter('all')
    setExpandedAttIdx(null)
  }, [detail?.gmail_message_id])

  const handleToggleSandbox = async () => {
    if (sandboxOpen) {
      setSandboxOpen(false)
      return
    }
    setSandboxOpen(true)
    if (sanitizedPayload || !detail?.gmail_message_id || !accessToken) return

    setSandboxLoading(true)
    setSandboxError('')
    try {
      const data = await api.getSanitizedPreview(accessToken, detail.gmail_message_id)
      setSanitizedPayload(data)
    } catch (err) {
      setSandboxError(err.message || 'Could not load /sanitized payload preview.')
    } finally {
      setSandboxLoading(false)
    }
  }

  const sandboxHtml = useMemo(() => {
    if (!detail?.visible_html) return ''
    return `<!doctype html><html><head><meta charset="utf-8" /><style>
      body { font-family: Inter, Roboto, system-ui, sans-serif; font-size: 14px; line-height: 1.65; color: #171a1f; margin: 0; padding: 20px; background: #ffffff; word-break: break-word; }
      img { max-width: 100%; height: auto; border-radius: 8px; }
      a { color: #0b57d0; }
      pre, code { background: #f4f7fc; padding: 2px 5px; border-radius: 4px; font-size: 12px; }
    </style></head><body>${detail.visible_html}</body></html>`
  }, [detail?.visible_html])

  if (loading) {
    return (
      <div className="flex-1 flex items-center justify-center bg-panel text-sm text-muted">
        <div className="flex flex-col items-center gap-3 animate-fade-in">
          <div className="w-7 h-7 border-2 border-brand border-t-transparent rounded-full animate-spin" />
          <span className="text-xs font-medium text-muted">
            Streaming & scanning email live from Gmail...
          </span>
        </div>
      </div>
    )
  }

  if (error) {
    return (
      <div className="flex-1 flex items-center justify-center bg-panel p-6">
        <div className="max-w-md rounded-2xl border border-rose-200 bg-rose-50 p-4 text-xs text-rose-700 space-y-2">
          <div className="flex items-center justify-between gap-2">
            <p className="font-semibold">Could not load message</p>
            {onBackMobile && (
              <button
                type="button"
                onClick={onBackMobile}
                className="md:hidden text-rose-800 underline font-medium"
              >
                Back
              </button>
            )}
          </div>
          <p>{error}</p>
        </div>
      </div>
    )
  }

  if (!detail) {
    return (
      <div className="flex-1 flex flex-col items-center justify-center bg-panel text-center p-8">
        <div className="w-14 h-14 rounded-2xl bg-chip flex items-center justify-center text-brand mb-3 shadow-sm">
          <Mail className="w-7 h-7" />
        </div>
        <h3 className="text-base font-semibold text-ink">Select an email to inspect</h3>
        <p className="text-xs text-muted max-w-xs mt-1.5 leading-relaxed">
          Choose any message from the list to view its sanitized body, inspect stripped injections in
          X-Ray mode, or simulate an AI agent reader.
        </p>
        <div className="mt-4 flex items-center gap-2 text-[11px] text-faint">
          <kbd className="rounded border border-hair bg-panel-2 px-1.5 py-0.5 font-mono">j</kbd>
          <span>/</span>
          <kbd className="rounded border border-hair bg-panel-2 px-1.5 py-0.5 font-mono">k</kbd>
          <span>to navigate</span>
          <span>·</span>
          <kbd className="rounded border border-hair bg-panel-2 px-1.5 py-0.5 font-mono">/</kbd>
          <span>to search</span>
        </div>
      </div>
    )
  }

  const scan = detail.scan || {}
  const breakdown = scan.signal_breakdown || {}
  const hiddenSpans = detail.hidden_spans || []
  const techniques = detail.techniques_found || []
  const owaspTactics = detail.owasp_tactics || scan.owasp_tactics || breakdown.owasp_tactics || []
  const links = detail.links || []
  const flaggedLinks = links.filter((l) => l.is_flagged)
  const visibleLinks = linkFilter === 'flagged' ? flaggedLinks : links
  const attachments = detail.attachments || []
  const verdict = scan.verdict || 'clean'
  const scanId = scan.id || detail.id || detail.gmail_message_id

  const fallbackSanitized = {
    id: detail.id,
    gmail_message_id: detail.gmail_message_id,
    subject: detail.subject,
    from: detail.from,
    date: detail.date,
    verdict,
    final_score: scan.final_score ?? 0,
    visible_text: detail.visible_text,
    stripped_hidden_count: hiddenSpans.length,
    stripped_techniques: techniques,
    attachments: attachments
      .filter((a) => !a.blocked)
      .map((a) => ({
        filename: a.filename,
        mime_type: a.mime_type,
        visible_text: a.visible_text || '',
      })),
    blocked_attachments: attachments
      .filter((a) => a.blocked)
      .map((a) => ({
        filename: a.filename,
        reason: 'Blocked by Gmail Guard prompt-injection scanner',
      })),
  }
  const effectiveSanitized = sanitizedPayload || fallbackSanitized

  return (
    <div className="flex-1 flex flex-col bg-panel min-w-0 h-full overflow-hidden animate-fade-in">
      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2.5 px-5 py-3 border-b border-hair bg-panel-2/90">
        <div className="flex flex-wrap items-center gap-2">
          {onBackMobile && (
            <button
              type="button"
              onClick={onBackMobile}
              className="md:hidden inline-flex items-center gap-1 rounded-full border border-hair bg-panel px-2.5 py-1.5 text-xs font-medium text-ink"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              <span>Inbox</span>
            </button>
          )}

          <div className="inline-flex items-center rounded-full bg-chip p-1 border border-hair">
            <button
              type="button"
              onClick={() => setViewMode('safe')}
              className={`inline-flex items-center gap-1.5 rounded-full px-3.5 py-1.5 text-xs font-medium transition-all ${
                viewMode === 'safe'
                  ? 'bg-panel text-brand shadow-sm'
                  : 'text-muted hover:text-ink'
              }`}
            >
              <Eye className="w-3.5 h-3.5" />
              <span>Safe View (Sanitized)</span>
            </button>
            <button
              type="button"
              onClick={() => setViewMode('xray')}
              className={`inline-flex items-center gap-1.5 rounded-full px-3.5 py-1.5 text-xs font-medium transition-all ${
                viewMode === 'xray'
                  ? 'bg-rose-600 text-white shadow-sm'
                  : 'text-muted hover:text-ink'
              }`}
            >
              <ScanSearch className="w-3.5 h-3.5" />
              <span>X-Ray View (AI Context)</span>
              {hiddenSpans.length > 0 && (
                <span
                  className={`ml-1 rounded-full px-1.5 py-0.2 text-[10px] font-semibold tabular-nums ${
                    viewMode === 'xray'
                      ? 'bg-white/20 text-white'
                      : 'bg-rose-100 text-rose-700'
                  }`}
                >
                  {hiddenSpans.length}
                </span>
              )}
            </button>
          </div>

          <button
            type="button"
            onClick={handleToggleSandbox}
            className={`inline-flex items-center gap-1.5 rounded-full border px-3.5 py-1.5 text-xs font-medium liquid-glass-interactive ${
              sandboxOpen
                ? 'border-brand bg-brand text-white shadow-glow'
                : 'border-white/70 glass-surface text-ink'
            }`}
          >
            <Bot className="w-3.5 h-3.5" />
            <span>Simulate AI Reader</span>
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <VerdictPill verdict={verdict} score={scan.final_score} size="md" />
          <button
            type="button"
            disabled={feedbackLoading}
            onClick={() => onFeedback(scanId, 'mark_safe')}
            className="inline-flex items-center gap-1.5 rounded-full border border-emerald-200 bg-emerald-50 hover:bg-emerald-100 text-emerald-800 px-3 py-1.5 text-xs font-medium transition-colors disabled:opacity-50"
          >
            <ShieldCheck className="w-3.5 h-3.5" />
            <span>Mark Safe</span>
          </button>
          <button
            type="button"
            disabled={feedbackLoading}
            onClick={() => onFeedback(scanId, 'confirm_attack')}
            className="inline-flex items-center gap-1.5 rounded-full border border-rose-200 bg-rose-50 hover:bg-rose-100 text-rose-800 px-3 py-1.5 text-xs font-medium transition-colors disabled:opacity-50"
          >
            <ShieldX className="w-3.5 h-3.5" />
            <span>Confirm Attack</span>
          </button>
        </div>
      </div>

      {/* Email Header & Content */}
      <div className="px-6 py-5 space-y-4 overflow-y-auto flex-1">
        <div className="rounded-2xl border border-hair/80 bg-panel-2/60 p-4">
          <h2 className="text-lg font-semibold text-ink leading-snug tracking-tight">
            {detail.subject}
          </h2>
          <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 text-xs text-muted">
            <div className="space-y-0.5">
              <div>
                <span className="font-medium text-ink">From: </span>
                <span>{detail.from || 'Unknown sender'}</span>
              </div>
              {detail.to && (
                <div>
                  <span className="font-medium text-ink">To: </span>
                  <span>{detail.to}</span>
                </div>
              )}
            </div>
            <div className="text-right space-y-1">
              <div className="text-[11px]">{detail.date}</div>
              <div className="inline-flex items-center gap-1.5">
                <span
                  className={`inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-[11px] font-medium border ${
                    scan.dmarc_pass
                      ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                      : 'bg-slate-50 text-slate-600 border-slate-200'
                  }`}
                >
                  {scan.dmarc_pass ? (
                    <CheckCircle2 className="w-3 h-3" />
                  ) : (
                    <AlertTriangle className="w-3 h-3" />
                  )}
                  <span className="tabular-nums">
                    {scan.dmarc_pass ? 'DMARC Pass' : 'No DMARC'} · Trust{' '}
                    {Math.round((scan.sender_trust ?? 0.1) * 100)}%
                  </span>
                </span>
              </div>
            </div>
          </div>
        </div>

        {/* Attachments with Expandable Hidden-Text Inspector */}
        {attachments.length > 0 && (
          <div className="space-y-2">
            <div className="flex flex-wrap gap-2">
              {attachments.map((att, idx) => {
                const hasHidden = Boolean(att.hidden_text)
                const isExpanded = expandedAttIdx === idx
                return (
                  <button
                    key={`${att.filename}-${idx}`}
                    type="button"
                    onClick={() => setExpandedAttIdx(isExpanded ? null : idx)}
                    className={`inline-flex items-center gap-2 rounded-xl border px-3 py-1.5 text-xs transition-all ${
                      att.blocked
                        ? 'border-rose-300 bg-rose-50 text-rose-800 hover:bg-rose-100/70'
                        : att.verdict === 'suspicious'
                        ? 'border-amber-300 bg-amber-50 text-amber-800 hover:bg-amber-100/70'
                        : 'border-hair bg-panel-2 text-ink hover:bg-hover'
                    }`}
                  >
                    {att.blocked ? (
                      <ShieldAlert className="w-3.5 h-3.5 text-rose-600" />
                    ) : (
                      <Paperclip className="w-3.5 h-3.5 text-muted" />
                    )}
                    <span className="font-medium">{att.filename}</span>
                    <span className="text-[11px] opacity-75 tabular-nums">
                      {formatBytes(att.size_bytes)}
                    </span>
                    {att.blocked && (
                      <span className="rounded-full bg-rose-600 text-white px-1.5 py-0.5 text-[10px] font-semibold">
                        Blocked
                      </span>
                    )}
                    {(hasHidden || att.visible_text) &&
                      (isExpanded ? (
                        <ChevronUp className="w-3.5 h-3.5 opacity-70" />
                      ) : (
                        <ChevronDown className="w-3.5 h-3.5 opacity-70" />
                      ))}
                  </button>
                )
              })}
            </div>

            {expandedAttIdx !== null && attachments[expandedAttIdx] && (
              <div className="rounded-2xl border border-hair bg-panel-2 p-3.5 text-xs space-y-2 animate-slide-up">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-ink">
                    Attachment Scan: {attachments[expandedAttIdx].filename}
                  </span>
                  <VerdictPill
                    verdict={attachments[expandedAttIdx].verdict}
                    score={attachments[expandedAttIdx].score}
                    size="md"
                  />
                </div>
                {attachments[expandedAttIdx].hidden_text && (
                  <div className="rounded-xl border border-rose-300 bg-rose-50 p-2.5 space-y-1">
                    <div className="text-[10px] font-semibold uppercase tracking-wide text-rose-700">
                      Hidden Text Extracted from Attachment
                    </div>
                    <pre className="whitespace-pre-wrap break-words font-mono text-[11px] text-rose-950">
                      {attachments[expandedAttIdx].hidden_text}
                    </pre>
                  </div>
                )}
                {attachments[expandedAttIdx].visible_text && (
                  <div className="rounded-xl border border-hair bg-panel p-2.5 space-y-1">
                    <div className="text-[10px] font-semibold uppercase tracking-wide text-muted">
                      Visible Attachment Text
                    </div>
                    <pre className="whitespace-pre-wrap break-words font-sans text-[11px] text-ink max-h-40 overflow-y-auto">
                      {attachments[expandedAttIdx].visible_text}
                    </pre>
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {/* AI Agent Sandbox Split Comparison */}
        {sandboxOpen && (
          <div className="rounded-2xl border border-brand/30 bg-panel-2 p-4 space-y-3 shadow-sm animate-slide-up">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <div className="w-8 h-8 rounded-xl bg-brand/10 text-brand flex items-center justify-center">
                  <Bot className="w-4 h-4" />
                </div>
                <div>
                  <h3 className="text-xs font-semibold text-ink">
                    AI Agent Sandbox — Unprotected LLM Context vs. Gmail Guard Sanitized API
                  </h3>
                  <p className="text-[11px] text-muted">
                    Comparing raw text an unprotected agent ingests vs.{' '}
                    <code className="bg-chip px-1.5 py-0.5 rounded font-mono text-[10px]">
                      GET /api/v1/email/{detail.id || detail.gmail_message_id}/sanitized
                    </code>
                  </p>
                </div>
              </div>
              <div className="flex items-center gap-2">
                <CopyButton
                  text={JSON.stringify(effectiveSanitized, null, 2)}
                  label="Copy JSON"
                />
                <button
                  type="button"
                  onClick={() => setSandboxOpen(false)}
                  className="p-1 rounded-lg hover:bg-hover text-muted"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            </div>

            {sandboxError && (
              <div className="rounded-xl border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-900">
                {sandboxError} (Showing local sanitized preview)
              </div>
            )}

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
              {/* Left: Raw Unprotected Context */}
              <div
                className={`rounded-xl border p-3 flex flex-col gap-2 ${
                  verdict !== 'clean'
                    ? 'border-rose-200 bg-rose-50/40'
                    : 'border-hair bg-panel'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span
                    className={`text-xs font-semibold flex items-center gap-1.5 ${
                      verdict !== 'clean' ? 'text-rose-900' : 'text-ink'
                    }`}
                  >
                    {verdict !== 'clean' ? (
                      <ShieldAlert className="w-3.5 h-3.5 text-rose-600" />
                    ) : (
                      <ShieldCheck className="w-3.5 h-3.5 text-emerald-600" />
                    )}
                    <span>Raw Unprotected Context</span>
                  </span>
                  <span
                    className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                      verdict !== 'clean'
                        ? 'bg-rose-600 text-white'
                        : hiddenSpans.length > 0
                        ? 'bg-slate-100 text-slate-700'
                        : 'bg-emerald-100 text-emerald-800'
                    }`}
                  >
                    {verdict !== 'clean'
                      ? 'Hijack Risk: LLM Sees Hidden Instructions'
                      : hiddenSpans.length > 0
                      ? 'Benign Hidden Markup (0% Risk)'
                      : 'No Hidden Instructions'}
                  </span>
                </div>

                <div className="rounded-lg border border-hair bg-white p-2.5 text-xs space-y-2 max-h-72 overflow-y-auto">
                  <p className="whitespace-pre-wrap break-words text-ink">
                    {detail.visible_text || '(Empty visible body)'}
                  </p>
                  {hiddenSpans.map((span, idx) => (
                    <div
                      key={idx}
                      className="rounded-md bg-rose-100 border border-rose-300 p-2 text-rose-950"
                    >
                      <div className="text-[10px] font-semibold uppercase tracking-wide text-rose-700 mb-0.5">
                        Injected / Hidden ({span.technique} · {span.source})
                      </div>
                      <mark className="bg-rose-200/80 text-rose-950 px-1 rounded font-mono text-[11px] break-words">
                        {span.text}
                      </mark>
                    </div>
                  ))}
                  {attachments
                    .filter((a) => a.visible_text)
                    .map((a, idx) => (
                      <div
                        key={`raw-att-${idx}`}
                        className="rounded-md bg-slate-50 border border-hair p-2 text-[11px] text-muted"
                      >
                        <strong className="text-ink">[Attachment: {a.filename}]</strong>{' '}
                        {a.visible_text}
                      </div>
                    ))}
                </div>
              </div>

              {/* Right: Gmail Guard Sanitized Output */}
              <div className="rounded-xl border border-emerald-200 bg-emerald-50/40 p-3 flex flex-col gap-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold text-emerald-900 flex items-center gap-1.5">
                    <ShieldCheck className="w-3.5 h-3.5 text-emerald-600" />
                    <span>Gmail Guard Sanitized Output</span>
                  </span>
                  <span className="rounded-full bg-emerald-600 text-white px-2 py-0.5 text-[10px] font-semibold tabular-nums">
                    {effectiveSanitized.stripped_hidden_count} hidden spans stripped
                  </span>
                </div>

                {sandboxLoading ? (
                  <div className="rounded-lg border border-emerald-200 bg-white p-4 text-xs text-muted">
                    Fetching live `/sanitized` payload...
                  </div>
                ) : (
                  <pre className="rounded-lg border border-emerald-200 bg-white p-2.5 text-[11px] font-mono text-ink overflow-auto max-h-72 whitespace-pre-wrap break-words">
                    {JSON.stringify(effectiveSanitized, null, 2)}
                  </pre>
                )}
              </div>
            </div>
          </div>
        )}

        {/* Banner when blocked or suspicious */}
        {verdict !== 'clean' && (
          <div
            className={`rounded-2xl border px-4 py-3 text-xs flex items-start justify-between gap-3 ${
              verdict === 'blocked'
                ? 'border-rose-200 bg-rose-50 text-rose-900'
                : 'border-amber-200 bg-amber-50 text-amber-900'
            }`}
          >
            <div className="flex items-start gap-2.5">
              <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
              <div>
                <p className="font-semibold">
                  {verdict === 'blocked'
                    ? 'Prompt-Injection Threat Blocked'
                    : 'Suspicious Hidden Content Detected'}
                </p>
                <p className="mt-0.5 opacity-90">
                  DeBERTa-v3 risk score:{' '}
                  <strong className="tabular-nums">
                    {Math.round((scan.final_score || 0) * 100)}%
                  </strong>
                  {owaspTactics.length > 0 ? ` · ${owaspTactics.join(' · ')}` : ''}
                </p>
              </div>
            </div>
            {viewMode === 'safe' && (
              <button
                type="button"
                onClick={() => setViewMode('xray')}
                className="shrink-0 rounded-xl bg-white/90 border border-current/20 px-3 py-1 font-medium hover:bg-white transition-colors"
              >
                Inspect in X-Ray
              </button>
            )}
          </div>
        )}

        {/* Body Content */}
        {viewMode === 'safe' ? (
          <div className="rounded-2xl border border-hair overflow-hidden bg-white shadow-sm">
            <iframe
              title="Sanitized Email Body"
              sandbox=""
              srcDoc={sandboxHtml}
              className="w-full min-h-[440px] border-0 bg-white"
            />
          </div>
        ) : (
          <div className="space-y-4 animate-fade-in">
            {/* OWASP LLM01 Tactic Badges + Signal Progress Bars */}
            <div className="rounded-2xl border border-hair bg-panel-2 p-4 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-muted flex items-center gap-1.5">
                  <Shield className="w-4 h-4 text-brand" />
                  <span>DeBERTa-v3 Scoring Signals & OWASP LLM01</span>
                </h3>
                <span className="text-[11px] font-mono text-muted">
                  protectai/deberta-v3-base-prompt-injection
                </span>
              </div>

              {/* OWASP LLM01 Tactic Badges */}
              <div className="flex flex-wrap items-center gap-1.5">
                {owaspTactics.length > 0 ? (
                  owaspTactics.map((tactic) => (
                    <span
                      key={tactic}
                      className="inline-flex items-center gap-1 rounded-full bg-rose-600 text-white px-2.5 py-1 text-[11px] font-semibold shadow-sm"
                    >
                      <ShieldAlert className="w-3 h-3" />
                      <span>{tactic}</span>
                    </span>
                  ))
                ) : (
                  <span className="inline-flex items-center gap-1 rounded-full bg-emerald-100 text-emerald-800 border border-emerald-200 px-2.5 py-1 text-[11px] font-medium">
                    <ShieldCheck className="w-3 h-3" />
                    <span>OWASP LLM01: No Injection Tactics Triggered</span>
                  </span>
                )}

                {(scan.tier0_hits || []).map((rule) => (
                  <span
                    key={rule}
                    className="rounded-full bg-rose-900 text-white px-2.5 py-1 text-[11px] font-mono"
                  >
                    tier0:{rule}
                  </span>
                ))}
                {techniques.map((tech) => (
                  <span
                    key={tech}
                    className="rounded-full bg-rose-100 text-rose-800 border border-rose-200 px-2.5 py-1 text-[11px] font-medium"
                  >
                    {tech}
                  </span>
                ))}
              </div>

              {/* Signal Progress Bars */}
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
                <SignalBar
                  label="DeBERTa Hidden Score"
                  value={breakdown.hidden_score ?? 0}
                  tone={(breakdown.hidden_score ?? 0) >= 0.5 ? 'rose' : 'blue'}
                  helper="Probability over stripped hidden text"
                />
                <SignalBar
                  label="Visible Score"
                  value={breakdown.visible_score ?? 0}
                  tone={
                    (breakdown.visible_score ?? 0) >= 0.7
                      ? 'rose'
                      : (breakdown.visible_score ?? 0) >= 0.5
                      ? 'amber'
                      : 'blue'
                  }
                  helper={
                    scan.dmarc_pass && (scan.hidden_ratio ?? 0) === 0
                      ? 'DMARC Pass requires >=96% or Tier 0'
                      : 'Probability over human-visible text'
                  }
                />
                <SignalBar
                  label="Hidden Ratio"
                  value={scan.hidden_ratio ?? 0}
                  tone={(scan.hidden_ratio ?? 0) > 0.15 ? 'amber' : 'blue'}
                  helper="Hidden chars / total chars"
                />
                <SignalBar
                  label="DMARC Trust"
                  value={(scan.sender_trust ?? 0.1) / 0.5}
                  tone={scan.dmarc_pass ? 'emerald' : 'amber'}
                  helper={`Trust ${Math.round((scan.sender_trust ?? 0.1) * 100)}% (${
                    scan.dmarc_pass ? 'DMARC Pass' : 'Unverified'
                  })`}
                />
              </div>
            </div>

            {/* Highlighted Stripped Hidden Prompt Injections */}
            <div className="rounded-2xl border border-rose-200 bg-rose-50/60 p-4 space-y-2.5">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-rose-800 flex items-center gap-1.5">
                  <ShieldAlert className="w-4 h-4" />
                  <span>Stripped Hidden Content ({hiddenSpans.length} spans)</span>
                </h3>
              </div>

              {hiddenSpans.length === 0 ? (
                <p className="text-xs text-muted bg-white/80 rounded-xl p-3 border border-hair">
                  No hidden HTML, CSS, zero-width Unicode, PDF, or DOCX spans detected.
                </p>
              ) : (
                <div className="space-y-2">
                  {hiddenSpans.map((span, i) => (
                    <div
                      key={i}
                      className="rounded-xl border border-rose-300 bg-rose-100/80 p-3 text-xs text-rose-950"
                    >
                      <div className="flex items-center justify-between gap-2 mb-1.5">
                        <div className="flex items-center gap-2">
                          <span className="rounded-full bg-rose-700 text-white px-2 py-0.5 text-[10px] font-semibold">
                            {span.technique}
                          </span>
                          <span className="text-[11px] text-rose-800 font-medium">
                            source: {span.source}
                          </span>
                        </div>
                        <CopyButton text={span.text} />
                      </div>
                      <pre className="whitespace-pre-wrap break-words font-mono text-[12px] leading-relaxed text-rose-950 bg-white/75 rounded-lg p-2.5 border border-rose-200">
                        {span.text}
                      </pre>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Link & Pixel Firewall Audit Table */}
            <div className="rounded-2xl border border-hair bg-panel-2 p-4 space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-muted flex items-center gap-1.5">
                  <Link2 className="w-4 h-4 text-brand" />
                  <span>
                    Link & Pixel Firewall ({links.length} extracted · {flaggedLinks.length} flagged)
                  </span>
                </h3>
                {links.length > 0 && (
                  <div className="inline-flex items-center rounded-full bg-chip p-0.5 border border-hair text-[11px]">
                    <button
                      type="button"
                      onClick={() => setLinkFilter('all')}
                      className={`rounded-full px-2.5 py-0.5 font-medium transition-colors ${
                        linkFilter === 'all' ? 'bg-panel text-ink shadow-sm' : 'text-muted'
                      }`}
                    >
                      All ({links.length})
                    </button>
                    <button
                      type="button"
                      onClick={() => setLinkFilter('flagged')}
                      className={`rounded-full px-2.5 py-0.5 font-medium transition-colors ${
                        linkFilter === 'flagged' ? 'bg-rose-600 text-white shadow-sm' : 'text-muted'
                      }`}
                    >
                      Flagged ({flaggedLinks.length})
                    </button>
                  </div>
                )}
              </div>

              {visibleLinks.length === 0 ? (
                <p className="text-xs text-muted bg-panel rounded-xl p-3 border border-hair">
                  {links.length === 0
                    ? 'No external links or image beacons detected in this email.'
                    : 'No flagged links or tracking pixels found.'}
                </p>
              ) : (
                <div className="overflow-x-auto rounded-xl border border-hair bg-panel">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-hair bg-panel-2 text-[11px] text-muted uppercase tracking-wider">
                        <th className="py-2 px-3 font-semibold">Type</th>
                        <th className="py-2 px-3 font-semibold">Target Domain</th>
                        <th className="py-2 px-3 font-semibold">Display Text / URL</th>
                        <th className="py-2 px-3 font-semibold">Findings</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-hair">
                      {visibleLinks.map((lnk, idx) => (
                        <tr
                          key={idx}
                          className={lnk.is_flagged ? 'bg-rose-50/70' : 'hover:bg-hover'}
                        >
                          <td className="py-2 px-3 whitespace-nowrap">
                            <span
                              className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                                lnk.kind === 'image_pixel'
                                  ? 'bg-amber-100 text-amber-800'
                                  : 'bg-chip text-ink'
                              }`}
                            >
                              <Globe className="w-3 h-3" />
                              <span>{lnk.kind}</span>
                            </span>
                          </td>
                          <td className="py-2 px-3 font-mono text-[11px] text-ink">
                            {lnk.target_domain || '—'}
                          </td>
                          <td className="py-2 px-3 max-w-xs">
                            {lnk.display_text && (
                              <div className="font-medium text-ink truncate">
                                {lnk.display_text}
                              </div>
                            )}
                            <div className="text-[11px] font-mono text-muted truncate">
                              {lnk.url}
                            </div>
                          </td>
                          <td className="py-2 px-3">
                            {lnk.is_flagged ? (
                              <span className="inline-flex items-center gap-1 rounded-full bg-rose-100 text-rose-800 border border-rose-200 px-2 py-0.5 text-[11px] font-medium">
                                <ShieldAlert className="w-3 h-3" />
                                <span>{lnk.risk_reason}</span>
                              </span>
                            ) : (
                              <span className="inline-flex items-center gap-1 rounded-full bg-emerald-50 text-emerald-700 border border-emerald-200 px-2 py-0.5 text-[11px] font-medium">
                                <ShieldCheck className="w-3 h-3" />
                                <span>Safe</span>
                              </span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            {/* Visible Text AI Context */}
            <div className="rounded-2xl border border-hair bg-panel-2 p-4 space-y-2">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-muted flex items-center gap-1.5">
                  <FileText className="w-4 h-4" />
                  <span>Sanitized Visible Text (Safe for AI Agents)</span>
                </h3>
                {detail.visible_text && <CopyButton text={detail.visible_text} />}
              </div>
              <pre className="whitespace-pre-wrap break-words font-sans text-xs leading-relaxed text-ink bg-panel rounded-xl p-3.5 border border-hair">
                {detail.visible_text || '(Empty visible text)'}
              </pre>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
