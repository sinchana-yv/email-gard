import { useState } from 'react'
import { Cpu, Eye, Lock, MailCheck, ShieldCheck, Sparkles } from 'lucide-react'
import { supabase } from '../lib/supabase'

const GMAIL_SCOPES = [
  'https://www.googleapis.com/auth/gmail.readonly',
  'https://www.googleapis.com/auth/gmail.modify',
  'https://www.googleapis.com/auth/gmail.send',
].join(' ')

const ARCHITECTURE_PILLS = [
  { label: 'DeBERTa-v3', Icon: Cpu },
  { label: 'Zero Body Storage', Icon: Lock },
  { label: '4s Live Sync', Icon: MailCheck },
]

/**
 * Glassmorphic Google OAuth sign-in screen for Gmail Guard.
 */
export default function LoginScreen() {
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  const handleGoogleLogin = async () => {
    setLoading(true)
    setError('')
    try {
      const { error: oauthError } = await supabase.auth.signInWithOAuth({
        provider: 'google',
        options: {
          scopes: GMAIL_SCOPES,
          queryParams: {
            access_type: 'offline',
            prompt: 'consent',
          },
          redirectTo: window.location.origin,
        },
      })
      if (oauthError) throw oauthError
    } catch (err) {
      setError(err.message || 'Failed to initiate Google sign-in.')
      setLoading(false)
    }
  }

  return (
    <div className="relative min-h-screen bg-canvas flex flex-col items-center justify-center p-6 overflow-hidden">
      {/* Subtle ambient background glows */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute -top-28 -left-24 w-96 h-96 rounded-full bg-blue-400/15 blur-3xl"
      />
      <div
        aria-hidden="true"
        className="pointer-events-none absolute -bottom-28 -right-24 w-96 h-96 rounded-full bg-emerald-400/10 blur-3xl"
      />

      <div className="relative w-full max-w-md glass-surface rounded-3xl border border-white/60 shadow-panel p-8 animate-slide-up">
        <div className="flex items-center justify-between mb-6">
          <div className="flex items-center gap-3">
            <div className="w-11 h-11 rounded-2xl bg-gradient-to-br from-brand to-blue-700 flex items-center justify-center text-white shadow-glow">
              <ShieldCheck className="w-6 h-6" />
            </div>
            <div>
              <h1 className="text-xl font-semibold text-ink tracking-tight">Gmail Guard</h1>
              <p className="text-xs text-muted">Zero-Trust Prompt-Injection Firewall</p>
            </div>
          </div>
          <span className="inline-flex items-center gap-1 rounded-full bg-emerald-50 border border-emerald-200/80 px-2.5 py-1 text-[10px] font-semibold text-emerald-700">
            <Sparkles className="w-3 h-3" />
            <span>v1.0 Live</span>
          </span>
        </div>

        <h2 className="text-2xl font-semibold text-ink tracking-tight mb-2">
          Protect your inbox from hidden AI attacks
        </h2>
        <p className="text-sm text-muted mb-5 leading-relaxed">
          Connect your Google account to scan incoming HTML emails, PDFs, and DOCX attachments
          in real time with DeBERTa-v3 and apply automatic{' '}
          <code className="text-xs font-mono bg-chip px-1.5 py-0.5 rounded-md text-brand">
            AI-Guard
          </code>{' '}
          labels.
        </p>

        <div className="flex flex-wrap gap-1.5 mb-6">
          {ARCHITECTURE_PILLS.map(({ label, Icon }) => (
            <span
              key={label}
              className="inline-flex items-center gap-1.5 rounded-full bg-panel/80 border border-hair px-2.5 py-1 text-[11px] font-medium text-muted"
            >
              <Icon className="w-3 h-3 text-brand" />
              <span>{label}</span>
            </span>
          ))}
        </div>

        {error && (
          <div className="mb-4 rounded-2xl border border-rose-200 bg-rose-50/90 px-3.5 py-2.5 text-xs text-rose-700">
            {error}
          </div>
        )}

        <button
          type="button"
          onClick={handleGoogleLogin}
          disabled={loading}
          className="w-full flex items-center justify-center gap-3 rounded-full bg-brand hover:bg-blue-700 active:scale-[0.99] disabled:opacity-60 text-white font-medium text-sm py-3 px-5 transition-all shadow-glow"
        >
          <svg className="w-4 h-4 bg-white rounded-full p-0.5" viewBox="0 0 24 24">
            <path
              fill="#EA4335"
              d="M12 10.2v3.9h5.5c-.2 1.3-1.5 3.9-5.5 3.9-3.3 0-6-2.7-6-6s2.7-6 6-6c1.9 0 3.1.8 3.8 1.5l2.6-2.5C16.7 3.4 14.6 2.5 12 2.5 6.8 2.5 2.5 6.8 2.5 12s4.3 9.5 9.5 9.5c5.5 0 9.1-3.8 9.1-9.2 0-.6-.1-1.1-.2-1.6H12z"
            />
          </svg>
          <span>{loading ? 'Redirecting to Google...' : 'Continue with Google'}</span>
        </button>

        <div className="mt-7 pt-6 border-t border-hair/80 space-y-3">
          <div className="flex items-start gap-2.5 text-xs text-muted">
            <Lock className="w-4 h-4 text-brand shrink-0 mt-0.5" />
            <span>
              <strong className="text-ink font-medium">Zero raw body storage:</strong> Emails stream
              live from Gmail in memory; only hashes and risk metadata are stored.
            </span>
          </div>
          <div className="flex items-start gap-2.5 text-xs text-muted">
            <Eye className="w-4 h-4 text-brand shrink-0 mt-0.5" />
            <span>
              <strong className="text-ink font-medium">Dual-View X-Ray:</strong> Inspect hidden CSS,
              zero-width Unicode, PDF white-text, and DOCX hidden runs.
            </span>
          </div>
          <div className="flex items-start gap-2.5 text-xs text-muted">
            <MailCheck className="w-4 h-4 text-brand shrink-0 mt-0.5" />
            <span>
              <strong className="text-ink font-medium">Live Gmail Sync:</strong> Polls every 4s and
              syncs <code className="bg-chip px-1 rounded font-mono">AI-Guard/Blocked</code> &{' '}
              <code className="bg-chip px-1 rounded font-mono">AI-Guard/Suspicious</code> labels.
            </span>
          </div>
        </div>
      </div>
    </div>
  )
}
