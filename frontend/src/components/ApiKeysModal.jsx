import { useEffect, useState } from 'react'
import { Check, Copy, KeyRound, Plus, Trash2, X } from 'lucide-react'
import { api } from '../lib/api'

/**
 * Modal for creating, copying, and revoking read-only gg_live_ API keys for AI agents.
 */
export default function ApiKeysModal({ accessToken, selectedEmailId, onClose }) {
  const [keys, setKeys] = useState([])
  const [name, setName] = useState('AI Agent Reader')
  const [loading, setLoading] = useState(true)
  const [creating, setCreating] = useState(false)
  const [newPlainKey, setNewPlainKey] = useState('')
  const [copied, setCopied] = useState(false)
  const [copiedSnippet, setCopiedSnippet] = useState(false)
  const [snippetLang, setSnippetLang] = useState('curl') // 'curl' | 'python'
  const [confirmRevokeId, setConfirmRevokeId] = useState(null)
  const [error, setError] = useState('')

  const loadKeys = async () => {
    setLoading(true)
    setError('')
    try {
      const data = await api.listApiKeys(accessToken)
      setKeys(data.keys || [])
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadKeys()
  }, [])

  const handleCreate = async (e) => {
    e.preventDefault()
    setCreating(true)
    setError('')
    try {
      const data = await api.createApiKey(accessToken, name)
      setNewPlainKey(data.key)
      setKeys((prev) => [data.record, ...prev])
    } catch (err) {
      setError(err.message)
    } finally {
      setCreating(false)
    }
  }

  const handleRevoke = async (id) => {
    setError('')
    try {
      await api.revokeApiKey(accessToken, id)
      setKeys((prev) =>
        prev.map((k) => (k.id === id ? { ...k, revoked_at: new Date().toISOString() } : k))
      )
      setConfirmRevokeId(null)
    } catch (err) {
      setError(err.message)
    }
  }

  const handleCopy = async (text) => {
    await navigator.clipboard.writeText(text)
    setCopied(true)
    setTimeout(() => setCopied(false), 1800)
  }

  const sampleEmailId = selectedEmailId || '<scan_id_or_gmail_message_id>'
  const tokenPlaceholder = newPlainKey || 'gg_live_...'
  const endpointUrl = `${api.baseUrl}/api/v1/email/${sampleEmailId}/sanitized`

  const snippetText =
    snippetLang === 'curl'
      ? `curl -H "Authorization: Bearer ${tokenPlaceholder}" \\\n  "${endpointUrl}"`
      : `import requests\n\nres = requests.get(\n    "${endpointUrl}",\n    headers={"Authorization": "Bearer ${tokenPlaceholder}"},\n)\nprint(res.json()["visible_text"])`

  const handleCopySnippet = async () => {
    await navigator.clipboard.writeText(snippetText)
    setCopiedSnippet(true)
    setTimeout(() => setCopiedSnippet(false), 1600)
  }

  return (
    <div
      className="fixed inset-0 z-50 bg-black/35 backdrop-blur-xs flex items-center justify-center p-4 animate-fade-in"
      onClick={onClose}
    >
      <div
        className="w-full max-w-2xl glass-surface rounded-3xl border border-white/60 shadow-float overflow-hidden animate-slide-up"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between px-6 py-4 border-b border-hair bg-panel/80">
          <div className="flex items-center gap-2.5">
            <div className="w-9 h-9 rounded-xl bg-chip flex items-center justify-center text-brand">
              <KeyRound className="w-5 h-5" />
            </div>
            <div>
              <h2 className="text-base font-semibold text-ink">Sanitized Email API Keys</h2>
              <p className="text-xs text-muted">
                Give AI agents read-only access to sanitized email text via{' '}
                <code className="bg-chip px-1 rounded font-mono">gg_live_</code> keys.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-full hover:bg-hover text-muted"
            aria-label="Close modal"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="p-6 space-y-5 max-h-[80vh] overflow-y-auto bg-panel/95">
          {error && (
            <div className="rounded-xl border border-rose-200 bg-rose-50 px-3.5 py-2 text-xs text-rose-700">
              {error}
            </div>
          )}

          <form onSubmit={handleCreate} className="flex gap-2">
            <input
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Key label (e.g. LangGraph Agent)"
              className="flex-1 rounded-xl border border-hair bg-panel-2 px-3.5 py-2 text-sm text-ink focus:outline-none focus:border-brand"
            />
            <button
              type="submit"
              disabled={creating}
              className="inline-flex items-center gap-1.5 rounded-xl bg-brand hover:bg-blue-700 text-white text-sm font-medium px-4 py-2 transition-colors disabled:opacity-60 shadow-sm"
            >
              <Plus className="w-4 h-4" />
              <span>{creating ? 'Generating...' : 'Generate Key'}</span>
            </button>
          </form>

          {newPlainKey && (
            <div className="rounded-2xl border border-emerald-200 bg-emerald-50 p-4 space-y-2 animate-slide-up">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-emerald-900">
                  Copy your new API key now — it will not be shown again
                </span>
                <button
                  type="button"
                  onClick={() => handleCopy(newPlainKey)}
                  className="inline-flex items-center gap-1 text-xs font-medium text-emerald-800 hover:text-emerald-950 bg-white border border-emerald-200 rounded-lg px-2.5 py-1"
                >
                  {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                  <span>{copied ? 'Copied' : 'Copy'}</span>
                </button>
              </div>
              <code className="block text-xs font-mono text-emerald-950 break-all bg-white/85 rounded-lg p-2.5 border border-emerald-200">
                {newPlainKey}
              </code>
            </div>
          )}

          <div className="rounded-2xl border border-hair bg-panel-2 p-3.5 space-y-2">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <p className="text-xs font-semibold text-ink">Agent Endpoint Usage</p>
                <div className="inline-flex items-center rounded-full bg-chip p-0.5 border border-hair text-[11px]">
                  {['curl', 'python'].map((lang) => (
                    <button
                      key={lang}
                      type="button"
                      onClick={() => setSnippetLang(lang)}
                      className={`rounded-full px-2 py-0.5 font-medium uppercase transition-colors ${
                        snippetLang === lang ? 'bg-panel text-ink shadow-sm' : 'text-muted'
                      }`}
                    >
                      {lang}
                    </button>
                  ))}
                </div>
              </div>
              <button
                type="button"
                onClick={handleCopySnippet}
                className="inline-flex items-center gap-1 rounded-lg border border-hair bg-panel hover:bg-hover px-2 py-1 text-[11px] font-medium text-muted hover:text-ink"
              >
                {copiedSnippet ? (
                  <Check className="w-3 h-3 text-emerald-600" />
                ) : (
                  <Copy className="w-3 h-3" />
                )}
                <span>{copiedSnippet ? 'Copied' : 'Copy'}</span>
              </button>
            </div>
            <pre className="text-[11px] font-mono text-muted overflow-x-auto whitespace-pre-wrap break-all bg-panel rounded-xl p-2.5 border border-hair">
              {snippetText}
            </pre>
          </div>

          <div>
            <h3 className="text-xs font-semibold uppercase tracking-wider text-muted mb-2">
              Active & Revoked Keys
            </h3>
            {loading ? (
              <p className="text-xs text-muted py-3">Loading API keys...</p>
            ) : keys.length === 0 ? (
              <p className="text-xs text-muted py-3">No API keys generated yet.</p>
            ) : (
              <div className="divide-y divide-hair border border-hair rounded-2xl overflow-hidden">
                {keys.map((k) => (
                  <div
                    key={k.id}
                    className="flex items-center justify-between px-4 py-3 bg-panel text-xs gap-3"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="font-medium text-ink">{k.name}</span>
                        <code className="bg-chip px-1.5 py-0.5 rounded text-[11px] font-mono text-muted">
                          {k.key_prefix}
                        </code>
                        {k.revoked_at && (
                          <span className="rounded-full bg-rose-50 text-rose-700 border border-rose-200 px-2 py-0.5 text-[10px] font-medium">
                            Revoked
                          </span>
                        )}
                      </div>
                      <p className="text-[11px] text-faint mt-0.5 tabular-nums">
                        Created {new Date(k.created_at).toLocaleString()}
                        {k.last_used_at
                          ? ` · Last used ${new Date(k.last_used_at).toLocaleString()}`
                          : ' · Never used'}
                      </p>
                    </div>
                    {!k.revoked_at && (
                      <div className="shrink-0">
                        {confirmRevokeId === k.id ? (
                          <div className="flex items-center gap-1.5">
                            <button
                              type="button"
                              onClick={() => handleRevoke(k.id)}
                              className="rounded-lg bg-rose-600 hover:bg-rose-700 text-white px-2.5 py-1 text-[11px] font-medium"
                            >
                              Confirm
                            </button>
                            <button
                              type="button"
                              onClick={() => setConfirmRevokeId(null)}
                              className="rounded-lg border border-hair bg-panel hover:bg-hover text-muted px-2 py-1 text-[11px]"
                            >
                              Cancel
                            </button>
                          </div>
                        ) : (
                          <button
                            type="button"
                            onClick={() => setConfirmRevokeId(k.id)}
                            className="inline-flex items-center gap-1 rounded-lg border border-hair hover:border-rose-200 hover:bg-rose-50 hover:text-rose-700 text-muted px-2.5 py-1.5 transition-colors"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                            <span>Revoke</span>
                          </button>
                        )}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
