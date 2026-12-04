import { useEffect, useState } from 'react'
import { Check, Copy, KeyRound, Plus, Trash2, X } from 'lucide-react'
import { api } from '../lib/api'

export default function ApiKeysModal({ accessToken, selectedEmailId, onClose }) {
  const [keys, setKeys] = useState([])
  const [name, setName] = useState('AI Agent Reader')
  const [loading, setLoading] = useState(true)
  const [creating, setCreating] = useState(false)
  const [newPlainKey, setNewPlainKey] = useState('')
  const [copied, setCopied] = useState(false)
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

  return (
    <div className="fixed inset-0 z-50 bg-black/35 backdrop-blur-[1px] flex items-center justify-center p-4">
      <div className="w-full max-w-2xl bg-panel rounded-3xl border border-hair shadow-panel overflow-hidden">
        <div className="flex items-center justify-between px-6 py-4 border-b border-hair">
          <div className="flex items-center gap-2.5">
            <KeyRound className="w-5 h-5 text-brand" />
            <div>
              <h2 className="text-base font-semibold text-ink">Sanitized Email API Keys</h2>
              <p className="text-xs text-muted">
                Give AI agents read-only access to sanitized email text via{' '}
                <code className="bg-chip px-1 rounded">gg_live_</code> keys.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-full hover:bg-hover text-muted"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="p-6 space-y-5 max-h-[80vh] overflow-y-auto">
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
              className="inline-flex items-center gap-1.5 rounded-xl bg-brand hover:bg-blue-700 text-white text-sm font-medium px-4 py-2 transition-colors disabled:opacity-60"
            >
              <Plus className="w-4 h-4" />
              <span>{creating ? 'Generating...' : 'Generate Key'}</span>
            </button>
          </form>

          {newPlainKey && (
            <div className="rounded-2xl border border-emerald-200 bg-emerald-50 p-4 space-y-2">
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
              <code className="block text-xs font-mono text-emerald-950 break-all bg-white/80 rounded-lg p-2 border border-emerald-200">
                {newPlainKey}
              </code>
            </div>
          )}

          <div className="rounded-2xl border border-hair bg-panel-2 p-3.5 space-y-1.5">
            <p className="text-xs font-medium text-ink">Agent Endpoint Usage</p>
            <pre className="text-[11px] font-mono text-muted overflow-x-auto whitespace-pre-wrap break-all">
              {`curl -H "Authorization: Bearer ${newPlainKey || 'gg_live_...'}" \\\n  "${api.baseUrl}/api/v1/email/${sampleEmailId}/sanitized"`}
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
                    className="flex items-center justify-between px-4 py-3 bg-panel text-xs"
                  >
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-medium text-ink">{k.name}</span>
                        <code className="bg-chip px-1.5 py-0.5 rounded text-[11px] text-muted">
                          {k.key_prefix}
                        </code>
                        {k.revoked_at && (
                          <span className="rounded-full bg-rose-50 text-rose-700 border border-rose-200 px-2 py-0.5 text-[10px] font-medium">
                            Revoked
                          </span>
                        )}
                      </div>
                      <p className="text-[11px] text-faint mt-0.5">
                        Created {new Date(k.created_at).toLocaleString()}
                        {k.last_used_at
                          ? ` · Last used ${new Date(k.last_used_at).toLocaleString()}`
                          : ' · Never used'}
                      </p>
                    </div>
                    {!k.revoked_at && (
                      <button
                        type="button"
                        onClick={() => handleRevoke(k.id)}
                        className="inline-flex items-center gap-1 rounded-lg border border-hair hover:border-rose-200 hover:bg-rose-50 hover:text-rose-700 text-muted px-2.5 py-1.5 transition-colors"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                        <span>Revoke</span>
                      </button>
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
