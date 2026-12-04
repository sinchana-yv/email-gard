import { useCallback, useEffect, useState } from 'react'
import { Link2, RefreshCw, ShieldAlert, ShieldCheck } from 'lucide-react'
import { api } from '../lib/api'
import { supabase } from '../lib/supabase'
import VerdictPill from './VerdictPill'

const GENESIS_HASH = '0'.repeat(64)

async function sha256Hex(text) {
  const data = new TextEncoder().encode(text)
  const digest = await window.crypto.subtle.digest('SHA-256', data)
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
}

function canonicalIso(ts) {
  const d = new Date(ts)
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z')
}

export default function AuditChainView({ accessToken, userId }) {
  const [entries, setEntries] = useState([])
  const [loading, setLoading] = useState(true)
  const [verifying, setVerifying] = useState(false)
  const [chainValid, setChainValid] = useState(true)
  const [verifiedCount, setVerifiedCount] = useState(0)
  const [error, setError] = useState('')

  const verifyEntriesClientSide = useCallback(async (rawEntries) => {
    setVerifying(true)
    try {
      // Chronological order (oldest -> newest) for hash-link verification
      const asc = [...rawEntries].sort(
        (a, b) => new Date(a.created_at).getTime() - new Date(b.created_at).getTime()
      )
      let expectedPrev = GENESIS_HASH
      let validCount = 0
      let allValid = true
      const verifiedMap = new Map()

      for (const row of asc) {
        const canonicalPayload = [
          row.user_id,
          row.gmail_message_id,
          row.event_type,
          row.verdict,
          Number(row.final_score).toFixed(4),
          row.content_hash,
          row.prev_hash,
          canonicalIso(row.created_at),
        ].join('|')

        const recomputed = await sha256Hex(canonicalPayload)
        const ok = row.prev_hash === expectedPrev && row.entry_hash === recomputed
        if (ok) validCount += 1
        else allValid = false
        verifiedMap.set(row.id, ok)
        expectedPrev = row.entry_hash
      }

      setEntries(
        rawEntries.map((r) => ({
          ...r,
          clientVerified: verifiedMap.get(r.id) ?? Boolean(r.verified),
        }))
      )
      setVerifiedCount(validCount)
      setChainValid(allValid)
    } finally {
      setVerifying(false)
    }
  }, [])

  const loadAuditChain = useCallback(async () => {
    setLoading(true)
    setError('')
    try {
      // Query Supabase audit_chain directly (and fall back to backend endpoint if needed)
      const { data, error: sbErr } = await supabase
        .from('audit_chain')
        .select('*')
        .eq('user_id', userId)
        .order('created_at', { ascending: false })
        .limit(100)

      if (sbErr) {
        const res = await api.getAuditChain(accessToken)
        await verifyEntriesClientSide(res.entries || [])
      } else {
        await verifyEntriesClientSide(data || [])
      }
    } catch (err) {
      setError(err.message || 'Failed to load audit chain.')
    } finally {
      setLoading(false)
    }
  }, [accessToken, userId, verifyEntriesClientSide])

  useEffect(() => {
    loadAuditChain()
  }, [loadAuditChain])

  return (
    <div className="flex-1 overflow-y-auto p-6 space-y-5 bg-panel">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-hair pb-4">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-2xl bg-chip flex items-center justify-center text-brand">
            <Link2 className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-lg font-semibold text-ink">Tamper-Evident Audit Chain</h2>
            <p className="text-xs text-muted">
              Every scan and manual verdict override is SHA-256 hash-chained (
              <code className="bg-chip px-1 rounded">prev_hash → entry_hash</code>) in Supabase.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2.5">
          <span
            className={`inline-flex items-center gap-1.5 rounded-full border px-3.5 py-1.5 text-xs font-semibold ${
              chainValid
                ? 'bg-emerald-50 text-emerald-800 border-emerald-200'
                : 'bg-rose-50 text-rose-800 border-rose-200'
            }`}
          >
            {chainValid ? (
              <ShieldCheck className="w-4 h-4 text-emerald-600" />
            ) : (
              <ShieldAlert className="w-4 h-4 text-rose-600" />
            )}
            <span>
              {verifying
                ? 'Verifying SHA-256 Chain...'
                : chainValid
                ? `Verify Chain Integrity: Valid (${verifiedCount}/${entries.length})`
                : `Chain Integrity Broken (${verifiedCount}/${entries.length} valid)`}
            </span>
          </span>

          <button
            type="button"
            onClick={loadAuditChain}
            disabled={loading || verifying}
            className="inline-flex items-center gap-1.5 rounded-full border border-hair bg-panel-2 hover:bg-hover px-3.5 py-1.5 text-xs font-medium text-ink transition-colors disabled:opacity-60"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-brand ${loading ? 'animate-spin' : ''}`} />
            <span>Re-Verify</span>
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-2xl border border-rose-200 bg-rose-50 px-4 py-3 text-xs text-rose-800">
          {error}
        </div>
      )}

      {loading ? (
        <div className="py-12 text-center text-xs text-muted">Loading & verifying audit ledger...</div>
      ) : entries.length === 0 ? (
        <div className="rounded-2xl border border-hair bg-panel-2 p-8 text-center text-xs text-muted">
          No audit chain entries recorded yet. Sync your inbox or run an Attack Lab test to create
          hash-chained entries.
        </div>
      ) : (
        <div className="space-y-2.5">
          {entries.map((entry) => (
            <div
              key={entry.id}
              className={`rounded-2xl border p-4 text-xs space-y-2 ${
                entry.clientVerified
                  ? 'border-hair bg-panel-2'
                  : 'border-rose-300 bg-rose-50/70'
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="rounded-full bg-chip px-2.5 py-0.5 text-[11px] font-semibold text-ink uppercase">
                    {entry.event_type}
                  </span>
                  <VerdictPill verdict={entry.verdict} score={entry.final_score} size="md" />
                  <span className="text-[11px] text-muted font-mono">
                    msg: {entry.gmail_message_id}
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <span
                    className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                      entry.clientVerified
                        ? 'bg-emerald-100 text-emerald-800'
                        : 'bg-rose-600 text-white'
                    }`}
                  >
                    {entry.clientVerified ? 'SHA-256 Verified' : 'Hash Mismatch'}
                  </span>
                  <span className="text-[11px] text-faint">
                    {new Date(entry.created_at).toLocaleString()}
                  </span>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-2 font-mono text-[11px]">
                <div className="rounded-xl bg-panel border border-hair p-2 truncate">
                  <span className="text-faint block text-[10px] uppercase">entry_hash</span>
                  <span className="text-ink">{entry.entry_hash}</span>
                </div>
                <div className="rounded-xl bg-panel border border-hair p-2 truncate">
                  <span className="text-faint block text-[10px] uppercase">prev_hash</span>
                  <span className="text-muted">{entry.prev_hash}</span>
                </div>
                <div className="rounded-xl bg-panel border border-hair p-2 truncate">
                  <span className="text-faint block text-[10px] uppercase">content_hash</span>
                  <span className="text-muted">{entry.content_hash}</span>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
