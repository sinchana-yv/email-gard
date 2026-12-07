import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  Check,
  Copy,
  Link2,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react'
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

function HashTile({ label, value, muted = false }) {
  const [copied, setCopied] = useState(false)

  const handleCopy = async () => {
    if (!value) return
    await navigator.clipboard.writeText(value)
    setCopied(true)
    setTimeout(() => setCopied(false), 1400)
  }

  return (
    <div className="rounded-xl bg-panel border border-hair p-2.5 flex items-center justify-between gap-2 min-w-0">
      <div className="min-w-0">
        <span className="text-faint block text-[10px] uppercase tracking-wider">{label}</span>
        <span className={`block truncate font-mono text-[11px] ${muted ? 'text-muted' : 'text-ink'}`}>
          {value}
        </span>
      </div>
      <button
        type="button"
        onClick={handleCopy}
        title={`Copy ${label}`}
        className="p-1 rounded-lg hover:bg-hover text-faint hover:text-ink shrink-0 transition-colors"
      >
        {copied ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
      </button>
    </div>
  )
}

/**
 * Tamper-evident SHA-256 Audit Chain ledger with client-side Web Crypto verification,
 * summary telemetry strip, event filtering, and one-click hash copy.
 */
export default function AuditChainView({ accessToken, userId }) {
  const [entries, setEntries] = useState([])
  const [loading, setLoading] = useState(true)
  const [verifying, setVerifying] = useState(false)
  const [chainValid, setChainValid] = useState(true)
  const [verifiedCount, setVerifiedCount] = useState(0)
  const [error, setError] = useState('')
  const [eventFilter, setEventFilter] = useState('all')
  const [query, setQuery] = useState('')

  const verifyEntriesClientSide = useCallback(async (rawEntries) => {
    setVerifying(true)
    try {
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

  const filteredEntries = useMemo(() => {
    const q = query.trim().toLowerCase()
    return entries.filter((e) => {
      if (eventFilter !== 'all' && e.event_type !== eventFilter) return false
      if (!q) return true
      return (
        (e.gmail_message_id || '').toLowerCase().includes(q) ||
        (e.entry_hash || '').toLowerCase().includes(q) ||
        (e.verdict || '').toLowerCase().includes(q)
      )
    })
  }, [entries, eventFilter, query])

  const latestHash = entries[0]?.entry_hash || GENESIS_HASH

  return (
    <div className="flex-1 overflow-y-auto p-6 space-y-5 bg-panel animate-fade-in">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-hair pb-4">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-2xl bg-chip flex items-center justify-center text-brand shadow-sm">
            <Link2 className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-lg font-semibold text-ink tracking-tight">
              Tamper-Evident Audit Chain
            </h2>
            <p className="text-xs text-muted">
              Every scan and manual verdict override is SHA-256 hash-chained (
              <code className="bg-chip px-1 rounded font-mono">prev_hash → entry_hash</code>) in
              Supabase.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2.5">
          <span
            className={`inline-flex items-center gap-1.5 rounded-full border px-3.5 py-1.5 text-xs font-semibold tabular-nums ${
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
                ? `Chain Valid (${verifiedCount}/${entries.length})`
                : `Chain Integrity Broken (${verifiedCount}/${entries.length})`}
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

      {/* Summary Telemetry Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="rounded-2xl border border-hair bg-panel-2 p-3.5">
          <div className="text-[10px] font-semibold uppercase tracking-wider text-faint">
            Total Ledger Blocks
          </div>
          <div className="text-lg font-semibold text-ink tabular-nums mt-0.5">
            {entries.length}
          </div>
        </div>
        <div className="rounded-2xl border border-hair bg-panel-2 p-3.5">
          <div className="text-[10px] font-semibold uppercase tracking-wider text-faint">
            Web Crypto Verified
          </div>
          <div className="text-lg font-semibold text-emerald-700 tabular-nums mt-0.5">
            {verifiedCount}
          </div>
        </div>
        <div className="rounded-2xl border border-hair bg-panel-2 p-3.5">
          <div className="text-[10px] font-semibold uppercase tracking-wider text-faint">
            Chain Status
          </div>
          <div
            className={`text-sm font-semibold mt-1 ${
              chainValid ? 'text-emerald-700' : 'text-rose-700'
            }`}
          >
            {chainValid ? 'Intact · 0 Tampered' : 'Integrity Mismatch'}
          </div>
        </div>
        <div className="rounded-2xl border border-hair bg-panel-2 p-3.5 min-w-0">
          <div className="text-[10px] font-semibold uppercase tracking-wider text-faint">
            Head Hash
          </div>
          <div className="text-xs font-mono text-ink truncate mt-1.5">{latestHash}</div>
        </div>
      </div>

      {/* Filter & Search Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex items-center rounded-full bg-chip p-1 border border-hair text-xs">
          {['all', 'scan', 'feedback'].map((type) => (
            <button
              key={type}
              type="button"
              onClick={() => setEventFilter(type)}
              className={`rounded-full px-3 py-1 font-medium capitalize transition-colors ${
                eventFilter === type ? 'bg-panel text-ink shadow-sm' : 'text-muted hover:text-ink'
              }`}
            >
              {type}
            </button>
          ))}
        </div>

        <div className="relative flex-1 max-w-xs">
          <Search className="w-3.5 h-3.5 text-muted absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter by message ID or hash..."
            className="w-full rounded-full border border-hair bg-panel-2 pl-9 pr-3 py-1.5 text-xs text-ink placeholder:text-muted focus:outline-none focus:border-brand/40"
          />
        </div>
      </div>

      {error && (
        <div className="rounded-2xl border border-rose-200 bg-rose-50 px-4 py-3 text-xs text-rose-800">
          {error}
        </div>
      )}

      {loading ? (
        <div className="py-12 text-center text-xs text-muted">
          Loading & verifying audit ledger...
        </div>
      ) : filteredEntries.length === 0 ? (
        <div className="rounded-2xl border border-hair bg-panel-2 p-8 text-center text-xs text-muted">
          {entries.length === 0
            ? 'No audit chain entries recorded yet. Sync your inbox or run an Attack Lab test to create hash-chained entries.'
            : 'No audit entries match your current filter.'}
        </div>
      ) : (
        <div className="space-y-3">
          {filteredEntries.map((entry) => (
            <div
              key={entry.id}
              className={`rounded-2xl border p-4 text-xs space-y-2.5 transition-colors ${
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
                    className={`rounded-full px-2.5 py-0.5 text-[10px] font-semibold ${
                      entry.clientVerified
                        ? 'bg-emerald-100 text-emerald-800'
                        : 'bg-rose-600 text-white'
                    }`}
                  >
                    {entry.clientVerified ? 'SHA-256 Verified' : 'Hash Mismatch'}
                  </span>
                  <span className="text-[11px] text-faint tabular-nums">
                    {new Date(entry.created_at).toLocaleString()}
                  </span>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
                <HashTile label="entry_hash" value={entry.entry_hash} />
                <HashTile label="prev_hash" value={entry.prev_hash} muted />
                <HashTile label="content_hash" value={entry.content_hash} muted />
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
