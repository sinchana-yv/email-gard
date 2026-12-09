import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  AlertTriangle,
  CheckCircle2,
  FlaskConical,
  Inbox,
  KeyRound,
  Link2,
  LogOut,
  Menu,
  Paperclip,
  RefreshCw,
  Search,
  Send,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  Sparkles,
  X,
} from 'lucide-react'
import ApiKeysModal from './components/ApiKeysModal'
import AttackLabView from './components/AttackLabView'
import AuditChainView from './components/AuditChainView'
import LoginScreen from './components/LoginScreen'
import ReadingPane from './components/ReadingPane'
import VerdictPill from './components/VerdictPill'
import { api } from './lib/api'
import { supabase } from './lib/supabase'

const MAIL_FOLDERS = [
  { id: 'INBOX', label: 'Inbox', Icon: Inbox },
  { id: 'BLOCKED', label: 'Blocked (AI-Guard)', Icon: ShieldX },
  { id: 'SUSPICIOUS', label: 'Suspicious', Icon: ShieldAlert },
  { id: 'SENT', label: 'Sent', Icon: Send },
]

const SECURITY_TABS = [
  { id: 'ATTACK_LAB', label: 'Attack Lab', Icon: FlaskConical },
  { id: 'AUDIT_CHAIN', label: 'Audit Chain', Icon: Link2 },
]

const VERDICT_FILTERS = [
  { id: 'all', label: 'All' },
  { id: 'blocked', label: 'Blocked' },
  { id: 'suspicious', label: 'Suspicious' },
  { id: 'clean', label: 'Clean' },
]

const AVATAR_TONES = [
  'bg-blue-100 text-blue-700',
  'bg-indigo-100 text-indigo-700',
  'bg-emerald-100 text-emerald-700',
  'bg-violet-100 text-violet-700',
  'bg-sky-100 text-sky-700',
  'bg-teal-100 text-teal-700',
]

function formatSenderName(rawSender) {
  if (!rawSender) return 'Unknown'
  const match = rawSender.match(/^"?([^"<]+)"?\s*</)
  if (match && match[1].trim()) return match[1].trim()
  return rawSender.replace(/[<>]/g, '').trim()
}

function getSenderInitials(name) {
  const clean = (name || 'U').trim()
  const parts = clean.split(/\s+/).filter(Boolean)
  if (parts.length >= 2) return `${parts[0][0]}${parts[1][0]}`.toUpperCase()
  return clean.slice(0, 2).toUpperCase()
}

function getAvatarTone(seed) {
  let hash = 0
  for (let i = 0; i < (seed || '').length; i += 1) {
    hash = (hash * 31 + seed.charCodeAt(i)) | 0
  }
  return AVATAR_TONES[Math.abs(hash) % AVATAR_TONES.length]
}

function formatTimestamp(ts) {
  if (!ts) return ''
  const date = new Date(ts)
  if (Number.isNaN(date.getTime())) return ''
  const now = new Date()
  const sameDay =
    date.getFullYear() === now.getFullYear() &&
    date.getMonth() === now.getMonth() &&
    date.getDate() === now.getDate()
  if (sameDay) {
    return date.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })
  }
  return date.toLocaleDateString([], { month: 'short', day: 'numeric' })
}

/**
 * Root application shell for Gmail Guard with 3-pane mailbox, Security Suite,
 * Supabase Realtime updates, keyboard navigation, and toast notifications.
 */
export default function App() {
  const [session, setSession] = useState(null)
  const [authReady, setAuthReady] = useState(false)

  const [folder, setFolder] = useState('INBOX')
  const [verdictFilter, setVerdictFilter] = useState('all')
  const [searchQuery, setSearchQuery] = useState('')
  const [messages, setMessages] = useState([])
  const [counts, setCounts] = useState({
    inbox: 0,
    unread: 0,
    blocked: 0,
    suspicious: 0,
    sent: 0,
  })
  const [loadingList, setLoadingList] = useState(false)
  const [syncing, setSyncing] = useState(false)
  const [bannerError, setBannerError] = useState('')
  const [toast, setToast] = useState(null)

  const [selectedMsgId, setSelectedMsgId] = useState(null)
  const [detail, setDetail] = useState(null)
  const [loadingDetail, setLoadingDetail] = useState(false)
  const [detailError, setDetailError] = useState('')
  const [feedbackLoading, setFeedbackLoading] = useState(false)
  const [showApiKeys, setShowApiKeys] = useState(false)
  const [mobileNavOpen, setMobileNavOpen] = useState(false)

  const connectedUserRef = useRef(null)
  const searchInputRef = useRef(null)
  const toastTimerRef = useRef(null)
  const detailCacheRef = useRef(new Map())
  const folderCacheRef = useRef(new Map())
  const selectedMsgIdRef = useRef(null)
  const isMailFolder = MAIL_FOLDERS.some((f) => f.id === folder)

  const showToast = useCallback((message, tone = 'info') => {
    if (toastTimerRef.current) clearTimeout(toastTimerRef.current)
    setToast({ message, tone, id: Date.now() })
    toastTimerRef.current = setTimeout(() => {
      setToast(null)
    }, 3200)
  }, [])

  useEffect(() => {
    supabase.auth.getSession().then(({ data }) => {
      setSession(data.session ?? null)
      setAuthReady(true)
    })

    const {
      data: { subscription },
    } = supabase.auth.onAuthStateChange((_event, nextSession) => {
      setSession(nextSession ?? null)
      setAuthReady(true)
    })

    return () => {
      subscription.unsubscribe()
      if (toastTimerRef.current) clearTimeout(toastTimerRef.current)
    }
  }, [])

  const fetchMessages = useCallback(
    async (targetFolder = folder) => {
      if (!session?.access_token) return
      if (!MAIL_FOLDERS.some((f) => f.id === targetFolder)) return
      const cached = folderCacheRef.current.get(targetFolder)
      if (cached) {
        setMessages(cached.messages || [])
        if (cached.counts) setCounts(cached.counts)
      } else {
        setLoadingList(true)
      }
      setBannerError('')
      try {
        const data = await api.getMessages(session.access_token, targetFolder)
        folderCacheRef.current.set(targetFolder, data)
        setMessages(data.messages || [])
        if (data.counts) setCounts(data.counts)
      } catch (err) {
        setBannerError(err.message || 'Failed to load Gmail messages.')
      } finally {
        setLoadingList(false)
      }
    },
    [session?.access_token, folder]
  )

  useEffect(() => {
    if (!session?.access_token || !session?.user?.id) {
      connectedUserRef.current = null
      return
    }

    const sessionKey = `gg_connected_${session.user.id}`
    const alreadyConnected = sessionStorage.getItem(sessionKey)

    const initConnection = async () => {
      try {
        if (session.provider_refresh_token || !alreadyConnected) {
          setSyncing(true)
          await api.connectGmail(
            session.access_token,
            session.provider_refresh_token || null
          )
          sessionStorage.setItem(sessionKey, '1')
        }
      } catch (err) {
        setBannerError(err.message || 'Could not connect Gmail account.')
      } finally {
        setSyncing(false)
        await fetchMessages('INBOX')
      }
    }

    if (connectedUserRef.current !== session.user.id) {
      connectedUserRef.current = session.user.id
      initConnection()
    }
  }, [session?.access_token, session?.user?.id, session?.provider_refresh_token, fetchMessages])

  useEffect(() => {
    setVerdictFilter('all')
    if (
      session?.access_token &&
      connectedUserRef.current === session?.user?.id &&
      isMailFolder
    ) {
      fetchMessages(folder)
    }
  }, [folder, isMailFolder])

  // Subscribe to Supabase Realtime scan_results (in-place updates)
  useEffect(() => {
    if (!session?.user?.id || !session?.access_token) return

    const channel = supabase
      .channel(`scan_results_${session.user.id}`)
      .on(
        'postgres_changes',
        {
          event: '*',
          schema: 'public',
          table: 'scan_results',
          filter: `user_id=eq.${session.user.id}`,
        },
        (payload) => {
          const row = payload.new
          const oldRow = payload.old
          if (!row) return

          setMessages((prev) => {
            const idx = prev.findIndex(
              (m) => m.gmail_message_id === row.gmail_message_id
            )
            const mapped = {
              id: row.id,
              gmail_message_id: row.gmail_message_id,
              thread_id: row.thread_id,
              subject: row.subject || '(No subject)',
              sender: row.sender || '',
              snippet: row.snippet || '',
              timestamp: row.received_at,
              is_unread: Boolean(row.is_unread),
              verdict: row.verdict,
              final_score: row.final_score,
              hidden_ratio: row.hidden_ratio,
              techniques_found: row.techniques_found || [],
              owasp_tactics: row.signal_breakdown?.owasp_tactics || [],
              has_attachments: Boolean(row.has_attachments),
              labels: idx >= 0 ? prev[idx].labels : [],
            }

            if (idx >= 0) {
              const copy = [...prev]
              copy[idx] = mapped
              return copy
            }
            if (
              (folder === 'INBOX' && row.folder === 'INBOX') ||
              (folder === 'SENT' && row.folder === 'SENT') ||
              (folder === 'BLOCKED' && row.verdict === 'blocked') ||
              (folder === 'SUSPICIOUS' && row.verdict === 'suspicious')
            ) {
              return [mapped, ...prev]
            }
            return prev
          })

          if (payload.eventType === 'INSERT') {
            setCounts((prev) => ({
              ...prev,
              inbox: prev.inbox + (row.folder === 'INBOX' ? 1 : 0),
              sent: prev.sent + (row.folder === 'SENT' ? 1 : 0),
              unread: prev.unread + (row.is_unread ? 1 : 0),
              blocked: prev.blocked + (row.verdict === 'blocked' ? 1 : 0),
              suspicious: prev.suspicious + (row.verdict === 'suspicious' ? 1 : 0),
            }))
          } else if (payload.eventType === 'UPDATE' && oldRow?.verdict !== row.verdict) {
            setCounts((prev) => ({
              ...prev,
              blocked:
                prev.blocked +
                (row.verdict === 'blocked' ? 1 : 0) -
                (oldRow?.verdict === 'blocked' ? 1 : 0),
              suspicious:
                prev.suspicious +
                (row.verdict === 'suspicious' ? 1 : 0) -
                (oldRow?.verdict === 'suspicious' ? 1 : 0),
            }))
          }
        }
      )
      .subscribe()

    return () => {
      supabase.removeChannel(channel)
    }
  }, [session?.user?.id, session?.access_token, folder])

  const handleSelectMessage = useCallback(
    async (msg) => {
      const msgId = msg.gmail_message_id
      selectedMsgIdRef.current = msgId
      setSelectedMsgId(msgId)
      setDetailError('')

      const cached = detailCacheRef.current.get(msgId)
      if (cached) {
        setDetail(cached)
        setLoadingDetail(false)
        return
      }

      setLoadingDetail(true)
      try {
        const data = await api.getMessageDetail(session.access_token, msgId)
        if (detailCacheRef.current.size >= 100) {
          detailCacheRef.current.clear()
        }
        detailCacheRef.current.set(msgId, data)
        if (selectedMsgIdRef.current === msgId) {
          setDetail(data)
        }
      } catch (err) {
        if (selectedMsgIdRef.current === msgId) {
          setDetailError(err.message || 'Failed to load email detail.')
        }
      } finally {
        if (selectedMsgIdRef.current === msgId) {
          setLoadingDetail(false)
        }
      }
    },
    [session?.access_token]
  )

  const handleOpenMessageFromLab = async (gmailMessageId) => {
    setFolder('INBOX')
    await handleSelectMessage({ gmail_message_id: gmailMessageId })
  }

  const handleSyncNow = async (full = false) => {
    if (!session?.access_token || syncing) return
    setSyncing(true)
    setBannerError('')
    try {
      await api.syncMailbox(session.access_token, full)
      folderCacheRef.current.clear()
      if (full) detailCacheRef.current.clear()
      if (isMailFolder) {
        await fetchMessages(folder)
      }
      showToast(full ? 'Full mailbox rescan complete' : 'Mailbox synced with Gmail', 'success')
    } catch (err) {
      setBannerError(err.message || 'Sync failed.')
    } finally {
      setSyncing(false)
    }
  }

  const handleFeedback = async (scanId, action, notes = '') => {
    if (!session?.access_token || !scanId) return
    setFeedbackLoading(true)
    setBannerError('')
    try {
      const res = await api.submitFeedback(session.access_token, scanId, action, notes)
      detailCacheRef.current.delete(res.gmail_message_id)
      folderCacheRef.current.clear()
      setDetail((prev) =>
        prev
          ? {
              ...prev,
              scan: {
                ...(prev.scan || {}),
                verdict: res.verdict,
              },
            }
          : prev
      )
      setMessages((prev) =>
        prev.map((m) =>
          m.gmail_message_id === res.gmail_message_id
            ? { ...m, verdict: res.verdict }
            : m
        )
      )
      showToast(
        action === 'mark_safe'
          ? 'Marked as Safe & synced to Gmail'
          : 'Confirmed Attack & applied AI-Guard/Blocked label',
        action === 'mark_safe' ? 'success' : 'warning'
      )
      await fetchMessages(folder)
    } catch (err) {
      setBannerError(err.message || 'Failed to update verdict.')
    } finally {
      setFeedbackLoading(false)
    }
  }

  const handleSignOut = async () => {
    if (session?.user?.id) {
      sessionStorage.removeItem(`gg_connected_${session.user.id}`)
    }
    detailCacheRef.current.clear()
    folderCacheRef.current.clear()
    await supabase.auth.signOut()
    setMessages([])
    setDetail(null)
    setSelectedMsgId(null)
  }

  const filteredMessages = useMemo(() => {
    const q = searchQuery.trim().toLowerCase()
    return messages.filter((m) => {
      if (verdictFilter !== 'all' && m.verdict !== verdictFilter) return false
      if (!q) return true
      return (
        (m.subject || '').toLowerCase().includes(q) ||
        (m.sender || '').toLowerCase().includes(q) ||
        (m.snippet || '').toLowerCase().includes(q) ||
        (m.verdict || '').toLowerCase().includes(q) ||
        (m.techniques_found || []).some((t) => t.toLowerCase().includes(q))
      )
    })
  }, [messages, searchQuery, verdictFilter])

  // Keyboard shortcuts: '/' focuses search, 'j'/'k' or ArrowDown/ArrowUp navigates messages
  useEffect(() => {
    const onKeyDown = (e) => {
      const tag = document.activeElement?.tagName?.toLowerCase()
      const isTyping = tag === 'input' || tag === 'textarea' || tag === 'select'

      if (e.key === '/' && !isTyping) {
        e.preventDefault()
        searchInputRef.current?.focus()
        return
      }
      if (e.key === 'Escape') {
        if (showApiKeys) {
          setShowApiKeys(false)
          return
        }
        if (document.activeElement === searchInputRef.current) {
          searchInputRef.current.blur()
        }
        return
      }
      if (!isTyping && isMailFolder && filteredMessages.length > 0) {
        if (e.key === 'j' || e.key === 'ArrowDown') {
          e.preventDefault()
          const curIdx = filteredMessages.findIndex((m) => m.gmail_message_id === selectedMsgId)
          const next = filteredMessages[Math.min(filteredMessages.length - 1, curIdx + 1)]
          if (next) handleSelectMessage(next)
        } else if (e.key === 'k' || e.key === 'ArrowUp') {
          e.preventDefault()
          const curIdx = filteredMessages.findIndex((m) => m.gmail_message_id === selectedMsgId)
          const prevIdx = curIdx <= 0 ? 0 : curIdx - 1
          const prevMsg = filteredMessages[prevIdx]
          if (prevMsg) handleSelectMessage(prevMsg)
        }
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [filteredMessages, handleSelectMessage, isMailFolder, selectedMsgId, showApiKeys])

  if (!authReady) {
    return (
      <div className="min-h-screen bg-canvas flex flex-col items-center justify-center gap-3 text-sm text-muted">
        <div className="w-10 h-10 rounded-2xl bg-gradient-to-br from-brand to-blue-700 flex items-center justify-center text-white shadow-glow animate-pulse">
          <ShieldCheck className="w-5 h-5" />
        </div>
        <span>Initializing Gmail Guard...</span>
      </div>
    )
  }

  if (!session) {
    return <LoginScreen />
  }

  const userEmail = session.user?.email || ''
  const avatarUrl = session.user?.user_metadata?.avatar_url
  const userInitial = (userEmail[0] || 'U').toUpperCase()

  const folderCount = (id) => {
    if (id === 'INBOX') return counts.unread || counts.inbox
    if (id === 'BLOCKED') return counts.blocked
    if (id === 'SUSPICIOUS') return counts.suspicious
    if (id === 'SENT') return counts.sent
    return 0
  }

  const totalScanned = Math.max(1, counts.inbox + counts.sent)
  const blockedPct = Math.min(100, Math.round((counts.blocked / totalScanned) * 100))
  const suspiciousPct = Math.min(100 - blockedPct, Math.round((counts.suspicious / totalScanned) * 100))
  const cleanPct = Math.max(0, 100 - blockedPct - suspiciousPct)

  const sidebarContent = (
    <div className="flex flex-col justify-between h-full py-1">
      <div className="space-y-4">
        <nav className="space-y-1">
          {MAIL_FOLDERS.map(({ id, label, Icon }) => {
            const active = folder === id
            const count = folderCount(id)
            return (
              <button
                key={id}
                type="button"
                onClick={() => {
                  setFolder(id)
                  setMobileNavOpen(false)
                }}
                className={`w-full flex items-center justify-between rounded-full px-4 py-2.5 text-sm transition-all ${
                  active
                    ? 'bg-activeNav font-semibold text-ink shadow-sm'
                    : 'text-ink/85 hover:bg-hover-strong font-medium'
                }`}
              >
                <span className="flex items-center gap-3 truncate">
                  <Icon
                    className={`w-4 h-4 shrink-0 ${
                      id === 'BLOCKED'
                        ? 'text-rose-600'
                        : id === 'SUSPICIOUS'
                        ? 'text-amber-600'
                        : active
                        ? 'text-brand'
                        : 'text-muted'
                    }`}
                  />
                  <span className="truncate">{label}</span>
                </span>
                {count > 0 && (
                  <span
                    className={`text-xs px-2 py-0.5 rounded-full font-semibold tabular-nums ${
                      id === 'BLOCKED'
                        ? 'bg-rose-100 text-rose-700'
                        : id === 'SUSPICIOUS'
                        ? 'bg-amber-100 text-amber-800'
                        : 'text-ink'
                    }`}
                  >
                    {count}
                  </span>
                )}
              </button>
            )
          })}
        </nav>

        <div className="pt-3 border-t border-hair space-y-1">
          <div className="px-4 pb-1 text-[10px] font-semibold uppercase tracking-wider text-faint">
            Security Suite
          </div>
          {SECURITY_TABS.map(({ id, label, Icon }) => {
            const active = folder === id
            return (
              <button
                key={id}
                type="button"
                onClick={() => {
                  setFolder(id)
                  setMobileNavOpen(false)
                }}
                className={`w-full flex items-center gap-3 rounded-full px-4 py-2.5 text-sm transition-all ${
                  active
                    ? 'bg-activeNav font-semibold text-ink shadow-sm'
                    : 'text-ink/85 hover:bg-hover-strong font-medium'
                }`}
              >
                <Icon className={`w-4 h-4 shrink-0 ${active ? 'text-brand' : 'text-muted'}`} />
                <span className="truncate">{label}</span>
              </button>
            )
          })}
        </div>

        {/* Context-Aware Security Posture Widget */}
        <div className="mx-1 rounded-2xl glass-surface border border-white/70 p-3.5 shadow-sm space-y-2.5">
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-semibold text-ink flex items-center gap-1.5">
              <Sparkles className="w-3.5 h-3.5 text-brand" />
              <span>Firewall Posture</span>
            </span>
            <span className="text-[11px] font-semibold text-emerald-700 tabular-nums">
              {cleanPct}% Clean
            </span>
          </div>
          <div className="w-full h-1.5 rounded-full bg-chip overflow-hidden flex">
            <div className="bg-emerald-500 h-full transition-all duration-500" style={{ width: `${cleanPct}%` }} />
            <div className="bg-amber-500 h-full transition-all duration-500" style={{ width: `${suspiciousPct}%` }} />
            <div className="bg-rose-500 h-full transition-all duration-500" style={{ width: `${blockedPct}%` }} />
          </div>
          <div className="flex items-center justify-between text-[10px] text-muted tabular-nums">
            <span>{counts.blocked} blocked</span>
            <span>{counts.suspicious} flagged</span>
            <span>{counts.inbox + counts.sent} total</span>
          </div>
        </div>
      </div>

      <div className="space-y-2.5 pt-4 border-t border-hair">
        <button
          type="button"
          onClick={() => {
            setShowApiKeys(true)
            setMobileNavOpen(false)
          }}
          className="w-full flex items-center justify-between rounded-2xl glass-surface liquid-glass-interactive border border-white/70 hover:border-brand/40 px-4 py-2.5 text-xs font-medium text-ink"
        >
          <span className="flex items-center gap-2.5">
            <KeyRound className="w-4 h-4 text-brand" />
            <span>API Keys (Agent Access)</span>
          </span>
          <span className="text-[10px] font-mono text-muted bg-chip px-1.5 py-0.5 rounded">
            gg_live
          </span>
        </button>
        <div className="px-2 flex items-center justify-between text-[11px] text-faint">
          <span>Zero raw body storage</span>
          <span className="font-mono text-[10px]">j/k · /</span>
        </div>
      </div>
    </div>
  )

  return (
    <div className="h-screen flex flex-col bg-canvas text-ink overflow-hidden">
      {/* Top Header */}
      <header className="h-16 shrink-0 px-4 flex items-center justify-between gap-3 border-b border-hair/80 glass-subtle z-20">
        <div className="flex items-center gap-3 min-w-0 lg:min-w-[228px]">
          <button
            type="button"
            onClick={() => setMobileNavOpen((v) => !v)}
            className="lg:hidden p-2 rounded-xl hover:bg-hover text-muted"
            aria-label="Toggle navigation"
          >
            <Menu className="w-5 h-5" />
          </button>
          <div className="w-9 h-9 rounded-xl bg-gradient-to-br from-brand to-blue-700 flex items-center justify-center text-white shadow-glow shrink-0">
            <ShieldCheck className="w-5 h-5" />
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <span className="text-base font-semibold tracking-tight text-ink truncate">
                Gmail Guard
              </span>
              <span className="hidden sm:inline-flex items-center gap-1 rounded-full bg-emerald-50 border border-emerald-200/80 px-2 py-0.5 text-[10px] font-medium text-emerald-700">
                <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-pulse" />
                Live 4s
              </span>
            </div>
          </div>
        </div>

        {/* Live Search Bar */}
        <div className="flex-1 max-w-2xl">
          <div className="relative flex items-center">
            <Search className="w-4 h-4 text-muted absolute left-4 pointer-events-none" />
            <input
              ref={searchInputRef}
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search sender, subject, technique, or verdict..."
              className="w-full rounded-full bg-searchbg/90 border border-transparent focus:bg-panel focus:border-brand/30 focus:shadow-sm pl-11 pr-16 py-2 text-sm text-ink placeholder:text-muted focus:outline-none transition-all"
            />
            {searchQuery ? (
              <button
                type="button"
                onClick={() => setSearchQuery('')}
                className="absolute right-3 p-1 rounded-full hover:bg-hover text-muted"
                aria-label="Clear search"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            ) : (
              <kbd className="hidden sm:inline-block absolute right-3.5 rounded-md border border-hair bg-panel/80 px-1.5 py-0.5 text-[10px] font-mono text-faint pointer-events-none">
                /
              </kbd>
            )}
          </div>
        </div>

        {/* Sync Now & User Profile */}
        <div className="flex items-center gap-2.5">
          <button
            type="button"
            onClick={() => handleSyncNow(false)}
            disabled={syncing}
            title="Sync latest changes from Gmail"
            className="inline-flex items-center gap-1.5 rounded-full glass-surface liquid-glass-interactive border border-white/70 hover:border-brand/30 px-3.5 py-2 text-xs font-medium text-ink disabled:opacity-60"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-brand ${syncing ? 'animate-spin' : ''}`} />
            <span className="hidden sm:inline">{syncing ? 'Syncing...' : 'Sync Now'}</span>
          </button>

          <div className="flex items-center gap-2 pl-2 border-l border-hair">
            {avatarUrl ? (
              <img
                src={avatarUrl}
                alt={userEmail}
                referrerPolicy="no-referrer"
                className="w-8 h-8 rounded-full border border-hair object-cover"
              />
            ) : (
              <div className="w-8 h-8 rounded-full bg-brand text-white text-xs font-semibold flex items-center justify-center">
                {userInitial}
              </div>
            )}
            <span className="hidden xl:inline text-xs text-muted max-w-[160px] truncate">
              {userEmail}
            </span>
            <button
              type="button"
              onClick={handleSignOut}
              title="Sign Out"
              className="inline-flex items-center gap-1 rounded-full hover:bg-hover px-2.5 py-1.5 text-xs text-muted hover:text-ink transition-colors"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span className="hidden md:inline">Sign Out</span>
            </button>
          </div>
        </div>
      </header>

      {bannerError && (
        <div className="bg-amber-50 border-b border-amber-200 px-5 py-2 text-xs text-amber-900 flex items-center justify-between gap-3 animate-fade-in">
          <div className="flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0 text-amber-700" />
            <span>{bannerError}</span>
          </div>
          <button
            type="button"
            onClick={() => setBannerError('')}
            className="text-amber-800 hover:underline font-medium"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* 3-Pane Gmail Body */}
      <div className="relative flex-1 flex min-h-0 p-3 pt-2.5 gap-3 overflow-hidden">
        {/* Mobile Sidebar Drawer */}
        {mobileNavOpen && (
          <div
            className="fixed inset-0 z-40 bg-black/30 backdrop-blur-xs lg:hidden"
            onClick={() => setMobileNavOpen(false)}
          >
            <aside
              className="w-72 h-full bg-canvas p-4 shadow-float border-r border-hair"
              onClick={(e) => e.stopPropagation()}
            >
              {sidebarContent}
            </aside>
          </div>
        )}

        {/* Desktop Left Sidebar */}
        <aside className="hidden lg:block w-60 shrink-0">{sidebarContent}</aside>

        {/* Main Panel: Mailbox OR Attack Lab OR Audit Chain */}
        <main className="flex-1 flex min-w-0 bg-panel rounded-3xl border border-hair shadow-panel overflow-hidden">
          {folder === 'ATTACK_LAB' ? (
            <AttackLabView
              accessToken={session.access_token}
              onOpenMessage={handleOpenMessageFromLab}
            />
          ) : folder === 'AUDIT_CHAIN' ? (
            <AuditChainView
              accessToken={session.access_token}
              userId={session.user.id}
            />
          ) : (
            <>
              {/* Center Message List */}
              <section
                className={`${
                  selectedMsgId ? 'hidden md:flex' : 'flex'
                } w-full md:w-[360px] xl:w-[410px] shrink-0 border-r border-hair flex-col min-h-0`}
              >
                <div className="px-4 py-3 border-b border-hair bg-panel-2 space-y-2.5">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold uppercase tracking-wider text-muted">
                      {MAIL_FOLDERS.find((f) => f.id === folder)?.label || folder}
                    </span>
                    <span className="text-xs text-muted tabular-nums">
                      {filteredMessages.length} messages
                    </span>
                  </div>

                  {(folder === 'INBOX' || folder === 'SENT') && (
                    <div className="flex items-center gap-1 overflow-x-auto pb-0.5">
                      {VERDICT_FILTERS.map((vf) => {
                        const active = verdictFilter === vf.id
                        return (
                          <button
                            key={vf.id}
                            type="button"
                            onClick={() => setVerdictFilter(vf.id)}
                            className={`rounded-full px-2.5 py-1 text-[11px] font-medium transition-all whitespace-nowrap ${
                              active
                                ? 'bg-brand text-white shadow-sm'
                                : 'bg-chip/80 text-muted hover:text-ink hover:bg-hover-strong'
                            }`}
                          >
                            {vf.label}
                          </button>
                        )
                      })}
                    </div>
                  )}
                </div>

                <div className="flex-1 overflow-y-auto divide-y divide-hair/80">
                  {loadingList && filteredMessages.length === 0 ? (
                    <div className="p-4 space-y-3">
                      {[1, 2, 3, 4, 5].map((n) => (
                        <div
                          key={n}
                          className="rounded-2xl border border-hair/60 p-3.5 space-y-2 animate-pulse bg-panel-2/60"
                        >
                          <div className="flex items-center justify-between">
                            <div className="h-3 w-28 bg-chip rounded-full" />
                            <div className="h-3 w-12 bg-chip rounded-full" />
                          </div>
                          <div className="h-3.5 w-3/4 bg-chip rounded-full" />
                          <div className="h-2.5 w-full bg-chip rounded-full" />
                        </div>
                      ))}
                    </div>
                  ) : filteredMessages.length === 0 ? (
                    <div className="p-8 text-center space-y-3">
                      <div className="w-12 h-12 rounded-2xl bg-chip text-brand flex items-center justify-center mx-auto">
                        <ShieldCheck className="w-6 h-6" />
                      </div>
                      <div className="space-y-1">
                        <p className="text-sm font-medium text-ink">
                          {searchQuery || verdictFilter !== 'all'
                            ? 'No matching emails'
                            : `No emails in ${folder.toLowerCase()}`}
                        </p>
                        <p className="text-xs text-muted max-w-[230px] mx-auto leading-relaxed">
                          {searchQuery || verdictFilter !== 'all'
                            ? 'Try clearing your search or switching the verdict filter.'
                            : 'Sync your Gmail inbox or run a live test in Attack Lab to see real-time scanning.'}
                        </p>
                      </div>
                      <div className="flex items-center justify-center gap-2 pt-1">
                        {(searchQuery || verdictFilter !== 'all') ? (
                          <button
                            type="button"
                            onClick={() => {
                              setSearchQuery('')
                              setVerdictFilter('all')
                            }}
                            className="rounded-full border border-hair bg-panel hover:bg-hover px-3.5 py-1.5 text-xs font-medium text-ink"
                          >
                            Reset Filters
                          </button>
                        ) : (
                          <button
                            type="button"
                            onClick={() => setFolder('ATTACK_LAB')}
                            className="rounded-full bg-brand hover:bg-blue-700 text-white px-3.5 py-1.5 text-xs font-medium shadow-sm"
                          >
                            Open Attack Lab
                          </button>
                        )}
                      </div>
                    </div>
                  ) : (
                    filteredMessages.map((msg) => {
                      const selected = selectedMsgId === msg.gmail_message_id
                      const senderName = formatSenderName(msg.sender)
                      const initials = getSenderInitials(senderName)
                      const avatarTone = getAvatarTone(senderName)
                      const techCount = (msg.techniques_found || []).length

                      return (
                        <button
                          key={msg.gmail_message_id}
                          type="button"
                          onClick={() => handleSelectMessage(msg)}
                          className={`w-full text-left px-4 py-3.5 transition-all flex items-start gap-3 border-l-2 ${
                            selected
                              ? 'bg-selected/55 border-l-brand'
                              : msg.is_unread
                              ? 'bg-panel hover:bg-hover border-l-transparent'
                              : 'bg-rowread/55 hover:bg-hover border-l-transparent'
                          }`}
                        >
                          <div
                            className={`w-9 h-9 rounded-full shrink-0 flex items-center justify-center text-xs font-semibold mt-0.5 ${
                              msg.verdict === 'blocked'
                                ? 'bg-rose-100 text-rose-700 ring-2 ring-rose-200'
                                : msg.verdict === 'suspicious'
                                ? 'bg-amber-100 text-amber-800 ring-2 ring-amber-200'
                                : avatarTone
                            }`}
                          >
                            {initials}
                          </div>

                          <div className="min-w-0 flex-1 space-y-1">
                            <div className="flex items-center justify-between gap-2">
                              <span
                                className={`text-xs truncate flex items-center gap-1.5 ${
                                  msg.is_unread ? 'font-bold text-ink' : 'font-medium text-ink/85'
                                }`}
                              >
                                {msg.is_unread && (
                                  <span className="w-1.5 h-1.5 rounded-full bg-brand shrink-0" />
                                )}
                                <span className="truncate">{senderName}</span>
                              </span>
                              <div className="flex items-center gap-1.5 shrink-0">
                                {msg.has_attachments && (
                                  <Paperclip className="w-3 h-3 text-muted" />
                                )}
                                <span className="text-[11px] text-muted tabular-nums">
                                  {formatTimestamp(msg.timestamp)}
                                </span>
                              </div>
                            </div>

                            <div className="flex items-center justify-between gap-2">
                              <span
                                className={`text-xs truncate ${
                                  msg.is_unread ? 'font-semibold text-ink' : 'text-ink/85'
                                }`}
                              >
                                {msg.subject}
                              </span>
                              <VerdictPill verdict={msg.verdict} size="sm" />
                            </div>

                            <div className="flex items-end justify-between gap-2">
                              <p className="text-[11px] text-muted line-clamp-2 leading-relaxed flex-1">
                                {msg.snippet || 'No preview available'}
                              </p>
                              {techCount > 0 && (
                                <span className="shrink-0 rounded-md bg-rose-50 text-rose-700 border border-rose-200/80 px-1.5 py-0.5 text-[10px] font-medium">
                                  {techCount} {techCount === 1 ? 'signal' : 'signals'}
                                </span>
                              )}
                            </div>
                          </div>
                        </button>
                      )
                    })
                  )}
                </div>
              </section>

              {/* Right Reading Pane */}
              <div className={`${selectedMsgId ? 'flex' : 'hidden md:flex'} flex-1 min-w-0`}>
                <ReadingPane
                  accessToken={session.access_token}
                  detail={detail}
                  loading={loadingDetail}
                  error={detailError}
                  feedbackLoading={feedbackLoading}
                  onFeedback={handleFeedback}
                  onBackMobile={() => setSelectedMsgId(null)}
                />
              </div>
            </>
          )}
        </main>
      </div>

      {/* Floating Glassmorphic Toast */}
      {toast && (
        <div className="fixed bottom-5 right-5 z-50 animate-slide-up">
          <div
            className={`glass-surface rounded-2xl border px-4 py-2.5 shadow-float flex items-center gap-2 text-xs font-medium ${
              toast.tone === 'warning'
                ? 'border-rose-200 text-rose-800'
                : 'border-emerald-200 text-emerald-800'
            }`}
          >
            <CheckCircle2 className="w-4 h-4 shrink-0" />
            <span>{toast.message}</span>
          </div>
        </div>
      )}

      {showApiKeys && (
        <ApiKeysModal
          accessToken={session.access_token}
          selectedEmailId={detail?.id || detail?.gmail_message_id}
          onClose={() => setShowApiKeys(false)}
        />
      )}
    </div>
  )
}
