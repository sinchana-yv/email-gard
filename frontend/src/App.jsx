import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  AlertTriangle,
  FlaskConical,
  Inbox,
  KeyRound,
  Link2,
  LogOut,
  Paperclip,
  RefreshCw,
  Search,
  Send,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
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

function formatSenderName(rawSender) {
  if (!rawSender) return 'Unknown'
  const match = rawSender.match(/^"?([^"<]+)"?\s*</)
  if (match && match[1].trim()) return match[1].trim()
  return rawSender.replace(/[<>]/g, '').trim()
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

export default function App() {
  const [session, setSession] = useState(null)
  const [authReady, setAuthReady] = useState(false)

  const [folder, setFolder] = useState('INBOX')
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

  const [selectedMsgId, setSelectedMsgId] = useState(null)
  const [detail, setDetail] = useState(null)
  const [loadingDetail, setLoadingDetail] = useState(false)
  const [detailError, setDetailError] = useState('')
  const [feedbackLoading, setFeedbackLoading] = useState(false)
  const [showApiKeys, setShowApiKeys] = useState(false)

  const connectedUserRef = useRef(null)
  const isMailFolder = MAIL_FOLDERS.some((f) => f.id === folder)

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

    return () => subscription.unsubscribe()
  }, [])

  const fetchMessages = useCallback(
    async (targetFolder = folder) => {
      if (!session?.access_token) return
      if (!MAIL_FOLDERS.some((f) => f.id === targetFolder)) return
      setLoadingList(true)
      setBannerError('')
      try {
        const data = await api.getMessages(session.access_token, targetFolder)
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
    if (
      session?.access_token &&
      connectedUserRef.current === session?.user?.id &&
      isMailFolder
    ) {
      fetchMessages(folder)
    }
  }, [folder, isMailFolder])

  // Subscribe to Supabase Realtime scan_results (in-place updates to avoid API request storms)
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

  const handleSelectMessage = async (msg) => {
    setSelectedMsgId(msg.gmail_message_id)
    setLoadingDetail(true)
    setDetailError('')
    try {
      const data = await api.getMessageDetail(
        session.access_token,
        msg.gmail_message_id
      )
      setDetail(data)
    } catch (err) {
      setDetailError(err.message || 'Failed to load email detail.')
    } finally {
      setLoadingDetail(false)
    }
  }

  const handleOpenMessageFromLab = async (gmailMessageId) => {
    setFolder('INBOX')
    await handleSelectMessage({ gmail_message_id: gmailMessageId })
  }

  const handleSyncNow = async () => {
    if (!session?.access_token || syncing) return
    setSyncing(true)
    setBannerError('')
    try {
      await api.syncMailbox(session.access_token, false)
      if (isMailFolder) {
        await fetchMessages(folder)
      }
    } catch (err) {
      setBannerError(err.message || 'Sync failed.')
    } finally {
      setSyncing(false)
    }
  }

  const handleFeedback = async (scanId, action) => {
    if (!session?.access_token || !scanId) return
    setFeedbackLoading(true)
    setBannerError('')
    try {
      const res = await api.submitFeedback(session.access_token, scanId, action)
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
    await supabase.auth.signOut()
    setMessages([])
    setDetail(null)
    setSelectedMsgId(null)
  }

  const filteredMessages = useMemo(() => {
    const q = searchQuery.trim().toLowerCase()
    if (!q) return messages
    return messages.filter(
      (m) =>
        (m.subject || '').toLowerCase().includes(q) ||
        (m.sender || '').toLowerCase().includes(q) ||
        (m.snippet || '').toLowerCase().includes(q) ||
        (m.verdict || '').toLowerCase().includes(q)
    )
  }, [messages, searchQuery])

  if (!authReady) {
    return (
      <div className="min-h-screen bg-canvas flex items-center justify-center text-sm text-muted">
        Loading Gmail Guard...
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

  return (
    <div className="h-screen flex flex-col bg-canvas text-ink overflow-hidden">
      {/* Top Header */}
      <header className="h-16 shrink-0 px-4 flex items-center justify-between gap-4 border-b border-hair bg-canvas">
        <div className="flex items-center gap-3 min-w-[210px]">
          <div className="w-9 h-9 rounded-xl bg-brand flex items-center justify-center text-white shadow-sm">
            <ShieldCheck className="w-5 h-5" />
          </div>
          <div>
            <span className="text-base font-semibold tracking-tight text-ink">Gmail Guard</span>
            <span className="block text-[11px] text-muted leading-none">
              DeBERTa-v3 Live Firewall
            </span>
          </div>
        </div>

        {/* Live Search Bar */}
        <div className="flex-1 max-w-2xl">
          <div className="relative flex items-center">
            <Search className="w-4 h-4 text-muted absolute left-4 pointer-events-none" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search mail by sender, subject, snippet, or verdict..."
              className="w-full rounded-full bg-searchbg border border-transparent focus:bg-panel focus:border-hair focus:shadow-sm pl-11 pr-4 py-2.5 text-sm text-ink placeholder:text-muted focus:outline-none transition-all"
            />
          </div>
        </div>

        {/* Sync Now & User Profile */}
        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={handleSyncNow}
            disabled={syncing}
            className="inline-flex items-center gap-1.5 rounded-full bg-panel border border-hair hover:bg-hover px-3.5 py-2 text-xs font-medium text-ink shadow-sm transition-colors disabled:opacity-60"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-brand ${syncing ? 'animate-spin' : ''}`} />
            <span>{syncing ? 'Syncing...' : 'Sync Now'}</span>
          </button>

          <div className="flex items-center gap-2.5 pl-2 border-l border-hair">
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
            <span className="hidden md:inline text-xs text-muted max-w-[160px] truncate">
              {userEmail}
            </span>
            <button
              type="button"
              onClick={handleSignOut}
              title="Sign Out"
              className="inline-flex items-center gap-1 rounded-full hover:bg-hover px-2.5 py-1.5 text-xs text-muted hover:text-ink transition-colors"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Sign Out</span>
            </button>
          </div>
        </div>
      </header>

      {bannerError && (
        <div className="bg-amber-50 border-b border-amber-200 px-5 py-2 text-xs text-amber-900 flex items-center justify-between gap-3">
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
      <div className="flex-1 flex min-h-0 p-3 pt-2 gap-3 overflow-hidden">
        {/* Left Sidebar */}
        <aside className="w-60 shrink-0 flex flex-col justify-between py-1">
          <div className="space-y-4">
            <nav className="space-y-1">
              {MAIL_FOLDERS.map(({ id, label, Icon }) => {
                const active = folder === id
                const count = folderCount(id)
                return (
                  <button
                    key={id}
                    type="button"
                    onClick={() => setFolder(id)}
                    className={`w-full flex items-center justify-between rounded-full px-4 py-2.5 text-sm transition-colors ${
                      active
                        ? 'bg-activeNav font-semibold text-ink'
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
                        className={`text-xs px-2 py-0.5 rounded-full font-semibold ${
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
                    onClick={() => setFolder(id)}
                    className={`w-full flex items-center gap-3 rounded-full px-4 py-2.5 text-sm transition-colors ${
                      active
                        ? 'bg-activeNav font-semibold text-ink'
                        : 'text-ink/85 hover:bg-hover-strong font-medium'
                    }`}
                  >
                    <Icon className={`w-4 h-4 shrink-0 ${active ? 'text-brand' : 'text-muted'}`} />
                    <span className="truncate">{label}</span>
                  </button>
                )
              })}
            </div>
          </div>

          <div className="space-y-2 pt-4 border-t border-hair">
            <button
              type="button"
              onClick={() => setShowApiKeys(true)}
              className="w-full flex items-center gap-2.5 rounded-2xl bg-panel border border-hair hover:bg-hover px-4 py-2.5 text-xs font-medium text-ink shadow-sm transition-colors"
            >
              <KeyRound className="w-4 h-4 text-brand" />
              <span>API Keys (Agent Access)</span>
            </button>
            <div className="px-2 text-[11px] text-faint leading-relaxed">
              Live 4s Gmail polling · Zero raw body storage
            </div>
          </div>
        </aside>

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
              <section className="w-[380px] xl:w-[420px] shrink-0 border-r border-hair flex flex-col min-h-0">
                <div className="px-4 py-3 border-b border-hair flex items-center justify-between bg-panel-2">
                  <span className="text-xs font-semibold uppercase tracking-wider text-muted">
                    {MAIL_FOLDERS.find((f) => f.id === folder)?.label || folder}
                  </span>
                  <span className="text-xs text-muted">
                    {filteredMessages.length} messages
                  </span>
                </div>

                <div className="flex-1 overflow-y-auto divide-y divide-hair">
                  {loadingList && filteredMessages.length === 0 ? (
                    <div className="p-6 text-center text-xs text-muted">
                      Loading messages from Gmail...
                    </div>
                  ) : filteredMessages.length === 0 ? (
                    <div className="p-8 text-center text-xs text-muted">
                      No messages found in this view.
                    </div>
                  ) : (
                    filteredMessages.map((msg) => {
                      const selected = selectedMsgId === msg.gmail_message_id
                      return (
                        <button
                          key={msg.gmail_message_id}
                          type="button"
                          onClick={() => handleSelectMessage(msg)}
                          className={`w-full text-left px-4 py-3.5 transition-colors flex flex-col gap-1.5 ${
                            selected
                              ? 'bg-selected/60'
                              : msg.is_unread
                              ? 'bg-panel hover:bg-hover'
                              : 'bg-rowread/55 hover:bg-hover'
                          }`}
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span
                              className={`text-xs truncate ${
                                msg.is_unread ? 'font-bold text-ink' : 'font-medium text-ink/85'
                              }`}
                            >
                              {formatSenderName(msg.sender)}
                            </span>
                            <div className="flex items-center gap-1.5 shrink-0">
                              {msg.has_attachments && (
                                <Paperclip className="w-3 h-3 text-muted" />
                              )}
                              <span className="text-[11px] text-muted">
                                {formatTimestamp(msg.timestamp)}
                              </span>
                            </div>
                          </div>

                          <div className="flex items-center justify-between gap-2">
                            <span
                              className={`text-xs truncate ${
                                msg.is_unread ? 'font-semibold text-ink' : 'text-ink/80'
                              }`}
                            >
                              {msg.subject}
                            </span>
                            <VerdictPill verdict={msg.verdict} size="sm" />
                          </div>

                          <p className="text-[11px] text-muted line-clamp-2 leading-relaxed">
                            {msg.snippet || 'No preview available'}
                          </p>
                        </button>
                      )
                    })
                  )}
                </div>
              </section>

              {/* Right Reading Pane */}
              <ReadingPane
                accessToken={session.access_token}
                detail={detail}
                loading={loadingDetail}
                error={detailError}
                feedbackLoading={feedbackLoading}
                onFeedback={handleFeedback}
              />
            </>
          )}
        </main>
      </div>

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
