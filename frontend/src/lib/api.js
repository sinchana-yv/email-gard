const API_URL = import.meta.env.VITE_API_URL || 'http://localhost:8000'

async function request(path, accessToken, options = {}) {
  const headers = {
    'Content-Type': 'application/json',
    ...(options.headers || {}),
  }
  if (accessToken) {
    headers.Authorization = `Bearer ${accessToken}`
  }

  const res = await fetch(`${API_URL}${path}`, {
    ...options,
    headers,
  })

  if (!res.ok) {
    let detail = `Request failed (${res.status})`
    try {
      const data = await res.json()
      if (data?.detail) detail = data.detail
    } catch {
      // ignore json parse failure
    }
    throw new Error(detail)
  }

  return res.json()
}

export const api = {
  baseUrl: API_URL,

  connectGmail: (accessToken, providerRefreshToken) =>
    request('/api/v1/auth/connect-gmail', accessToken, {
      method: 'POST',
      body: JSON.stringify({ provider_refresh_token: providerRefreshToken || null }),
    }),

  getMessages: (accessToken, folder = 'INBOX') =>
    request(`/api/v1/mailbox/messages?folder=${encodeURIComponent(folder)}`, accessToken),

  getMessageDetail: (accessToken, gmailMessageId) =>
    request(`/api/v1/mailbox/messages/${encodeURIComponent(gmailMessageId)}`, accessToken),

  getSanitizedPreview: (accessToken, gmailMessageId) =>
    request(
      `/api/v1/mailbox/messages/${encodeURIComponent(gmailMessageId)}/sanitized-preview`,
      accessToken
    ),

  syncMailbox: (accessToken, full = false) =>
    request(`/api/v1/mailbox/sync?full=${full ? 'true' : 'false'}`, accessToken, {
      method: 'POST',
    }),

  submitFeedback: (accessToken, scanId, action, notes = '') =>
    request(`/api/v1/scans/${encodeURIComponent(scanId)}/feedback`, accessToken, {
      method: 'POST',
      body: JSON.stringify({ action, notes }),
    }),

  sendAttackLab: (accessToken, preset) =>
    request('/api/v1/attack-lab/send', accessToken, {
      method: 'POST',
      body: JSON.stringify({ preset }),
    }),

  getAuditChain: (accessToken) => request('/api/v1/audit-chain', accessToken),

  listApiKeys: (accessToken) => request('/api/v1/api-keys', accessToken),

  createApiKey: (accessToken, name) =>
    request('/api/v1/api-keys', accessToken, {
      method: 'POST',
      body: JSON.stringify({ name }),
    }),

  revokeApiKey: (accessToken, keyId) =>
    request(`/api/v1/api-keys/${encodeURIComponent(keyId)}`, accessToken, {
      method: 'DELETE',
    }),

  testScan: (visibleText = '', hiddenText = '') =>
    request('/test-scan', null, {
      method: 'POST',
      body: JSON.stringify({ visible_text: visibleText, hidden_text: hiddenText }),
    }),
}
