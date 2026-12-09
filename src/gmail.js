const GIS_SRC = 'https://accounts.google.com/gsi/client'
const SCOPE = 'https://www.googleapis.com/auth/gmail.readonly'
const API = 'https://gmail.googleapis.com/gmail/v1/users/me'

let gisPromise

function loadGis() {
  if (gisPromise) return gisPromise
  gisPromise = new Promise((resolve, reject) => {
    if (window.google?.accounts?.oauth2) return resolve()
    const s = document.createElement('script')
    s.src = GIS_SRC
    s.async = true
    s.onload = () => resolve()
    s.onerror = () => {
      gisPromise = undefined
      reject(new Error('Could not load Google sign-in. Check your internet connection.'))
    }
    document.head.appendChild(s)
  })
  return gisPromise
}

/** Opens the Google consent popup and resolves with an access token. */
export async function requestGmailToken(clientId, { silent = false, loginHint } = {}) {
  await loadGis()
  return new Promise((resolve, reject) => {
    const client = window.google.accounts.oauth2.initTokenClient({
      client_id: clientId,
      scope: SCOPE,
      login_hint: loginHint,
      callback: (res) => {
        if (res.error) {
          reject(new Error(res.error_description || res.error))
        } else {
          resolve({
            accessToken: res.access_token,
            expiresAt: Date.now() + (Number(res.expires_in) - 60) * 1000,
          })
        }
      },
      error_callback: (err) =>
        reject(new Error(err?.message || err?.type || 'Google sign-in was cancelled.')),
    })
    client.requestAccessToken({ prompt: silent ? '' : 'consent' })
  })
}

export function revokeGmailToken(token) {
  if (token && window.google?.accounts?.oauth2) {
    window.google.accounts.oauth2.revoke(token, () => {})
  }
}

async function gmailFetch(path, token) {
  const res = await fetch(`${API}${path}`, {
    headers: { Authorization: `Bearer ${token}` },
  })
  if (res.status === 401) throw Object.assign(new Error('Session expired'), { code: 401 })
  if (!res.ok) {
    const body = await res.json().catch(() => ({}))
    throw new Error(body?.error?.message || `Gmail request failed (${res.status})`)
  }
  return res.json()
}

export async function getGmailProfile(token) {
  return gmailFetch('/profile', token)
}

const header = (msg, name) =>
  msg.payload?.headers?.find((h) => h.name.toLowerCase() === name)?.value || ''

/** Returns the newest inbox messages (newest first) as { id, sender, subject, body, date }. */
export async function fetchRecentInbox(token, max = 10) {
  const list = await gmailFetch(
    `/messages?labelIds=INBOX&maxResults=${max}&q=newer_than:7d`,
    token
  )
  const ids = (list.messages || []).map((m) => m.id)
  const messages = await Promise.all(
    ids.map((id) =>
      gmailFetch(
        `/messages/${id}?format=metadata&metadataHeaders=From&metadataHeaders=Subject&metadataHeaders=Date`,
        token
      )
    )
  )
  return messages.map((m) => ({
    id: m.id,
    sender: header(m, 'from') || 'Unknown sender',
    subject: header(m, 'subject'),
    body: (m.snippet || '').replace(/&#39;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, '&'),
    date: Number(m.internalDate) || Date.now(),
  }))
}
