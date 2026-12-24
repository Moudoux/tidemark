export type Sentiment = 'positive' | 'neutral' | 'negative'

/** How an event felt. */
export type Feel = 'good' | 'bad' | 'mixed'
/** Something that happened, free writing about the day, or an emotion without an event. */
export type EventKind = 'event' | 'journal' | 'feeling'

export interface EventData {
  kind: EventKind
  /** Local time, HH:MM. */
  time: string | null
  text: string | null
  emotions: string[]
  activities: string[]
  sentiment: Feel | null
}

export interface DayEvent extends EventData {
  id: string
}

/** A day's own fields, all optional. The 1–10 scales, highlight and journal are from before events. */
export interface DayFields {
  /** 1 (rough) to 5 (great). */
  mood?: number | null
  happiness?: number | null
  stress?: number | null
  energy?: number | null
  anxiety?: number | null
  sleep_hours?: number | null
  sleep_quality?: number | null
  emotions: string[]
  activities: string[]
  highlight?: string | null
  highlight_sentiment?: Sentiment | null
  gratitude?: string | null
  journal?: string | null
}

export interface Entry extends DayFields {
  date: string
  /** Sorted by time. Changed one at a time, never with the day's fields. */
  events: DayEvent[]
  created_at: number
  updated_at: number
}

export interface User {
  id: string
  username: string
  display_name: string
}

export interface AuthStatus {
  setup_required: boolean
  setup_token_required: boolean
  /** Whether passkeys may be used to sign in (they can always be added while signed in). */
  passkey_login: boolean
  /** Set when single sign-on (OpenID Connect) is configured. */
  sso: { provider_name: string } | null
  authenticated: boolean
  user: User | null
  /** Whether the signed-in user's diary key is in memory (see docs/encryption-design.md). */
  vault: VaultState | null
}

export type VaultState = 'setup' | 'locked' | 'unlocked'

export interface Unlocker {
  id: string
  kind: 'prf' | 'passphrase' | 'recovery'
  passkey_id: string | null
  /** The passkey's name, for passkey unlockers. */
  name: string | null
  created_at: number
  last_used_at: number | null
}

export interface VaultInfo {
  state: VaultState
  unlockers: Unlocker[]
  passkeys: { id: string; name: string; unlocks: boolean }[]
  /** Entries that setup will re-encrypt with the new key. */
  entries_to_migrate: number
  min_passphrase_chars: number
}

/** After setup, the one time the recovery code is shown. */
export interface VaultResult {
  state: VaultState
  recovery_code?: string | null
}

export interface SsoIdentity {
  id: string
  issuer: string
  label: string
  /** Belongs to the provider configured now (others can't sign in). */
  active: boolean
  created_at: number
  last_used_at: number | null
}

export type SsoMode = 'login' | 'link' | 'setup'

export interface TagStat {
  name: string
  count: number
  /** null when no day with it has a mood. */
  avg_mood: number | null
  mood_delta: number | null
}

export interface Summary {
  from: string
  to: string
  days_in_range: number
  entries_logged: number
  days_with_mood: number
  averages: {
    mood: number | null
    happiness: number | null
    stress: number | null
    energy: number | null
    anxiety: number | null
    sleep_hours: number | null
    sleep_quality: number | null
  }
  mood_trend: number | null
  mood_distribution: number[]
  best_days: { date: string; mood: number }[]
  toughest_days: { date: string; mood: number }[]
  emotions: TagStat[]
  activities: TagStat[]
  by_weekday: { weekday: string; avg_mood: number | null; count: number }[]
  event_counts: { events: number; journal_notes: number; feelings: number; good: number; mixed: number; bad: number }
  /** What happened, newest first. */
  events: (DayEvent & { date: string })[]
  highlights: { date: string; text: string; sentiment: Sentiment | null }[]
  gratitude: { date: string; text: string }[]
  current_streak: number
  longest_streak: number
  total_entries: number
}

export interface Passkey {
  id: string
  name: string
  created_at: number
  last_used_at: number | null
}

/** A part of an entry an API key can be denied. The mood is always visible. */
export type KeyField = 'scales' | 'sleep' | 'emotions' | 'activities' | 'highlight' | 'gratitude' | 'journal'

export interface KeyPermissions {
  /** Log, change and delete entries. */
  write: boolean
  /** Fields it may neither see nor change. */
  hidden: KeyField[]
  /** How many days back it may see, today included; null for all. */
  history_days: number | null
}

export interface ApiKey {
  id: string
  name: string
  prefix: string
  permissions: KeyPermissions
  created_at: number
  /** null only for keys made before keys had to expire. */
  expires_at: number | null
  last_used_at: number | null
  expired: boolean
  /** Calls made with it in the last 7 days. */
  calls_7d: number
}

/** What a key's call kept, sealed for its owner. Never any entry's content. */
export interface KeyCallDetail {
  date?: string
  from?: string
  to?: string
  period?: string
  /** How many entries came back. */
  entries?: number
  /** How many logged days came back (`GET /api/days`). */
  days?: number
  /** For writes: the names of the fields given. */
  fields?: string[]
  error?: string
}

/** One MCP tool call or REST call made with a key. */
export interface KeyCall {
  id: number
  at: number
  /** An MCP tool name, or for REST the method and route (`GET /api/entries`). */
  tool: string
  ok: boolean
  /** null when the call was made while the diary was locked. */
  detail: KeyCallDetail | null
}

export class ApiError extends Error {
  status: number
  code?: string
  constructor(status: number, message: string, code?: string) {
    super(message)
    this.status = status
    this.code = code
  }
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const res = await fetch(`/api${path}`, {
    method,
    credentials: 'same-origin',
    headers: body !== undefined ? { 'Content-Type': 'application/json' } : undefined,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  }).catch(() => {
    throw new Error("Can't reach the server. Check your connection and try again.")
  })
  if (!res.ok) {
    let msg = `Request failed (${res.status})`
    let code: string | undefined
    try {
      const j = await res.json()
      if (j?.error) msg = j.error
      code = j?.code
    } catch {
      /* not JSON */
    }
    if (res.status === 401) window.dispatchEvent(new Event('tidemark:unauthorized'))
    // The diary got locked (e.g. "Lock now" in another tab): show the unlock screen.
    if (res.status === 423) window.dispatchEvent(new Event('tidemark:vault'))
    throw new ApiError(res.status, msg, code)
  }
  return res.json() as Promise<T>
}

const q = (params: Record<string, string | undefined>) => {
  const s = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) if (v) s.set(k, v)
  const str = s.toString()
  return str ? `?${str}` : ''
}

export const api = {
  status: () => request<AuthStatus>('GET', '/auth/status'),
  logout: () => request('POST', '/auth/logout'),
  registerStart: (body: { username?: string; display_name?: string; setup_token?: string }) =>
    request<{ challenge_id: string; options: { publicKey: unknown } }>('POST', '/auth/register/start', body),
  registerFinish: (body: { challenge_id: string; credential: unknown; name?: string }) =>
    request<{ ok: boolean; user: User; passkey_id: string }>('POST', '/auth/register/finish', body),
  loginStart: () => request<{ challenge_id: string; options: { publicKey: unknown } }>('POST', '/auth/login/start'),
  loginFinish: (body: { challenge_id: string; credential: unknown }) =>
    request<{ ok: boolean; user: User }>('POST', '/auth/login/finish', body),
  ssoStart: (body: { mode: SsoMode; setup_token?: string; username?: string; display_name?: string }) =>
    request<{ url: string }>('POST', '/auth/oidc/start', body),
  ssoIdentities: () => request<SsoIdentity[]>('GET', '/auth/oidc/identities'),
  unlinkSso: (id: string) => request('DELETE', `/auth/oidc/identities/${encodeURIComponent(id)}`),
  redeemLoginLink: (token: string) => request<{ ok: boolean; user: User }>('POST', '/auth/login-link', { token }),
  updateProfile: (display_name: string) => request<User>('PUT', '/profile', { display_name }),

  entries: (from: string, to: string) => request<Entry[]>('GET', `/entries${q({ from, to })}`),
  entry: (date: string) => request<Entry>('GET', `/entries/${date}`),
  /** Change only the given fields; null clears one. Returns null if the day ends up empty. */
  updateDay: (date: string, changes: Partial<DayFields>) => request<Entry | null>('PATCH', `/entries/${date}`, changes),
  addEvent: (date: string, e: EventData) => request<Entry>('POST', `/entries/${date}/events`, e),
  saveEvent: (date: string, id: string, e: EventData) => request<Entry>('PUT', `/entries/${date}/events/${encodeURIComponent(id)}`, e),
  /** Returns null if nothing else was recorded that day. */
  deleteEvent: (date: string, id: string) => request<Entry | null>('DELETE', `/entries/${date}/events/${encodeURIComponent(id)}`),
  deleteEntry: (date: string) => request('DELETE', `/entries/${date}`),
  days: () => request<string[]>('GET', '/days'),
  summary: (from: string, to: string, today: string) =>
    request<Summary>('GET', `/summary${q({ from, to, today })}`),
  exportUrl: '/api/export',

  passkeys: () => request<Passkey[]>('GET', '/passkeys'),
  renamePasskey: (id: string, name: string) => request('PATCH', `/passkeys/${encodeURIComponent(id)}`, { name }),
  deletePasskey: (id: string) => request('DELETE', `/passkeys/${encodeURIComponent(id)}`),

  vault: () => request<VaultInfo>('GET', '/vault'),
  vaultPasskeyStart: (passkey_id?: string) =>
    request<{ challenge_id: string; options: { publicKey: unknown } }>('POST', '/vault/passkey/start', { passkey_id }),
  vaultPasskeyFinish: (body: { challenge_id: string; credential: unknown; prf?: string }) =>
    request<VaultResult>('POST', '/vault/passkey/finish', body),
  setPassphrase: (passphrase: string) => request<VaultResult>('POST', '/vault/passphrase', { passphrase }),
  unlockWithPassphrase: (passphrase: string) => request<VaultResult>('POST', '/vault/unlock/passphrase', { passphrase }),
  unlockWithRecoveryCode: (code: string) => request<VaultResult>('POST', '/vault/unlock/recovery', { code }),
  newRecoveryCode: () => request<{ recovery_code: string }>('POST', '/vault/recovery'),
  removeUnlocker: (id: string) => request('DELETE', `/vault/unlockers/${encodeURIComponent(id)}`),
  lockVault: () => request<VaultResult>('POST', '/vault/lock'),
  resetVault: (confirm: string) => request<VaultResult>('POST', '/vault/reset', { confirm }),

  apiKeys: () => request<ApiKey[]>('GET', '/keys'),
  createApiKey: (name: string, expires_at: number, permissions: KeyPermissions) =>
    request<ApiKey & { key: string }>('POST', '/keys', { name, expires_at, permissions }),
  updateApiKey: (id: string, name: string, permissions: KeyPermissions) =>
    request('PATCH', `/keys/${encodeURIComponent(id)}`, { name, permissions }),
  deleteApiKey: (id: string) => request('DELETE', `/keys/${encodeURIComponent(id)}`),
  keyActivity: (id: string, before?: number) =>
    request<{ calls: KeyCall[]; next: number | null }>(
      'GET',
      `/keys/${encodeURIComponent(id)}/activity${q({ before: before?.toString() })}`,
    ),
}
