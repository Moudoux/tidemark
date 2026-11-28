// Single sign-on (OpenID Connect) glue. The server does the protocol work; the
// browser only navigates to the provider and back, and reads the outcome the
// callback put in the query string (`?sso=linked` or `?sso_error=<code>`).

import { api, type SsoMode } from './api'

export async function startSso(body: { mode: SsoMode; setup_token?: string; username?: string; display_name?: string }) {
  const { url } = await api.ssoStart(body)
  window.location.assign(url)
  // Keep the button busy while the browser leaves the page.
  await new Promise(() => {})
}

export interface SsoNotice {
  kind: 'ok' | 'err'
  text: string
}

function message(code: string, provider: string): string {
  switch (code) {
    case 'not_linked':
      return `This ${provider} account isn't linked to Tidemark yet. Sign in another way, then link it in Settings.`
    case 'state':
      return "The sign-in response didn't match this browser's request, so it was refused. Please try again."
    case 'expired':
      return 'That sign-in took too long or started in another browser. Please try again.'
    case 'denied':
      return `Sign-in was cancelled at ${provider}.`
    case 'taken':
      return `This ${provider} account is already linked to another Tidemark account.`
    case 'already':
      return `Your account already has a ${provider} sign-in linked. Unlink it first.`
    case 'closed':
      return 'Setup is already done. Sign in instead.'
    case 'group':
      return `Your ${provider} account isn't in a group that's allowed to use Tidemark.`
    case 'not_set_up':
      return "Tidemark isn't set up yet. The first account has to be created on this server's setup screen."
    default:
      return `We couldn't verify the sign-in with ${provider}. Please try again.`
  }
}

// Read once at startup, then strip it from the address bar.
const initial = (() => {
  const params = new URLSearchParams(window.location.search)
  const ok = params.get('sso')
  const err = params.get('sso_error')
  if (!ok && !err) return null
  params.delete('sso')
  params.delete('sso_error')
  const rest = params.toString()
  window.history.replaceState(null, '', window.location.pathname + (rest ? `?${rest}` : '') + window.location.hash)
  return { ok, err }
})()
let pending = initial

/**
 * The outcome of the last redirect back from the provider. Readable for the
 * rest of the current render (so StrictMode's double call sees it), then gone.
 */
export function takeSsoNotice(provider: string): SsoNotice | null {
  const n = pending
  if (!n) return null
  queueMicrotask(() => {
    pending = null
  })
  if (n.err) return { kind: 'err', text: message(n.err, provider) }
  if (n.ok === 'linked') return { kind: 'ok', text: `${provider} sign-in is linked. You can use it next time.` }
  return null
}

/** A one-time sign-in link from `tidemark login-link` puts its token in the fragment. */
export function takeLoginLinkToken(): string | null {
  const m = window.location.hash.match(/^#login=([A-Za-z0-9_-]+)$/)
  if (!m) return null
  window.history.replaceState(null, '', window.location.pathname + window.location.search)
  return m[1]
}
