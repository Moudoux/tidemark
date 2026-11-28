import { Fingerprint, KeyRound, LogIn, ShieldCheck } from 'lucide-react'
import { useState } from 'react'
import { useAuth } from '../lib/auth'
import { startSso, takeSsoNotice } from '../lib/sso'
import { loginWithPasskey, passkeysSupported, registerPasskey } from '../lib/webauthn'

export default function Login() {
  const { status, refresh, linkError } = useAuth()
  const setup = status?.setup_required
  const sso = status?.sso ?? null
  const passkeys = status?.passkey_login ?? true
  const [name, setName] = useState('')
  const [token, setToken] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(() => {
    const n = sso ? takeSsoNotice(sso.provider_name) : null
    return n?.kind === 'err' ? n.text : linkError
  })

  const run = async (fn: () => Promise<unknown>) => {
    setBusy(true)
    setError(null)
    try {
      await fn()
      await refresh()
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }

  const supported = passkeysSupported()
  const setupFields = () => ({
    username: name.trim().toLowerCase().replace(/\s+/g, '-') || undefined,
    display_name: name.trim() || undefined,
    setup_token: token || undefined,
  })
  const setupWithSso = () => run(() => startSso({ mode: 'setup', ...setupFields() }))

  return (
    <div className="auth">
      <div className="card auth-card rise">
        <img src="/favicon.svg" alt="" className="auth-logo" />
        {setup ? (
          <>
            <h1>Welcome to Tidemark</h1>
            <p className="muted" style={{ margin: '10px 0 26px' }}>
              A calm, private place to notice how you feel — day by day.{' '}
              {passkeys ? "Let's set up your passkey; there's no password to remember." : `Let's set up your account with ${sso?.provider_name}.`}
            </p>
            <form
              className="stack"
              style={{ textAlign: 'left' }}
              onSubmit={(e) => {
                e.preventDefault()
                if (passkeys) run(() => registerPasskey({ ...setupFields(), username: setupFields().username ?? 'me' }))
                else setupWithSso()
              }}
            >
              <label className="field">
                What should we call you?
                <input className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="Your first name" autoFocus maxLength={64} />
              </label>
              {status?.setup_token_required && (
                <label className="field">
                  Setup token
                  <input className="input" value={token} onChange={(e) => setToken(e.target.value)} placeholder="From TIDEMARK_SETUP_TOKEN" autoComplete="off" />
                </label>
              )}
              {error && <div className="alert">{error}</div>}
              {passkeys && (
                <button className="btn btn-primary btn-lg btn-block" disabled={busy || !supported || !name.trim()}>
                  <KeyRound size={20} /> {busy ? 'Waiting for your device…' : 'Create my passkey'}
                </button>
              )}
              {sso && (
                <button
                  type={passkeys ? 'button' : 'submit'}
                  className={`btn ${passkeys ? 'btn-soft' : 'btn-primary'} btn-lg btn-block`}
                  disabled={busy}
                  onClick={passkeys ? setupWithSso : undefined}
                >
                  <LogIn size={20} /> {busy && !passkeys ? 'Redirecting…' : `Set up with ${sso.provider_name}`}
                </button>
              )}
            </form>
          </>
        ) : (
          <>
            <h1>Welcome back</h1>
            <p className="muted" style={{ margin: '10px 0 28px' }}>
              Take a breath. Your diary is right where you left it.
            </p>
            {error && (
              <div className="alert" style={{ marginBottom: 16 }}>
                {error}
              </div>
            )}
            <div className="stack" style={{ gap: 10 }}>
              {passkeys && (
                <button className="btn btn-primary btn-lg btn-block" disabled={busy || !supported} onClick={() => run(loginWithPasskey)} autoFocus>
                  <Fingerprint size={20} /> {busy ? 'Waiting for your device…' : 'Sign in with passkey'}
                </button>
              )}
              {sso && (
                <button
                  className={`btn ${passkeys ? 'btn-soft' : 'btn-primary'} btn-lg btn-block`}
                  disabled={busy}
                  onClick={() => run(() => startSso({ mode: 'login' }))}
                  autoFocus={!passkeys}
                >
                  <LogIn size={20} /> {busy && !passkeys ? 'Redirecting…' : `Sign in with ${sso.provider_name}`}
                </button>
              )}
            </div>
          </>
        )}
        {passkeys && !supported && (
          <div className="alert" style={{ marginTop: 16 }}>
            This browser doesn't support passkeys. Try a recent Safari, Chrome, Edge or Firefox over HTTPS.
          </div>
        )}
        <p className="subtle row" style={{ justifyContent: 'center', marginTop: 24, gap: 6 }}>
          <ShieldCheck size={15} /> {passkeys && sso ? 'Passkey or single sign-on' : passkeys ? 'Passkey-only sign-in' : 'Single sign-on'} · encrypted at rest
        </p>
      </div>
    </div>
  )
}
