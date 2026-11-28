import { Fingerprint, KeyRound, ShieldCheck } from 'lucide-react'
import { useState } from 'react'
import { useAuth } from '../lib/auth'
import { loginWithPasskey, passkeysSupported, registerPasskey } from '../lib/webauthn'

export default function Login() {
  const { status, refresh } = useAuth()
  const setup = status?.setup_required
  const [name, setName] = useState('')
  const [token, setToken] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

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

  return (
    <div className="auth">
      <div className="card auth-card rise">
        <img src="/favicon.svg" alt="" className="auth-logo" />
        {setup ? (
          <>
            <h1>Welcome to Tidemark</h1>
            <p className="muted" style={{ margin: '10px 0 26px' }}>
              A calm, private place to notice how you feel — day by day. Let's set up your passkey; there's no password to remember.
            </p>
            <form
              className="stack"
              style={{ textAlign: 'left' }}
              onSubmit={(e) => {
                e.preventDefault()
                run(() =>
                  registerPasskey({
                    username: name.trim().toLowerCase().replace(/\s+/g, '-') || 'me',
                    display_name: name.trim() || undefined,
                    setup_token: token || undefined,
                  }),
                )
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
              <button className="btn btn-primary btn-lg btn-block" disabled={busy || !supported || !name.trim()}>
                <KeyRound size={20} /> {busy ? 'Waiting for your device…' : 'Create my passkey'}
              </button>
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
            <button className="btn btn-primary btn-lg btn-block" disabled={busy || !supported} onClick={() => run(loginWithPasskey)} autoFocus>
              <Fingerprint size={20} /> {busy ? 'Waiting for your device…' : 'Sign in with passkey'}
            </button>
          </>
        )}
        {!supported && (
          <div className="alert" style={{ marginTop: 16 }}>
            This browser doesn't support passkeys. Try a recent Safari, Chrome, Edge or Firefox over HTTPS.
          </div>
        )}
        <p className="subtle row" style={{ justifyContent: 'center', marginTop: 24, gap: 6 }}>
          <ShieldCheck size={15} /> Passkey-only sign-in · encrypted at rest
        </p>
      </div>
    </div>
  )
}
