// First sign-in: choose how to unlock the diary. Once locked (server restart or "Lock now"): unlock it.
// How this works is described in docs/encryption-design.md.

import { ArrowLeft, Download, Fingerprint, KeyRound, LifeBuoy, Lock, LogOut, ShieldCheck } from 'lucide-react'
import { useEffect, useState, type FormEvent, type ReactNode } from 'react'
import { CopyButton, Modal, Spinner } from '../components/Controls'
import { api, type VaultInfo, type VaultResult } from '../lib/api'
import { useAuth } from '../lib/auth'
import { addUnlockPasskey, passkeysSupported, vaultWithPasskey } from '../lib/webauthn'

const message = (e: unknown) => (e instanceof Error ? e.message : String(e))

/** Shows a new recovery code once and makes sure it was saved. */
export function RecoveryCode({ code, onDone, doneLabel = 'Continue' }: { code: string; onDone: () => void; doneLabel?: string }) {
  const [saved, setSaved] = useState(false)
  const download = () => {
    const text = `Tidemark recovery code\n${window.location.origin}\n\n${code}\n\nIt unlocks your diary if you lose your passkeys and passphrase. Keep it somewhere safe and offline.\n`
    const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }))
    const a = document.createElement('a')
    a.href = url
    a.download = 'tidemark-recovery-code.txt'
    a.click()
    URL.revokeObjectURL(url)
  }
  return (
    <div className="stack" style={{ gap: 16, textAlign: 'left' }}>
      <p className="muted">
        If you ever lose your passkeys and passphrase, this code is the only way back into your diary. Nobody else can recover it for you, not
        even the server's owner. It's shown only once.
      </p>
      <div className="recovery-code" aria-label="Recovery code">
        <span>{code}</span>
      </div>
      <div className="row wrap" style={{ justifyContent: 'center' }}>
        <CopyButton text={code} />
        <button type="button" className="btn btn-soft btn-sm" onClick={download}>
          <Download size={15} /> Download
        </button>
      </div>
      <label className="check-row">
        <input type="checkbox" checked={saved} onChange={(e) => setSaved(e.target.checked)} />
        <span>I've saved my recovery code somewhere safe, like a password manager or on paper.</span>
      </label>
      <button className="btn btn-primary btn-lg btn-block" disabled={!saved} onClick={onDone}>
        {doneLabel}
      </button>
    </div>
  )
}

/** Passphrase and confirmation, with the server's minimum length. */
export function PassphraseForm({
  minChars,
  submitLabel,
  onSubmit,
  onCancel,
  busy,
}: {
  minChars: number
  submitLabel: string
  onSubmit: (passphrase: string) => void
  /** Shows a cancel button, in a dialog. */
  onCancel?: () => void
  busy: boolean
}) {
  const [pass, setPass] = useState('')
  const [again, setAgain] = useState('')
  const long = [...pass].length >= minChars
  const same = pass === again
  return (
    <form
      className="stack"
      style={{ gap: 12, textAlign: 'left' }}
      onSubmit={(e) => {
        e.preventDefault()
        if (long && same) onSubmit(pass)
      }}
    >
      <label className="field">
        Passphrase
        <input
          className="input"
          type="password"
          autoComplete="new-password"
          value={pass}
          onChange={(e) => setPass(e.target.value)}
          autoFocus
        />
      </label>
      <label className="field">
        Type it again
        <input className="input" type="password" autoComplete="new-password" value={again} onChange={(e) => setAgain(e.target.value)} />
      </label>
      <p className="subtle">
        At least {minChars} characters. Four or more random words are easy to remember and hard to guess. Anyone with a copy of the server's
        disk can try guesses offline, so make it strong.
      </p>
      {again && !same && <div className="alert">The two passphrases don't match.</div>}
      {onCancel ? (
        <div className="row" style={{ justifyContent: 'flex-end' }}>
          <button type="button" className="btn btn-ghost" onClick={onCancel}>
            Cancel
          </button>
          <button className="btn btn-primary" disabled={busy || !long || !same}>
            {busy ? 'Saving…' : submitLabel}
          </button>
        </div>
      ) : (
        <button className="btn btn-primary btn-lg btn-block" disabled={busy || !long || !same}>
          <KeyRound size={18} /> {busy ? 'Securing your diary…' : submitLabel}
        </button>
      )}
    </form>
  )
}

function Shell({ children }: { children: ReactNode }) {
  return (
    <div className="auth">
      <div className="card auth-card vault-card rise">{children}</div>
    </div>
  )
}

function SignOut() {
  const { refresh } = useAuth()
  const [failed, setFailed] = useState(false)
  return (
    <button
      className="link-btn row"
      style={{ gap: 6 }}
      onClick={() => {
        setFailed(false)
        api.logout().then(refresh, () => setFailed(true))
      }}
    >
      <LogOut size={14} /> {failed ? "Couldn't sign out. Try again" : 'Sign out'}
    </button>
  )
}

type SetupStep = 'choose' | 'passkey' | 'passphrase'

function Setup({ info, reload }: { info: VaultInfo; reload: () => void }) {
  const { refresh, status } = useAuth()
  const [step, setStep] = useState<SetupStep>('choose')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [code, setCode] = useState<string | null>(null)
  const supported = passkeysSupported()

  const run = async (fn: () => Promise<VaultResult>) => {
    setBusy(true)
    setError(null)
    try {
      const r = await fn()
      if (r.recovery_code) setCode(r.recovery_code)
      else await refresh()
    } catch (e) {
      setError(message(e))
      // A passkey may have been created even though it can't unlock.
      reload()
    } finally {
      setBusy(false)
    }
  }

  if (code) {
    return (
      <Shell>
        <div className="vault-icon">
          <LifeBuoy size={22} />
        </div>
        <h1>Save your recovery code</h1>
        <RecoveryCode code={code} onDone={refresh} doneLabel="Open my diary" />
      </Shell>
    )
  }

  const back = (
    <button className="link-btn row" style={{ gap: 6 }} onClick={() => (setStep('choose'), setError(null))}>
      <ArrowLeft size={14} /> Other options
    </button>
  )

  return (
    <Shell>
      <div className="vault-icon">
        <ShieldCheck size={22} />
      </div>
      <h1>Protect your diary</h1>
      <p className="muted" style={{ margin: '0 0 20px' }}>
        Your entries are encrypted with a key only you can unlock. After the server restarts you unlock it once, and it stays unlocked until
        the next restart.
      </p>
      {info.entries_to_migrate > 0 && (
        <div className="alert info" style={{ marginBottom: 16, textAlign: 'left' }}>
          Your {info.entries_to_migrate} existing {info.entries_to_migrate === 1 ? 'entry' : 'entries'} will be re-encrypted with your new key.
        </div>
      )}
      {error && (
        <div className="alert" style={{ marginBottom: 16, textAlign: 'left' }}>
          {error}
        </div>
      )}

      {step === 'choose' && (
        <div className="stack" style={{ gap: 10 }}>
          <button className="method" disabled={!supported} onClick={() => setStep('passkey')}>
            <Fingerprint size={20} />
            <span>
              <strong>Use a passkey</strong>
              <span className="subtle">Recommended. Your phone, computer or security key unlocks it with a touch.</span>
            </span>
          </button>
          <button className="method" onClick={() => setStep('passphrase')}>
            <KeyRound size={20} />
            <span>
              <strong>Use a passphrase</strong>
              <span className="subtle">For browsers and password managers whose passkeys can't unlock data.</span>
            </span>
          </button>
          <p className="subtle" style={{ marginTop: 4 }}>
            You can add the other one later in Settings. Either way you'll also get a recovery code.
          </p>
        </div>
      )}

      {step === 'passkey' && (
        <div className="stack" style={{ gap: 10 }}>
          <button className="btn btn-primary btn-lg btn-block" disabled={busy} onClick={() => run(() => addUnlockPasskey(status?.passkey_login ?? true))} autoFocus>
            <Fingerprint size={18} /> {busy ? 'Waiting for your device…' : 'Create a passkey'}
          </button>
          <p className="subtle">Your device asks twice: once to create the passkey and once to derive your key from it.</p>
          {info.passkeys.length > 0 && (
            <>
              <div className="subtle" style={{ marginTop: 8, textAlign: 'left' }}>
                Or use a passkey you already have:
              </div>
              {info.passkeys.map((p) => (
                <button key={p.id} className="btn btn-soft btn-block" disabled={busy} onClick={() => run(() => vaultWithPasskey(p.id))}>
                  <KeyRound size={16} /> {p.name}
                </button>
              ))}
              <p className="subtle" style={{ textAlign: 'left' }}>
                Security keys registered before this version may not support unlocking. If yours doesn't, create a new passkey on it.
              </p>
            </>
          )}
          {error && (
            <button className="btn btn-ghost btn-block" onClick={() => (setStep('passphrase'), setError(null))}>
              Use a passphrase instead
            </button>
          )}
          <div className="vault-foot">{back}</div>
        </div>
      )}

      {step === 'passphrase' && (
        <>
          <PassphraseForm
            minChars={info.min_passphrase_chars}
            submitLabel="Set passphrase"
            busy={busy}
            onSubmit={(p) => run(() => api.setPassphrase(p))}
          />
          <div className="vault-foot">{back}</div>
        </>
      )}

      {step === 'choose' && (
        <div className="vault-foot">
          <SignOut />
        </div>
      )}
    </Shell>
  )
}

function Unlock({ info }: { info: VaultInfo }) {
  const { refresh, user } = useAuth()
  const hasPasskey = info.unlockers.some((u) => u.kind === 'prf')
  const hasPassphrase = info.unlockers.some((u) => u.kind === 'passphrase')
  const [mode, setMode] = useState<'normal' | 'recovery'>('normal')
  const [passphrase, setPassphrase] = useState('')
  const [recovery, setRecovery] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [resetting, setResetting] = useState(false)
  const [confirm, setConfirm] = useState('')

  const run = async (fn: () => Promise<unknown>) => {
    setBusy(true)
    setError(null)
    try {
      await fn()
      await refresh()
    } catch (e) {
      setError(message(e))
    } finally {
      setBusy(false)
    }
  }
  const submit = (fn: () => Promise<unknown>) => (e: FormEvent) => {
    e.preventDefault()
    run(fn)
  }

  return (
    <Shell>
      <div className="vault-icon">
        <Lock size={22} />
      </div>
      <h1>Unlock your diary</h1>
      <p className="muted" style={{ margin: '0 0 22px' }}>
        Your diary is locked. Unlock it to read and write entries.
      </p>
      {error && (
        <div className="alert" style={{ marginBottom: 16, textAlign: 'left' }}>
          {error}
        </div>
      )}

      {mode === 'normal' ? (
        <div className="stack" style={{ gap: 12 }}>
          {hasPasskey && (
            <button
              className="btn btn-primary btn-lg btn-block"
              disabled={busy || !passkeysSupported()}
              onClick={() => run(() => vaultWithPasskey())}
              autoFocus
            >
              <Fingerprint size={18} /> {busy ? 'Waiting…' : 'Unlock with passkey'}
            </button>
          )}
          {hasPasskey && hasPassphrase && <div className="subtle">or</div>}
          {hasPassphrase && (
            <form className="stack" style={{ gap: 10 }} onSubmit={submit(() => api.unlockWithPassphrase(passphrase))}>
              <input
                className="input"
                type="password"
                autoComplete="current-password"
                placeholder="Passphrase"
                aria-label="Passphrase"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                autoFocus={!hasPasskey}
              />
              <button className={`btn ${hasPasskey ? 'btn-soft' : 'btn-primary btn-lg'} btn-block`} disabled={busy || !passphrase}>
                <KeyRound size={17} /> {busy && !hasPasskey ? 'Unlocking…' : 'Unlock with passphrase'}
              </button>
            </form>
          )}
        </div>
      ) : (
        <form className="stack" style={{ gap: 10 }} onSubmit={submit(() => api.unlockWithRecoveryCode(recovery))}>
          <input
            className="input"
            style={{ fontFamily: 'ui-monospace, monospace', textAlign: 'center' }}
            placeholder="XXXX-XXXX-XXXX-XXXX-…"
            aria-label="Recovery code"
            autoComplete="off"
            spellCheck={false}
            value={recovery}
            onChange={(e) => setRecovery(e.target.value)}
            autoFocus
          />
          <button className="btn btn-primary btn-lg btn-block" disabled={busy || !recovery.trim()}>
            <LifeBuoy size={18} /> Unlock with recovery code
          </button>
          <p className="subtle">Afterwards, add a new passkey or passphrase in Settings and make a new recovery code.</p>
        </form>
      )}

      <div className="vault-foot">
        {mode === 'normal' ? (
          <button className="link-btn" onClick={() => (setMode('recovery'), setError(null))}>
            Use recovery code
          </button>
        ) : (
          <button className="link-btn row" style={{ gap: 6 }} onClick={() => (setMode('normal'), setError(null))}>
            <ArrowLeft size={14} /> Back
          </button>
        )}
        <button className="link-btn" onClick={() => setResetting(true)}>
          Lost everything?
        </button>
        <SignOut />
      </div>

      {resetting && (
        <Modal onClose={() => setResetting(false)}>
          <form
            className="stack"
            onSubmit={submit(async () => {
              await api.resetVault(confirm)
              setResetting(false)
            })}
          >
            <h2>Erase your diary and start over?</h2>
            <p className="muted">
              Without a passkey, passphrase or recovery code, nobody can decrypt your entries, so this is the only way forward. Your account,
              sign-in methods and API keys stay; every diary entry is deleted for good.
            </p>
            <label className="field">
              Type your username, <strong>{user?.username}</strong>, to confirm
              <input className="input" value={confirm} onChange={(e) => setConfirm(e.target.value)} autoComplete="off" autoFocus />
            </label>
            {error && <div className="alert">{error}</div>}
            <div className="row" style={{ justifyContent: 'flex-end' }}>
              <button type="button" className="btn btn-ghost" onClick={() => setResetting(false)}>
                Cancel
              </button>
              <button className="btn btn-danger" disabled={busy || confirm.trim() !== user?.username}>
                Erase my diary
              </button>
            </div>
          </form>
        </Modal>
      )}
    </Shell>
  )
}

export default function Vault() {
  const { status } = useAuth()
  const [info, setInfo] = useState<VaultInfo | null>(null)
  const [error, setError] = useState<string | null>(null)

  const load = () =>
    api.vault().then(
      (i) => {
        setInfo(i)
        setError(null)
      },
      (e) => setError(message(e)),
    )
  useEffect(() => {
    load()
  }, [status?.vault])

  if (error) {
    return (
      <Shell>
        <div className="alert">{error}</div>
        <div className="vault-foot">
          <button className="link-btn" onClick={load}>
            Try again
          </button>
          <SignOut />
        </div>
      </Shell>
    )
  }
  if (!info) {
    return (
      <div className="center-screen">
        <Spinner />
      </div>
    )
  }
  return info.state === 'setup' ? <Setup info={info} reload={load} /> : <Unlock info={info} />
}
