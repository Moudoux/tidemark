import {
  Activity,
  Bot,
  Download,
  Fingerprint,
  KeyRound,
  LifeBuoy,
  Link2,
  Lock,
  LogIn,
  LogOut,
  Pencil,
  Plus,
  ShieldCheck,
  SunMoon,
  Trash2,
  User as UserIcon,
  X,
} from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { CopyButton, LoadError, Modal, Segmented } from '../components/Controls'
import { KeyActivity } from '../components/KeyActivity'
import { KeyForm } from '../components/KeyForm'
import { api, type ApiKey, type Passkey, type SsoIdentity, type VaultInfo } from '../lib/api'
import { useAuth } from '../lib/auth'
import { describeKey } from '../lib/keys'
import { setTheme, useTheme } from '../lib/theme'
import { startSso, takeSsoNotice } from '../lib/sso'
import { UnlockPasskeyError, addUnlockPasskey, vaultWithPasskey } from '../lib/webauthn'
import { PassphraseForm, RecoveryCode } from './Vault'

const when = (t: number) => new Date(t * 1000).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' })
const used = (t: number | null) => (t ? `last used ${when(t)}` : 'never used')

/** Something to confirm first, in a dialog. */
interface Question {
  title: string
  body?: string
  action: string
  run: () => void
}

function McpSnippets({ apiKey }: { apiKey: string }) {
  const url = `${window.location.origin}/mcp`
  const [client, setClient] = useState<'code' | 'desktop' | 'http'>('code')
  const snippets = {
    code: `claude mcp add --transport http tidemark ${url} \\\n  --header "Authorization: Bearer ${apiKey}"`,
    desktop: JSON.stringify(
      {
        mcpServers: {
          tidemark: {
            command: 'npx',
            args: ['-y', 'mcp-remote', url, '--header', 'Authorization:${AUTH_HEADER}'],
            env: { AUTH_HEADER: `Bearer ${apiKey}` },
          },
        },
      },
      null,
      2,
    ),
    http: `POST ${url}\nAuthorization: Bearer ${apiKey}\nContent-Type: application/json\n\n{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
  }
  return (
    <div className="stack" style={{ gap: 10 }}>
      <Segmented
        value={client}
        onChange={setClient}
        options={[
          { value: 'code', label: 'Claude Code' },
          { value: 'desktop', label: 'Claude Desktop' },
          { value: 'http', label: 'Raw HTTP' },
        ]}
      />
      <div className="code">{snippets[client]}</div>
      <div className="row">
        <CopyButton text={snippets[client]} label="Copy snippet" />
      </div>
    </div>
  )
}

export default function Settings() {
  const { user, setUser, refresh, status } = useAuth()
  const sso = status?.sso ?? null
  const [passkeys, setPasskeys] = useState<Passkey[] | null>(null)
  const [identities, setIdentities] = useState<SsoIdentity[] | null>(null)
  const [keys, setKeys] = useState<ApiKey[] | null>(null)
  // Shown, so that a failed load doesn't pass for "no keys".
  const [loadError, setLoadError] = useState<string | null>(null)
  const [name, setName] = useState(user?.display_name ?? '')
  // A notice from the single sign-on redirect stays until the next message replaces it.
  const [msg, setMsg] = useState<{ kind: 'ok' | 'err'; text: string } | null>(() => (sso ? takeSsoNotice(sso.provider_name) : null))
  const [newKey, setNewKey] = useState<(ApiKey & { key: string }) | null>(null)
  const [creating, setCreating] = useState(false)
  const [editingKey, setEditingKey] = useState<ApiKey | null>(null)
  const [activityKey, setActivityKey] = useState<ApiKey | null>(null)
  const [renaming, setRenaming] = useState<Passkey | null>(null)
  const [vault, setVault] = useState<VaultInfo | null>(null)
  const [settingPassphrase, setSettingPassphrase] = useState(false)
  const [savingPassphrase, setSavingPassphrase] = useState(false)
  const [recoveryCode, setRecoveryCode] = useState<string | null>(null)

  const [question, setQuestion] = useState<Question | null>(null)
  const hide = useRef<ReturnType<typeof setTimeout>>(undefined)
  const { choice } = useTheme()

  const load = () => {
    const failed = (e: unknown) => setLoadError(e instanceof Error ? e.message : String(e))
    api.vault().then(setVault).catch(failed)
    api.passkeys().then(setPasskeys).catch(failed)
    api.apiKeys().then(setKeys).catch(failed)
    api.ssoIdentities().then(setIdentities).catch(failed)
  }
  useEffect(load, [])

  const flash = (kind: 'ok' | 'err', text: string) => {
    setMsg({ kind, text })
    // Good news goes by itself, after time to read it; a problem stays until it's closed.
    clearTimeout(hide.current)
    if (kind === 'ok') hide.current = setTimeout(() => setMsg(null), Math.max(4000, text.length * 70))
  }

  const unlocksWith = (id: string) => vault?.passkeys.some((p) => p.id === id && p.unlocks) ?? false
  const hasPassphrase = vault?.unlockers.some((u) => u.kind === 'passphrase') ?? false
  const unlockMethods = vault?.unlockers.filter((u) => u.kind !== 'recovery').length ?? 0

  /** Whether passkeys also sign in on this server. */
  const signsIn = status?.passkey_login ?? true

  /** Make a passkey unlock the diary too. Explains when the passkey can't. */
  const enrol = (id: string) => attempt(() => vaultWithPasskey(id), 'This passkey now unlocks your diary.')

  const addPasskey = () =>
    attempt(async () => {
      try {
        await addUnlockPasskey(signsIn)
        flash('ok', signsIn ? 'Passkey added. It signs you in and unlocks your diary.' : 'Passkey added. It unlocks your diary.')
      } catch (e) {
        // Added for signing in only: worth knowing, but not a failure.
        if (!(e instanceof UnlockPasskeyError && e.kept)) throw e
        flash('ok', e.message)
      }
    })

  const linked = identities?.some((i) => i.active) ?? false
  const canRemovePasskey = linked || (signsIn && (passkeys?.length ?? 0) > 1)

  /** Whether it worked. If not, the reason is shown. */
  const attempt = async (fn: () => Promise<unknown>, ok?: string) => {
    try {
      await fn()
      if (ok) flash('ok', ok)
      load()
      return true
    } catch (e) {
      flash('err', e instanceof Error ? e.message : String(e))
      return false
    }
  }

  return (
    <div className="stack rise">
      <div className="page-head">
        <div>
          <div className="eyebrow">Settings</div>
          <h1>Your space</h1>
        </div>
      </div>

      {msg &&
        createPortal(
          <div className={`alert toast ${msg.kind === 'ok' ? 'info' : ''}`} role={msg.kind === 'ok' ? 'status' : 'alert'}>
            <span>{msg.text}</span>
            <button onClick={() => setMsg(null)} aria-label="Close">
              <X size={16} />
            </button>
          </div>,
          document.body,
        )}

      {loadError && (
        <LoadError
          error={loadError}
          onRetry={() => {
            setLoadError(null)
            load()
          }}
        />
      )}

      <section className="card stack">
        <h2 className="row" style={{ gap: 10 }}>
          <UserIcon size={20} /> Profile
        </h2>
        <form
          className="row"
          onSubmit={(e) => {
            e.preventDefault()
            attempt(async () => setUser(await api.updateProfile(name)), 'Saved.')
          }}
        >
          <input className="input" style={{ flex: 1, minWidth: 0 }} value={name} onChange={(e) => setName(e.target.value)} maxLength={64} aria-label="Display name" />
          <button className="btn btn-primary" disabled={!name.trim() || name === user?.display_name}>
            Save
          </button>
        </form>
      </section>

      <section className="card stack">
        <h2 className="row" style={{ gap: 10 }}>
          <SunMoon size={20} /> Appearance
        </h2>
        <div>
          <Segmented
            value={choice}
            onChange={setTheme}
            options={[
              { value: 'system', label: 'Same as device' },
              { value: 'light', label: 'Light' },
              { value: 'dark', label: 'Dark' },
            ]}
          />
        </div>
      </section>

      <section className="card">
        <div className="card-head">
          <h2 className="row" style={{ gap: 10 }}>
            <KeyRound size={20} /> Passkeys
          </h2>
          <button className="btn btn-soft btn-sm" onClick={addPasskey}>
            <Plus size={15} /> Add passkey
          </button>
        </div>
        <p className="subtle" style={{ marginBottom: 6 }}>
          Add a passkey on each device (or a security key) so you're never locked out.
        </p>
        {passkeys?.map((p) => (
          <div className="list-item" key={p.id}>
            <div className="grow">
              <div className="row wrap" style={{ gap: '4px 8px' }}>
                <strong>{p.name}</strong>
                {unlocksWith(p.id) && (
                  <span className="badge">
                    <Lock size={12} /> Unlocks diary
                  </span>
                )}
              </div>
              <div className="subtle">
                Added {when(p.created_at)} · {used(p.last_used_at)}
              </div>
            </div>
            <div className="actions">
              {vault && !unlocksWith(p.id) && (
                <button className="btn btn-ghost btn-sm" onClick={() => enrol(p.id)} disabled={vault.state !== 'unlocked'}>
                  Use to unlock
                </button>
              )}
              <button className="icon-btn" onClick={() => setRenaming(p)} aria-label={`Rename ${p.name}`}>
                <Pencil size={16} />
              </button>
              <button
                className="icon-btn"
                disabled={!canRemovePasskey}
                title={canRemovePasskey ? 'Remove' : "You can't remove your only way to sign in"}
                onClick={() =>
                  setQuestion({
                    title: `Remove passkey “${p.name}”?`,
                    body: `It will no longer ${[signsIn && 'sign you in', unlocksWith(p.id) && 'unlock your diary'].filter(Boolean).join(' or ') || 'be linked to your account'}.`,
                    action: 'Remove',
                    run: () => attempt(() => api.deletePasskey(p.id), 'Passkey removed.'),
                  })
                }
                aria-label={`Remove ${p.name}`}
              >
                <Trash2 size={16} />
              </button>
            </div>
          </div>
        ))}
      </section>

      {vault && (
        <section className="card">
          <div className="card-head">
            <h2 className="row" style={{ gap: 10 }}>
              <ShieldCheck size={20} /> Encryption & unlocking
            </h2>
            <button className="btn btn-soft btn-sm" onClick={() => attempt(api.lockVault).then((ok) => (ok ? refresh() : undefined))}>
              <Lock size={15} /> Lock now
            </button>
          </div>
          <p className="subtle" style={{ marginBottom: 6 }}>
            Your diary is unlocked, and stays unlocked until the server restarts or you lock it. While it's locked, nobody can read it: not the
            server's owner, and not your AI companions.
          </p>
          {vault.unlockers.map((u) => (
            <div className="list-item" key={u.id}>
              {u.kind === 'prf' ? <Fingerprint size={18} /> : u.kind === 'passphrase' ? <KeyRound size={18} /> : <LifeBuoy size={18} />}
              <div className="grow">
                <strong>{u.kind === 'prf' ? (u.name ?? 'Passkey') : u.kind === 'passphrase' ? 'Passphrase' : 'Recovery code'}</strong>
                <div className="subtle">
                  {u.kind === 'recovery' ? 'Created' : 'Added'} {when(u.created_at)} · {used(u.last_used_at)}
                </div>
              </div>
              <div className="actions">
                {u.kind === 'recovery' ? (
                  <button
                    className="btn btn-ghost btn-sm"
                    onClick={() =>
                      setQuestion({
                        title: 'Make a new recovery code?',
                        body: 'The old one stops working.',
                        action: 'Make new code',
                        run: () => attempt(async () => setRecoveryCode((await api.newRecoveryCode()).recovery_code)),
                      })
                    }
                  >
                    New code
                  </button>
                ) : (
                  <>
                    {u.kind === 'passphrase' && (
                      <button className="btn btn-ghost btn-sm" onClick={() => setSettingPassphrase(true)}>
                        Change
                      </button>
                    )}
                    <button
                      className="icon-btn"
                      disabled={unlockMethods <= 1}
                      title={unlockMethods <= 1 ? 'Add another passkey or passphrase first' : 'Remove'}
                      aria-label="Remove"
                      onClick={() =>
                        setQuestion({
                          title: u.kind === 'prf' ? `Stop unlocking with “${u.name ?? 'this passkey'}”?` : 'Remove your passphrase?',
                          body: `It will no longer unlock your diary.${u.kind === 'prf' && signsIn ? ' It can still sign you in.' : ''}`,
                          action: 'Remove',
                          run: () => attempt(() => api.removeUnlocker(u.id), 'Removed.'),
                        })
                      }
                    >
                      <Trash2 size={16} />
                    </button>
                  </>
                )}
              </div>
            </div>
          ))}
          {!hasPassphrase && (
            <div className="row wrap" style={{ marginTop: 10 }}>
              <button className="btn btn-soft btn-sm" onClick={() => setSettingPassphrase(true)}>
                <KeyRound size={15} /> Add a passphrase
              </button>
            </div>
          )}
        </section>
      )}

      {(sso || !!identities?.length) && (
        <section className="card">
          <div className="card-head">
            <h2 className="row" style={{ gap: 10 }}>
              <LogIn size={20} /> Single sign-on
            </h2>
            {sso && identities && !linked && (
              <button className="btn btn-soft btn-sm" onClick={() => attempt(() => startSso({ mode: 'link' }))}>
                <Link2 size={15} /> Link single sign-on
              </button>
            )}
          </div>
          <p className="subtle" style={{ marginBottom: 6 }}>
            {sso
              ? `Sign in with your ${sso.provider_name} account. Only an account linked here can sign in. Signing in never unlocks your diary by itself.`
              : 'Single sign-on is turned off on this server, so these links do nothing right now.'}
          </p>
          {identities?.length === 0 ? (
            <p className="subtle">Not linked yet.</p>
          ) : (
            identities?.map((i) => (
              <div className="list-item" key={i.id}>
                <div className="grow">
                  <div className="row wrap" style={{ gap: '4px 8px' }}>
                    <strong>{i.label || 'Linked account'}</strong>
                    {!i.active && <span className="badge">Other provider</span>}
                  </div>
                  <div className="subtle">
                    {new URL(i.issuer).host} · linked {when(i.created_at)} · {used(i.last_used_at)}
                  </div>
                </div>
                <div className="actions">
                  <button
                    className="icon-btn"
                    onClick={() =>
                      setQuestion({
                        title: 'Unlink this account?',
                        body: "It won't sign you in any more. You can link it again later.",
                        action: 'Unlink',
                        run: () => attempt(() => api.unlinkSso(i.id), 'Unlinked.'),
                      })
                    }
                    aria-label={`Unlink ${i.label || 'account'}`}
                  >
                    <Trash2 size={16} />
                  </button>
                </div>
              </div>
            ))
          )}
        </section>
      )}

      <section className="card">
        <div className="card-head">
          <h2 className="row" style={{ gap: 10 }}>
            <Bot size={20} /> AI companions
          </h2>
          <button className="btn btn-soft btn-sm" onClick={() => setCreating(true)}>
            <Plus size={15} /> New key
          </button>
        </div>
        <p className="subtle" style={{ marginBottom: 10 }}>
          Let an assistant like Claude read your diary to spot patterns and cheer you on. Make a key for it, and choose what it can see, how
          far back, and whether it can also write. New keys always expire. The MCP address is <code>{window.location.origin}/mcp</code>; the
          same keys work with the REST API under <code>/api/entries</code> and <code>/api/summary</code>.
        </p>
        {keys?.length === 0 ? (
          <p className="subtle">No keys yet.</p>
        ) : (
          keys?.map((k) => (
            <div className="list-item" key={k.id}>
              <div className="grow">
                <div className="row wrap" style={{ gap: '4px 8px', marginBottom: 4 }}>
                  <strong>{k.name}</strong>
                  {k.expired && <span className="badge danger">Expired</span>}
                  {describeKey(k.permissions).map((d) => (
                    <span className="badge" key={d}>
                      {d}
                    </span>
                  ))}
                </div>
                <div className="subtle">
                  <code>{k.prefix}…</code> · created {when(k.created_at)} · {used(k.last_used_at)} ·{' '}
                  {k.calls_7d === 1 ? '1 call' : `${k.calls_7d} calls`} this week ·{' '}
                  {k.expires_at == null ? 'never expires' : `${k.expired ? 'expired' : 'expires'} ${when(k.expires_at)}`}
                </div>
              </div>
              <div className="actions">
                <button className="icon-btn" onClick={() => setActivityKey(k)} aria-label={`Activity for ${k.name}`} title="What it did">
                  <Activity size={16} />
                </button>
                {!k.expired && (
                  <button className="icon-btn" onClick={() => setEditingKey(k)} aria-label={`Change ${k.name}`}>
                    <Pencil size={16} />
                  </button>
                )}
                <button
                  className="icon-btn"
                  onClick={() =>
                    setQuestion({
                      title: `Revoke key “${k.name}”?`,
                      body: 'Anything using it will stop working. Its activity log is deleted too.',
                      action: 'Revoke',
                      run: () => attempt(() => api.deleteApiKey(k.id), 'Key revoked.'),
                    })
                  }
                  aria-label={`Revoke ${k.name}`}
                >
                  <Trash2 size={16} />
                </button>
              </div>
            </div>
          ))
        )}
      </section>

      <section className="card stack">
        <h2 className="row" style={{ gap: 10 }}>
          <ShieldCheck size={20} /> Privacy & data
        </h2>
        <p className="subtle">
          Every entry is encrypted with your own key before it's saved (XChaCha20-Poly1305), and that key is itself kept locked. A stolen disk
          or backup can't be read without your passkey, passphrase or recovery code.
        </p>
        <div className="row wrap">
          <a className="btn btn-soft" href={api.exportUrl} download="tidemark-export.json">
            <Download size={17} /> Export my diary (JSON)
          </a>
          <button
            className="btn btn-ghost"
            onClick={() => api.logout().then(refresh, (e) => flash('err', e instanceof Error ? e.message : String(e)))}
          >
            <LogOut size={17} /> Sign out
          </button>
        </div>
      </section>

      {creating && (
        <Modal onClose={() => setCreating(false)}>
          <KeyForm
            onCancel={() => setCreating(false)}
            onSubmit={(name, permissions, expiresAt) =>
              attempt(async () => {
                setNewKey(await api.createApiKey(name, expiresAt, permissions))
                setCreating(false)
              })
            }
          />
        </Modal>
      )}

      {editingKey && (
        <Modal onClose={() => setEditingKey(null)}>
          <KeyForm
            editing={editingKey}
            onCancel={() => setEditingKey(null)}
            onSubmit={(name, permissions) =>
              attempt(async () => {
                await api.updateApiKey(editingKey.id, name, permissions)
                setEditingKey(null)
              }, 'Key updated.')
            }
          />
        </Modal>
      )}

      {activityKey && (
        <Modal onClose={() => setActivityKey(null)}>
          <KeyActivity apiKey={activityKey} onClose={() => setActivityKey(null)} />
        </Modal>
      )}

      {newKey && (
        <Modal onClose={() => setNewKey(null)}>
          <div className="stack">
            <h2>Your new key</h2>
            <div className="alert info">Copy it now. For your safety, it's only shown this once.</div>
            <div className="secret-box">
              <div className="code">{newKey.key}</div>
              <CopyButton text={newKey.key} />
            </div>
            <h3>Connect an assistant</h3>
            <McpSnippets apiKey={newKey.key} />
            <div className="row" style={{ justifyContent: 'flex-end' }}>
              <button className="btn btn-primary" onClick={() => setNewKey(null)}>
                Done
              </button>
            </div>
          </div>
        </Modal>
      )}

      {question && (
        <Modal onClose={() => setQuestion(null)}>
          <div className="stack">
            <h2>{question.title}</h2>
            {question.body && <p className="muted">{question.body}</p>}
            <div className="row" style={{ justifyContent: 'flex-end' }}>
              <button className="btn btn-ghost" onClick={() => setQuestion(null)}>
                Cancel
              </button>
              <button
                className="btn btn-danger"
                onClick={() => {
                  setQuestion(null)
                  question.run()
                }}
              >
                {question.action}
              </button>
            </div>
          </div>
        </Modal>
      )}

      {settingPassphrase && vault && (
        <Modal onClose={() => setSettingPassphrase(false)}>
          <div className="stack">
            <h2>{hasPassphrase ? 'Change passphrase' : 'Add a passphrase'}</h2>
            <p className="muted">It unlocks your diary on any browser, even where passkeys can't.</p>
            <PassphraseForm
              minChars={vault.min_passphrase_chars}
              submitLabel={hasPassphrase ? 'Change passphrase' : 'Add passphrase'}
              busy={savingPassphrase}
              onSubmit={async (p) => {
                setSavingPassphrase(true)
                const ok = await attempt(() => api.setPassphrase(p), hasPassphrase ? 'Passphrase changed.' : 'Passphrase added.')
                setSavingPassphrase(false)
                if (ok) setSettingPassphrase(false)
              }}
              onCancel={() => setSettingPassphrase(false)}
            />
          </div>
        </Modal>
      )}

      {recoveryCode && (
        <Modal onClose={() => undefined}>
          <div className="stack">
            <h2>Your new recovery code</h2>
            <RecoveryCode code={recoveryCode} onDone={() => setRecoveryCode(null)} doneLabel="Done" />
          </div>
        </Modal>
      )}

      {renaming && (
        <Modal onClose={() => setRenaming(null)}>
          <form
            className="stack"
            onSubmit={async (e) => {
              e.preventDefault()
              const n = new FormData(e.currentTarget).get('name') as string
              if (await attempt(() => api.renamePasskey(renaming.id, n), 'Renamed.')) setRenaming(null)
            }}
          >
            <h2>Rename passkey</h2>
            <input className="input" name="name" aria-label="Name" defaultValue={renaming.name} maxLength={64} required autoFocus />
            <div className="row" style={{ justifyContent: 'flex-end' }}>
              <button type="button" className="btn btn-ghost" onClick={() => setRenaming(null)}>
                Cancel
              </button>
              <button className="btn btn-primary">Save</button>
            </div>
          </form>
        </Modal>
      )}
    </div>
  )
}
