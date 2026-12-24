import { useState } from 'react'
import type { ApiKey, KeyField, KeyPermissions } from '../lib/api'
import { FIELDS, FIELD_LABELS } from '../lib/keys'
import { ChipPicker, Segmented } from './Controls'

const HISTORY = ['all', '7', '30', '90', '365'] as const
type History = (typeof HISTORY)[number]
const HISTORY_LABELS: Record<History, string> = { all: 'All', '7': '7 days', '30': '30 days', '90': '90 days', '365': 'A year' }

const EXPIRY = ['7', '30', '90', '365'] as const
type Expiry = (typeof EXPIRY)[number]
const EXPIRY_LABELS: Record<Expiry, string> = { '7': '7 days', '30': '30 days', '90': '90 days', '365': 'A year' }

/** Make a key (with an expiry) or change one (`editing`). */
export function KeyForm({
  editing,
  onSubmit,
  onCancel,
}: {
  editing?: ApiKey
  onSubmit: (name: string, permissions: KeyPermissions, expiresAt: number) => Promise<unknown>
  onCancel: () => void
}) {
  const start = editing?.permissions
  const [name, setName] = useState(editing?.name ?? 'Claude')
  const [write, setWrite] = useState<'read' | 'write'>(start?.write ? 'write' : 'read')
  const [visible, setVisible] = useState<string[]>(FIELDS.filter((f) => !start?.hidden.includes(f)))
  const [history, setHistory] = useState<string>(start?.history_days == null ? 'all' : String(start.history_days))
  const [expiry, setExpiry] = useState<Expiry>('90')
  // One press makes one key: a second would replace the first on screen, never to be shown again.
  const [busy, setBusy] = useState(false)
  // A window set through the API that the buttons don't offer stays selectable.
  const historyOptions = HISTORY.includes(history as History) ? [...HISTORY] : [...HISTORY, history]

  return (
    <form
      className="stack"
      onSubmit={async (e) => {
        e.preventDefault()
        if (busy) return
        setBusy(true)
        await onSubmit(
          name,
          {
            write: write === 'write',
            hidden: FIELDS.filter((f) => !visible.includes(f)),
            history_days: history === 'all' ? null : Number(history),
          },
          Math.floor(Date.now() / 1000) + Number(expiry) * 86_400,
        )
        setBusy(false)
      }}
    >
      <h2>{editing ? 'Change API key' : 'New API key'}</h2>
      <label className="field">
        Name
        <input className="input" value={name} onChange={(e) => setName(e.target.value)} maxLength={64} autoFocus />
      </label>
      <div className="field">
        <span className="field-title">Access</span>
        <Segmented
          value={write}
          onChange={setWrite}
          options={[
            { value: 'read', label: 'Read only' },
            { value: 'write', label: 'Read & write' },
          ]}
        />
      </div>
      <div className="field">
        <span className="field-title">What it can see</span>
        <span className="field-hint">Tap to leave something out: it then looks empty to the assistant, which can't change it either. Your overall mood is always included. Leaving out Feelings also hides “I feel…” notes. Leaving out Journal also hides text you add to a feeling.</span>
        <ChipPicker options={FIELDS} selected={visible} onChange={setVisible} render={(f) => FIELD_LABELS[f as KeyField]} allowCustom={false} />
      </div>
      <div className="field">
        <span className="field-title">How far back</span>
        <Segmented
          value={history}
          onChange={setHistory}
          options={historyOptions.map((h) => ({ value: h, label: HISTORY_LABELS[h as History] ?? `${h} days` }))}
        />
      </div>
      {editing ? (
        <p className="field-hint" style={{ marginTop: 0 }}>
          {editing.expires_at == null
            ? 'This key never expires.'
            : `Expires ${new Date(editing.expires_at * 1000).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' })}. An expiry can't be extended: make a new key instead.`}
        </p>
      ) : (
        <div className="field">
          <span className="field-title">Expires after</span>
          <Segmented value={expiry} onChange={setExpiry} options={EXPIRY.map((e) => ({ value: e, label: EXPIRY_LABELS[e] }))} />
        </div>
      )}
      <div className="row" style={{ justifyContent: 'flex-end' }}>
        <button type="button" className="btn btn-ghost" onClick={onCancel}>
          Cancel
        </button>
        <button className="btn btn-primary" disabled={busy || !name.trim()}>
          {editing ? 'Save' : 'Create key'}
        </button>
      </div>
    </form>
  )
}
