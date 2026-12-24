import { ChevronDown, Minus, Plus } from 'lucide-react'
import { useState } from 'react'
import { api, type DayFields, type Entry, type Sentiment } from '../lib/api'
import { ACTIVITIES, EMOTIONS, SCALES, cap } from '../lib/moods'
import { ActivityIcon, SentimentLabel } from './ActivityIcon'
import { ChipPicker, Slider } from './Controls'

const SCALE_KEYS = ['happiness', 'stress', 'energy', 'anxiety', 'sleep_quality'] as const

/**
 * Optional fields about the day as a whole, collapsed until asked for. The
 * 1–10 scales, the highlight and the journal text are from before days had
 * events: they only show on days that have them.
 */
export function DayDetails({ date, entry, onChange }: { date: string; entry: Entry | null; onChange: (date: string, entry: Entry | null) => void }) {
  // Only what was changed here, so saving can't undo anything else.
  const [changes, setChanges] = useState<Partial<DayFields>>({})
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const get = <K extends keyof DayFields>(k: K): DayFields[K] | undefined => (k in changes ? changes[k] : entry?.[k])
  const set = <K extends keyof DayFields>(k: K, v: DayFields[K]) => setChanges((c) => ({ ...c, [k]: v }))
  const dirty = Object.keys(changes).length > 0

  const save = async () => {
    setSaving(true)
    setError(null)
    try {
      onChange(date, await api.updateDay(date, changes))
      setChanges({})
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setSaving(false)
    }
  }

  const hours = get('sleep_hours')
  const emotions = get('emotions') ?? []
  const scales = SCALE_KEYS.filter((k) => entry?.[k] != null)

  return (
    <details className="card day-details">
      <summary>
        <span>
          Day details <span className="subtle">· sleep, gratitude, tags</span>
        </span>
        <ChevronDown size={17} aria-hidden />
      </summary>
      <div className="stack" style={{ gap: 22 }}>
        <div className="field">
          <span className="field-title">Hours of sleep</span>
          <div className="row">
            <button type="button" className="icon-btn" aria-label="Less sleep" onClick={() => set('sleep_hours', Math.max(0, (hours ?? 8) - 0.5))}>
              <Minus size={16} />
            </button>
            <strong style={{ minWidth: 48, textAlign: 'center' }}>{hours == null ? '—' : `${hours}h`}</strong>
            <button type="button" className="icon-btn" aria-label="More sleep" onClick={() => set('sleep_hours', Math.min(24, (hours ?? 7) + 0.5))}>
              <Plus size={16} />
            </button>
            {hours != null && (
              <button type="button" className="btn btn-ghost btn-sm" onClick={() => set('sleep_hours', null)}>
                Clear
              </button>
            )}
          </div>
        </div>
        <label className="field">
          Grateful for
          <input className="input" value={get('gratitude') ?? ''} maxLength={2000} onChange={(e) => set('gratitude', e.target.value)} />
        </label>
        <div className="field">
          <span className="field-title">Feelings through the day</span>
          <ChipPicker options={EMOTIONS.pleasant} selected={emotions} onChange={(v) => set('emotions', v)} allowCustom={false} />
          <ChipPicker options={EMOTIONS.unpleasant} others={EMOTIONS.pleasant} selected={emotions} onChange={(v) => set('emotions', v)} />
        </div>
        <div className="field">
          <span className="field-title">Activities through the day</span>
          <ChipPicker
            options={ACTIVITIES}
            selected={get('activities') ?? []}
            onChange={(v) => set('activities', v)}
            render={(o) => (
              <>
                <ActivityIcon name={o} size={15} /> {cap(o)}
              </>
            )}
          />
        </div>
        {entry?.highlight && (
          <div className="field">
            <span className="field-title">Highlight</span>
            <textarea className="textarea" aria-label="Highlight" value={get('highlight') ?? ''} maxLength={2000} onChange={(e) => set('highlight', e.target.value)} />
            <div className="sentiment">
              {(['positive', 'neutral', 'negative'] as Sentiment[]).map((s) => (
                <button key={s} type="button" aria-pressed={get('highlight_sentiment') === s} className={get('highlight_sentiment') === s ? 'on' : ''} onClick={() => set('highlight_sentiment', s)}>
                  <SentimentLabel sentiment={s} />
                </button>
              ))}
            </div>
          </div>
        )}
        {entry?.journal && (
          <label className="field">
            Journal
            <textarea className="textarea" style={{ minHeight: 160 }} value={get('journal') ?? ''} maxLength={20000} onChange={(e) => set('journal', e.target.value)} />
          </label>
        )}
        {scales.map((k) => (
          <Slider key={k} label={SCALES[k].label} low={SCALES[k].low} high={SCALES[k].high} value={get(k)} onChange={(v) => set(k, v)} />
        ))}
        {error && <div className="alert">{error}</div>}
        <div className="row" style={{ justifyContent: 'flex-end' }}>
          <button type="button" className="btn btn-primary" onClick={save} disabled={!dirty || saving}>
            {saving ? 'Saving…' : 'Save details'}
          </button>
        </div>
      </div>
    </details>
  )
}
