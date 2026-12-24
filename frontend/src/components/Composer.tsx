import { ChevronDown, ChevronUp } from 'lucide-react'
import { useEffect, useRef, useState, type FormEvent } from 'react'
import type { DayEvent, EventData, EventKind, Feel } from '../lib/api'
import { nowTime } from '../lib/dates'
import { ACTIVITIES, EMOTIONS, cap } from '../lib/moods'
import { ActivityIcon, SentimentLabel } from './ActivityIcon'
import { ChipPicker, Segmented } from './Controls'

const KINDS: { value: EventKind; label: string }[] = [
  { value: 'event', label: 'What happened?' },
  { value: 'journal', label: 'Just journal' },
  { value: 'feeling', label: 'I feel…' },
]
const PLACEHOLDER: Record<EventKind, string> = {
  event: 'One sentence is enough.',
  journal: 'An ordinary day, or whatever is on your mind.',
  feeling: 'Anything to add? (optional)',
}
const FEELS: Feel[] = ['good', 'mixed', 'bad']

function EmotionPicker({ value, onChange }: { value: string[]; onChange: (v: string[]) => void }) {
  return (
    <div className="stack" style={{ gap: 10 }}>
      <ChipPicker options={EMOTIONS.pleasant} selected={value} onChange={onChange} allowCustom={false} />
      <ChipPicker options={EMOTIONS.unpleasant} others={EMOTIONS.pleasant} selected={value} onChange={onChange} />
    </div>
  )
}

/**
 * The box for adding an event, a journal note or a feeling, or with `editing`
 * for changing one. Unsaved text only lives here, in memory: never put it in
 * the browser's storage, where it would lie unencrypted.
 */
export function Composer({
  editing,
  askTime = false,
  focusKey,
  onSave,
  onCancel,
}: {
  editing?: DayEvent
  /** Offer a time (for days other than today); otherwise it's now. */
  askTime?: boolean
  /** Focus the box when this changes. */
  focusKey?: unknown
  onSave: (e: EventData) => Promise<void>
  onCancel?: () => void
}) {
  const [kind, setKind] = useState<EventKind>(editing?.kind ?? 'event')
  const [text, setText] = useState(editing?.text ?? '')
  const [sentiment, setSentiment] = useState<Feel | null>(editing?.sentiment ?? null)
  const [emotions, setEmotions] = useState<string[]>(editing?.emotions ?? [])
  const [activities, setActivities] = useState<string[]>(editing?.activities ?? [])
  const [time, setTime] = useState(editing?.time ?? '')
  const [open, setOpen] = useState<'emotions' | 'activities' | null>(null)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const box = useRef<HTMLTextAreaElement>(null)

  // Not on touch screens by itself: the keyboard would cover the page.
  useEffect(() => {
    if (focusKey != null || window.matchMedia('(pointer: fine)').matches) box.current?.focus()
  }, [focusKey])

  const showTime = askTime || !!editing
  const canSave = !saving && (text.trim() !== '' || (kind === 'feeling' && emotions.length > 0))

  const save = async (e?: FormEvent) => {
    e?.preventDefault()
    if (!canSave) return
    setSaving(true)
    setError(null)
    try {
      await onSave({ kind, text: text.trim() || null, time: showTime ? time || null : nowTime(), sentiment: kind === 'event' ? sentiment : null, emotions, activities })
      if (!editing) {
        setText('')
        setSentiment(null)
        setEmotions([])
        setActivities([])
        setTime('')
        setOpen(null)
        if (window.matchMedia('(pointer: fine)').matches) box.current?.focus()
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setSaving(false)
    }
  }

  const expander = (id: 'emotions' | 'activities', label: string, chosen: string[]) => (
    <button type="button" className={`chip ${chosen.length ? 'on' : ''}`} aria-expanded={open === id} onClick={() => setOpen(open === id ? null : id)}>
      {chosen.length ? `${label}: ${chosen.length}` : label}
      {open === id ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
    </button>
  )

  return (
    <form className={editing ? 'composer' : 'card composer'} onSubmit={save}>
      <Segmented value={kind} onChange={setKind} options={KINDS} />
      {kind === 'feeling' && <EmotionPicker value={emotions} onChange={setEmotions} />}
      <textarea
        ref={box}
        className="textarea"
        style={{ minHeight: kind === 'journal' ? 160 : 76 }}
        aria-label={KINDS.find((k) => k.value === kind)!.label}
        placeholder={PLACEHOLDER[kind]}
        value={text}
        maxLength={20000}
        onChange={(e) => setText(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) save()
        }}
      />
      {kind === 'event' && (
        <div className="sentiment" role="group" aria-label="How was it? (optional)">
          {FEELS.map((f) => (
            <button key={f} type="button" aria-pressed={sentiment === f} className={sentiment === f ? 'on' : ''} onClick={() => setSentiment(sentiment === f ? null : f)}>
              <SentimentLabel sentiment={f} />
            </button>
          ))}
        </div>
      )}
      <div className="composer-foot">
        <div className="chips">
          {kind !== 'feeling' && expander('emotions', 'Feelings', emotions)}
          {expander('activities', 'Activities', activities)}
          {showTime && (
            <label className="time-field">
              Time
              <input type="time" className="input time-input" value={time} onChange={(e) => setTime(e.target.value)} />
            </label>
          )}
        </div>
        <div className="row">
          {onCancel && (
            <button type="button" className="btn btn-ghost" onClick={onCancel}>
              Cancel
            </button>
          )}
          <button type="submit" className="btn btn-primary" disabled={!canSave}>
            {saving ? 'Saving…' : 'Save'}
          </button>
        </div>
      </div>
      {open === 'emotions' && kind !== 'feeling' && <EmotionPicker value={emotions} onChange={setEmotions} />}
      {open === 'activities' && (
        <ChipPicker
          options={ACTIVITIES}
          selected={activities}
          onChange={setActivities}
          render={(o) => (
            <>
              <ActivityIcon name={o} size={15} /> {cap(o)}
            </>
          )}
        />
      )}
      {error && <div className="alert">{error}</div>}
    </form>
  )
}
