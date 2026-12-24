import { BookOpen, Heart, PenLine, Trash2 } from 'lucide-react'
import { useState, type ReactNode } from 'react'
import { api, type DayEvent, type Entry } from '../lib/api'
import { fmtTime, today } from '../lib/dates'
import { MOODS, cap } from '../lib/moods'
import { ActivityIcon, SentimentLabel } from './ActivityIcon'
import { Composer } from './Composer'
import { Modal } from './Controls'
import { DayDetails } from './DayDetails'
import { MoodFace } from './MoodFace'

function EventItem({ e, onEdit, onDelete }: { e: DayEvent; onEdit: () => void; onDelete: () => void }) {
  const tagged = e.sentiment || e.emotions.length > 0 || e.activities.length > 0
  return (
    <li className="event">
      {e.time && <time className="subtle">{fmtTime(e.time)}</time>}
      <div className="event-body">
        {e.kind !== 'event' && (
          <span className="row subtle" style={{ gap: 6 }}>
            {e.kind === 'journal' ? <BookOpen size={13} /> : <Heart size={13} />}
            {e.kind === 'journal' ? 'Journal' : 'Feeling'}
          </span>
        )}
        {e.text && <p className="event-text">{e.text}</p>}
        {tagged && (
          <div className="chips" style={{ gap: 6 }}>
            {e.sentiment && (
              <span className="badge">
                <SentimentLabel sentiment={e.sentiment} size={12} />
              </span>
            )}
            {e.emotions.map((t) => (
              <span key={t} className="badge">
                {cap(t)}
              </span>
            ))}
            {e.activities.map((t) => (
              <span key={t} className="badge">
                <ActivityIcon name={t} size={12} /> {cap(t)}
              </span>
            ))}
          </div>
        )}
      </div>
      <div className="row" style={{ gap: 4 }}>
        <button className="icon-btn" onClick={onEdit} aria-label="Edit">
          <PenLine size={15} />
        </button>
        <button className="icon-btn" onClick={onDelete} aria-label="Delete">
          <Trash2 size={15} />
        </button>
      </div>
    </li>
  )
}

/** Everything about one day that can be added or changed. */
export function DayPanel({
  date,
  entry,
  focusKey,
  onChange,
  children,
}: {
  /** Left out for today, which is then worked out on each save: the page may stay open past midnight. */
  date?: string
  entry: Entry | null
  focusKey?: unknown
  /** The day as saved; null when nothing is left in it. */
  onChange: (date: string, entry: Entry | null) => void
  /** Shown below what was noted. */
  children?: ReactNode
}) {
  const [editing, setEditing] = useState<string | null>(null)
  const [deleting, setDeleting] = useState<DayEvent | null>(null)
  const [error, setError] = useState<string | null>(null)
  const day = () => date ?? today()
  const isToday = day() === today()
  // Changes to what's on the page go to the day it was loaded for.
  const shown = entry?.date ?? day()

  const run = async (save: () => Promise<Entry | null>, d: string) => {
    setError(null)
    try {
      onChange(d, await save())
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    }
  }

  const events = entry?.events ?? []

  return (
    <>
      <Composer
        askTime={!isToday}
        focusKey={focusKey}
        onSave={async (e) => {
          const d = day()
          onChange(d, await api.addEvent(d, e))
        }}
      />
      {error && <div className="alert">{error}</div>}

      {(events.length > 0 || entry?.highlight) && (
        <section className="card" aria-label="Noted this day">
          <ul className="events">
            {entry?.highlight && (
              <li className="event">
                <div className="event-body">
                  <p className="event-text">{entry.highlight}</p>
                  {entry.highlight_sentiment && (
                    <div className="chips">
                      <span className="badge">
                        <SentimentLabel sentiment={entry.highlight_sentiment} size={12} />
                      </span>
                    </div>
                  )}
                </div>
              </li>
            )}
            {events.map((e) =>
              editing === e.id ? (
                <li key={e.id} className="event">
                  <Composer
                    editing={e}
                    onCancel={() => setEditing(null)}
                    onSave={async (v) => {
                      onChange(shown, await api.saveEvent(shown, e.id, v))
                      setEditing(null)
                    }}
                  />
                </li>
              ) : (
                <EventItem key={e.id} e={e} onEdit={() => setEditing(e.id)} onDelete={() => setDeleting(e)} />
              ),
            )}
          </ul>
        </section>
      )}

      {children}

      <section className="card mood-tap">
        <span className="label">{isToday ? 'How is the day overall?' : 'How was the day overall?'} (optional)</span>
        <div className="mood-picker" role="group" aria-label="Overall mood">
          {MOODS.map((m) => {
            const on = entry?.mood === m.value
            return (
              <button
                key={m.value}
                aria-pressed={on}
                className={`mood-option ${on ? 'on' : ''}`}
                onClick={() => {
                  const d = day()
                  run(() => api.updateDay(d, { mood: on ? null : m.value }), d)
                }}
              >
                <MoodFace mood={m.value} size={32} muted={entry?.mood != null && !on} />
                {m.label}
              </button>
            )
          })}
        </div>
      </section>

      <DayDetails key={shown} date={shown} entry={entry} onChange={onChange} />

      {deleting && (
        <Modal onClose={() => setDeleting(null)}>
          <div className="stack">
            <h2>Delete this?</h2>
            <p className="muted event-text clamp">{deleting.text ?? deleting.emotions.map(cap).join(', ')}</p>
            <div className="row" style={{ justifyContent: 'flex-end' }}>
              <button className="btn btn-ghost" onClick={() => setDeleting(null)}>
                Keep it
              </button>
              <button
                className="btn btn-danger"
                onClick={() => {
                  const id = deleting.id
                  setDeleting(null)
                  run(() => api.deleteEvent(shown, id), shown)
                }}
              >
                Delete
              </button>
            </div>
          </div>
        </Modal>
      )}
    </>
  )
}
