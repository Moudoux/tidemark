import { ArrowLeft, ChevronLeft, ChevronRight, Trash2 } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Navigate, useNavigate, useParams } from 'react-router-dom'
import { LoadError, Modal, Spinner } from '../components/Controls'
import { MoodFace } from '../components/MoodFace'
import { ApiError, api, type Entry } from '../lib/api'
import { addDays, fmtLong, isDay, today } from '../lib/dates'
import { SCALES, cap, dayMood } from '../lib/moods'
import { ActivityIcon } from '../components/ActivityIcon'
import { DayPanel } from '../components/DayPanel'

export default function EntryView() {
  const { date = '' } = useParams()
  return isDay(date) ? <DayPage date={date} /> : <Navigate to="/" replace />
}

/** Whether there's a page of the app to go back to (not when a day was opened directly). */
const opened = () => ((window.history.state as { idx?: number } | null)?.idx ?? 0) > 0

function DayPage({ date }: { date: string }) {
  const navigate = useNavigate()
  const [entry, setEntry] = useState<Entry | null | undefined>(undefined)
  const [confirm, setConfirm] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [attempt, setAttempt] = useState(0)

  useEffect(() => {
    let alive = true
    setEntry(undefined)
    setError(null)
    setConfirm(false) // It asked about the day before this one.
    api
      .entry(date)
      .then((e) => alive && setEntry(e))
      .catch((e) => {
        if (!alive) return
        if (e instanceof ApiError && e.status === 404) setEntry(null)
        else setError(e instanceof Error ? e.message : String(e))
      })
    return () => {
      alive = false
    }
  }, [date, attempt])

  const nav = (
    <div className="row" style={{ justifyContent: 'space-between' }}>
      <button className="btn btn-ghost btn-sm" onClick={() => (opened() ? navigate(-1) : navigate('/journal'))}>
        <ArrowLeft size={16} /> Back
      </button>
      <div className="row">
        <button className="icon-btn" onClick={() => navigate(`/day/${addDays(date, -1)}`)} aria-label="Previous day">
          <ChevronLeft size={18} />
        </button>
        <button className="icon-btn" disabled={date >= today()} onClick={() => navigate(`/day/${addDays(date, 1)}`)} aria-label="Next day">
          <ChevronRight size={18} />
        </button>
      </div>
    </div>
  )

  if (entry === undefined)
    return (
      <div className="stack">
        {nav}
        {error ? (
          <LoadError error={error} onRetry={() => setAttempt((n) => n + 1)} />
        ) : (
          <div className="empty">
            <Spinner />
          </div>
        )}
      </div>
    )

  const metrics = (['happiness', 'stress', 'energy', 'anxiety', 'sleep_quality'] as const).filter((k) => entry?.[k] != null)
  const hasOwn =
    entry && (metrics.length > 0 || entry.sleep_hours != null || entry.emotions.length > 0 || entry.activities.length > 0 || entry.gratitude || entry.journal)

  return (
    <div className="stack rise">
      {nav}
      <div className="row" style={{ gap: 14 }}>
        {entry && <MoodFace mood={entry.mood} size={44} />}
        <div style={{ flex: 1, minWidth: 0 }}>
          <h1>{fmtLong(date)}</h1>
          <span className="subtle">{entry ? dayMood(entry.mood).label : 'Nothing noted for this day'}</span>
        </div>
        {entry && (
          <button className="icon-btn" onClick={() => setConfirm(true)} aria-label="Delete this day">
            <Trash2 size={17} />
          </button>
        )}
      </div>

      {error && (
        <div className="alert" role="alert">
          {error}
        </div>
      )}

      <DayPanel key={date} date={date} entry={entry} onChange={(d, e) => d === date && setEntry(e)}>
        {hasOwn && (
          <div className="card stack" style={{ gap: 24 }}>
            {(metrics.length > 0 || entry.sleep_hours != null) && (
              <div className="metric-pills">
                {metrics.map((k) => (
                  <div className="metric-pill" key={k}>
                    <div className="k">{SCALES[k].label}</div>
                    <div className="v">
                      {entry[k]}
                      <span className="subtle">/10</span>
                    </div>
                  </div>
                ))}
                {entry.sleep_hours != null && (
                  <div className="metric-pill">
                    <div className="k">Sleep</div>
                    <div className="v">{entry.sleep_hours}h</div>
                  </div>
                )}
              </div>
            )}

            {entry.emotions.length > 0 && (
              <div className="detail-section">
                <h3>Feelings</h3>
                <div className="chips">
                  {entry.emotions.map((t) => (
                    <span key={t} className="chip static">
                      {cap(t)}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {entry.activities.length > 0 && (
              <div className="detail-section">
                <h3>Activities</h3>
                <div className="chips">
                  {entry.activities.map((t) => (
                    <span key={t} className="chip static">
                      <ActivityIcon name={t} /> {cap(t)}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {entry.gratitude && (
              <div className="detail-section">
                <h3>Grateful for</h3>
                <p className="affirmation">“{entry.gratitude}”</p>
              </div>
            )}

            {entry.journal && (
              <div className="detail-section">
                <h3>Journal</h3>
                <p className="journal-text">{entry.journal}</p>
              </div>
            )}
          </div>
        )}
      </DayPanel>

      {confirm && entry && (
        <Modal onClose={() => setConfirm(false)}>
          <div className="stack">
            <h2>Delete this whole day?</h2>
            <p className="muted">This permanently removes {fmtLong(entry.date)} and everything noted on it.</p>
            <div className="row" style={{ justifyContent: 'flex-end' }}>
              <button className="btn btn-ghost" onClick={() => setConfirm(false)}>
                Keep it
              </button>
              <button
                className="btn btn-danger"
                onClick={async () => {
                  try {
                    await api.deleteEntry(entry.date)
                    navigate('/journal')
                  } catch (e) {
                    setConfirm(false)
                    setError(e instanceof Error ? e.message : String(e))
                  }
                }}
              >
                Delete
              </button>
            </div>
          </div>
        </Modal>
      )}
    </div>
  )
}
