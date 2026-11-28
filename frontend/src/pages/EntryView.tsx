import { ArrowLeft, ChevronLeft, ChevronRight, PenLine, Trash2 } from 'lucide-react'
import { useEffect, useState } from 'react'
import { useNavigate, useParams } from 'react-router-dom'
import { Modal, Spinner } from '../components/Controls'
import { MoodFace } from '../components/MoodFace'
import { ApiError, api, type Entry } from '../lib/api'
import { addDays, fmtLong, today } from '../lib/dates'
import { SCALES, cap, moodInfo } from '../lib/moods'
import { ActivityIcon, SentimentLabel } from '../components/ActivityIcon'

export default function EntryView() {
  const { date = today() } = useParams()
  const navigate = useNavigate()
  const [entry, setEntry] = useState<Entry | null | undefined>(undefined)
  const [confirm, setConfirm] = useState(false)

  useEffect(() => {
    setEntry(undefined)
    api
      .entry(date)
      .then(setEntry)
      .catch((e) => setEntry(e instanceof ApiError && e.status === 404 ? null : null))
  }, [date])

  const nav = (
    <div className="row" style={{ justifyContent: 'space-between' }}>
      <button className="btn btn-ghost btn-sm" onClick={() => navigate(-1)}>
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
        <div className="empty">
          <Spinner />
        </div>
      </div>
    )

  if (entry === null)
    return (
      <div className="stack rise">
        {nav}
        <div className="card empty">
          <h2 style={{ color: 'var(--text)' }}>{fmtLong(date)}</h2>
          <p style={{ margin: '10px 0 18px' }}>Nothing written for this day — want to add it now?</p>
          <button className="btn btn-primary" onClick={() => navigate(`/checkin?date=${date}`)}>
            Check in for this day
          </button>
        </div>
      </div>
    )

  const m = moodInfo(entry.mood)
  const metrics = (['happiness', 'stress', 'energy', 'anxiety', 'sleep_quality'] as const).filter((k) => entry[k] != null)

  return (
    <div className="stack rise">
      {nav}
      <div className="card stack" style={{ gap: 26 }}>
        <div className="row wrap" style={{ gap: 18 }}>
          <MoodFace mood={entry.mood} size={72} />
          <div style={{ flex: 1, minWidth: 180 }}>
            <div className="eyebrow">{fmtLong(entry.date)}</div>
            <h1>Feeling {m.label.toLowerCase()}</h1>
          </div>
          <div className="row">
            <button className="btn btn-soft" onClick={() => navigate(`/checkin?date=${entry.date}`)}>
              <PenLine size={17} /> Edit
            </button>
            <button className="icon-btn" onClick={() => setConfirm(true)} aria-label="Delete entry">
              <Trash2 size={17} />
            </button>
          </div>
        </div>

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

        {entry.highlight && (
          <div className="detail-section">
            <h3>
              What happened{' '}
              {entry.highlight_sentiment && (
                <span className="badge" style={{ marginLeft: 6 }}>
                  <SentimentLabel sentiment={entry.highlight_sentiment} size={12} />
                </span>
              )}
            </h3>
            <p className="journal-text">{entry.highlight}</p>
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

      {confirm && (
        <Modal onClose={() => setConfirm(false)}>
          <div className="stack">
            <h2>Delete this entry?</h2>
            <p className="muted">This permanently removes {fmtLong(entry.date)} from your diary.</p>
            <div className="row" style={{ justifyContent: 'flex-end' }}>
              <button className="btn btn-ghost" onClick={() => setConfirm(false)}>
                Keep it
              </button>
              <button
                className="btn btn-danger"
                onClick={async () => {
                  await api.deleteEntry(entry.date)
                  navigate('/journal')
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
