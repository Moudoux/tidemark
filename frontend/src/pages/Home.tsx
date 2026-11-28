import { ArrowRight, PenLine } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { Spinner } from '../components/Controls'
import { MoodFace } from '../components/MoodFace'
import { ActivityIcon } from '../components/ActivityIcon'
import { api, type Entry, type Summary } from '../lib/api'
import { useAuth } from '../lib/auth'
import { addDays, eachDay, fmt, fmtLong, greeting, relativeDay, startOfWeek, today } from '../lib/dates'
import { affirmationOfTheDay } from '../lib/messages'
import { MOODS, cap, moodInfo } from '../lib/moods'

export function EntryRow({ e }: { e: Entry }) {
  const snippet = e.highlight || e.journal || e.gratitude
  return (
    <Link to={`/day/${e.date}`} className="entry-row">
      <MoodFace mood={e.mood} size={36} />
      <div className="body">
        <div className="row" style={{ justifyContent: 'space-between' }}>
          <strong>{relativeDay(e.date)}</strong>
          <span className="subtle">{moodInfo(e.mood).label}</span>
        </div>
        {snippet && <div className="snippet">{snippet}</div>}
        {(e.activities.length > 0 || e.emotions.length > 0) && (
          <div className="chips" style={{ marginTop: 8, gap: 6 }}>
            {e.emotions.slice(0, 3).map((t) => (
              <span key={t} className="badge">
                {cap(t)}
              </span>
            ))}
            {e.activities.slice(0, 3).map((t) => (
              <span key={t} className="badge">
                <ActivityIcon name={t} size={12} /> {cap(t)}
              </span>
            ))}
          </div>
        )}
      </div>
    </Link>
  )
}

export default function Home() {
  const { user } = useAuth()
  const navigate = useNavigate()
  const t = today()
  const [recent, setRecent] = useState<Entry[] | null>(null)
  const [summary, setSummary] = useState<Summary | null>(null)

  useEffect(() => {
    const from = addDays(t, -29)
    api.entries(from, t).then(setRecent).catch(() => setRecent([]))
    api.summary(from, t, t).then(setSummary).catch(() => null)
  }, [t])

  if (!recent) {
    return (
      <div className="center-screen" style={{ minHeight: '50vh' }}>
        <Spinner />
      </div>
    )
  }

  const byDate = new Map(recent.map((e) => [e.date, e]))
  const todays = byDate.get(t)
  const week = eachDay(startOfWeek(t), addDays(startOfWeek(t), 6))
  const name = user?.display_name?.split(' ')[0]

  return (
    <div className="stack rise" style={{ gap: 20 }}>
      <section className="hero">
        <div className="eyebrow">{fmtLong(t)}</div>
        <h1>
          {greeting()}
          {name ? `, ${name}` : ''}
        </h1>
        {todays ? (
          <div className="card today-card">
            <MoodFace mood={todays.mood} size={44} />
            <div style={{ flex: 1, minWidth: 180 }}>
              <p style={{ fontWeight: 600 }}>Checked in · feeling {moodInfo(todays.mood).label.toLowerCase()}</p>
              <p className="subtle">Add a thought or change anything.</p>
            </div>
            <button className="btn btn-soft btn-sm" onClick={() => navigate(`/checkin?date=${t}`)}>
              <PenLine size={15} /> Edit
            </button>
          </div>
        ) : (
          <>
            <p className="muted" style={{ marginTop: 6 }}>
              How are you feeling right now?
            </p>
            <div className="hero-faces">
              {MOODS.map((m) => (
                <button key={m.value} className="hero-face" onClick={() => navigate(`/checkin?mood=${m.value}`)}>
                  <MoodFace mood={m.value} size={40} />
                  {m.label}
                </button>
              ))}
            </div>
          </>
        )}
      </section>

      <div className="grid grid-3">
        <div className="card stat">
          <span className="label">Current streak</span>
          <span className="value">
            {summary?.current_streak ?? 0} <span className="subtle">day{summary?.current_streak === 1 ? '' : 's'}</span>
          </span>
          <span className="subtle">Longest: {summary?.longest_streak ?? 0}</span>
        </div>
        <div className="card stat">
          <span className="label">30-day average mood</span>
          {summary?.averages.mood != null ? (
            <div className="row">
              <MoodFace mood={summary.averages.mood} size={28} />
              <span className="value">{summary.averages.mood.toFixed(1)}</span>
              <span className="subtle">/ 5</span>
            </div>
          ) : (
            <span className="value">—</span>
          )}
          <span className="subtle">{summary ? `${summary.entries_logged} check-ins this month` : ''}</span>
        </div>
        <div className="card stat">
          <span className="label">A thought for today</span>
          <span className="affirmation">{affirmationOfTheDay(t)}</span>
        </div>
      </div>

      <section className="card">
        <div className="card-head">
          <h2>This week</h2>
          <Link to="/insights" className="row subtle" style={{ gap: 4 }}>
            Insights <ArrowRight size={15} />
          </Link>
        </div>
        <div className="week-strip">
          {week.map((d) => {
            const e = byDate.get(d)
            const future = d > t
            return (
              <button
                key={d}
                className={`week-day ${d === t ? 'today' : ''}`}
                disabled={future}
                style={future ? { opacity: 0.4, cursor: 'default' } : undefined}
                onClick={() => navigate(e ? `/day/${d}` : `/checkin?date=${d}`)}
                aria-label={`${fmtLong(d)}${e ? `: ${moodInfo(e.mood).label}` : ''}`}
              >
                <span>{fmt(d, { weekday: 'short' })}</span>
                <span className="num">{fmt(d, { day: 'numeric' })}</span>
                {e ? <MoodFace mood={e.mood} size={30} /> : <span className="slot">{future ? '' : '+'}</span>}
              </button>
            )
          })}
        </div>
      </section>

      <section className="card">
        <div className="card-head">
          <h2>Recent days</h2>
          <Link to="/journal" className="row subtle" style={{ gap: 4 }}>
            All entries <ArrowRight size={15} />
          </Link>
        </div>
        {recent.length === 0 ? (
          <div className="empty">
            <p style={{ fontWeight: 600, color: 'var(--text)' }}>Your story starts here.</p>
            <p>Your first check-in takes less than a minute.</p>
            <button className="btn btn-primary" style={{ marginTop: 16 }} onClick={() => navigate('/checkin')}>
              Start my first check-in
            </button>
          </div>
        ) : (
          <div className="stack" style={{ gap: 2 }}>
            {[...recent]
              .reverse()
              .slice(0, 5)
              .map((e) => (
                <EntryRow key={e.date} e={e} />
              ))}
          </div>
        )}
      </section>
    </div>
  )
}
