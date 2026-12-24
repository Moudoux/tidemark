import { ArrowRight } from 'lucide-react'
import { useCallback, useEffect, useReducer, useState } from 'react'
import { Link, useLocation, useNavigate } from 'react-router-dom'
import { LoadError, Spinner } from '../components/Controls'
import { DayPanel } from '../components/DayPanel'
import { MoodFace } from '../components/MoodFace'
import { ActivityIcon } from '../components/ActivityIcon'
import { api, type Entry, type Summary } from '../lib/api'
import { useAuth } from '../lib/auth'
import { addDays, eachDay, fmt, fmtLong, greeting, relativeDay, startOfWeek, today } from '../lib/dates'
import { affirmationOfTheDay } from '../lib/messages'
import { cap, dayMood } from '../lib/moods'

export function EntryRow({ e }: { e: Entry }) {
  const texts = e.events.flatMap((v) => v.text ?? [])
  const snippet = [e.highlight, ...texts].filter(Boolean).join(' · ') || e.journal || e.gratitude
  const emotions = [...new Set([...e.emotions, ...e.events.flatMap((v) => v.emotions)])]
  const activities = [...new Set([...e.activities, ...e.events.flatMap((v) => v.activities)])]
  return (
    <Link to={`/day/${e.date}`} className="entry-row">
      <MoodFace mood={e.mood} size={36} />
      <div className="body">
        <div className="row" style={{ justifyContent: 'space-between' }}>
          <strong>{relativeDay(e.date)}</strong>
          {e.mood != null && <span className="subtle">{dayMood(e.mood).label}</span>}
        </div>
        {snippet && <div className="snippet">{snippet}</div>}
        {(activities.length > 0 || emotions.length > 0) && (
          <div className="chips" style={{ marginTop: 8, gap: 6 }}>
            {emotions.slice(0, 3).map((t) => (
              <span key={t} className="badge">
                {cap(t)}
              </span>
            ))}
            {activities.slice(0, 3).map((t) => (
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
  const location = useLocation()
  const t = today()
  const [, refresh] = useReducer((n: number) => n + 1, 0)
  const [recent, setRecent] = useState<Entry[] | null>(null)
  const [summary, setSummary] = useState<Summary | null>(null)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(
    () =>
      api.entries(addDays(t, -29), t).then(
        (e) => {
          setRecent(e)
          setError(null)
        },
        (e: unknown) => setError(e instanceof Error ? e.message : String(e)),
      ),
    [t],
  )
  useEffect(() => void load(), [load])

  // After every change too, for the numbers below.
  useEffect(() => {
    let alive = true // A slow answer from before the last change must not land here.
    api
      .summary(addDays(t, -29), t, t)
      .catch(() => null)
      .then((s) => alive && setSummary(s))
    return () => {
      alive = false
    }
  }, [t, recent])

  // Left open overnight, it should come back as today.
  useEffect(() => {
    document.addEventListener('visibilitychange', refresh)
    return () => document.removeEventListener('visibilitychange', refresh)
  }, [])

  if (!recent) {
    if (error) return <LoadError error={error} onRetry={() => (setError(null), load())} />
    return (
      <div className="center-screen" style={{ minHeight: '50vh' }}>
        <Spinner />
      </div>
    )
  }

  const byDate = new Map(recent.map((e) => [e.date, e]))
  const week = eachDay(startOfWeek(t), addDays(startOfWeek(t), 6))
  const name = user?.display_name?.split(' ')[0]

  return (
    <div className="stack rise">
      <section className="hero">
        <div className="eyebrow">{fmtLong(t)}</div>
        <h1>
          {greeting()}
          {name ? `, ${name}` : ''}
        </h1>
      </section>

      <DayPanel
        entry={byDate.get(t) ?? null}
        focusKey={(location.state as { focus?: number } | null)?.focus}
        onChange={(d, e) => setRecent((r) => [...(r ?? []).filter((x) => x.date !== d), ...(e ? [e] : [])].sort((a, b) => a.date.localeCompare(b.date)))}
      />

      <div className="grid grid-3 home-stats">
        <div className="card stat">
          <span className="label">Current streak</span>
          <span className="value">
            {summary ? summary.current_streak : '—'} {summary && <span className="subtle">day{summary.current_streak === 1 ? '' : 's'}</span>}
          </span>
          <span className="subtle">{summary ? `Longest: ${summary.longest_streak} day${summary.longest_streak === 1 ? '' : 's'}` : ''}</span>
        </div>
        <div className="card stat">
          <span className="label">30-day average mood</span>
          {summary?.averages.mood != null ? (
            <div className="row">
              <MoodFace mood={summary.averages.mood} size={28} />
              <span className="value">
                {summary.averages.mood.toFixed(1)}
                <span className="subtle"> / 5</span>
              </span>
            </div>
          ) : (
            <span className="value">—</span>
          )}
          <span className="subtle">{summary ? `${summary.days_with_mood} day${summary.days_with_mood === 1 ? '' : 's'} with a mood` : ''}</span>
        </div>
        <div className="card stat">
          <span className="label">A thought for today</span>
          <span className="affirmation">{affirmationOfTheDay(t)}</span>
        </div>
      </div>

      <section className="card">
        <div className="card-head">
          <h2>This week</h2>
          <Link to="/insights" className="row subtle head-link">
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
                onClick={() => navigate(`/day/${d}`)}
                aria-label={`${fmtLong(d)}${e ? `: ${dayMood(e.mood).label}` : ''}`}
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
          <Link to="/journal" className="row subtle head-link">
            All entries <ArrowRight size={15} />
          </Link>
        </div>
        {recent.length === 0 ? (
          <div className="empty">
            <p style={{ fontWeight: 600, color: 'var(--text)' }}>Your story starts here.</p>
            <p>Write one sentence in the box above.</p>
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
