import { ChevronLeft, ChevronRight, Search } from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { LoadError, Spinner } from '../components/Controls'
import { api, type Entry } from '../lib/api'
import { addMonths, eachDay, endOfMonth, fmt, fromISO, startOfMonth, today } from '../lib/dates'
import { dayMood } from '../lib/moods'
import { EntryRow } from './Home'

export function MonthPixels({ month, entries, onPick }: { month: string; entries: Map<string, Entry>; onPick: (d: string) => void }) {
  const t = today()
  const days = eachDay(startOfMonth(month), endOfMonth(month))
  const lead = (fromISO(days[0]).getDay() + 6) % 7
  return (
    <div className="pixels">
      {['M', 'T', 'W', 'T', 'F', 'S', 'S'].map((d, i) => (
        <div key={i} className="dow">
          {d}
        </div>
      ))}
      {Array.from({ length: lead }, (_, i) => (
        <div key={`b${i}`} className="pixel blank" />
      ))}
      {days.map((d) => {
        const e = entries.get(d)
        const future = d > t
        const name = `${fmt(d, { weekday: 'long', month: 'long', day: 'numeric' })}${e ? `: ${dayMood(e.mood).label}` : ''}`
        return (
          <button
            key={d}
            className={`pixel ${e ? (e.mood == null ? 'filled no-mood' : 'filled') : ''} ${future ? 'future' : ''} ${d === t ? 'today' : ''}`}
            style={e ? { background: dayMood(e.mood).hex } : undefined}
            disabled={future}
            title={name}
            aria-label={name}
            onClick={() => onPick(d)}
          >
            {fromISO(d).getDate()}
          </button>
        )
      })}
    </div>
  )
}

export default function Journal() {
  const navigate = useNavigate()
  const [month, setMonth] = useState(startOfMonth(today()))
  const [entries, setEntries] = useState<Entry[] | null>(null)
  const [query, setQuery] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [attempt, setAttempt] = useState(0)

  useEffect(() => {
    let alive = true // Leafing quickly, a slow answer for another month must not land here.
    setEntries(null)
    setError(null)
    api
      .entries(month, endOfMonth(month))
      .then((e) => alive && setEntries(e))
      .catch((e) => alive && setError(e instanceof Error ? e.message : String(e)))
    return () => {
      alive = false
    }
  }, [month, attempt])

  const map = useMemo(() => new Map((entries ?? []).map((e) => [e.date, e])), [entries])
  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    const list = [...(entries ?? [])].reverse()
    if (!q) return list
    return list.filter((e) =>
      [e.journal, e.highlight, e.gratitude, ...e.emotions, ...e.activities, ...e.events.flatMap((v) => [v.text, ...v.emotions, ...v.activities])].some((s) => s?.toLowerCase().includes(q)),
    )
  }, [entries, query])

  const isCurrent = month === startOfMonth(today())

  return (
    <div className="stack rise">
      <div className="page-head">
        <div>
          <div className="eyebrow">Journal</div>
          <h1>{fmt(month, { month: 'long', year: 'numeric' })}</h1>
        </div>
        <div className="row">
          <button className="icon-btn" onClick={() => setMonth(addMonths(month, -1))} aria-label="Previous month">
            <ChevronLeft size={18} />
          </button>
          <button className="btn btn-soft btn-sm" onClick={() => setMonth(startOfMonth(today()))} disabled={isCurrent}>
            This month
          </button>
          <button className="icon-btn" onClick={() => setMonth(addMonths(month, 1))} aria-label="Next month" disabled={isCurrent}>
            <ChevronRight size={18} />
          </button>
        </div>
      </div>

      {error ? (
        <LoadError error={error} onRetry={() => setAttempt((n) => n + 1)} />
      ) : (
        <div className="grid" style={{ gridTemplateColumns: 'minmax(0, 360px) minmax(0, 1fr)', alignItems: 'start' }} data-journal-grid>
          <div className="card">
            <MonthPixels month={month} entries={map} onPick={(d) => navigate(`/day/${d}`)} />
            <p className="subtle" style={{ marginTop: 14 }}>
              {entries ? `${entries.length} day${entries.length === 1 ? '' : 's'} with something noted` : 'Loading…'}
            </p>
          </div>
          <div className="card">
            <div className="row" style={{ marginBottom: 12, position: 'relative' }}>
              <Search size={17} style={{ position: 'absolute', left: 14, color: 'var(--text-3)' }} />
              <input className="input" style={{ paddingLeft: 40 }} type="search" placeholder="Search this month…" aria-label="Search this month" value={query} onChange={(e) => setQuery(e.target.value)} />
            </div>
            {!entries ? (
              <div className="empty">
                <Spinner />
              </div>
            ) : filtered.length === 0 ? (
              <div className="empty">{query ? 'Nothing matches that search.' : 'No entries this month yet.'}</div>
            ) : (
              <div className="stack" style={{ gap: 2 }}>
                {filtered.map((e) => (
                  <EntryRow key={e.date} e={e} />
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  )
}
