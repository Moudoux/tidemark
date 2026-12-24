import { ChevronLeft, ChevronRight, ChartLine as LineIcon, Lightbulb, Table2, TrendingDown, TrendingUp } from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Bar, BarChart, CartesianGrid, Cell, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { LoadError, Segmented, Spinner } from '../components/Controls'
import { MoodFace } from '../components/MoodFace'
import { api, type Entry, type Summary, type TagStat } from '../lib/api'
import { addDays, addMonths, eachDay, endOfMonth, fmt, fmtShort, fromISO, startOfMonth, startOfWeek, today } from '../lib/dates'
import { EMOTIONS, MOODS, NO_MOOD, cap, dayMood, moodInfo } from '../lib/moods'
import { ActivityIcon } from '../components/ActivityIcon'
import { MonthPixels } from './Journal'

type Range = 'week' | 'month' | 'quarter' | 'year'

const SERIES = [
  { key: 'happiness', label: 'Happiness', color: 'var(--series-1)' },
  { key: 'stress', label: 'Stress', color: 'var(--series-2)' },
  { key: 'energy', label: 'Energy', color: 'var(--series-3)' },
  { key: 'anxiety', label: 'Anxiety', color: 'var(--series-4)' },
] as const
type SeriesKey = (typeof SERIES)[number]['key']

function rangeFor(r: Range, anchor: string): [string, string] {
  switch (r) {
    case 'week': {
      const s = startOfWeek(anchor)
      return [s, addDays(s, 6)]
    }
    case 'month':
      return [startOfMonth(anchor), endOfMonth(anchor)]
    case 'quarter':
      return [addDays(anchor, -89), anchor]
    case 'year':
      return [`${anchor.slice(0, 4)}-01-01`, `${anchor.slice(0, 4)}-12-31`]
  }
}

function shift(r: Range, anchor: string, dir: 1 | -1): string {
  switch (r) {
    case 'week':
      return addDays(anchor, 7 * dir)
    case 'month':
      return addMonths(anchor, dir)
    case 'quarter':
      return addDays(anchor, 90 * dir)
    case 'year':
      return `${Number(anchor.slice(0, 4)) + dir}${anchor.slice(4)}`
  }
}

function title(r: Range, from: string, to: string) {
  if (r === 'month') return fmt(from, { month: 'long', year: 'numeric' })
  if (r === 'year') return from.slice(0, 4)
  // The year only when it isn't this one, or when the range crosses into another.
  const year = to.slice(0, 4)
  const long = (d: string) => fmt(d, { month: 'short', day: 'numeric', year: 'numeric' })
  if (from.slice(0, 4) !== year) return `${long(from)} – ${long(to)}`
  return `${fmtShort(from)} – ${year === today().slice(0, 4) ? fmtShort(to) : long(to)}`
}

const days = (n: number) => `${n} day${n === 1 ? '' : 's'}`

const avg = (xs: number[]) => (xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : null)

/** Daily points for short ranges; weekly averages for a year so the line stays readable. */
function buildSeries(entries: Entry[], from: string, to: string, weekly: boolean) {
  const byDate = new Map(entries.map((e) => [e.date, e]))
  const shown = eachDay(from, to > today() ? today() : to)
  if (!weekly) {
    return shown.map((d) => {
      const e = byDate.get(d)
      return {
        date: d,
        label: fmt(d, shown.length <= 7 ? { weekday: 'short' } : { month: 'short', day: 'numeric' }),
        mood: e?.mood ?? null,
        happiness: e?.happiness ?? null,
        stress: e?.stress ?? null,
        energy: e?.energy ?? null,
        anxiety: e?.anxiety ?? null,
      }
    })
  }
  const buckets = new Map<string, Entry[]>()
  for (const d of shown) {
    const wk = startOfWeek(d)
    if (!buckets.has(wk)) buckets.set(wk, [])
    const e = byDate.get(d)
    if (e) buckets.get(wk)!.push(e)
  }
  return [...buckets.entries()].map(([wk, es]) => {
    const pick = (k: keyof Entry) => {
      const v = avg(es.map((e) => e[k]).filter((x): x is number => typeof x === 'number'))
      return v == null ? null : Math.round(v * 10) / 10
    }
    return { date: wk, label: fmtShort(wk), mood: pick('mood'), happiness: pick('happiness'), stress: pick('stress'), energy: pick('energy'), anxiety: pick('anxiety') }
  })
}

type Point = ReturnType<typeof buildSeries>[number]

function ChartTooltip({ active, payload, weekly }: { active?: boolean; payload?: { payload: Point; name: string; value: number; color: string }[]; weekly: boolean }) {
  if (!active || !payload?.length) return null
  const p = payload[0].payload
  return (
    <div className="chart-tooltip">
      <div style={{ fontWeight: 700, marginBottom: 4 }}>{weekly ? `Week of ${fmtShort(p.date)}` : fmt(p.date, { weekday: 'long', month: 'short', day: 'numeric' })}</div>
      {payload
        .filter((x) => x.value != null)
        .map((x) => (
          <div key={x.name} className="row" style={{ gap: 8 }}>
            <span className="mood-dot" style={{ background: x.color, width: 8, height: 8 }} />
            <span className="muted">{x.name}</span>
            <strong style={{ marginLeft: 'auto' }}>{x.name === 'Mood' ? `${x.value} · ${moodInfo(x.value).label}` : x.value}</strong>
          </div>
        ))}
    </div>
  )
}

function MoodDot(props: { cx?: number; cy?: number; payload?: Point }) {
  const { cx, cy, payload } = props
  if (cx == null || cy == null || payload?.mood == null) return null
  return <circle cx={cx} cy={cy} r={5} fill={moodInfo(payload.mood).hex} stroke="var(--surface)" strokeWidth={2} />
}

const hasDelta = (tags: TagStat[]) => tags.slice(0, 8).some((t) => t.mood_delta != null && Math.abs(t.mood_delta) >= 0.1)
const deltaKey = <span className="subtle">▲▼ mood vs. other days</span>

function TagBars({ tags, icons }: { tags: TagStat[]; icons?: boolean }) {
  const max = Math.max(1, ...tags.map((t) => t.count))
  if (!tags.length) return <p className="subtle">Nothing tagged in this period yet.</p>
  return (
    <div>
      {tags.slice(0, 8).map((t) => (
        <div className="bar-row" key={t.name} title={`${days(t.count)}${t.avg_mood != null ? `, average mood ${t.avg_mood.toFixed(1)}` : ''}`}>
          <span className="row" style={{ gap: 8, minWidth: 0, color: 'var(--text)' }}>
            {icons && <ActivityIcon name={t.name} size={15} />}
            <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{cap(t.name)}</span>
          </span>
          <div className="bar-track">
            <div style={{ width: `${(t.count / max) * 100}%` }} />
          </div>
          <span className="row" style={{ gap: 8, minWidth: 74, justifyContent: 'flex-end' }}>
            <span className="subtle">{t.count}×</span>
            {t.mood_delta != null && Math.abs(t.mood_delta) >= 0.1 && (
              <span className={`delta ${t.mood_delta > 0 ? 'up' : 'down'}`} aria-label={`mood ${t.mood_delta > 0 ? 'higher' : 'lower'} by ${Math.abs(t.mood_delta)}`}>
                {t.mood_delta > 0 ? '▲' : '▼'}
                {Math.abs(t.mood_delta).toFixed(1)}
              </span>
            )}
          </span>
        </div>
      ))}
    </div>
  )
}

function insightsFrom(s: Summary, entries: Entry[]): string[] {
  const out: string[] = []
  const lifts = s.activities.filter((a) => a.count >= 2 && (a.mood_delta ?? 0) >= 0.4).sort((a, b) => (b.mood_delta ?? 0) - (a.mood_delta ?? 0))
  if (lifts[0]) out.push(`Your mood is ${lifts[0].mood_delta!.toFixed(1)} points higher on days with ${lifts[0].name}. Worth making room for.`)
  const drains = s.activities.filter((a) => a.count >= 2 && (a.mood_delta ?? 0) <= -0.4).sort((a, b) => (a.mood_delta ?? 0) - (b.mood_delta ?? 0))
  if (drains[0]) out.push(`Your mood tends to be lower on days with ${drains[0].name}. Be extra gentle with yourself around it.`)
  if (s.mood_trend != null && s.mood_trend >= 0.3) out.push(`Your mood has been rising through this period (+${s.mood_trend.toFixed(1)}). Something is working.`)
  if (s.mood_trend != null && s.mood_trend <= -0.3) out.push(`Your mood dipped a little during this period. That's okay: noticing it is the first step to turning the tide.`)
  const wd = s.by_weekday.filter((w) => w.avg_mood != null && w.count >= 2).sort((a, b) => b.avg_mood! - a.avg_mood!)
  const full: Record<string, string> = { Mon: 'Monday', Tue: 'Tuesday', Wed: 'Wednesday', Thu: 'Thursday', Fri: 'Friday', Sat: 'Saturday', Sun: 'Sunday' }
  if (wd.length >= 3 && wd[0].avg_mood! > wd[1].avg_mood!) out.push(`${full[wd[0].weekday]}s are usually your brightest days.`)
  if (s.current_streak >= 3) out.push(`You're on a ${s.current_streak}-day streak. Consistency like that builds real self-knowledge.`)
  const topGood = s.emotions.find((e) => EMOTIONS.pleasant.includes(e.name))
  if (topGood && topGood.count >= 2) out.push(`You felt ${topGood.name} on ${topGood.count} days. Notice what brings that on.`)
  const grateful = entries.filter((e) => e.gratitude).length // The summary only lists the latest ones.
  if (grateful >= 3) out.push(`You found something to be grateful for on ${grateful} days. That's a beautiful habit.`)
  return out.slice(0, 4)
}

export default function Insights() {
  const navigate = useNavigate()
  const t = today()
  const [range, setRange] = useState<Range>('month')
  const [anchor, setAnchor] = useState(t)
  const [from, to] = rangeFor(range, anchor)
  const [entries, setEntries] = useState<Entry[] | null>(null)
  const [summary, setSummary] = useState<Summary | null>(null)
  const [hidden, setHidden] = useState<Set<SeriesKey>>(new Set())
  const [showTable, setShowTable] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [attempt, setAttempt] = useState(0)

  useEffect(() => {
    let alive = true // A slow answer for another period must not land here.
    setEntries(null)
    setError(null)
    Promise.all([api.entries(from, to), api.summary(from, to, t)])
      .then(([e, s]) => {
        if (!alive) return
        setEntries(e)
        setSummary(s)
      })
      .catch((e) => alive && setError(e instanceof Error ? e.message : String(e)))
    return () => {
      alive = false
    }
  }, [from, to, t, attempt])

  const weekly = range === 'year'
  const series = useMemo(() => (entries ? buildSeries(entries, from, to, weekly) : []), [entries, from, to, weekly])
  const byDate = useMemo(() => new Map((entries ?? []).map((e) => [e.date, e])), [entries])
  const canForward = to < t

  const head = (
    <div className="page-head">
      <div>
        <div className="eyebrow">Insights</div>
        <h1>{title(range, from, to)}</h1>
      </div>
      <div className="row wrap">
        <Segmented
          value={range}
          onChange={(r) => {
            setRange(r)
            setAnchor(t)
          }}
          options={[
            { value: 'week', label: 'Week' },
            { value: 'month', label: 'Month' },
            { value: 'quarter', label: '90 days' },
            { value: 'year', label: 'Year' },
          ]}
        />
        <div className="row" style={{ gap: 6 }}>
          <button className="icon-btn" onClick={() => setAnchor(shift(range, anchor, -1))} aria-label="Earlier">
            <ChevronLeft size={18} />
          </button>
          <button className="icon-btn" onClick={() => setAnchor(shift(range, anchor, 1))} disabled={!canForward} aria-label="Later">
            <ChevronRight size={18} />
          </button>
        </div>
      </div>
    </div>
  )

  if (!entries || !summary) {
    return (
      <div className="stack">
        {head}
        {error ? (
          <LoadError error={error} onRetry={() => setAttempt((n) => n + 1)} />
        ) : (
          <div className="empty">
            <Spinner />
          </div>
        )}
      </div>
    )
  }

  if (entries.length === 0) {
    return (
      <div className="stack rise">
        {head}
        <div className="card empty">
          <h2 style={{ color: 'var(--text)' }}>Nothing noted in this period</h2>
          <p style={{ margin: '10px 0 18px' }}>Patterns appear once you've noted a few things.</p>
          <button className="btn btn-primary" onClick={() => navigate('/', { state: { focus: Date.now() } })}>
            Add something
          </button>
        </div>
      </div>
    )
  }

  const a = summary.averages
  const insights = insightsFrom(summary, entries)
  const counts = summary.event_counts
  const goodEvents = summary.events.filter((e) => e.sentiment === 'good').slice(0, 3)
  const happened = counts.events + entries.filter((e) => e.highlight).length
  const elapsedDays = Math.max(1, Math.min(summary.days_in_range, Math.round((fromISO(to > t ? t : to).getTime() - fromISO(from).getTime()) / 86400000) + 1))
  const hasScales = entries.some((e) => SERIES.some((s) => e[s.key] != null))
  const visible = SERIES.filter((s) => !hidden.has(s.key))
  const maxDist = Math.max(1, ...summary.mood_distribution)
  const axis = { stroke: 'var(--text-3)', fontSize: 12, tickLine: false, axisLine: false } as const

  return (
    <div className="stack rise">
      {head}

      <div className="grid grid-4">
        <div className="card stat">
          <span className="label">Average mood</span>
          <div className="row">
            {a.mood != null && <MoodFace mood={a.mood} size={34} />}
            <span className="value">
              {a.mood?.toFixed(1) ?? '—'}
              {a.mood != null && <span className="subtle"> / 5</span>}
            </span>
          </div>
          {summary.mood_trend != null && Math.abs(summary.mood_trend) >= 0.1 && (
            <span className="row subtle" style={{ gap: 4, alignItems: 'flex-start' }}>
              {summary.mood_trend > 0 ? <TrendingUp size={15} color="var(--mood-5)" /> : <TrendingDown size={15} color="var(--mood-1)" />}
              {summary.mood_trend > 0 ? 'Up' : 'Down'} {Math.abs(summary.mood_trend).toFixed(1)} in the second half
            </span>
          )}
        </div>
        <div className="card stat">
          <span className="label">Days noted</span>
          <span className="value">
            {summary.entries_logged}
            <span className="subtle"> / {elapsedDays}</span>
          </span>
          <span className="subtle">{Math.round((summary.entries_logged / elapsedDays) * 100)}% of days</span>
        </div>
        <div className="card stat">
          <span className="label">Events noted</span>
          <span className="value">{happened}</span>
          <span className="subtle">
            {counts.good}&nbsp;good · {counts.mixed}&nbsp;mixed · {counts.bad}&nbsp;bad
          </span>
        </div>
        <div className="card stat">
          <span className="label">Average sleep</span>
          <span className="value">{a.sleep_hours != null ? `${a.sleep_hours.toFixed(1)}h` : '—'}</span>
          <span className="subtle">{a.sleep_quality != null ? `Quality ${a.sleep_quality.toFixed(1)}/10` : a.sleep_hours != null ? 'a night' : 'Not noted'}</span>
        </div>
      </div>

      {insights.length > 0 && (
        <div className="card">
          <div className="card-head">
            <h2 className="row" style={{ gap: 10 }}>
              <Lightbulb size={20} color="var(--accent)" /> What we noticed
            </h2>
          </div>
          <div className="grid grid-2" style={{ gap: 12 }}>
            {insights.map((s) => (
              <div key={s} className="reaction" style={{ boxShadow: 'none', background: 'var(--surface-2)' }}>
                <span>{s}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {summary.days_with_mood > 0 && (
        <div className="card">
          <div className="card-head">
            <h2>Mood {weekly ? 'by week' : 'over time'}</h2>
            <span className="subtle">{weekly ? 'Weekly average' : 'Each dot is a day with a mood'}</span>
          </div>
          <div style={{ height: 240 }}>
            <ResponsiveContainer>
              <LineChart data={series} margin={{ top: 10, right: 12, bottom: 0, left: -18 }}>
                <CartesianGrid vertical={false} stroke="var(--grid)" />
                <XAxis dataKey="label" {...axis} interval="preserveStartEnd" minTickGap={18} tickMargin={8} />
                <YAxis domain={[1, 5]} ticks={[1, 2, 3, 4, 5]} {...axis} tickFormatter={(v) => moodInfo(v).label} width={64} />
                <Tooltip content={<ChartTooltip weekly={weekly} />} cursor={{ stroke: 'var(--border)', strokeWidth: 1 }} />
                <Line type="monotone" dataKey="mood" name="Mood" stroke="var(--accent)" strokeWidth={2} connectNulls dot={<MoodDot />} activeDot={{ r: 7 }} isAnimationActive={false} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>
      )}

      {hasScales && (
        <div className="card">
          <div className="card-head">
            <h2>1–10 scales</h2>
            <button className="btn btn-soft btn-sm" onClick={() => setShowTable((v) => !v)}>
              {showTable ? <LineIcon size={15} /> : <Table2 size={15} />} {showTable ? 'Chart' : 'Table'}
            </button>
          </div>
          {!showTable && (
            <div className="legend" style={{ gap: 6, marginBottom: 12 }} role="group" aria-label="Lines to show">
              {SERIES.map((s) => (
                <button
                  key={s.key}
                  className={`chip ${hidden.has(s.key) ? '' : 'on'}`}
                  aria-pressed={!hidden.has(s.key)}
                  onClick={() =>
                    setHidden((h) => {
                      const n = new Set(h)
                      if (n.has(s.key)) n.delete(s.key)
                      else n.add(s.key)
                      return n
                    })
                  }
                >
                  <span className="mood-dot" style={{ background: s.color, width: 9, height: 9, opacity: hidden.has(s.key) ? 0.3 : 1 }} />
                  {s.label}
                </button>
              ))}
            </div>
          )}
          {showTable ? (
            <div style={{ overflowX: 'auto', whiteSpace: 'nowrap' }}>
              <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.88rem' }}>
                <thead>
                  <tr style={{ textAlign: 'left', color: 'var(--text-3)' }}>
                    <th style={{ padding: 6 }}>{weekly ? 'Week of' : 'Day'}</th>
                    <th style={{ padding: 6 }}>Mood</th>
                    {SERIES.map((s) => (
                      <th key={s.key} style={{ padding: 6 }}>
                        {s.label}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {series
                    .filter((p) => SERIES.some((s) => p[s.key] != null))
                    .map((p) => (
                      <tr key={p.date} style={{ borderTop: '1px solid var(--border)' }}>
                        <td style={{ padding: 6 }}>{fmtShort(p.date)}</td>
                        <td style={{ padding: 6 }}>{p.mood ?? '—'}</td>
                        {SERIES.map((s) => (
                          <td key={s.key} style={{ padding: 6 }}>
                            {p[s.key] ?? '—'}
                          </td>
                        ))}
                      </tr>
                    ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div style={{ height: 240 }}>
              <ResponsiveContainer>
                <LineChart data={series} margin={{ top: 10, right: 12, bottom: 0, left: -24 }}>
                  <CartesianGrid vertical={false} stroke="var(--grid)" />
                  <XAxis dataKey="label" {...axis} interval="preserveStartEnd" minTickGap={18} tickMargin={8} />
                  <YAxis domain={[1, 10]} ticks={[1, 4, 7, 10]} {...axis} />
                  <Tooltip content={<ChartTooltip weekly={weekly} />} cursor={{ stroke: 'var(--border)', strokeWidth: 1 }} />
                  {visible.map((s) => (
                    <Line key={s.key} type="monotone" dataKey={s.key} name={s.label} stroke={s.color} strokeWidth={2} connectNulls dot={false} activeDot={{ r: 5, stroke: 'var(--surface)', strokeWidth: 2 }} isAnimationActive={false} />
                  ))}
                </LineChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      )}

      <div className="grid grid-2">
        {(range === 'month' || range === 'year') && (
          <div className="card">
            <div className="card-head">
              <h2>{range === 'month' ? 'Your month in colour' : 'Your year in pixels'}</h2>
            </div>
            {range === 'month' ? (
              <MonthPixels month={from} entries={byDate} onPick={(d) => navigate(`/day/${d}`)} />
            ) : (
              <div className="year-grid">
                <span />
                {Array.from({ length: 31 }, (_, i) => (
                  <span key={i} className="day">
                    {(i + 1) % 5 === 0 || i === 0 ? i + 1 : ''}
                  </span>
                ))}
                {Array.from({ length: 12 }, (_, m) => {
                  const monthStart = `${from.slice(0, 4)}-${String(m + 1).padStart(2, '0')}-01`
                  const len = Number(endOfMonth(monthStart).slice(8))
                  return [
                    <span key={`m${m}`} className="month">{fmt(monthStart, { month: 'short' })}</span>,
                    ...Array.from({ length: 31 }, (_, d) => {
                      if (d >= len) return <span key={`${m}-${d}`} className="cell none" />
                      const iso = `${monthStart.slice(0, 8)}${String(d + 1).padStart(2, '0')}`
                      const e = byDate.get(iso)
                      return (
                        <span
                          key={iso}
                          className="cell"
                          title={`${fmt(iso, { month: 'long', day: 'numeric' })}${e ? `: ${dayMood(e.mood).label}` : ''}`}
                          style={e ? { background: dayMood(e.mood).hex, cursor: 'pointer' } : undefined}
                          onClick={() => e && navigate(`/day/${iso}`)}
                        />
                      )
                    }),
                  ]
                })}
              </div>
            )}
            <div className="legend" style={{ marginTop: 14 }}>
              {MOODS.map((m) => (
                <span key={m.value}>
                  <i className="mood-dot" style={{ background: m.hex, width: 10, height: 10 }} />
                  {m.label}
                </span>
              ))}
              <span>
                <i className="mood-dot" style={{ background: NO_MOOD.hex, width: 10, height: 10 }} />
                {NO_MOOD.label}
              </span>
            </div>
          </div>
        )}

        {summary.days_with_mood > 0 && (
          <div className="card">
            <div className="card-head">
              <h2>Mood mix</h2>
              <span className="subtle">Days with each mood</span>
            </div>
            <div>
              {[...MOODS].reverse().map((m) => {
                const n = summary.mood_distribution[m.value - 1]
                return (
                  <div className="bar-row" key={m.value} style={{ gridTemplateColumns: '90px 1fr 36px' }}>
                    <span className="row" style={{ gap: 8 }}>
                      <MoodFace mood={m.value} size={22} /> {m.label}
                    </span>
                    <div className="bar-track">
                      <div style={{ width: `${(n / maxDist) * 100}%`, background: m.hex }} />
                    </div>
                    <span className="subtle" style={{ textAlign: 'right' }}>
                      {n}
                    </span>
                  </div>
                )
              })}
            </div>
          </div>
        )}

        <div className="card">
          <div className="card-head">
            <h2>Activities</h2>
            {hasDelta(summary.activities) && deltaKey}
          </div>
          <TagBars tags={summary.activities} icons />
        </div>

        <div className="card">
          <div className="card-head">
            <h2>Feelings</h2>
            {hasDelta(summary.emotions) && deltaKey}
          </div>
          <TagBars tags={summary.emotions} />
        </div>

        {range !== 'week' && summary.days_with_mood > 0 && (
          <div className="card">
            <div className="card-head">
              <h2>By weekday</h2>
              <span className="subtle">Average mood</span>
            </div>
            <div style={{ height: 200 }}>
              <ResponsiveContainer>
                <BarChart data={summary.by_weekday} margin={{ top: 10, right: 4, bottom: 0, left: -24 }}>
                  <CartesianGrid vertical={false} stroke="var(--grid)" />
                  <XAxis dataKey="weekday" {...axis} />
                  <YAxis domain={[0, 5]} ticks={[1, 3, 5]} {...axis} />
                  <Tooltip
                    cursor={{ fill: 'var(--bg-soft)' }}
                    content={({ active, payload }) =>
                      active && payload?.[0] ? (
                        <div className="chart-tooltip">
                          <strong>{payload[0].payload.weekday}</strong>
                          <div className="muted">
                            {payload[0].payload.avg_mood != null ? `Average mood ${payload[0].payload.avg_mood.toFixed(1)} · ${days(payload[0].payload.count)}` : 'No days with a mood'}
                          </div>
                        </div>
                      ) : null
                    }
                  />
                  <Bar dataKey="avg_mood" radius={[4, 4, 0, 0]} maxBarSize={36} isAnimationActive={false}>
                    {summary.by_weekday.map((w) => (
                      <Cell key={w.weekday} fill={w.avg_mood != null ? moodInfo(w.avg_mood).hex : 'var(--mood-empty)'} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        )}

        {(goodEvents.length > 0 || summary.highlights.length > 0 || summary.gratitude.length > 0) && (
          <div className="card">
            <div className="card-head">
              <h2>Moments worth remembering</h2>
            </div>
            <div className="stack" style={{ gap: 12 }}>
              {summary.gratitude.slice(0, 3).map((g) => (
                <div key={`g${g.date}`} className="stack" style={{ gap: 2 }}>
                  <span className="subtle">{fmtShort(g.date)} · grateful for</span>
                  <span className="affirmation">
                    “{g.text}”
                  </span>
                </div>
              ))}
              {goodEvents.map((e) => (
                <div key={e.id} className="stack" style={{ gap: 2 }}>
                  <span className="subtle">{fmtShort(e.date)}</span>
                  <span className="affirmation">{e.text}</span>
                </div>
              ))}
              {summary.highlights
                .filter((h) => h.sentiment !== 'negative')
                .slice(0, 3)
                .map((h) => (
                  <div key={`h${h.date}`} className="stack" style={{ gap: 2 }}>
                    <span className="subtle">{fmtShort(h.date)}</span>
                    <span className="affirmation">{h.text}</span>
                  </div>
                ))}
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
