import { Lock } from 'lucide-react'
import { useEffect, useState } from 'react'
import { ApiError, api, type ApiKey, type KeyCall } from '../lib/api'
import { fmtShort } from '../lib/dates'
import { Spinner } from './Controls'

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`
const day = (s?: string) => (s && /^\d{4}-\d{2}-\d{2}$/.test(s) ? fmtShort(s) : (s ?? ''))
const range = (from?: string, to?: string) => (from && to ? ` from ${day(from)} to ${day(to)}` : from ? ` since ${day(from)}` : '')
const timeFmt = new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })

/** Field names the way the app writes them. */
const FIELD_NAMES: Record<string, string> = { emotions: 'feelings', sentiment: 'good/mixed/bad', highlight_sentiment: 'highlight good/mixed/bad' }
const fieldName = (f: string) => FIELD_NAMES[f] ?? f.replaceAll('_', ' ')

/** What each tool or route does, for calls without details. */
const LABELS: Record<string, string> = {
  get_context: 'Read today and recent days',
  list_entries: 'Listed entries',
  get_entry: 'Read a day',
  mood_summary: 'Summarised your entries',
  log_entry: 'Saved an entry',
  add_journal_note: 'Added a journal note',
  add_event: 'Added an event',
  'GET /api/entries': 'Listed entries',
  'GET /api/entries/{day}': 'Read a day',
  'PUT /api/entries/{day}': 'Saved an entry',
  'PATCH /api/entries/{day}': 'Saved an entry',
  'DELETE /api/entries/{day}': 'Deleted an entry',
  'POST /api/entries/{day}/events': 'Added an event',
  'PUT /api/entries/{day}/events/{id}': 'Changed an event',
  'DELETE /api/entries/{day}/events/{id}': 'Deleted an event',
  'GET /api/days': 'Listed the days you logged',
  'GET /api/summary': 'Summarised your entries',
}

/** One call in words. Only what the log keeps: dates, counts and field names. */
function describe(c: KeyCall): string {
  const d = c.detail
  if (!d) return `${LABELS[c.tool] ?? c.tool} (no details: your diary was locked)`
  const n = d.entries != null ? ` (${plural(d.entries, 'entry', 'entries')})` : ''
  const fields = d.fields?.length ? `: ${d.fields.map(fieldName).join(', ')}` : ''
  switch (c.tool) {
    case 'get_context':
      return `Read today and the last 7 days${n}`
    case 'list_entries':
    case 'GET /api/entries':
      return `Listed entries${range(d.from, d.to)}${n}`
    case 'get_entry':
    case 'GET /api/entries/{day}':
      return c.ok && d.entries === 0 ? `Looked at ${day(d.date)}: nothing logged` : `Read ${day(d.date)}`
    case 'mood_summary':
    case 'GET /api/summary':
      return `Summarised ${d.period ? `the last ${d.period}` : range(d.from, d.to).trim() || 'your entries'}${n}`
    case 'log_entry':
    case 'PUT /api/entries/{day}':
    case 'PATCH /api/entries/{day}':
      return `${c.ok ? 'Saved' : 'Tried to save'} ${day(d.date) || 'an entry'}${fields}`
    case 'add_journal_note':
      return `${c.ok ? 'Added' : 'Tried to add'} a journal note to ${day(d.date) || 'a day'}`
    case 'add_event':
    case 'POST /api/entries/{day}/events':
      return `${c.ok ? 'Added' : 'Tried to add'} an event to ${day(d.date) || 'a day'}${fields}`
    case 'PUT /api/entries/{day}/events/{id}':
      return `${c.ok ? 'Changed' : 'Tried to change'} an event on ${day(d.date)}${fields}`
    case 'DELETE /api/entries/{day}/events/{id}':
      return `${c.ok ? 'Deleted' : 'Tried to delete'} an event on ${day(d.date)}`
    case 'DELETE /api/entries/{day}':
      return `${c.ok ? 'Deleted' : 'Tried to delete'} ${day(d.date)}`
    case 'GET /api/days':
      return `Listed the days you logged${d.days != null ? ` (${plural(d.days, 'day')})` : ''}`
    default:
      return c.tool
  }
}

/** What one key did in the last 90 days, newest first. */
export function KeyActivity({ apiKey, onClose }: { apiKey: ApiKey; onClose: () => void }) {
  const [calls, setCalls] = useState<KeyCall[]>([])
  const [next, setNext] = useState<number | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  /** Fetch the page before `before` (the first page without it) and add it to the list. */
  const fetchPage = (before?: number) =>
    api
      .keyActivity(apiKey.id, before)
      .then((page) => {
        setCalls((c) => (before ? [...c, ...page.calls] : page.calls))
        setNext(page.next)
        setError(null)
      })
      .catch((e: unknown) =>
        setError(
          e instanceof ApiError && e.status === 423
            ? 'Unlock your diary to see what this key did: the details are encrypted with your key.'
            : e instanceof Error
              ? e.message
              : String(e),
        ),
      )
      .finally(() => setLoading(false))

  // The modal is mounted per key, so the first page loads once.
  // oxlint-disable-next-line react-hooks/exhaustive-deps
  useEffect(() => void fetchPage(), [])

  const older = () => {
    if (next == null) return
    setLoading(true)
    void fetchPage(next)
  }

  return (
    <div className="stack">
      <div>
        <h2>What {apiKey.name} did</h2>
        <p className="subtle" style={{ marginTop: 4 }}>
          Every MCP and API call with this key in the last 90 days, newest first. The details are encrypted like your diary; calls made
          while it was locked only show the time.
        </p>
      </div>
      {error && <div className="alert">{error}</div>}
      {!error && calls.length === 0 && !loading && <p className="subtle">Nothing yet.</p>}
      {calls.length > 0 && (
        <ol className="activity-list">
          {calls.map((c) => (
            <li key={c.id}>
              <time dateTime={new Date(c.at * 1000).toISOString()}>{timeFmt.format(new Date(c.at * 1000))}</time>
              <div className="grow">
                <div>
                  {describe(c)}{' '}
                  <span className="badge">{c.tool.includes(' /') ? 'API' : 'MCP'}</span>
                </div>
                {!c.ok && <div className="activity-error">Failed{c.detail?.error ? `: ${c.detail.error}` : ''}</div>}
              </div>
              {!c.detail && <Lock size={14} aria-label="No details: the diary was locked" className="activity-lock" />}
            </li>
          ))}
        </ol>
      )}
      {loading && <Spinner />}
      <div className="row" style={{ justifyContent: 'flex-end' }}>
        {next != null && !loading && (
          <button type="button" className="btn btn-ghost" onClick={older}>
            Show older
          </button>
        )}
        <button type="button" className="btn btn-primary" onClick={onClose}>
          Close
        </button>
      </div>
    </div>
  )
}
