// All dates are local calendar days as YYYY-MM-DD strings.

export const toISO = (d: Date) => {
  const y = d.getFullYear()
  const m = String(d.getMonth() + 1).padStart(2, '0')
  const day = String(d.getDate()).padStart(2, '0')
  return `${y}-${m}-${day}`
}

export const fromISO = (s: string) => {
  const [y, m, d] = s.split('-').map(Number)
  return new Date(y, m - 1, d)
}

export const today = () => toISO(new Date())

export const addDays = (s: string, n: number) => {
  const d = fromISO(s)
  d.setDate(d.getDate() + n)
  return toISO(d)
}

export const startOfWeek = (s: string) => {
  const d = fromISO(s)
  const dow = (d.getDay() + 6) % 7 // Monday = 0
  d.setDate(d.getDate() - dow)
  return toISO(d)
}

export const startOfMonth = (s: string) => s.slice(0, 8) + '01'

export const endOfMonth = (s: string) => {
  const d = fromISO(startOfMonth(s))
  d.setMonth(d.getMonth() + 1)
  d.setDate(0)
  return toISO(d)
}

export const addMonths = (s: string, n: number) => {
  const d = fromISO(startOfMonth(s))
  d.setMonth(d.getMonth() + n)
  return toISO(d)
}

export const eachDay = (from: string, to: string) => {
  const out: string[] = []
  for (let d = from; d <= to; d = addDays(d, 1)) out.push(d)
  return out
}

export const fmt = (s: string, opts: Intl.DateTimeFormatOptions) => fromISO(s).toLocaleDateString(undefined, opts)

/** The year, for days that aren't in this one. */
const withYear = (s: string): Intl.DateTimeFormatOptions => (s.slice(0, 4) === today().slice(0, 4) ? {} : { year: 'numeric' })

/** Whether it's a real day written YYYY-MM-DD (an address can hold anything). */
export const isDay = (s: string) => /^\d{4}-\d{2}-\d{2}$/.test(s) && toISO(fromISO(s)) === s

export const fmtLong = (s: string) => fmt(s, { weekday: 'long', month: 'long', day: 'numeric', ...withYear(s) })
export const fmtShort = (s: string) => fmt(s, { month: 'short', day: 'numeric' })

/** Like `fmtShort`, where nothing else says which year it is. */
export const fmtDate = (s: string) => fmt(s, { month: 'short', day: 'numeric', ...withYear(s) })

export const relativeDay = (s: string) => {
  const t = today()
  if (s === t) return 'Today'
  if (s === addDays(t, -1)) return 'Yesterday'
  return fmt(s, { weekday: 'long', month: 'short', day: 'numeric' })
}

export const greeting = () => {
  const h = new Date().getHours()
  if (h < 5) return 'Still up'
  if (h < 12) return 'Good morning'
  if (h < 18) return 'Good afternoon'
  return 'Good evening'
}

/** The local time now, as HH:MM. */
export const nowTime = () => {
  const d = new Date()
  return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`
}

/** An HH:MM time the way the browser's locale writes it. */
export const fmtTime = (hm: string) => {
  const [h, m] = hm.split(':').map(Number)
  return new Date(2000, 0, 1, h, m).toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' })
}
