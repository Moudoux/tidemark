import type { KeyField, KeyPermissions } from './api'

export const FIELD_LABELS: Record<KeyField, string> = {
  scales: '1–10 scales',
  sleep: 'Sleep',
  emotions: 'Feelings',
  activities: 'Activities',
  highlight: 'Events',
  gratitude: 'Gratitude',
  journal: 'Journal',
}
export const FIELDS = Object.keys(FIELD_LABELS) as KeyField[]

/** A short summary of what a key may do, for the key list. */
export function describeKey(p: KeyPermissions): string[] {
  const out = [p.write ? 'Read & write' : 'Read only']
  if (p.history_days != null) out.push(`Last ${p.history_days} days`)
  if (p.hidden.length) out.push(`No ${p.hidden.map((f) => FIELD_LABELS[f].toLowerCase()).join(', ')}`)
  return out
}
