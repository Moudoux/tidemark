export const MOODS = [
  { value: 1, label: 'Rough', color: 'var(--mood-1)', hex: '#d9766f' },
  { value: 2, label: 'Low', color: 'var(--mood-2)', hex: '#e0a168' },
  { value: 3, label: 'Okay', color: 'var(--mood-3)', hex: '#d9c068' },
  { value: 4, label: 'Good', color: 'var(--mood-4)', hex: '#8dbb8a' },
  { value: 5, label: 'Great', color: 'var(--mood-5)', hex: '#5ea89a' },
] as const

/** For days without an overall mood. */
export const NO_MOOD = { label: 'No overall mood', hex: 'var(--mood-none)' }

/** A day's colour and label, whether or not it has a mood. */
export const dayMood = (m: number | null | undefined) => (m == null ? NO_MOOD : moodInfo(m))

export const moodInfo = (m: number) => MOODS[Math.min(5, Math.max(1, Math.round(m))) - 1]

export const EMOTIONS = {
  pleasant: ['happy', 'calm', 'grateful', 'excited', 'proud', 'hopeful', 'loved', 'relaxed', 'confident', 'inspired', 'content', 'playful'],
  unpleasant: ['anxious', 'stressed', 'sad', 'tired', 'lonely', 'frustrated', 'angry', 'overwhelmed', 'bored', 'irritable', 'guilty', 'insecure'],
}

export const ACTIVITIES = [
  'work',
  'study',
  'exercise',
  'walk',
  'nature',
  'friends',
  'family',
  'partner',
  'cooking',
  'reading',
  'gaming',
  'music',
  'creative',
  'meditation',
  'social media',
  'travel',
  'chores',
  'self-care',
  'alcohol',
  'sick',
]

export const SCALES = {
  happiness: { label: 'Happiness', low: 'Not at all', high: 'Very happy', good: 'high' },
  stress: { label: 'Stress', low: 'Relaxed', high: 'Very stressed', good: 'low' },
  energy: { label: 'Energy', low: 'Drained', high: 'Energised', good: 'high' },
  anxiety: { label: 'Anxiety', low: 'At ease', high: 'Very anxious', good: 'low' },
  sleep_quality: { label: 'Sleep quality', low: 'Restless', high: 'Deep & restful', good: 'high' },
} as const

export const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1)
