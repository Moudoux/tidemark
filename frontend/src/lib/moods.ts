export const MOODS = [
  { value: 1, label: 'Rough', color: 'var(--mood-1)', hex: '#e8707e' },
  { value: 2, label: 'Low', color: 'var(--mood-2)', hex: '#f0a066' },
  { value: 3, label: 'Okay', color: 'var(--mood-3)', hex: '#e9c45a' },
  { value: 4, label: 'Good', color: 'var(--mood-4)', hex: '#79c08a' },
  { value: 5, label: 'Great', color: 'var(--mood-5)', hex: '#4fb6a8' },
] as const

export const moodInfo = (m: number) => MOODS[Math.min(5, Math.max(1, Math.round(m))) - 1]

export const EMOTIONS = {
  pleasant: ['happy', 'calm', 'grateful', 'excited', 'proud', 'hopeful', 'loved', 'relaxed', 'confident', 'inspired', 'content', 'playful'],
  unpleasant: ['anxious', 'stressed', 'sad', 'tired', 'lonely', 'frustrated', 'angry', 'overwhelmed', 'bored', 'irritable', 'guilty', 'insecure'],
}

export const ACTIVITIES = [
  { name: 'work', emoji: '💼' },
  { name: 'study', emoji: '📚' },
  { name: 'exercise', emoji: '🏃' },
  { name: 'walk', emoji: '🚶' },
  { name: 'nature', emoji: '🌿' },
  { name: 'friends', emoji: '👯' },
  { name: 'family', emoji: '🏡' },
  { name: 'partner', emoji: '💞' },
  { name: 'cooking', emoji: '🍳' },
  { name: 'reading', emoji: '📖' },
  { name: 'gaming', emoji: '🎮' },
  { name: 'music', emoji: '🎧' },
  { name: 'creative', emoji: '🎨' },
  { name: 'meditation', emoji: '🧘' },
  { name: 'social media', emoji: '📱' },
  { name: 'travel', emoji: '✈️' },
  { name: 'chores', emoji: '🧺' },
  { name: 'self-care', emoji: '🛁' },
  { name: 'alcohol', emoji: '🍷' },
  { name: 'sick', emoji: '🤒' },
]

export const activityEmoji = (name: string) => ACTIVITIES.find((a) => a.name === name)?.emoji ?? '✨'

export const SCALES = {
  happiness: { label: 'Happiness', low: 'Not at all', high: 'Very happy', good: 'high' },
  stress: { label: 'Stress', low: 'Relaxed', high: 'Very stressed', good: 'low' },
  energy: { label: 'Energy', low: 'Drained', high: 'Energised', good: 'high' },
  anxiety: { label: 'Anxiety', low: 'At ease', high: 'Very anxious', good: 'low' },
  sleep_quality: { label: 'Sleep quality', low: 'Restless', high: 'Deep & restful', good: 'high' },
} as const

export const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1)
