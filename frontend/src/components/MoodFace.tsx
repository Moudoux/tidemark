import { NO_MOOD, moodInfo } from '../lib/moods'

const INK = '#1f1d1a'

/** A flat, minimal face whose expression follows the mood (1–5), or a plain dot for a day without one. */
export function MoodFace({ mood, size = 44, muted = false }: { mood: number | null | undefined; size?: number; muted?: boolean }) {
  if (mood == null)
    return (
      <svg width={size} height={size} viewBox="0 0 64 64" aria-label={NO_MOOD.label} role="img">
        <circle cx="32" cy="32" r="30" fill={NO_MOOD.hex} />
      </svg>
    )
  const m = moodInfo(mood)
  const curve = [-6, -3, 0, 3.5, 7][m.value - 1] // mouth curvature
  const eyeY = m.value === 1 ? 26 : 25
  const ink = muted ? 'var(--text-3)' : INK
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" aria-label={m.label} role="img">
      <circle cx="32" cy="32" r="30" fill={muted ? 'var(--mood-empty)' : m.hex} />
      {m.value === 5 ? (
        <>
          <path d="M20 27q3.5-4 7 0" stroke={ink} strokeWidth="2.8" fill="none" strokeLinecap="round" />
          <path d="M37 27q3.5-4 7 0" stroke={ink} strokeWidth="2.8" fill="none" strokeLinecap="round" />
        </>
      ) : (
        <>
          <circle cx="23.5" cy={eyeY} r="2.6" fill={ink} />
          <circle cx="40.5" cy={eyeY} r="2.6" fill={ink} />
        </>
      )}
      {m.value === 1 && (
        <>
          <path d="M18 20.5l6.5 2" stroke={ink} strokeWidth="2.4" strokeLinecap="round" />
          <path d="M46 20.5l-6.5 2" stroke={ink} strokeWidth="2.4" strokeLinecap="round" />
        </>
      )}
      <path d={`M22 ${41 - curve / 2} Q32 ${41 + curve} 42 ${41 - curve / 2}`} stroke={ink} strokeWidth="2.8" fill="none" strokeLinecap="round" />
    </svg>
  )
}
