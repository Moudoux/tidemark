import { useId } from 'react'
import { moodInfo } from '../lib/moods'

/** A soft, hand-drawn-feeling face whose expression follows the mood (1–5). */
export function MoodFace({ mood, size = 44, muted = false }: { mood: number; size?: number; muted?: boolean }) {
  const m = moodInfo(mood)
  const gid = useId()
  const curve = [-7, -3.5, 0, 4, 8][m.value - 1] // mouth curvature
  const eyeY = m.value === 1 ? 25 : 24
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" aria-label={m.label} role="img">
      <circle cx="32" cy="32" r="30" fill={muted ? 'var(--mood-empty)' : m.hex} />
      <circle cx="32" cy="32" r="30" fill={`url(#${gid})`} opacity="0.35" />
      <defs>
        <radialGradient id={gid} cx="0.3" cy="0.25" r="0.8">
          <stop offset="0" stopColor="#fff" />
          <stop offset="1" stopColor="#fff" stopOpacity="0" />
        </radialGradient>
      </defs>
      {m.value === 5 ? (
        <>
          <path d="M19 26q4-5 8 0" stroke="#2b2620" strokeWidth="3.2" fill="none" strokeLinecap="round" />
          <path d="M37 26q4-5 8 0" stroke="#2b2620" strokeWidth="3.2" fill="none" strokeLinecap="round" />
        </>
      ) : (
        <>
          <circle cx="23" cy={eyeY} r="3.2" fill="#2b2620" />
          <circle cx="41" cy={eyeY} r="3.2" fill="#2b2620" />
        </>
      )}
      {m.value === 1 && (
        <>
          <path d="M17 19l7 2.5" stroke="#2b2620" strokeWidth="2.6" strokeLinecap="round" />
          <path d="M47 19l-7 2.5" stroke="#2b2620" strokeWidth="2.6" strokeLinecap="round" />
        </>
      )}
      <path
        d={`M21 ${40 - curve / 2} Q32 ${40 + curve} 43 ${40 - curve / 2}`}
        stroke="#2b2620"
        strokeWidth="3.2"
        fill="none"
        strokeLinecap="round"
      />
      {m.value >= 4 && (
        <>
          <circle cx="16" cy="36" r="4" fill="#fff" opacity="0.3" />
          <circle cx="48" cy="36" r="4" fill="#fff" opacity="0.3" />
        </>
      )}
    </svg>
  )
}
