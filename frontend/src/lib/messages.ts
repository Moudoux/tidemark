// Gentle, encouraging copy that reacts to what the user shares.

import type { EntryData } from './api'
import { EMOTIONS } from './moods'

const pick = <T,>(arr: readonly T[], seed = Math.random()) => arr[Math.floor(seed * arr.length) % arr.length]

export const moodReactions: Record<number, readonly string[]> = {
  1: [
    "Thank you for being honest. Rough days don't last — and you don't have to carry this one alone.",
    "That sounds really hard. Showing up here anyway takes strength.",
    "It's okay to not be okay. Let's take this gently.",
  ],
  2: [
    "Low days are part of the tide. Be soft with yourself today.",
    "Noted, with care. Small comforts count double on days like this.",
    "Thanks for checking in. Even naming a feeling makes it a little lighter.",
  ],
  3: [
    "Steady is underrated. Okay is a perfectly good place to be.",
    "A middle-of-the-road day — those quietly hold everything together.",
    "Okay is honest. Let's see what's underneath.",
  ],
  4: [
    "Love that for you. Let's capture what made it good.",
    "A good day! Those are worth remembering.",
    "Nice — let's bottle some of this up for later.",
  ],
  5: [
    "Yes! Days like this are what we write down for the rainy ones.",
    "Wonderful. Let's remember exactly what made today shine.",
    "A great day! You deserve every bit of it.",
  ],
}

export function scaleReaction(key: string, v: number | null | undefined): string | null {
  if (v == null) return null
  switch (key) {
    case 'stress':
      if (v >= 8) return "That's a lot of pressure. Remember: you've gotten through 100% of your hardest days so far."
      if (v <= 3) return 'Low stress — your nervous system says thank you.'
      return null
    case 'happiness':
      if (v >= 8) return 'That kind of happiness is worth savouring.'
      if (v <= 3) return 'Happiness feels far away today. That’s allowed — it comes back.'
      return null
    case 'energy':
      if (v <= 3) return 'Running low is a signal, not a failure. Rest is productive too.'
      if (v >= 8) return 'Look at that energy! Use it on something that lights you up.'
      return null
    case 'anxiety':
      if (v >= 8) return "Anxiety lies about how things will go. Try a slow breath out — longer than the breath in."
      return null
    case 'sleep_quality':
      if (v <= 3) return 'Rough night. Be extra kind to yourself today.'
      if (v >= 8) return 'Good sleep is a superpower.'
      return null
  }
  return null
}

export const stepEncouragement = {
  emotions: [
    'There are no wrong answers — every feeling is information.',
    'Naming emotions is one of the simplest ways to calm them.',
  ],
  activities: ['What filled your day? Patterns show up over time.', 'Little things matter here — tap anything that fits.'],
  sleep: ['Sleep shapes everything. A rough guess is fine.'],
  highlight: [
    'Big or small — a conversation, a surprise, a moment.',
    "Something you'll want to remember, or something you need to get off your chest.",
  ],
  gratitude: [
    'It can be tiny: warm coffee, a kind text, the sun.',
    'Gratitude trains your brain to notice the good. Even one thing counts.',
  ],
  journal: ['This space is just for you — encrypted and private.', 'Write freely. No one is grading this.'],
}

/** "a", "a and b": the first two items, for naming feelings in a sentence. */
const listTwo = (xs: string[]) => xs.slice(0, 2).join(' and ')

export function closingMessage(d: EntryData, streak: number): { title: string; body: string } {
  const lines: string[] = []
  const emotions = d.emotions ?? []
  const heavy = emotions.filter((e) => EMOTIONS.unpleasant.includes(e))
  const pleasant = emotions.filter((e) => EMOTIONS.pleasant.includes(e))
  const tense =
    (d.stress ?? 0) >= 7 || (d.anxiety ?? 0) >= 7 || heavy.some((e) => ['stressed', 'anxious', 'overwhelmed'].includes(e))
  // A good day can still carry weight; don't gloss over what the user named.
  const mixedGood = d.mood >= 4 && (heavy.length > 0 || tense)

  if (mixedGood) {
    const named = heavy.length > 0 ? `feeling ${listTwo(heavy)}` : 'the stress in it'
    lines.push(
      pick([
        `A good day overall, even with ${named} — both can be true at once.`,
        `Good, with some weight in it too. Noticing both ${named} and the good parts is exactly the point.`,
      ]),
    )
  } else if (d.mood >= 4) {
    lines.push(pick(['What a day. Hold on to that feeling.', 'Today was a good one — and you noticed it. That matters.']))
  } else if (d.mood === 3) {
    lines.push(pick(['Steady days build strong foundations.', 'Thanks for checking in — consistency is how insight happens.']))
  } else if (pleasant.length > 0) {
    lines.push(
      pick([
        `A hard day, but you still found moments of feeling ${listTwo(pleasant)}. Hold on to those.`,
        `Not an easy one — and there was still some ${listTwo(pleasant)} in it. That counts.`,
      ]),
    )
  } else {
    lines.push(
      pick([
        "Hard days are part of the story, not the whole story. Tomorrow is a fresh page.",
        "You made it through today. That's genuinely enough.",
        'Be gentle with yourself tonight. You deserve the same kindness you give others.',
      ]),
    )
  }
  if (tense) lines.push('If you can, do one small thing to unwind before bed — a walk, a shower, a song.')
  if (d.gratitude) lines.push(`And you found something to be grateful for — that's a quiet kind of strength.`)
  if ((d.activities ?? []).includes('exercise') && d.mood >= 3) lines.push('Moving your body showed up today. Nice.')

  const title =
    streak >= 30
      ? `${streak} days in a row. Incredible.`
      : streak >= 7
        ? `${streak}-day streak — you're building a habit!`
        : streak >= 2
          ? `${streak} days in a row. Keep it flowing.`
          : mixedGood
            ? 'Saved. A good day, all things considered.'
            : d.mood >= 4
              ? 'Saved. What a lovely day.'
            : 'Saved. Thank you for showing up.'
  return { title, body: lines.join(' ') }
}

export const dailyAffirmations = [
  'You are allowed to take up space.',
  'Progress, not perfection.',
  'Feelings are visitors — let them come and go.',
  'Small steps are still steps.',
  'You are doing better than you think.',
  'Rest is part of the work.',
  'Be the friend to yourself that you are to others.',
  'Every tide turns.',
  'You have survived every hard day so far.',
  'Curiosity over judgement.',
  'Today counts, even if it was quiet.',
  'It’s okay to start again as many times as you need.',
]

export const affirmationOfTheDay = (iso: string) => {
  let h = 0
  for (const c of iso) h = (h * 31 + c.charCodeAt(0)) >>> 0
  return dailyAffirmations[h % dailyAffirmations.length]
}

export { pick }
