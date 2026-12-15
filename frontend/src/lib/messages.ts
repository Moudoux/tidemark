// Gentle, encouraging copy.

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
