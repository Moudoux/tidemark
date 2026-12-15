import {
  Bath,
  BookOpen,
  Briefcase,
  CloudRain,
  CloudSun,
  CookingPot,
  Dumbbell,
  Flower2,
  Footprints,
  Gamepad2,
  GraduationCap,
  Headphones,
  Heart,
  House,
  Leaf,
  Palette,
  Plane,
  Smartphone,
  Sun,
  Tag,
  Thermometer,
  Users,
  WashingMachine,
  Wine,
  type LucideIcon,
} from 'lucide-react'
import type { Feel, Sentiment } from '../lib/api'

const ICONS: Record<string, LucideIcon> = {
  work: Briefcase,
  study: GraduationCap,
  exercise: Dumbbell,
  walk: Footprints,
  nature: Leaf,
  friends: Users,
  family: House,
  partner: Heart,
  cooking: CookingPot,
  reading: BookOpen,
  gaming: Gamepad2,
  music: Headphones,
  creative: Palette,
  meditation: Flower2,
  'social media': Smartphone,
  travel: Plane,
  chores: WashingMachine,
  'self-care': Bath,
  alcohol: Wine,
  sick: Thermometer,
}

/** Line icon for an activity; custom activities fall back to a tag. */
export function ActivityIcon({ name, size = 14 }: { name: string; size?: number }) {
  const Icon = ICONS[name] ?? Tag
  return <Icon size={size} strokeWidth={1.75} aria-hidden style={{ flex: 'none' }} />
}

/** Events use good, mixed and bad; old highlights the other three. */
const SENTIMENT: Record<Sentiment | Feel, { icon: LucideIcon; label: string }> = {
  good: { icon: Sun, label: 'Good' },
  mixed: { icon: CloudSun, label: 'Mixed' },
  bad: { icon: CloudRain, label: 'Bad' },
  positive: { icon: Sun, label: 'Good' },
  neutral: { icon: CloudSun, label: 'Mixed' },
  negative: { icon: CloudRain, label: 'Hard' },
}

export function SentimentLabel({ sentiment, size = 15 }: { sentiment: Sentiment | Feel; size?: number }) {
  const { icon: Icon, label } = SENTIMENT[sentiment]
  return (
    <>
      <Icon size={size} strokeWidth={1.75} aria-hidden /> {label}
    </>
  )
}
