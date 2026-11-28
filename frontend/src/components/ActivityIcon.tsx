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
import type { Sentiment } from '../lib/api'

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

const SENTIMENT: Record<Sentiment, { icon: LucideIcon; label: string }> = {
  positive: { icon: Sun, label: 'Good' },
  neutral: { icon: CloudSun, label: 'Mixed' },
  negative: { icon: CloudRain, label: 'Hard' },
}

export function SentimentLabel({ sentiment, size = 15 }: { sentiment: Sentiment; size?: number }) {
  const { icon: Icon, label } = SENTIMENT[sentiment]
  return (
    <>
      <Icon size={size} strokeWidth={1.75} aria-hidden /> {label}
    </>
  )
}
