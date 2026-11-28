import { ArrowLeft, ArrowRight, Check, Heart, Minus, Plus, Sparkles, X } from 'lucide-react'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { ChipPicker, Slider, Spinner } from '../components/Controls'
import { MoodFace } from '../components/MoodFace'
import { ApiError, api, type EntryData, type Sentiment } from '../lib/api'
import { useAuth } from '../lib/auth'
import { relativeDay, today } from '../lib/dates'
import { closingMessage, moodReactions, pick, scaleReaction, stepEncouragement } from '../lib/messages'
import { ACTIVITIES, EMOTIONS, MOODS, SCALES, activityEmoji, cap } from '../lib/moods'

const EMPTY: EntryData = { mood: 0, emotions: [], activities: [] }

type StepId = 'mood' | 'scales' | 'emotions' | 'activities' | 'sleep' | 'highlight' | 'gratitude' | 'journal'
const STEPS: StepId[] = ['mood', 'scales', 'emotions', 'activities', 'sleep', 'highlight', 'gratitude', 'journal']

function Reaction({ text }: { text: string | null }) {
  if (!text) return null
  return (
    <div className="reaction" key={text}>
      <Heart size={18} />
      <span>{text}</span>
    </div>
  )
}

function Confetti() {
  const pieces = useMemo(
    () =>
      Array.from({ length: 60 }, (_, i) => ({
        left: Math.random() * 100,
        delay: Math.random() * 0.6,
        dur: 2.2 + Math.random() * 1.8,
        color: MOODS[i % 5].hex,
        rot: Math.random() * 360,
      })),
    [],
  )
  return (
    <div className="confetti" aria-hidden>
      {pieces.map((p, i) => (
        <i
          key={i}
          style={{
            left: `${p.left}%`,
            background: p.color,
            animationDuration: `${p.dur}s`,
            animationDelay: `${p.delay}s`,
            transform: `rotate(${p.rot}deg)`,
          }}
        />
      ))}
    </div>
  )
}

export default function Wizard() {
  const navigate = useNavigate()
  const [params] = useSearchParams()
  const { user } = useAuth()
  const moodParam = Number(params.get('mood'))
  const date = params.get('date') && /^\d{4}-\d{2}-\d{2}$/.test(params.get('date')!) ? params.get('date')! : today()

  const [data, setData] = useState<EntryData>(EMPTY)
  const [existing, setExisting] = useState(false)
  const [loading, setLoading] = useState(true)
  const [step, setStep] = useState(0)
  const [dir, setDir] = useState<'fwd' | 'back'>('fwd')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [done, setDone] = useState<{ title: string; body: string } | null>(null)
  const advanceTimer = useRef<number | undefined>(undefined)

  useEffect(() => {
    let alive = true
    api
      .entry(date)
      .then((e) => {
        if (!alive) return
        const { date: _d, created_at: _c, updated_at: _u, ...rest } = e
        void _d
        void _c
        void _u
        setData({ ...EMPTY, ...rest })
        setExisting(true)
      })
      .catch((e) => {
        if (!(e instanceof ApiError && e.status === 404)) return setError(e.message)
        // Mood tapped on the home screen: start with it selected, then glide on.
        if (alive && moodParam >= 1 && moodParam <= 5) {
          setData({ ...EMPTY, mood: moodParam })
          advanceTimer.current = window.setTimeout(() => {
            setDir('fwd')
            setStep(1)
          }, 1400)
        }
      })
      .finally(() => alive && setLoading(false))
    return () => {
      alive = false
    }
  }, [date, moodParam])

  const set = <K extends keyof EntryData>(k: K, v: EntryData[K]) => setData((d) => ({ ...d, [k]: v }))

  const moodReaction = useMemo(() => (data.mood ? pick(moodReactions[data.mood]) : null), [data.mood])
  const encouragement = useMemo(
    () => ({
      emotions: pick(stepEncouragement.emotions),
      activities: pick(stepEncouragement.activities),
      sleep: pick(stepEncouragement.sleep),
      highlight: pick(stepEncouragement.highlight),
      gratitude: pick(stepEncouragement.gratitude),
      journal: pick(stepEncouragement.journal),
    }),
    [],
  )

  const id = STEPS[step]
  const canNext = id !== 'mood' || data.mood > 0
  const isLast = step === STEPS.length - 1

  const save = useCallback(async () => {
    setSaving(true)
    setError(null)
    try {
      await api.saveEntry(date, data)
      const t = today()
      const s = await api.summary(t, t, t).catch(() => null)
      setDone(closingMessage(data, s?.current_streak ?? 1))
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setSaving(false)
    }
  }, [data, date])

  const next = useCallback(() => {
    if (!canNext) return
    if (isLast) {
      save()
      return
    }
    setDir('fwd')
    setStep((s) => Math.min(STEPS.length - 1, s + 1))
  }, [canNext, isLast, save])

  const back = () => {
    window.clearTimeout(advanceTimer.current)
    if (step === 0) return navigate(-1)
    setDir('back')
    setStep((s) => s - 1)
  }

  const chooseMood = (m: number) => {
    set('mood', m)
    window.clearTimeout(advanceTimer.current)
    // Give the reaction a moment to land, then glide forward (only on first pass).
    if (!existing && data.mood === 0) {
      advanceTimer.current = window.setTimeout(() => {
        setDir('fwd')
        setStep(1)
      }, 1400)
    }
  }

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (done) return
      const tag = (e.target as HTMLElement)?.tagName
      if (id === 'mood' && /^[1-5]$/.test(e.key) && tag !== 'INPUT' && tag !== 'TEXTAREA') chooseMood(Number(e.key))
      if (e.key === 'Enter' && tag !== 'TEXTAREA' && !e.defaultPrevented) {
        e.preventDefault()
        next()
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  })

  useEffect(() => () => window.clearTimeout(advanceTimer.current), [])

  if (loading) {
    return (
      <div className="wizard">
        <div className="center-screen">
          <Spinner />
        </div>
      </div>
    )
  }

  if (done) {
    return (
      <div className="wizard">
        {data.mood >= 3 && <Confetti />}
        <div className="wizard-body">
          <div className="wizard-step done-wrap">
            <div className="done-burst">
              <Check size={56} strokeWidth={2.6} />
            </div>
            <h1 className="wizard-q">{done.title}</h1>
            <p className="wizard-hint" style={{ maxWidth: 520, margin: '0 auto' }}>
              {done.body}
            </p>
            <div className="row wrap" style={{ justifyContent: 'center', marginTop: 8 }}>
              <button className="btn btn-primary btn-lg" onClick={() => navigate('/')}>
                Back to today
              </button>
              <button className="btn btn-soft btn-lg" onClick={() => navigate('/insights')}>
                See my insights
              </button>
            </div>
          </div>
        </div>
      </div>
    )
  }

  const firstName = user?.display_name?.split(' ')[0]
  const dayLabel = relativeDay(date)
  const dayPhrase = dayLabel === 'Today' ? 'today' : dayLabel === 'Yesterday' ? 'yesterday' : `on ${dayLabel}`

  let body: React.ReactNode
  switch (id) {
    case 'mood':
      body = (
        <>
          <div>
            <div className="eyebrow">{dayLabel}</div>
            <h1 className="wizard-q">
              {firstName ? `Hey ${firstName}, how` : 'How'} {dayLabel === 'Today' ? 'are you feeling' : 'did you feel'} {dayPhrase}?
            </h1>
          </div>
          <div className="mood-picker" role="radiogroup" aria-label="Overall mood">
            {MOODS.map((m) => (
              <button
                key={m.value}
                role="radio"
                aria-checked={data.mood === m.value}
                className={`mood-option ${data.mood === m.value ? 'on' : ''}`}
                style={{ ['--c' as string]: m.hex }}
                onClick={() => chooseMood(m.value)}
              >
                <MoodFace mood={m.value} size={56} muted={data.mood > 0 && data.mood !== m.value} />
                {m.label}
              </button>
            ))}
          </div>
          <Reaction text={moodReaction} />
        </>
      )
      break
    case 'scales': {
      const reactions = (['stress', 'anxiety', 'happiness', 'energy'] as const)
        .map((k) => scaleReaction(k, data[k]))
        .filter(Boolean)
      body = (
        <>
          <div>
            <h1 className="wizard-q">Let's go a little deeper.</h1>
            <p className="wizard-hint">Slide what feels right — skip any you'd rather not rate.</p>
          </div>
          <div className="stack" style={{ gap: 12 }}>
            {(['happiness', 'stress', 'energy', 'anxiety'] as const).map((k) => (
              <Slider key={k} label={SCALES[k].label} low={SCALES[k].low} high={SCALES[k].high} value={data[k]} onChange={(v) => set(k, v)} />
            ))}
          </div>
          <Reaction text={(reactions[0] as string) ?? null} />
        </>
      )
      break
    }
    case 'emotions':
      body = (
        <>
          <div>
            <h1 className="wizard-q">Which feelings showed up?</h1>
            <p className="wizard-hint">{encouragement.emotions}</p>
          </div>
          <div className="stack" style={{ gap: 10 }}>
            <div className="eyebrow">Pleasant</div>
            <ChipPicker options={EMOTIONS.pleasant} selected={data.emotions} onChange={(v) => set('emotions', v)} allowCustom={false} />
            <div className="eyebrow" style={{ marginTop: 8 }}>
              Heavy
            </div>
            <ChipPicker options={EMOTIONS.unpleasant} selected={data.emotions} onChange={(v) => set('emotions', v)} />
          </div>
        </>
      )
      break
    case 'activities':
      body = (
        <>
          <div>
            <h1 className="wizard-q">What did {dayLabel === 'Today' ? 'today' : 'the day'} include?</h1>
            <p className="wizard-hint">{encouragement.activities}</p>
          </div>
          <ChipPicker
            options={ACTIVITIES.map((a) => a.name)}
            selected={data.activities}
            onChange={(v) => set('activities', v)}
            render={(o) => (
              <>
                <span>{activityEmoji(o)}</span> {cap(o)}
              </>
            )}
          />
        </>
      )
      break
    case 'sleep': {
      const h = data.sleep_hours
      body = (
        <>
          <div>
            <h1 className="wizard-q">How did you sleep?</h1>
            <p className="wizard-hint">{encouragement.sleep}</p>
          </div>
          <div className="card stack" style={{ alignItems: 'center' }}>
            <div className="eyebrow">Hours of sleep</div>
            <div className="stepper">
              <button aria-label="Less" onClick={() => set('sleep_hours', Math.max(0, (h ?? 7.5) - 0.5))}>
                <Minus size={20} />
              </button>
              <div className="num">{h == null ? '—' : h % 1 === 0 ? `${h}h` : `${Math.floor(h)}½h`}</div>
              <button aria-label="More" onClick={() => set('sleep_hours', Math.min(24, (h ?? 7) + 0.5))}>
                <Plus size={20} />
              </button>
            </div>
            {h != null && (
              <button className="btn btn-ghost btn-sm" onClick={() => set('sleep_hours', null)}>
                Clear
              </button>
            )}
          </div>
          <Slider label="Sleep quality" low={SCALES.sleep_quality.low} high={SCALES.sleep_quality.high} value={data.sleep_quality} onChange={(v) => set('sleep_quality', v)} />
          <Reaction text={scaleReaction('sleep_quality', data.sleep_quality)} />
        </>
      )
      break
    }
    case 'highlight':
      body = (
        <>
          <div>
            <h1 className="wizard-q">Did anything in particular happen?</h1>
            <p className="wizard-hint">{encouragement.highlight}</p>
          </div>
          <textarea
            className="textarea"
            style={{ minHeight: 110 }}
            placeholder="e.g. Had a long call with Sam, finally fixed that bug, got caught in the rain…"
            value={data.highlight ?? ''}
            maxLength={2000}
            onChange={(e) => set('highlight', e.target.value)}
          />
          {data.highlight?.trim() && (
            <div className="stack" style={{ gap: 8 }}>
              <div className="eyebrow">How did it feel?</div>
              <div className="sentiment">
                {(['positive', 'neutral', 'negative'] as Sentiment[]).map((s) => (
                  <button key={s} className={data.highlight_sentiment === s ? 'on' : ''} onClick={() => set('highlight_sentiment', s)}>
                    {s === 'positive' ? '☀️ Good' : s === 'neutral' ? '⛅ Mixed' : '🌧️ Hard'}
                  </button>
                ))}
              </div>
              {data.highlight_sentiment === 'negative' && <Reaction text="Thank you for writing it down. Getting it out of your head and onto the page is a real step." />}
              {data.highlight_sentiment === 'positive' && <Reaction text="Love this. Future-you will smile reading it." />}
            </div>
          )}
        </>
      )
      break
    case 'gratitude':
      body = (
        <>
          <div>
            <h1 className="wizard-q">One small thing you're grateful for?</h1>
            <p className="wizard-hint">{encouragement.gratitude}</p>
          </div>
          <input
            className="input"
            style={{ fontSize: '1.1rem', padding: '16px 18px' }}
            placeholder="I'm grateful for…"
            value={data.gratitude ?? ''}
            maxLength={2000}
            onChange={(e) => set('gratitude', e.target.value)}
            autoFocus
          />
          {data.gratitude?.trim() && <Reaction text="That's beautiful. Noticing the good is a skill — and you're practising it." />}
        </>
      )
      break
    case 'journal':
      body = (
        <>
          <div>
            <h1 className="wizard-q">Anything else on your mind?</h1>
            <p className="wizard-hint">{encouragement.journal}</p>
          </div>
          <textarea
            className="textarea"
            style={{ minHeight: 220 }}
            placeholder="Dear diary…"
            value={data.journal ?? ''}
            maxLength={20000}
            onChange={(e) => set('journal', e.target.value)}
            autoFocus
          />
          {error && <div className="alert">{error}</div>}
        </>
      )
      break
  }

  const optional = id !== 'mood'
  const stepHasValue =
    (id === 'scales' && (data.happiness ?? data.stress ?? data.energy ?? data.anxiety) != null) ||
    (id === 'emotions' && data.emotions.length > 0) ||
    (id === 'activities' && data.activities.length > 0) ||
    (id === 'sleep' && (data.sleep_hours ?? data.sleep_quality) != null) ||
    (id === 'highlight' && !!data.highlight?.trim()) ||
    (id === 'gratitude' && !!data.gratitude?.trim()) ||
    (id === 'journal' && !!data.journal?.trim())

  return (
    <div className="wizard">
      <div className="wizard-top">
        <button className="icon-btn" onClick={back} aria-label="Back">
          <ArrowLeft size={18} />
        </button>
        <div className="progress" aria-label={`Step ${step + 1} of ${STEPS.length}`}>
          <div style={{ width: `${((step + (data.mood ? 1 : 0.3)) / STEPS.length) * 100}%` }} />
        </div>
        <button className="icon-btn" onClick={() => navigate('/')} aria-label="Close">
          <X size={18} />
        </button>
      </div>

      <div className="wizard-body">
        <div className={`wizard-step ${dir === 'back' ? 'back' : ''}`} key={id}>
          {body}
        </div>
      </div>

      <div className="wizard-foot">
        <div className="wizard-foot-inner">
          <span className="subtle">{existing ? 'Editing your entry' : `${step + 1} of ${STEPS.length}`}</span>
          <div className="row">
            {optional && !isLast && !stepHasValue && (
              <button className="btn btn-ghost" onClick={next}>
                Skip
              </button>
            )}
            {(existing || step >= 1) && !isLast && (
              <button className="btn btn-soft" onClick={save} disabled={saving || !data.mood}>
                Save now
              </button>
            )}
            <button className="btn btn-primary" onClick={next} disabled={!canNext || saving}>
              {isLast ? (
                <>
                  <Sparkles size={18} /> {saving ? 'Saving…' : 'Finish'}
                </>
              ) : (
                <>
                  Next <ArrowRight size={18} />
                </>
              )}
            </button>
          </div>
        </div>
        {error && !isLast && (
          <div className="wizard-foot-inner" style={{ marginTop: 10 }}>
            <div className="alert" style={{ width: '100%' }}>
              {error}
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
