import { Check, Copy, Plus, X } from 'lucide-react'
import { useEffect, useRef, useState, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { cap } from '../lib/moods'

export function Slider({
  label,
  value,
  onChange,
  low,
  high,
}: {
  label: string
  value: number | null | undefined
  onChange: (v: number | null) => void
  low: string
  high: string
}) {
  const v = value ?? 5
  const unset = value == null
  return (
    <div className="slider-block">
      <div className="top">
        <span>{label}</span>
        {unset ? (
          <span className="val unset">Tap or slide</span>
        ) : (
          <span className="row" style={{ gap: 6 }}>
            <span className="val">{v}</span>
            <button className="btn btn-ghost btn-sm" onClick={() => onChange(null)} aria-label={`Clear ${label}`}>
              <X size={14} />
            </button>
          </span>
        )}
      </div>
      <input
        type="range"
        className={`range ${unset ? 'unset' : ''}`}
        min={1}
        max={10}
        step={1}
        value={v}
        aria-label={label}
        style={{ ['--pct' as string]: unset ? '0%' : `${((v - 1) / 9) * 100}%` }}
        onChange={(e) => onChange(Number(e.target.value))}
        onClick={(e) => unset && onChange(Number((e.target as HTMLInputElement).value))}
      />
      <div className="ends">
        <span>{low}</span>
        <span>{high}</span>
      </div>
    </div>
  )
}

export function ChipPicker({
  options,
  selected,
  onChange,
  render,
  allowCustom = true,
  others = [],
}: {
  options: string[]
  selected: string[]
  onChange: (v: string[]) => void
  render?: (o: string) => ReactNode
  /** Offer an input for custom values; selected custom values show as extra chips. */
  allowCustom?: boolean
  /** Values another picker sharing `selected` shows, so they aren't repeated here as extras. */
  others?: string[]
}) {
  const [custom, setCustom] = useState('')
  const extra = allowCustom ? selected.filter((s) => !options.includes(s) && !others.includes(s)) : []
  const toggle = (o: string) => onChange(selected.includes(o) ? selected.filter((s) => s !== o) : [...selected, o])
  const add = () => {
    const t = custom.trim().toLowerCase()
    if (t && !selected.includes(t)) onChange([...selected, t])
    setCustom('')
  }
  return (
    <div className="stack" style={{ gap: 14 }}>
      <div className="chips">
        {[...options, ...extra].map((o) => (
          <button key={o} type="button" aria-pressed={selected.includes(o)} className={`chip ${selected.includes(o) ? 'on' : ''}`} onClick={() => toggle(o)}>
            {render ? render(o) : cap(o)}
          </button>
        ))}
      </div>
      {allowCustom && (
        <div className="row">
          <input
            className="input"
            placeholder="Add your own…"
            aria-label="Add your own"
            enterKeyHint="done"
            value={custom}
            maxLength={40}
            onChange={(e) => setCustom(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') {
                e.preventDefault()
                e.stopPropagation()
                add()
              }
            }}
          />
          <button type="button" className="icon-btn" onClick={add} aria-label="Add">
            <Plus size={18} />
          </button>
        </div>
      )}
    </div>
  )
}

export function Segmented<T extends string>({
  value,
  options,
  onChange,
}: {
  value: T
  options: { value: T; label: string }[]
  onChange: (v: T) => void
}) {
  return (
    <div className="segmented" role="tablist">
      {options.map((o) => (
        <button key={o.value} type="button" role="tab" aria-selected={o.value === value} className={o.value === value ? 'active' : ''} onClick={() => onChange(o.value)}>
          {o.label}
        </button>
      ))}
    </div>
  )
}

/** A dialog over the whole window. Rendered into `<body>`: inside a page, an
 * ancestor's transform (the `.rise` entrance animation) would make it the
 * containing block, and the backdrop would cover only that page. */
export function Modal({ children, onClose }: { children: ReactNode; onClose: () => void }) {
  const box = useRef<HTMLDivElement>(null)
  // Read before a field in the dialog takes the focus.
  const [opener] = useState(() => document.activeElement)
  // Only a press that starts outside closes it, not selecting text and letting go there.
  const pressedOutside = useRef(false)
  const close = useRef(onClose)
  useEffect(() => {
    close.current = onClose
  })
  useEffect(() => {
    if (!box.current?.contains(document.activeElement)) box.current?.focus()
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && !e.isComposing && close.current()
    document.addEventListener('keydown', onKey)
    // The page behind stays where it is, and out of reach of the Tab key.
    const page = document.getElementById('root')!
    const { overflow } = document.body.style
    document.body.style.overflow = 'hidden'
    page.inert = true
    return () => {
      document.removeEventListener('keydown', onKey)
      document.body.style.overflow = overflow
      page.inert = false
      // Back to the button that opened it, unless another dialog took over.
      queueMicrotask(() => {
        if (opener instanceof HTMLElement && !document.querySelector('.modal')) opener.focus({ preventScroll: true })
      })
    }
  }, [opener])
  return createPortal(
    <div
      className="modal-backdrop"
      onPointerDown={(e) => (pressedOutside.current = e.target === e.currentTarget)}
      onClick={(e) => e.target === e.currentTarget && pressedOutside.current && onClose()}
    >
      <div ref={box} className="card modal" role="dialog" aria-modal="true" tabIndex={-1}>
        {children}
      </div>
    </div>,
    document.body,
  )
}

/** "Something couldn't be loaded", with a way to try again. */
export function LoadError({ error, onRetry }: { error: string; onRetry: () => void }) {
  return (
    <div className="card empty" role="alert">
      <h2 style={{ color: 'var(--text)' }}>Couldn't load this</h2>
      <p style={{ margin: '10px 0 18px' }}>{error}</p>
      <button className="btn btn-primary" onClick={onRetry}>
        Try again
      </button>
    </div>
  )
}

export function CopyButton({ text, label = 'Copy' }: { text: string; label?: string }) {
  const [state, setState] = useState<'idle' | 'done' | 'failed'>('idle')
  return (
    <button
      type="button"
      className="btn btn-soft btn-sm"
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(text)
          setState('done')
        } catch {
          // Not allowed, or no clipboard here (plain http).
          setState('failed')
        }
        setTimeout(() => setState('idle'), 2000)
      }}
    >
      {state === 'done' ? <Check size={15} /> : <Copy size={15} />} {state === 'done' ? 'Copied' : state === 'failed' ? 'Select it to copy' : label}
    </button>
  )
}

export function Spinner() {
  return <div className="spinner" aria-label="Loading" />
}
