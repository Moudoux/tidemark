import { useSyncExternalStore } from 'react'

export type Theme = 'light' | 'dark'
/** What was chosen; `system` follows the device. */
export type ThemeChoice = Theme | 'system'

const KEY = 'tidemark-theme'
const device = window.matchMedia('(prefers-color-scheme: dark)')

const stored = (): ThemeChoice => {
  try {
    const v = localStorage.getItem(KEY)
    return v === 'light' || v === 'dark' ? v : 'system'
  } catch {
    return 'system'
  }
}

let choice = stored()
const listeners = new Set<() => void>()
const themeNow = (): Theme => (choice === 'system' ? (device.matches ? 'dark' : 'light') : choice)

function apply() {
  if (choice === 'system') delete document.documentElement.dataset.theme
  else document.documentElement.dataset.theme = choice
  // The phone's status bar takes the page's colour, not the device's.
  const colour = getComputedStyle(document.documentElement).getPropertyValue('--bg').trim()
  document.querySelectorAll<HTMLMetaElement>('meta[name="theme-color"]').forEach((m) => (m.content = colour))
  listeners.forEach((l) => l())
}

/** Once at startup, when the stylesheet is there. */
export function startTheme() {
  apply()
  device.addEventListener('change', apply)
}

export function setTheme(next: ThemeChoice) {
  choice = next
  try {
    if (next === 'system') localStorage.removeItem(KEY)
    else localStorage.setItem(KEY, next)
  } catch {
    /* private mode */
  }
  apply()
}

const subscribe = (l: () => void) => {
  listeners.add(l)
  return () => void listeners.delete(l)
}

export function useTheme() {
  return {
    choice: useSyncExternalStore(subscribe, () => choice),
    theme: useSyncExternalStore(subscribe, themeNow),
  }
}
