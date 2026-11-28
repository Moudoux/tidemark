import { useEffect, useState } from 'react'

type Theme = 'light' | 'dark'

const KEY = 'tidemark-theme'

const system = (): Theme => (window.matchMedia?.('(prefers-color-scheme: dark)').matches ? 'dark' : 'light')

const stored = (): Theme | null => {
  try {
    const v = localStorage.getItem(KEY)
    return v === 'light' || v === 'dark' ? v : null
  } catch {
    return null
  }
}

export function applyStoredTheme() {
  const t = stored()
  if (t) document.documentElement.dataset.theme = t
}

export function useTheme() {
  const [theme, setTheme] = useState<Theme>(() => stored() ?? system())
  useEffect(() => {
    document.documentElement.dataset.theme = theme
  }, [theme])
  const toggle = () => {
    const next = theme === 'dark' ? 'light' : 'dark'
    setTheme(next)
    try {
      localStorage.setItem(KEY, next)
    } catch {
      /* private mode */
    }
  }
  return { theme, toggle }
}
