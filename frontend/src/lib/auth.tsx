import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react'
import { api, type AuthStatus, type User } from './api'

interface AuthCtx {
  status: AuthStatus | null
  user: User | null
  refresh: () => Promise<void>
  setUser: (u: User) => void
}

const Ctx = createContext<AuthCtx | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<AuthStatus | null>(null)

  const refresh = useCallback(async () => {
    try {
      setStatus(await api.status())
    } catch {
      setStatus({ setup_required: false, setup_token_required: false, authenticated: false, user: null })
    }
  }, [])

  useEffect(() => {
    refresh()
    const onUnauth = () => refresh()
    window.addEventListener('tidemark:unauthorized', onUnauth)
    return () => window.removeEventListener('tidemark:unauthorized', onUnauth)
  }, [refresh])

  const setUser = (u: User) => setStatus((s) => (s ? { ...s, user: u } : s))

  return <Ctx.Provider value={{ status, user: status?.user ?? null, refresh, setUser }}>{children}</Ctx.Provider>
}

export function useAuth() {
  const c = useContext(Ctx)
  if (!c) throw new Error('useAuth outside AuthProvider')
  return c
}
