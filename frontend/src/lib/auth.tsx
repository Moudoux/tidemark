import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react'
import { api, type AuthStatus, type User } from './api'
import { takeLoginLinkToken } from './sso'

// A one-time sign-in link (`tidemark login-link`), redeemed once per page load.
const linkToken = takeLoginLinkToken()
let redeeming: Promise<string | null> | null = null
const redeemLink = () =>
  (redeeming ??= linkToken
    ? api.redeemLoginLink(linkToken).then(
        () => null,
        (e: unknown) => (e instanceof Error ? e.message : String(e)),
      )
    : Promise.resolve(null))

interface AuthCtx {
  status: AuthStatus | null
  /** Why a sign-in link didn't work, if one was used. */
  linkError: string | null
  user: User | null
  refresh: () => Promise<void>
  setUser: (u: User) => void
}

const Ctx = createContext<AuthCtx | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<AuthStatus | null>(null)
  const [linkError, setLinkError] = useState<string | null>(null)

  const refresh = useCallback(async () => {
    try {
      setStatus(await api.status())
    } catch {
      setStatus({ setup_required: false, setup_token_required: false, passkey_login: true, sso: null, authenticated: false, user: null, vault: null })
    }
  }, [])

  useEffect(() => {
    redeemLink().then((err) => {
      setLinkError(err)
      refresh()
    })
    const onUnauth = () => refresh()
    window.addEventListener('tidemark:unauthorized', onUnauth)
    window.addEventListener('tidemark:vault', onUnauth)
    return () => {
      window.removeEventListener('tidemark:unauthorized', onUnauth)
      window.removeEventListener('tidemark:vault', onUnauth)
    }
  }, [refresh])

  const setUser = (u: User) => setStatus((s) => (s ? { ...s, user: u } : s))

  return <Ctx.Provider value={{ status, linkError, user: status?.user ?? null, refresh, setUser }}>{children}</Ctx.Provider>
}

export function useAuth() {
  const c = useContext(Ctx)
  if (!c) throw new Error('useAuth outside AuthProvider')
  return c
}
