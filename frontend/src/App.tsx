import { Navigate, Route, Routes } from 'react-router-dom'
import { LoadError, Spinner } from './components/Controls'
import { Layout } from './components/Layout'
import { AuthProvider, useAuth } from './lib/auth'
import EntryView from './pages/EntryView'
import Home from './pages/Home'
import Insights from './pages/Insights'
import Journal from './pages/Journal'
import Login from './pages/Login'
import Settings from './pages/Settings'
import Vault from './pages/Vault'

function Gate() {
  const { status, statusError, refresh } = useAuth()
  if (!status) {
    return (
      <div className="center-screen">
        {statusError ? <LoadError error={statusError} onRetry={refresh} /> : <Spinner />}
      </div>
    )
  }
  if (!status.authenticated) return <Login />
  // Signed in, but the diary key isn't in memory: set it up, or unlock it.
  if (status.vault && status.vault !== 'unlocked') return <Vault />
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<Home />} />
        <Route path="/journal" element={<Journal />} />
        <Route path="/day/:date" element={<EntryView />} />
        <Route path="/insights" element={<Insights />} />
        <Route path="/settings" element={<Settings />} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  )
}

export default function App() {
  return (
    <AuthProvider>
      <Gate />
    </AuthProvider>
  )
}
