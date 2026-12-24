import { BarChart3, BookOpen, Home, Moon, Plus, Settings, Sun } from 'lucide-react'
import { useLayoutEffect } from 'react'
import { NavLink, Outlet, useLocation, useNavigate, useNavigationType } from 'react-router-dom'
import { setTheme, useTheme } from '../lib/theme'

const NAV = [
  { to: '/', label: 'Today', icon: Home, end: true },
  { to: '/journal', label: 'Journal', icon: BookOpen },
  { to: '/insights', label: 'Insights', icon: BarChart3 },
  { to: '/settings', label: 'Settings', icon: Settings },
]

export function Layout() {
  const navigate = useNavigate()
  const { theme } = useTheme()
  const { pathname } = useLocation()
  const how = useNavigationType()
  // A page opened from halfway down another one starts at its top. Going back keeps the browser's place.
  useLayoutEffect(() => {
    if (how !== 'POP') window.scrollTo(0, 0)
  }, [pathname, how])
  // Home puts the cursor in its box each time this changes.
  const add = () => navigate('/', { state: { focus: Date.now() } })
  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <img src="/favicon.svg" alt="" />
          Tidemark
        </div>
        {NAV.map(({ to, label, icon: Icon, end }) => (
          <NavLink key={to} to={to} end={end} className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}>
            <Icon size={17} />
            {label}
          </NavLink>
        ))}
        <div style={{ height: 12 }} />
        <button className="btn btn-primary" onClick={add}>
          <Plus size={16} /> Add something
        </button>
        <div className="spacer" />
        <button className="nav-link btn-ghost" style={{ border: 0, background: 'none', cursor: 'pointer' }} onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}>
          {theme === 'dark' ? <Sun size={17} /> : <Moon size={17} />}
          {theme === 'dark' ? 'Light mode' : 'Dark mode'}
        </button>
      </aside>

      <main className="main">
        <Outlet />
      </main>

      <nav className="tabbar" aria-label="Main">
        {NAV.slice(0, 2).map(({ to, label, icon: Icon, end }) => (
          <NavLink key={to} to={to} end={end} className={({ isActive }) => `tab ${isActive ? 'active' : ''}`}>
            <Icon size={20} />
            {label}
          </NavLink>
        ))}
        <button className="tab-add" style={{ border: 0 }} onClick={add} aria-label="Add something">
          <Plus size={22} />
        </button>
        {NAV.slice(2).map(({ to, label, icon: Icon }) => (
          <NavLink key={to} to={to} className={({ isActive }) => `tab ${isActive ? 'active' : ''}`}>
            <Icon size={20} />
            {label}
          </NavLink>
        ))}
      </nav>
    </div>
  )
}
