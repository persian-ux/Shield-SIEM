import { useCallback, useEffect, useMemo, useState } from 'react'
import axios from 'axios'
import {
  Activity, AlertTriangle, Shield, ShieldCheck, Server,
  RefreshCw, Search, Bell, Clock3, Wifi, WifiOff,
  LockKeyhole, Terminal, ChevronRight, CircleDot,
  CheckCircle2, XCircle, Zap, Menu
} from 'lucide-react'
import {
  ResponsiveContainer, AreaChart, Area, Tooltip, XAxis, CartesianGrid
} from 'recharts'
import './App.css'

const API = 'http://127.0.0.1:8000'

function timeAgo(value) {
  if (!value) return 'Unknown'
  const seconds = Math.max(0, Math.floor((Date.now() - new Date(value).getTime()) / 1000))
  if (seconds < 60) return `${seconds}s ago`
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`
  return `${Math.floor(seconds / 86400)}d ago`
}

function App() {
  const [events, setEvents] = useState([])
  const [alerts, setAlerts] = useState([])
  const [health, setHealth] = useState(false)
  const [loading, setLoading] = useState(true)
  const [lastUpdated, setLastUpdated] = useState(null)
  const [search, setSearch] = useState('')
  const [activeTab, setActiveTab] = useState('overview')
  const [error, setError] = useState('')

  const fetchData = useCallback(async () => {
    try {
      const results = await Promise.allSettled([
        axios.get(`${API}/api/v1/events/?limit=100`, { timeout: 5000 }),
        axios.get(`${API}/api/v1/alerts/?limit=100`, { timeout: 5000 }),
        axios.get(`${API}/api/health`, { timeout: 5000 })
      ])

      if (results[0].status === 'fulfilled') {
        setEvents(results[0].value.data)
      }
      if (results[1].status === 'fulfilled') {
        setAlerts(results[1].value.data)
      }
      setHealth(
        results[2].status === 'fulfilled' &&
        results[2].value.data?.status === 'healthy'
      )

      const failed = results.every(result => result.status === 'rejected')
      setError(failed ? 'Unable to connect to the SIEM backend.' : '')
      setLastUpdated(new Date())
    } catch {
      setError('Unable to load SIEM data.')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    fetchData()
    const interval = setInterval(fetchData, 10000)
    return () => clearInterval(interval)
  }, [fetchData])

  const failedEvents = events.filter(e => e.event_type === 'ssh_login_failed')
  const openAlerts = alerts.filter(a => a.status === 'open')
  const criticalAlerts = openAlerts.filter(a => a.severity === 'critical')
  const highAlerts = openAlerts.filter(a => a.severity === 'high')

  const filteredEvents = useMemo(() => {
    const term = search.toLowerCase()
    return events.filter(event =>
      [event.event_type, event.source_ip, event.username, event.message]
        .filter(Boolean)
        .some(value => String(value).toLowerCase().includes(term))
    )
  }, [events, search])

  const chartData = useMemo(() => {
    const buckets = new Map()
    for (let i = 11; i >= 0; i--) {
      const date = new Date(Date.now() - i * 60 * 60 * 1000)
      const key = date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
      buckets.set(key, 0)
    }
    events.forEach(event => {
      const date = new Date(event.timestamp)
      if (Date.now() - date.getTime() <= 12 * 60 * 60 * 1000) {
        const key = date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
        if (buckets.has(key)) buckets.set(key, buckets.get(key) + 1)
      }
    })
    return Array.from(buckets, ([time, count]) => ({ time, count }))
  }, [events])

  const tabs = [
    { id: 'overview', label: 'Overview', icon: Activity },
    { id: 'events', label: 'Security Events', icon: Terminal },
    { id: 'alerts', label: 'Threat Alerts', icon: AlertTriangle }
  ]

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon"><Shield size={23} /></div>
          <div>
            <div className="brand-name">SHIELD<span>SIEM</span></div>
            <div className="brand-sub">SECURITY OPERATIONS</div>
          </div>
        </div>

        <div className="workspace-label">WORKSPACE</div>
        <nav className="navigation">
          {tabs.map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              className={`nav-item ${activeTab === id ? 'active' : ''}`}
              onClick={() => setActiveTab(id)}
            >
              <Icon size={18} />
              <span>{label}</span>
              {id === 'alerts' && openAlerts.length > 0 &&
                <span className="nav-count">{openAlerts.length}</span>}
            </button>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <div className="system-card">
            <div className="system-card-title">
              <span className={`status-dot ${health ? 'online' : 'offline'}`} />
              SYSTEM STATUS
            </div>
            <div className="system-card-value">
              {health ? 'Backend online' : 'Backend offline'}
            </div>
            <div className="system-card-sub">FastAPI · SQLite</div>
          </div>
          <div className="sidebar-footer">
            <ShieldCheck size={15} />
            <span>Shield SIEM Lite v1.0.0</span>
          </div>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <div className="breadcrumb">
            <span>Shield SIEM</span>
            <ChevronRight size={15} />
            <strong>{tabs.find(t => t.id === activeTab)?.label}</strong>
          </div>
          <div className="topbar-actions">
            <div className={`connection ${health ? 'connected' : 'disconnected'}`}>
              {health ? <Wifi size={15} /> : <WifiOff size={15} />}
              {health ? 'API Connected' : 'API Disconnected'}
            </div>
            <button className="icon-button" onClick={fetchData} title="Refresh data">
              <RefreshCw size={17} />
            </button>
            <div className="avatar">SR</div>
          </div>
        </header>

        <section className="page-content">
          <div className="page-heading">
            <div>
              <div className="eyebrow"><span className="eyebrow-line" /> SECURITY INTELLIGENCE PLATFORM</div>
              <h1>{activeTab === 'overview' ? 'Security Overview' : activeTab === 'events' ? 'Security Events' : 'Threat Alerts'}</h1>
              <p className="page-description">
                Monitor, investigate and respond to security activity across your infrastructure.
              </p>
            </div>
            <button className="refresh-button" onClick={fetchData} disabled={loading}>
              <RefreshCw size={15} className={loading ? 'spin' : ''} />
              Refresh
            </button>
          </div>

          {error && <div className="error-banner"><WifiOff size={17} /> {error}</div>}

          <div className="overview-strip">
            <div className="live-indicator"><span className="pulse-dot" /> MONITORING</div>
            <div className="updated-time">
              <Clock3 size={14} />
              Last updated: {lastUpdated ? lastUpdated.toLocaleTimeString() : 'Loading'}
              <span className="update-frequency">· Auto refresh 10s</span>
            </div>
          </div>

          {activeTab === 'overview' && (
            <>
              <div className="stats-grid">
                <StatCard icon={Activity} label="Total Events" value={events.length} note="Latest 100 records" color="blue" />
                <StatCard icon={AlertTriangle} label="Failed SSH Logins" value={failedEvents.length} note="In loaded records" color="orange" />
                <StatCard icon={Bell} label="Open Alerts" value={openAlerts.length} note="Awaiting investigation" color="red" />
                <StatCard icon={ShieldCheck} label="Critical Alerts" value={criticalAlerts.length} note={`${highAlerts.length} high severity`} color="purple" />
              </div>

              <div className="dashboard-grid">
                <section className="panel activity-panel">
                  <div className="panel-header">
                    <div>
                      <h2>Event Activity</h2>
                      <p>Events recorded over the last 12 hours</p>
                    </div>
                    <span className="panel-tag"><CircleDot size={12} /> EVENT VOLUME</span>
                  </div>
                  <div className="chart-wrap">
                    <ResponsiveContainer width="100%" height="100%">
                      <AreaChart data={chartData}>
                        <defs>
                          <linearGradient id="eventGradient" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="0%" stopColor="#38bdf8" stopOpacity={0.25} />
                            <stop offset="100%" stopColor="#38bdf8" stopOpacity={0} />
                          </linearGradient>
                        </defs>
                        <CartesianGrid stroke="#263449" strokeDasharray="3 5" vertical={false} />
                        <XAxis dataKey="time" tick={{ fill: '#8291a8', fontSize: 10 }} axisLine={false} tickLine={false} />
                        <Tooltip contentStyle={{ background: '#101c2d', border: '1px solid #263449', borderRadius: 8, color: '#fff' }} />
                        <Area type="monotone" dataKey="count" stroke="#38bdf8" strokeWidth={2} fill="url(#eventGradient)" />
                      </AreaChart>
                    </ResponsiveContainer>
                  </div>
                </section>

                <section className="panel status-panel">
                  <div className="panel-header">
                    <div><h2>Infrastructure</h2><p>Service connectivity</p></div>
                    <Server size={18} className="muted-icon" />
                  </div>
                  <ServiceRow icon={Server} name="SIEM API" detail="FastAPI service" online={health} />
                  <ServiceRow icon={LockKeyhole} name="Event Database" detail="SQLite storage" online={health} />
                  <ServiceRow icon={Terminal} name="SSH Collector" detail="Linux auth.log collector" online={null} />
                  <div className="status-note">Collector status is not yet reported by the API.</div>
                </section>
              </div>

              <section className="panel table-panel">
                <div className="panel-header">
                  <div><h2>Recent Security Events</h2><p>Latest events received by the SIEM</p></div>
                  <button className="text-button" onClick={() => setActiveTab('events')}>View all <ChevronRight size={15} /></button>
                </div>
                <EventTable events={events.slice(0, 6)} />
              </section>

              <section className="panel table-panel">
                <div className="panel-header">
                  <div><h2>Recent Threat Alerts</h2><p>Security incidents requiring attention</p></div>
                  <button className="text-button" onClick={() => setActiveTab('alerts')}>View all <ChevronRight size={15} /></button>
                </div>
                <AlertTable alerts={alerts.slice(0, 5)} />
              </section>
            </>
          )}

          {activeTab === 'events' && (
            <section className="panel table-panel full-panel">
              <div className="panel-header">
                <div><h2>Event Log</h2><p>{filteredEvents.length} matching records</p></div>
                <div className="search-box"><Search size={16} /><input value={search} onChange={e => setSearch(e.target.value)} placeholder="Search events, IPs, users..." /></div>
              </div>
              <EventTable events={filteredEvents} />
            </section>
          )}

          {activeTab === 'alerts' && (
            <section className="panel table-panel full-panel">
              <div className="panel-header">
                <div><h2>Security Incidents</h2><p>{alerts.length} alert records from backend</p></div>
              </div>
              <AlertTable alerts={alerts} />
            </section>
          )}

          <footer className="page-footer">
            <span>SHIELD SIEM LITE <span className="footer-version">v1.0.0</span></span>
            <span>CYBERSECURITY &amp; DEVOPS</span>
          </footer>
        </section>
      </main>
    </div>
  )
}

function StatCard({ icon: Icon, label, value, note, color }) {
  return (
    <div className="stat-card">
      <div className="stat-top">
        <span className={`stat-icon ${color}`}><Icon size={19} /></span>
        <span className="stat-label">{label}</span>
      </div>
      <div className="stat-value">{value}</div>
      <div className="stat-note">{note}</div>
    </div>
  )
}

function ServiceRow({ icon: Icon, name, detail, online }) {
  return (
    <div className="service-row">
      <span className="service-icon"><Icon size={17} /></span>
      <div className="service-info"><strong>{name}</strong><span>{detail}</span></div>
      <span className={`service-state ${online === null ? 'unknown' : online ? 'good' : 'bad'}`}>
        <span className="status-dot" />{online === null ? 'Unknown' : online ? 'Online' : 'Offline'}
      </span>
    </div>
  )
}

function Severity({ value }) {
  const severity = (value || 'low').toLowerCase()
  return <span className={`severity ${severity}`}>{severity}</span>
}

function EventTable({ events }) {
  if (!events.length) return <EmptyState text="No security events found." />
  return (
    <div className="table-scroll">
      <table>
        <thead><tr><th>EVENT</th><th>SOURCE IP</th><th>USERNAME</th><th>SEVERITY</th><th>TIMESTAMP</th></tr></thead>
        <tbody>
          {events.map(event => (
            <tr key={event.id}>
              <td><div className="event-name"><span className="event-mark"><Activity size={14} /></span><div><strong>{event.event_type.replaceAll('_', ' ')}</strong><small>{event.source}</small></div></div></td>
              <td className="mono">{event.source_ip || '—'}</td>
              <td>{event.username || '—'}</td>
              <td><Severity value={event.severity} /></td>
              <td className="time-cell">{timeAgo(event.timestamp)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function AlertTable({ alerts }) {
  if (!alerts.length) return <EmptyState text="No security alerts recorded." />
  return (
    <div className="table-scroll">
      <table>
        <thead><tr><th>ALERT</th><th>SOURCE IP</th><th>EVENT COUNT</th><th>SEVERITY</th><th>STATUS</th></tr></thead>
        <tbody>
          {alerts.map(alert => (
            <tr key={alert.id}>
              <td><div className="event-name"><span className="alert-mark"><AlertTriangle size={14} /></span><div><strong>{alert.title}</strong><small>{alert.alert_type.replaceAll('_', ' ')}</small></div></div></td>
              <td className="mono">{alert.source_ip}</td>
              <td>{alert.event_count}</td>
              <td><Severity value={alert.severity} /></td>
              <td><span className={`alert-status ${alert.status}`}>{alert.status}</span></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function EmptyState({ text }) {
  return <div className="empty-state"><CheckCircle2 size={22} /><span>{text}</span></div>
}

export default App

