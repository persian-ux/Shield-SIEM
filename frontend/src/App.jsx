import { useCallback, useEffect, useMemo, useState } from 'react'
import axios from 'axios'
import {
  Activity, AlertTriangle, Shield, ShieldCheck, Server,
  RefreshCw, Search, Bell, Clock3, Wifi, WifiOff,
  LockKeyhole, Terminal, ChevronRight, CircleDot,
  CheckCircle2, Check, RotateCcw, FileCheck2, FolderLock
} from 'lucide-react'
import {
  ResponsiveContainer, AreaChart, Area, Tooltip, XAxis, YAxis, CartesianGrid
} from 'recharts'
import './App.css'

const API = (import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000').replace(/\/+$/, '')
const REFRESH_MS = 5000

function parseTimestamp(value) {
  if (!value) return null
  const text = String(value).trim()
  const hasZone = /[zZ]$|[+-]\d{2}:\d{2}$/.test(text)
  const normalized = hasZone ? text : `${text.replace(' ', 'T')}Z`
  const date = new Date(normalized)
  return Number.isNaN(date.getTime()) ? null : date
}

function timeAgo(value, nowMs) {
  const date = parseTimestamp(value)
  if (!date) return 'Unknown'
  const seconds = Math.max(0, Math.floor((nowMs - date.getTime()) / 1000))
  if (seconds < 5) return 'just now'
  if (seconds < 60) return `${seconds}s ago`
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`
  return `${Math.floor(seconds / 86400)}d ago`
}

function formatDateTime(value) {
  const date = parseTimestamp(value)
  if (!date) return 'Unknown timestamp'
  return date.toLocaleString([], {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  })
}

function formatBytes(bytes) {
  if (bytes == null || Number.isNaN(Number(bytes))) return '—'
  const num = Number(bytes)
  if (num < 1024) return `${num} B`
  if (num < 1024 * 1024) return `${(num / 1024).toFixed(1)} KB`
  return `${(num / (1024 * 1024)).toFixed(2)} MB`
}

function buildHourlyBuckets(events, nowMs) {
  const currentHour = new Date(nowMs)
  currentHour.setMinutes(0, 0, 0)

  const buckets = new Map()
  for (let i = 11; i >= 0; i--) {
    const slot = new Date(currentHour.getTime() - i * 60 * 60 * 1000)
    const key = slot.getTime()
    buckets.set(key, {
      time: slot.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false }),
      fullLabel: slot.toLocaleString([], {
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
        hour12: false,
      }),
      count: 0,
    })
  }

  events.forEach(event => {
    const date = parseTimestamp(event.timestamp)
    if (!date) return
    const rounded = new Date(date.getTime())
    rounded.setMinutes(0, 0, 0)
    const bucket = buckets.get(rounded.getTime())
    if (bucket) {
      bucket.count += 1
    }
  })

  return Array.from(buckets.values())
}

function App() {
  const [events, setEvents] = useState([])
  const [alerts, setAlerts] = useState([])
  const [collectors, setCollectors] = useState([])
  const [fimSummary, setFimSummary] = useState({
    total: 0,
    ok: 0,
    modified: 0,
    created: 0,
    deleted: 0,
    files: [],
  })
  const [fimEvents, setFimEvents] = useState([])
  const [health, setHealth] = useState(false)
  const [loading, setLoading] = useState(true)
  const [lastUpdated, setLastUpdated] = useState(null)
  const [nowMs, setNowMs] = useState(() => Date.now())
  const [search, setSearch] = useState('')
  const [severityFilter, setSeverityFilter] = useState('all')
  const [alertFilter, setAlertFilter] = useState('all')
  const [activeTab, setActiveTab] = useState('overview')
  const [error, setError] = useState('')
  const [updatingAlertId, setUpdatingAlertId] = useState(null)
  const [acknowledgingFim, setAcknowledgingFim] = useState(false)

  const fetchData = useCallback(async () => {
    try {
      const results = await Promise.allSettled([
        axios.get(`${API}/api/v1/events/?limit=100`, { timeout: 5000 }),
        axios.get(`${API}/api/v1/alerts/?limit=100`, { timeout: 5000 }),
        axios.get(`${API}/api/health`, { timeout: 5000 }),
        axios.get(`${API}/api/v1/collectors/`, { timeout: 5000 }),
        axios.get(`${API}/api/v1/fim/files`, { timeout: 5000 }),
        axios.get(`${API}/api/v1/fim/events?limit=50`, { timeout: 5000 }),
      ])

      if (results[0].status === 'fulfilled') setEvents(results[0].value.data)
      if (results[1].status === 'fulfilled') setAlerts(results[1].value.data)
      setHealth(
        results[2].status === 'fulfilled' &&
        results[2].value.data?.status === 'healthy'
      )
      if (results[3].status === 'fulfilled') setCollectors(results[3].value.data)
      if (results[4].status === 'fulfilled') setFimSummary(results[4].value.data)
      if (results[5].status === 'fulfilled') setFimEvents(results[5].value.data)

      const allFailed = results.every(result => result.status === 'rejected')
      setError(allFailed ? 'Unable to connect to the SIEM backend.' : '')
      const updated = Date.now()
      setNowMs(updated)
      setLastUpdated(new Date(updated))
    } catch {
      setError('Unable to load SIEM data.')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    const initialTimer = setTimeout(() => {
      void fetchData()
    }, 0)
    const interval = setInterval(() => {
      void fetchData()
    }, REFRESH_MS)
    return () => {
      clearTimeout(initialTimer)
      clearInterval(interval)
    }
  }, [fetchData])

  const handleAlertStatusChange = useCallback(async (alertId, nextStatus) => {
    setUpdatingAlertId(alertId)
    setError('')
    try {
      const response = await axios.patch(
        `${API}/api/v1/alerts/${alertId}/status`,
        { status: nextStatus },
        { timeout: 5000 }
      )
      setAlerts(prev =>
        prev.map(alert => (alert.id === alertId ? response.data : alert))
      )
      setNowMs(Date.now())
    } catch (err) {
      const detail = err.response?.data?.detail || `Failed to update alert status to ${nextStatus}.`
      setError(detail)
    } finally {
      setUpdatingAlertId(null)
    }
  }, [])

  const handleAcknowledgeFim = useCallback(async () => {
    setAcknowledgingFim(true)
    setError('')
    try {
      const response = await axios.post(`${API}/api/v1/fim/baseline/acknowledge`, {}, { timeout: 5000 })
      setFimSummary(response.data)
      setNowMs(Date.now())
    } catch {
      setError('Failed to acknowledge FIM baseline changes.')
    } finally {
      setAcknowledgingFim(false)
    }
  }, [])

  const failedEvents = useMemo(
    () => events.filter(e => e.event_type === 'ssh_login_failed'),
    [events]
  )
  const openAlerts = useMemo(
    () => alerts.filter(a => a.status === 'open'),
    [alerts]
  )
  const acknowledgedAlerts = useMemo(
    () => alerts.filter(a => a.status === 'acknowledged'),
    [alerts]
  )
  const activeAlerts = useMemo(
    () => alerts.filter(a => a.status !== 'resolved'),
    [alerts]
  )
  const criticalAlerts = useMemo(
    () => activeAlerts.filter(a => a.severity === 'critical'),
    [activeAlerts]
  )
  const highAlerts = useMemo(
    () => activeAlerts.filter(a => a.severity === 'high'),
    [activeAlerts]
  )

  const filteredEvents = useMemo(() => {
    const term = search.trim().toLowerCase()
    return events.filter(event => {
      if (severityFilter !== 'all' && (event.severity || '').toLowerCase() !== severityFilter) {
        return false
      }
      if (!term) return true
      return [event.event_type, event.source, event.source_ip, event.username, event.message]
        .filter(Boolean)
        .some(value => String(value).toLowerCase().includes(term))
    })
  }, [events, search, severityFilter])

  const filteredAlerts = useMemo(() => {
    if (alertFilter === 'all') return alerts
    return alerts.filter(alert => alert.status === alertFilter)
  }, [alerts, alertFilter])

  const chartData = useMemo(
    () => buildHourlyBuckets(events, nowMs),
    [events, nowMs]
  )

  const collectorMap = useMemo(() => {
    const map = new Map()
    collectors.forEach(c => map.set(c.collector_name, c))
    return map
  }, [collectors])

  const sshCollector = collectorMap.get('ssh_collector')
  const fimCollector = collectorMap.get('fim_collector')
  const fimIssuesCount = fimSummary.modified + fimSummary.created + fimSummary.deleted

  const tabs = [
    { id: 'overview', label: 'Overview', icon: Activity },
    { id: 'events', label: 'Security Events', icon: Terminal },
    { id: 'alerts', label: 'Threat Alerts', icon: AlertTriangle, count: openAlerts.length },
    { id: 'fim', label: 'File Integrity', icon: FolderLock, count: fimIssuesCount },
  ]

  const pageTitle = {
    overview: 'Security Overview',
    events: 'Security Events',
    alerts: 'Threat Alerts',
    fim: 'File Integrity Monitoring',
  }[activeTab]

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
        <nav className="navigation" aria-label="Primary">
          {tabs.map(({ id, label, icon: Icon, count }) => (
            <button
              key={id}
              type="button"
              className={`nav-item ${activeTab === id ? 'active' : ''}`}
              onClick={() => setActiveTab(id)}
            >
              <Icon size={18} />
              <span>{label}</span>
              {count > 0 && <span className="nav-count">{count}</span>}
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
            <div className="system-card-sub">
              {collectors.filter(c => c.is_online).length}/{collectors.length || 0} collectors online · SQLite
            </div>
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
            <button
              type="button"
              className="icon-button"
              onClick={fetchData}
              title="Refresh data"
              aria-label="Refresh dashboard data"
            >
              <RefreshCw size={17} />
            </button>
            <div className="avatar" aria-label="Analyst profile">SR</div>
          </div>
        </header>

        <section className="page-content">
          <div className="page-heading">
            <div>
              <div className="eyebrow"><span className="eyebrow-line" /> SECURITY INTELLIGENCE PLATFORM</div>
              <h1>{pageTitle}</h1>
              <p className="page-description">
                Monitor, investigate and respond to security activity across your infrastructure.
              </p>
            </div>
            <button type="button" className="refresh-button" onClick={fetchData} disabled={loading}>
              <RefreshCw size={15} className={loading ? 'spin' : ''} />
              Refresh
            </button>
          </div>

          {error && <div className="error-banner" role="alert"><WifiOff size={17} /> {error}</div>}

          <div className="overview-strip">
            <div className="live-indicator"><span className="pulse-dot" /> MONITORING</div>
            <div className="updated-time">
              <Clock3 size={14} />
              Last updated: {lastUpdated ? lastUpdated.toLocaleTimeString([], { hour12: false }) : 'Loading'}
              <span className="update-frequency">· Auto refresh {REFRESH_MS / 1000}s</span>
            </div>
          </div>

          {activeTab === 'overview' && (
            <>
              <div className="stats-grid">
                <StatCard
                  icon={Activity}
                  label="Total Events"
                  value={events.length}
                  note="Latest 100 records"
                  color="blue"
                />
                <StatCard
                  icon={AlertTriangle}
                  label="Failed SSH Logins"
                  value={failedEvents.length}
                  note={`${fimEvents.length} FIM events loaded`}
                  color="orange"
                />
                <StatCard
                  icon={Bell}
                  label="Open Alerts"
                  value={openAlerts.length}
                  note={`${acknowledgedAlerts.length} acknowledged`}
                  color="red"
                />
                <StatCard
                  icon={ShieldCheck}
                  label="Critical Alerts"
                  value={criticalAlerts.length}
                  note={`${highAlerts.length} active high severity`}
                  color="purple"
                />
              </div>

              <div className="dashboard-grid">
                <section className="panel activity-panel">
                  <div className="panel-header">
                    <div>
                      <h2>Event Activity</h2>
                      <p>Hourly event volume over the last 12 hours</p>
                    </div>
                    <span className="panel-tag"><CircleDot size={12} /> EVENT VOLUME</span>
                  </div>
                  <div className="chart-wrap">
                    <ResponsiveContainer width="100%" height="100%">
                      <AreaChart data={chartData} margin={{ top: 6, right: 12, left: -18, bottom: 0 }}>
                        <defs>
                          <linearGradient id="eventGradient" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="0%" stopColor="#38bdf8" stopOpacity={0.32} />
                            <stop offset="100%" stopColor="#38bdf8" stopOpacity={0.02} />
                          </linearGradient>
                        </defs>
                        <CartesianGrid stroke="#263449" strokeDasharray="3 5" vertical={false} />
                        <XAxis
                          dataKey="time"
                          tick={{ fill: '#8291a8', fontSize: 10 }}
                          axisLine={false}
                          tickLine={false}
                          minTickGap={16}
                        />
                        <YAxis
                          allowDecimals={false}
                          tick={{ fill: '#8291a8', fontSize: 10 }}
                          axisLine={false}
                          tickLine={false}
                          width={38}
                        />
                        <Tooltip content={<ActivityTooltip />} />
                        <Area
                          type="monotone"
                          dataKey="count"
                          stroke="#38bdf8"
                          strokeWidth={2}
                          fill="url(#eventGradient)"
                          activeDot={{ r: 5, fill: '#38bdf8', stroke: '#0b1422', strokeWidth: 2 }}
                        />
                      </AreaChart>
                    </ResponsiveContainer>
                  </div>
                </section>

                <section className="panel status-panel">
                  <div className="panel-header">
                    <div><h2>Infrastructure</h2><p>Live service &amp; collector health</p></div>
                    <Server size={18} className="muted-icon" />
                  </div>
                  <ServiceRow
                    icon={Server}
                    name="SIEM API"
                    detail="FastAPI service"
                    status={health ? 'online' : 'offline'}
                  />
                  <ServiceRow
                    icon={LockKeyhole}
                    name="Event Database"
                    detail="SQLite storage"
                    status={health ? 'online' : 'offline'}
                  />
                  <CollectorServiceRow
                    icon={Terminal}
                    name="SSH Collector"
                    fallbackDetail="Linux auth.log monitor"
                    collector={sshCollector}
                    nowMs={nowMs}
                  />
                  <CollectorServiceRow
                    icon={FileCheck2}
                    name="FIM Monitor"
                    fallbackDetail="File integrity monitor"
                    collector={fimCollector}
                    nowMs={nowMs}
                  />
                  <div className="status-note">
                    {collectors.length > 0
                      ? `Heartbeat timeout is 30s · ${collectors.filter(c => c.is_online).length} of ${collectors.length} registered collector(s) active.`
                      : 'Waiting for collector heartbeats from SSH or FIM agents.'}
                  </div>
                </section>
              </div>

              <section className="panel table-panel">
                <div className="panel-header">
                  <div><h2>Recent Threat Alerts</h2><p>Security incidents requiring attention</p></div>
                  <button type="button" className="text-button" onClick={() => setActiveTab('alerts')}>
                    View all <ChevronRight size={15} />
                  </button>
                </div>
                <AlertTable
                  alerts={alerts.slice(0, 5)}
                  nowMs={nowMs}
                  updatingAlertId={updatingAlertId}
                  onUpdateStatus={handleAlertStatusChange}
                />
              </section>

              <section className="panel table-panel">
                <div className="panel-header">
                  <div><h2>Recent Security Events</h2><p>Latest events received by the SIEM</p></div>
                  <button type="button" className="text-button" onClick={() => setActiveTab('events')}>
                    View all <ChevronRight size={15} />
                  </button>
                </div>
                <EventTable events={events.slice(0, 6)} nowMs={nowMs} />
              </section>
            </>
          )}

          {activeTab === 'events' && (
            <section className="panel table-panel full-panel">
              <div className="panel-header panel-header-wrap">
                <div><h2>Event Log</h2><p>{filteredEvents.length} matching records</p></div>
                <div className="toolbar-controls">
                  <div className="filter-group" role="group" aria-label="Filter events by severity">
                    {['all', 'critical', 'high', 'medium', 'low'].map(level => (
                      <button
                        key={level}
                        type="button"
                        className={`filter-pill ${severityFilter === level ? 'active' : ''}`}
                        onClick={() => setSeverityFilter(level)}
                      >
                        {level}
                      </button>
                    ))}
                  </div>
                  <div className="search-box">
                    <Search size={16} />
                    <input
                      value={search}
                      onChange={e => setSearch(e.target.value)}
                      placeholder="Search events, IPs, users..."
                      aria-label="Search security events"
                    />
                  </div>
                </div>
              </div>
              <EventTable events={filteredEvents} nowMs={nowMs} />
            </section>
          )}

          {activeTab === 'alerts' && (
            <section className="panel table-panel full-panel">
              <div className="panel-header panel-header-wrap">
                <div>
                  <h2>Security Incidents</h2>
                  <p>{filteredAlerts.length} of {alerts.length} alert records</p>
                </div>
                <div className="filter-group" role="group" aria-label="Filter alerts by status">
                  {['all', 'open', 'acknowledged', 'resolved'].map(status => (
                    <button
                      key={status}
                      type="button"
                      className={`filter-pill ${alertFilter === status ? 'active' : ''}`}
                      onClick={() => setAlertFilter(status)}
                    >
                      {status}
                    </button>
                  ))}
                </div>
              </div>
              <AlertTable
                alerts={filteredAlerts}
                nowMs={nowMs}
                updatingAlertId={updatingAlertId}
                onUpdateStatus={handleAlertStatusChange}
              />
            </section>
          )}

          {activeTab === 'fim' && (
            <>
              <div className="stats-grid fim-stats-grid">
                <StatCard
                  icon={FolderLock}
                  label="Monitored Files"
                  value={fimSummary.total}
                  note={fimCollector?.target ? fimCollector.target : 'Baseline database'}
                  color="blue"
                />
                <StatCard
                  icon={FileCheck2}
                  label="Intact / Healthy"
                  value={fimSummary.ok}
                  note="Matches baseline SHA-256"
                  color="green"
                />
                <StatCard
                  icon={AlertTriangle}
                  label="Modified"
                  value={fimSummary.modified}
                  note="Hash mismatch detected"
                  color="orange"
                />
                <StatCard
                  icon={Shield}
                  label="Created / Deleted"
                  value={fimSummary.created + fimSummary.deleted}
                  note={`${fimSummary.created} created · ${fimSummary.deleted} deleted`}
                  color="red"
                />
              </div>

              <section className="panel table-panel">
                <div className="panel-header panel-header-wrap">
                  <div>
                    <h2>Baseline File Inventory</h2>
                    <p>SHA-256 integrity state reported by the FIM agent</p>
                  </div>
                  <button
                    type="button"
                    className="action-button primary"
                    disabled={acknowledgingFim || fimIssuesCount === 0}
                    onClick={handleAcknowledgeFim}
                  >
                    <Check size={14} />
                    {acknowledgingFim ? 'Accepting...' : 'Accept Changes as Baseline'}
                  </button>
                </div>
                <FimTable files={fimSummary.files} nowMs={nowMs} />
              </section>

              <section className="panel table-panel">
                <div className="panel-header">
                  <div>
                    <h2>Recent FIM Events</h2>
                    <p>{fimEvents.length} file integrity event(s) recorded</p>
                  </div>
                </div>
                <EventTable events={fimEvents} nowMs={nowMs} />
              </section>
            </>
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

function ActivityTooltip({ active, payload }) {
  if (!active || !payload?.length) return null
  const point = payload[0].payload
  return (
    <div className="chart-tooltip">
      <strong>{point.fullLabel}</strong>
      <span>{point.count} event{point.count === 1 ? '' : 's'}</span>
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
      <div className="stat-note" title={typeof note === 'string' ? note : undefined}>{note}</div>
    </div>
  )
}

function ServiceRow({ icon: Icon, name, detail, status }) {
  const label = {
    online: 'Online',
    degraded: 'Degraded',
    offline: 'Offline',
    unknown: 'Not Reported',
  }[status] || 'Not Reported'

  const stateClass = status === 'online'
    ? 'good'
    : status === 'degraded'
      ? 'unknown'
      : status === 'offline'
        ? 'bad'
        : 'unknown'

  return (
    <div className="service-row">
      <span className="service-icon"><Icon size={17} /></span>
      <div className="service-info">
        <strong>{name}</strong>
        <span title={detail}>{detail}</span>
      </div>
      <span className={`service-state ${stateClass}`}>
        <span className="status-dot" />{label}
      </span>
    </div>
  )
}

function CollectorServiceRow({ icon, name, fallbackDetail, collector, nowMs }) {
  if (!collector) {
    return <ServiceRow icon={icon} name={name} detail={fallbackDetail} status="unknown" />
  }

  const parts = [
    `Heartbeat ${timeAgo(collector.last_heartbeat, nowMs)}`,
    `${collector.events_sent} sent`,
  ]
  if (collector.last_error) {
    parts.push(collector.last_error)
  }

  return (
    <ServiceRow
      icon={icon}
      name={name}
      detail={parts.join(' · ')}
      status={collector.status}
    />
  )
}

function Severity({ value }) {
  const severity = (value || 'low').toLowerCase()
  return <span className={`severity ${severity}`}>{severity}</span>
}

function EventTable({ events, nowMs }) {
  if (!events.length) return <EmptyState text="No security events found." />
  return (
    <div className="table-scroll">
      <table>
        <thead>
          <tr>
            <th scope="col">EVENT</th>
            <th scope="col">SOURCE IP</th>
            <th scope="col">USERNAME</th>
            <th scope="col">MESSAGE</th>
            <th scope="col">SEVERITY</th>
            <th scope="col">TIMESTAMP</th>
          </tr>
        </thead>
        <tbody>
          {events.map(event => (
            <tr key={event.id}>
              <td>
                <div className="event-name">
                  <span className={`event-mark ${event.event_type.startsWith('fim_') ? 'fim-mark' : ''}`}>
                    {event.event_type.startsWith('fim_') ? <FileCheck2 size={14} /> : <Activity size={14} />}
                  </span>
                  <div>
                    <strong>{event.event_type.replaceAll('_', ' ')}</strong>
                    <small>{event.source}</small>
                  </div>
                </div>
              </td>
              <td className="mono">{event.source_ip || '—'}</td>
              <td>{event.username || '—'}</td>
              <td className="message-cell" title={event.message}>{event.message || '—'}</td>
              <td><Severity value={event.severity} /></td>
              <td className="time-cell" title={formatDateTime(event.timestamp)}>
                {timeAgo(event.timestamp, nowMs)}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function AlertTable({ alerts, nowMs, updatingAlertId, onUpdateStatus }) {
  if (!alerts.length) return <EmptyState text="No security alerts recorded." />
  return (
    <div className="table-scroll">
      <table>
        <thead>
          <tr>
            <th scope="col">ALERT</th>
            <th scope="col">SOURCE IP</th>
            <th scope="col">EVENTS</th>
            <th scope="col">SEVERITY</th>
            <th scope="col">STATUS</th>
            <th scope="col">LAST SEEN</th>
            <th scope="col">ACTIONS</th>
          </tr>
        </thead>
        <tbody>
          {alerts.map(alert => {
            const busy = updatingAlertId === alert.id
            return (
              <tr key={alert.id}>
                <td>
                  <div className="event-name">
                    <span className="alert-mark"><AlertTriangle size={14} /></span>
                    <div>
                      <strong>{alert.title}</strong>
                      <small className="alert-desc" title={alert.description}>
                        {alert.alert_type.replaceAll('_', ' ')} · {alert.description}
                      </small>
                    </div>
                  </div>
                </td>
                <td className="mono">{alert.source_ip}</td>
                <td>{alert.event_count}</td>
                <td><Severity value={alert.severity} /></td>
                <td><span className={`alert-status ${alert.status}`}>{alert.status}</span></td>
                <td className="time-cell" title={formatDateTime(alert.last_seen || alert.created_at)}>
                  {timeAgo(alert.last_seen || alert.created_at, nowMs)}
                </td>
                <td>
                  <div className="alert-actions">
                    {alert.status === 'open' && (
                      <button
                        type="button"
                        className="action-button acknowledge"
                        disabled={busy}
                        onClick={() => onUpdateStatus(alert.id, 'acknowledged')}
                      >
                        <Check size={13} />
                        {busy ? 'Saving...' : 'Acknowledge'}
                      </button>
                    )}
                    {alert.status === 'acknowledged' && (
                      <>
                        <button
                          type="button"
                          className="action-button resolve"
                          disabled={busy}
                          onClick={() => onUpdateStatus(alert.id, 'resolved')}
                        >
                          <CheckCircle2 size={13} />
                          {busy ? 'Saving...' : 'Resolve'}
                        </button>
                        <button
                          type="button"
                          className="action-button reopen"
                          disabled={busy}
                          onClick={() => onUpdateStatus(alert.id, 'open')}
                          title="Reopen alert"
                        >
                          <RotateCcw size={13} />
                          Reopen
                        </button>
                      </>
                    )}
                    {alert.status === 'resolved' && (
                      <span className="resolved-label">Closed</span>
                    )}
                  </div>
                </td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

function FimTable({ files, nowMs }) {
  if (!files.length) {
    return <EmptyState text="No baseline files reported yet. Start collector/fim_collector.py to begin monitoring." />
  }
  return (
    <div className="table-scroll">
      <table>
        <thead>
          <tr>
            <th scope="col">FILE PATH</th>
            <th scope="col">SHA-256 HASH</th>
            <th scope="col">SIZE</th>
            <th scope="col">STATUS</th>
            <th scope="col">LAST CHECKED</th>
          </tr>
        </thead>
        <tbody>
          {files.map(file => (
            <tr key={file.id}>
              <td className="mono">{file.file_path}</td>
              <td className="mono" title={file.sha256_hash}>{file.sha256_hash.slice(0, 16)}…</td>
              <td>{formatBytes(file.file_size)}</td>
              <td><span className={`fim-status ${file.last_status}`}>{file.last_status}</span></td>
              <td className="time-cell" title={formatDateTime(file.last_checked)}>
                {timeAgo(file.last_checked, nowMs)}
              </td>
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
