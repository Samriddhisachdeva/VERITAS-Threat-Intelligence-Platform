import { useEffect, useRef, useState } from 'react'
import { loadHistory, saveHistory } from './extras.jsx'
import { analyse, investigate, verify, verifyDocument, verifyImage, verifyLink, authRequest } from './api.js'
import Report from './Report.jsx'
import Auth from './Auth.jsx'
import Landing from './Landing.jsx'
import { Brand, Overview, NewAnalysis, Inspection, HistoryList, Profile, Empty } from './views.jsx'

export default function App() {
  const [user, setUser] = useState(undefined), [view, setView] = useState('overview'), [type, setType] = useState('email')
  const [text, setText] = useState(''), [file, setFile] = useState(null), [items, setItems] = useState([]), [report, setReport] = useState(null)
  const [online, setOnline] = useState(null), [busy, setBusy] = useState(false), [error, setError] = useState('')
  const [source, setSource] = useState(''), [history, setHistory] = useState([])
  const [entry, setEntry] = useState(null)
  const latest = useRef(0)

  useEffect(() => { authRequest('me').then(setUser).catch(() => setUser(null)) }, [])
  useEffect(() => {
    setHistory(user ? loadHistory(user.id) : [])
    setReport(null); setItems([]); setOnline(null); setText(''); setFile(null); setSource(''); setView('overview')
    latest.current++
  }, [user?.id])
  useEffect(() => { window.scrollTo(0, 0) }, [view])
  useEffect(() => {
    if (!user || !report) return
    setHistory(old => {
      const before = old.find(e => e.id === report.analysis_id)
      const entry = { id: report.analysis_id, time: before?.time || new Date().toLocaleString(), report, online: online?.loading ? null : online, text: source }
      const list = before ? old.map(e => (e.id === entry.id ? entry : e)) : [entry, ...old].slice(0, 10)
      saveHistory(list, user.id)
      return list
    })
  }, [report, online, source])

  async function run() {
    setBusy(true); setError('')
    try {
      const kind = type === 'link' ? 'text' : type
      const all = [...items, await analyse(kind, text, file)]
      const combined = await investigate(all)
      const isFile = type === 'document' || type === 'image'
      setItems(all); setReport(combined); setSource(isFile ? '' : text); setView('report')
      const id = ++latest.current
      setOnline({ loading: true })
      const check = type === 'document' ? verifyDocument(file) : type === 'image' ? verifyImage(file)
        : type === 'link' ? verifyLink(text.trim()) : verify(text)
      check.then(r => {
        if (id !== latest.current) return
        setOnline(r)
        if (r.extracted_text) setSource(r.extracted_text)
      }).catch(e => id === latest.current && setOnline({ failed: true, message: e.message, error: e.detail?.error, page_report: e.detail?.page_report }))
    } catch (e) { setError(e.message) } finally { setBusy(false) }
  }

  function open(entry) {
    latest.current++
    setReport(entry.report); setOnline(entry.online); setSource(entry.text || ''); setView('report')
  }
  async function logout() { try { await authRequest('logout') } finally { setEntry(null); setUser(null) } }

  if (user === undefined) return <div className="boot">Loading VERITAS…</div>
  if (!user) return entry
    ? <Auth initialSignup={entry === 'signup'} onBack={() => setEntry(null)} onLogin={setUser} />
    : <Landing onEnter={setEntry} />

  const initial = (user.name || 'V').slice(0, 1).toUpperCase()
  const nav = [['overview', '◫', 'Overview'], ['scan', '⌕', 'New analysis'], ['report', '▤', 'Reports'], ['history', '◷', 'History']]
  const heading = {
    overview: ['Welcome back', 'A summary of the checks saved on this device.'],
    scan: ['What would you like to check?', 'Choose a source, add the content, then run the check.'],
    report: ['Analysis results', 'What was found in the submitted content, and why it matters.'],
    inspection: ['Document inspection', 'Select a finding to see where it appears in the content.'],
    history: ['Your recent checks', 'The last 10 checks, saved on this device only.'],
    profile: ['Profile & settings', 'Your account and session.'],
  }[view]

  return <div className="veritas-shell">
    <aside className="sidebar">
      <Brand />
      <nav aria-label="Workspace">{nav.map(([id, icon, label]) => {
        const active = view === id || (id === 'report' && view === 'inspection')
        return <button key={id} className={`nav-item ${active ? 'active' : ''}`} aria-current={active ? 'page' : undefined} onClick={() => setView(id)}><span aria-hidden="true">{icon}</span>{label}</button>
      })}</nav>
      <div className="sidebar-foot">
        <button className={`profile-mini ${view === 'profile' ? 'active' : ''}`} onClick={() => setView('profile')}><span className="avatar">{initial}</span><span><b>{user.name}</b><small>Account settings</small></span></button>
        <button className="link-btn" onClick={logout}>Sign out</button>
      </div>
    </aside>
    <main className="workspace">
      <header className="topbar">
        <div><h1>{heading[0]}{view === 'overview' && `, ${(user.name || '').split(' ')[0]}`}</h1><p>{heading[1]}</p></div>
        <div className="top-actions">
          {view === 'inspection' && <button className="secondary-btn" onClick={() => setView('report')}>← Back to results</button>}
        </div>
      </header>
      {view === 'overview' && <Overview history={history} open={open} go={setView} />}
      {view === 'scan' && <NewAnalysis type={type} setType={id => { setType(id); setFile(null); setError('') }} text={text} setText={setText} file={file} setFile={f => { setFile(f); setError('') }} setError={setError} switchType={setType} busy={busy} error={error} run={run} />}
      {view === 'report' && (report
        ? <><Report key={report.analysis_id} data={report} online={online} />
          <div className="page-actions"><button className="primary-btn" onClick={() => setView('inspection')}>Inspect findings</button><button className="secondary-btn" onClick={() => setView('scan')}>New analysis</button></div></>
        : <section className="panel"><Empty title="No report open">Run a new check, or open one from History.<button className="primary-btn" onClick={() => setView('scan')}>New analysis</button></Empty></section>)}
      {view === 'inspection' && report && <Inspection report={report} online={online} source={source} />}
      {view === 'history' && <section className="panel"><HistoryList items={history} open={open} /></section>}
      {view === 'profile' && <Profile user={user} logout={logout} />}
    </main>
  </div>
}
