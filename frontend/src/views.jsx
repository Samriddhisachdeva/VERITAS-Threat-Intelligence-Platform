import { useState } from 'react'

const TYPES = { email: ['Email', '✉'], document: ['Document', '▤'], link: ['URL / Link', '↗'], image: ['Image', '▧'], text: ['Text', 'Aa'] }
const COLORS = ['#8b7cf6', '#38c2ad', '#e8ad56', '#f08f96', '#62a9e8', '#b28ae8']
export const levelOf = entry => entry.online?.final_level || entry.report?.risk_level || 'Unknown'

export function Brand() {
  return <div className="brand"><img src="/assets/veritas-logo.webp" alt="VERITAS" /></div>
}

export function Empty({ title, children }) {
  return <div className="empty-state"><b>{title}</b>{children}</div>
}

export function HistoryList({ items, open }) {
  if (!items.length) return <Empty title="No checks yet">Your results will appear here after your first analysis.</Empty>
  return <div className="history-list">{items.map(e => <button className="history-row" key={e.id} onClick={() => open(e)}>
    <span className={`level level-${levelOf(e).toLowerCase()}`}>{levelOf(e)}</span>
    <span className="history-title">{(e.text || e.report.source?.filename || 'Uploaded file').slice(0, 80)}</span>
    <time>{e.time}</time>
  </button>)}</div>
}

export function Overview({ history, open, go }) {
  const count = (...levels) => history.filter(e => levels.includes(levelOf(e))).length
  const findings = history.flatMap(e => e.report?.findings || [])
  const stats = [['Saved checks', history.length, ''], ['High or critical', count('High', 'Critical'), 'high'], ['Moderate', count('Moderate'), 'moderate'], ['Low', count('Low'), 'low']]
  const bars = [['High or critical', ['High', 'Critical'], '#f08f96'], ['Moderate', ['Moderate'], '#e8ad56'], ['Low', ['Low'], '#38c2ad']]
    .map(([label, levels, color]) => ({ label, color, n: findings.filter(f => levels.includes(f.severity)).length }))
  return <div className="stack">
    <section className="stats">{stats.map(([label, n, tone]) => <div className="panel stat" key={label}><b className={tone && `tone-${tone}`}>{n}</b><span>{label}</span></div>)}</section>
    <div className="split">
      <section className="panel">
        <div className="panel-head"><h2>Recent checks</h2>{history.length > 0 && <button className="link-btn" onClick={() => go('history')}>View all</button>}</div>
        <HistoryList items={history.slice(0, 4)} open={open} />
        <button className="primary-btn start-btn" onClick={() => go('scan')}>Start a new analysis</button>
      </section>
      <section className="panel">
        <h2>Detection insights</h2><p className="muted">Findings by severity, from your saved checks.</p>
        {findings.length ? bars.map(b => <div className="bar-row" key={b.label}><span>{b.label}</span><i><b style={{ width: `${b.n / findings.length * 100}%`, background: b.color }} /></i><small>{b.n}</small></div>)
          : <Empty title="Nothing to chart yet">Insights appear once a check has findings.</Empty>}
      </section>
    </div>
  </div>
}

export function NewAnalysis({ type, setType, text, setText, file, setFile, switchType, setError, busy, error, run }) {
  const isFile = type === 'document' || type === 'image'
  const [over, setOver] = useState(false)
  function drop(e) {
    e.preventDefault(); setOver(false)
    const f = e.dataTransfer.files?.[0]
    if (!f) return
    const kind = f.type.startsWith('image/') ? 'image' : /\.(pdf|docx)$/i.test(f.name) ? 'document' : null
    if (!kind) return setError('Use a PDF, DOCX or image file.')
    switchType(kind); setFile(f)
  }
  return <div className="split">
    <section className="panel">
      <h2>Choose a source</h2>
      <div className="source-grid">{Object.entries(TYPES).map(([id, [label, icon]]) => <button key={id} className={`source-card ${type === id ? 'selected' : ''}`} aria-pressed={type === id} onClick={() => setType(id)}><span aria-hidden="true">{icon}</span>{label}</button>)}</div>
      {isFile
        ? <label className={`dropzone ${over ? 'over' : ''}`} onDragOver={e => { e.preventDefault(); setOver(true) }} onDragLeave={() => setOver(false)} onDrop={drop}>
          <span className="upload-tile" aria-hidden="true">↑</span>
          <b>{file ? file.name : (type === 'image' ? 'Drop an image here, or browse' : 'Drop a document here, or browse')}</b>
          <small>{file ? 'Select again to replace it' : type === 'image' ? 'PNG, JPG or WEBP' : 'PDF or DOCX'}</small>
          <input key={type} type="file" accept={type === 'document' ? '.pdf,.docx' : 'image/*'} onChange={e => setFile(e.target.files?.[0] || null)} />
        </label>
        : <label className="field">{type === 'link' ? 'Link to check' : 'Content to check'}
          <textarea rows={type === 'link' ? 2 : 8} value={text} onChange={e => setText(e.target.value)} placeholder={type === 'link' ? 'https://example.com' : (type === 'email' ? 'Paste the email, including sender details if you have them' : 'Paste a message or other text')} />
        </label>}
      {error && <p className="error" role="alert">{error}</p>}
      <button className="primary-btn run-btn" disabled={busy || (isFile ? !file : !text.trim())} onClick={run}>{busy ? <><i className="spinner" />Checking…</> : 'Run security check'}</button>
      <p className="muted center">Don’t include passwords or private credentials.</p>
    </section>
    <aside className="panel guide">
      <h2>Stay one step ahead</h2>
      <p className="muted">Unexpected urgency, unfamiliar senders and mismatched links are worth checking carefully.</p>
      <ol>{[['Inspect the content', 'Look for suspicious patterns.'], ['Assess the evidence', 'Combine findings into a risk level.'], ['Explain the result', 'Show what was found and why.']].map(([a, b]) => <li key={a}><b>{a}</b><span>{b}</span></li>)}</ol>
      <p className="muted">A result is an assessment, not a guarantee.</p>
    </aside>
  </div>
}

// Findings store evidence with whitespace collapsed (and long quotes end in "..."), so match any run of spaces or line breaks.
function locate(source, evidence) {
  const words = String(evidence || '').replace(/\.\.\.$/, '').trim().split(/\s+/).filter(Boolean)
  if (!source || !words.length) return null
  const match = new RegExp(words.map(w => w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('\\s+'), 'i').exec(source)
  return match ? { start: match.index, end: match.index + match[0].length } : null
}

export function Inspection({ report, online, source }) {
  const [selected, setSelected] = useState(0)
  const findings = report.findings || []
  const spots = findings.map((f, index) => { const at = locate(source, f.evidence); return at && { ...at, index } })
  const matches = spots.filter(Boolean)
  const cuts = [...new Set([0, source.length, ...matches.flatMap(m => [m.start, m.end])])].sort((a, b) => a - b)
  const pick = (i, id) => { setSelected(i); document.getElementById(id)?.scrollIntoView({ behavior: 'smooth', block: 'nearest' }) }
  const review = online?.document_review
  return <div className="inspection">
    <section className="panel doc-panel">
      <h2>Original content</h2><p className="muted">{report.source?.filename || 'Submitted content'}</p>
      <div className="document">{source ? cuts.slice(0, -1).map((from, i) => {
        const to = cuts[i + 1], part = source.slice(from, to), covering = matches.filter(m => m.start <= from && m.end >= to)
        if (!covering.length) return <span key={i}>{part}</span>
        const m = covering.find(x => x.index === selected) || covering[0]
        return <mark key={i} id={`mark-${m.index}-${from}`} className={m.index === selected ? 'selected' : ''} style={{ '--c': COLORS[m.index % COLORS.length] }} tabIndex={0} role="button" onClick={() => pick(m.index, `finding-${m.index}`)} onKeyDown={e => e.key === 'Enter' && pick(m.index, `finding-${m.index}`)}>{part}{covering.filter(x => x.end === to).map(x => <sup key={x.index}>{x.index + 1}</sup>)}</mark>
      }) : <p className="muted">The text of this file is not available, so evidence can’t be highlighted. Compare the findings with your original file.</p>}</div>
    </section>
    <section className="finding-list" aria-label="Findings">
      {!findings.length && <div className="panel"><Empty title="No findings">The local checks matched no warning signs. That does not prove the content is genuine.</Empty></div>}
      {findings.map((f, i) => <button id={`finding-${i}`} key={f.id || i} className={`finding ${selected === i ? 'selected' : ''}`} style={{ '--c': COLORS[i % COLORS.length] }} aria-expanded={selected === i} onClick={() => { setSelected(i); const m = spots[i]; if (m) document.getElementById(`mark-${i}-${m.start}`)?.scrollIntoView({ behavior: 'smooth', block: 'center' }) }}>
        <span className="finding-title"><i>{i + 1}</i>{f.type || 'Finding'}</span>
        <small>{f.severity} severity</small>
        {f.evidence && <q>{f.evidence}</q>}
        {selected === i && <span>{f.explanation}</span>}
        {!spots[i] && <em>This excerpt could not be located in the available text.</em>}
      </button>)}
      {online?.loading && <div className="panel ai"><h2>Gemini is reviewing</h2><p className="muted">The AI reading will appear here when it finishes.</p></div>}
      {review && <div className="panel ai"><h2>Gemini’s reading</h2><p>{review.summary}</p>{review.findings?.map((f, i) => <article key={i}><b>{f.title}</b><p>{f.explanation}</p></article>)}<p className="muted">AI reading only. It does not decide the risk level or score.</p></div>}
      {online?.document_review_unavailable && <div className="panel ai"><h2>AI review unavailable</h2><p className="muted">{online.document_review_message}</p></div>}
    </section>
  </div>
}

export function Profile({ user, logout }) {
  const [tab, setTab] = useState('Account'), [confirm, setConfirm] = useState(false)
  return <div className="settings">
    <div className="settings-tabs">{['Account', 'Security'].map(x => <button key={x} className={tab === x ? 'active' : ''} aria-pressed={tab === x} onClick={() => { setTab(x); setConfirm(false) }}>{x}</button>)}</div>
    <section className="panel">
      <h2>{tab}</h2>
      {tab === 'Account' && <><div className="account-hero"><span className="avatar large">{(user.name || 'V')[0].toUpperCase()}</span><div><b>{user.name}</b><small>Personal account</small></div></div>
        <div className="field-pair"><label className="field">Name<input value={user.name || ''} readOnly /></label><label className="field">Email<input value={user.email || ''} readOnly /></label></div>
        <p className="muted">Account details can’t be edited in this version.</p></>}
      {tab === 'Security' && <><div className="setting-line"><span><b>This session</b><small>Sign out of this device.</small></span><button className="secondary-btn" onClick={() => setConfirm(true)}>Sign out…</button></div>
        {confirm && <div className="confirm" role="alert"><span><b>Sign out of this device?</b><small>You will need to sign in again.</small></span><button className="secondary-btn" onClick={() => setConfirm(false)}>Cancel</button><button className="primary-btn" onClick={logout}>Yes, sign out</button></div>}
        <p className="muted">Password reset and multi-factor sign-in are not available yet.</p></>}
    </section>
  </div>
}
