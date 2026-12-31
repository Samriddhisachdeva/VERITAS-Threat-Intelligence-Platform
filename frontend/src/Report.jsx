import { Responded, ShareCard } from './extras.jsx'

const CHECK_NAMES = { semantic_context: 'Content and language review', identity_consistency: 'Sender context review', external_reputation: 'External reputation lookup', structural: 'Link and attachment review', semantic: 'Content and language review', identity: 'Sender context review', reputation: 'External reputation lookup', provenance: 'Metadata and provenance', config_rules: 'Knowledge base rules', llm_semantic: 'AI language check' }
const AI_ERRORS = {
  quota_exceeded: 'AI analysis is temporarily unavailable because the API quota or service limit was reached. Your local security analysis has still completed.',
  missing_api_key: 'AI analysis is not set up: the server has no Gemini API key. Your local security analysis has still completed.',
  invalid_api_key: 'Gemini rejected the server’s API key. Your local security analysis has still completed.',
}
const DEFAULT_STEPS = ['Do not open suspicious links or attachments.', 'Verify the sender through a separate, trusted channel.', 'Avoid sharing passwords, payment details or sensitive information.']

function checkStatus(c) {
  if (c.status === 'error') return ['Failed', 'bad']
  if (c.status === 'unavailable') return ['Not available', 'off']
  if (c.status === 'skipped') return ['Skipped', 'off']
  return c.finding_count > 0 ? ['Flagged', 'bad'] : ['Completed', 'good']
}

function AiReading({ online }) {
  if (!online) return null
  if (online.loading) return <section className="panel ai" aria-live="polite"><h2>Gemini is checking</h2><p className="muted"><i className="spinner" />This can take up to a minute. The local results are already shown.</p></section>
  const review = online.document_review
  const answered = online.summary || review || online.claims?.length || online.notes?.length
  return <section className="panel ai" aria-live="polite">
    <h2>{!answered ? 'AI check did not run' : online.grounded === false ? 'AI reading, not checked online' : 'What Gemini found'}</h2>
    {(!answered || online.failed) && <p>{AI_ERRORS[online.error] || 'AI analysis could not run. Your local security analysis has still completed.'}</p>}
    {online.grounded === false && <p className="caveat">Web search was not available, so nothing here has been verified against any source.</p>}
    {online.summary && <p>{online.grounded !== false && online.verdict && <b>{online.verdict}. </b>}{online.summary}</p>}
    {online.notes?.map(n => <p key={n}>{n}</p>)}
    {review && <><p>{review.insufficient_content ? 'The AI could not read this document clearly enough.' : review.summary}</p>
      {review.findings?.map((f, i) => <article key={i}><b>{f.title}</b><small>{f.severity} severity</small><p>{f.explanation}</p>{f.evidence && <blockquote>{f.evidence}</blockquote>}</article>)}
      {review.invoice_checks?.looks_like_invoice && <ul>{[...(review.invoice_checks.issues || []), ...(review.invoice_checks.missing_fields || []).map(x => `Missing detail: ${x}`)].map(x => <li key={x}>{x}</li>)}</ul>}
      {review.suggested_actions?.length > 0 && <ul>{review.suggested_actions.map(x => <li key={x}>{x}</li>)}</ul>}</>}
    {online.claims?.map(c => <p key={c.claim}><b>{c.status}:</b> {c.claim}. {c.explanation} {c.sources?.map((s, i) => <a key={s.url} href={s.url} target="_blank" rel="noreferrer">[{i + 1}] </a>)}</p>)}
    {online.sources?.length > 0 && <><h3>Sources</h3><ul>{online.sources.map(s => <li key={s.url}><a href={s.url} target="_blank" rel="noreferrer">{s.title}</a></li>)}</ul></>}
    {online.suggestions && <iframe className="search-suggestions" title="Google Search suggestions" sandbox="allow-popups allow-popups-to-escape-sandbox" srcDoc={online.suggestions} />}
    <p className="muted">AI reading only. Open sources and check important claims yourself.</p>
  </section>
}

export default function Report({ data, online }) {
  const { correlations = [], urls = [] } = data.intelligence || {}
  const score = online?.final_score ?? data.risk_score
  const level = String(online?.final_level || data.risk_level || 'Unknown')
  const unsure = ['inconclusive', 'insufficient_evidence'].includes(data.assessment?.verdict)
  const checks = (data.detector_checks || []).filter(c => c.status !== 'not_applicable')
  const steps = data.recommendations?.length ? data.recommendations : DEFAULT_STEPS

  return <div className="stack">
    <section className={`panel risk-hero risk-${level.toLowerCase()}`}>
      <div>
        <div className="risk-title">{level.toUpperCase()} RISK</div>
        <p>{data.summary ? data.summary : 'Review the evidence below before deciding what to do.'}</p>
        {unsure && <p className="caveat">Some checks could not give a clear answer, so treat this level with caution.</p>}
      </div>
      <aside><small>Risk indicator</small><div><b>{score ?? '—'}</b> / 100</div><p>A summary of signals, not a probability of harm.</p></aside>
    </section>

    <AiReading online={online} />

    <div className="split">
      <section className="panel">
        <h2>Evidence highlights</h2>
        {data.findings?.length ? data.findings.map((f, i) => <article className="evidence-row" key={f.id || i}>
          <b>{i + 1}</b><div><strong>{f.evidence ? `“${f.evidence}”` : f.type}</strong><p>{f.explanation}</p></div>
        </article>) : <p className="muted">No warning signs matched the local checks. That does not prove the content is genuine.</p>}
      </section>
      <section className="panel">
        <h2>What VERITAS checked</h2>
        {checks.map(c => { const [label, tone] = checkStatus(c); return <div className="check-row" key={c.detector}><span>{CHECK_NAMES[c.detector] || c.detector.replace(/_/g, ' ').replace(/^./, x => x.toUpperCase())}</span><b className={tone}>{label}</b></div> })}
        <div className="check-row"><span>Gemini online check</span><b className={online?.loading ? 'off' : online && !online.failed && !online.error ? 'good' : 'off'}>{online?.loading ? 'In progress' : online?.grounded === false ? 'Done without web search' : online && !online.failed && !online.error ? 'Completed' : 'Not available'}</b></div>
      </section>
    </div>

    {online?.page_report && <section className="panel"><h2>{online.page_report.verdict}</h2><p>{online.page_report.note}</p><ul>{online.page_report.found?.map(x => <li key={x}>{x}</li>)}</ul><h3>What to do</h3><ul>{online.page_report.todo?.map(x => <li key={x}>{x}</li>)}</ul></section>}

    <section className="panel"><h2>Safer next steps</h2><ol className="steps">{steps.map(s => <li key={s}>{data.recommendations?.length ? s : s}</li>)}</ol></section>

    <details className="panel"><summary>Limits, links and sharing</summary>
      {data.uncertainties?.length > 0 && <><h3>What we could not confirm</h3><ul>{data.uncertainties.map(u => <li key={u}>{u}</li>)}</ul></>}
      {urls.length > 0 && <><h3>Links reviewed</h3><ul>{urls.map(u => <li key={u.url}>{u.url}: {u.risk_level}</li>)}</ul></>}
      {correlations.length > 0 && <><h3>Connections</h3><ul>{correlations.map(c => <li key={c.id}>{c.explanation}</li>)}</ul></>}
      <Responded /><ShareCard data={data} online={online} />
    </details>
  </div>
}
