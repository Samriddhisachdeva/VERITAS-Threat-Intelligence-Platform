import { useEffect, useMemo, useState } from 'react'

const RULES = [
  [/\b(otp|password|pin|cvv)\b/, 'Asks for a secret code or password. Never share it.'],
  [/\b(urgent(ly)?|immediately|act now|last chance|limited (seats|time)|within \d+ hours?)\b/, 'Pressures you to act quickly.'],
  [/(₹|\brs\.?|\binr\b)\s?\d[\d,]*|\b(registration|application) fee\b/, 'Mentions money. Confirm it before you believe or pay.'],
  [/\b(IIT([- ]?Bombay)?|AICTE|government( certifications?)?|income tax)\b/, 'Uses a trusted name. Check on the official website.'],
  [/https?:\/\/(forms\.gle|bit\.ly|tinyurl\.com|docs\.google\.com\/forms)\/[^\s*]+/, 'A link that can hide who is behind it.'],
  [/\b(no (prior )?experience( required)?|guaranteed|open to all( years)?)\b/, 'An easy promise. Ask for proof.'],
]

export function Highlight({ text }) {
  const [why, setWhy] = useState('')
  const hits = RULES.flatMap(([re, reason]) => [...text.matchAll(new RegExp(re.source, 'gi'))]
    .map((m) => ({ start: m.index, end: m.index + m[0].length, reason })))
    .sort((a, b) => a.start - b.start)
  if (!hits.length) return null
  const parts = []
  let at = 0
  for (const h of hits) {
    if (h.start < at) continue
    parts.push(text.slice(at, h.start),
      <button key={h.start} className="mark" onClick={() => setWhy(h.reason)}>{text.slice(h.start, h.end)}</button>)
    at = h.end
  }
  parts.push(text.slice(at))
  return (<><h3>Marked message</h3><p className="marked">{parts}</p>
    <p aria-live="polite"><b>{why || 'Tap a marked phrase to see why.'}</b></p></>)
}

const STEPS = {
  'I opened the link': 'Close the page. Do not enter anything or install anything.',
  'I filled in the form': 'Expect calls or messages. Do not pay and do not share any code.',
  'I shared friends’ numbers': 'Tell those friends, so they can ignore calls about this.',
  'I paid money': 'Call your bank now, then call 1930 or report at cybercrime.gov.in. Keep receipts and screenshots.',
  'I shared an OTP or password': 'Change the password now. For a bank OTP, call your bank and 1930 immediately.',
}

export function Responded() {
  const [picked, setPicked] = useState([])
  return (<section className="online"><h3>Did you already respond?</h3>
    {Object.keys(STEPS).map((k) => (
      <label key={k} className="choice"><input type="checkbox" checked={picked.includes(k)}
        onChange={() => setPicked(picked.includes(k) ? picked.filter((x) => x !== k) : [...picked, k])} /> {k}</label>
    ))}
    <ul>{picked.map((k) => <li key={k}><b>{STEPS[k]}</b></li>)}</ul>
  </section>)
}

// The card never includes the pasted message, so private details are not forwarded.
export function ShareCard({ data, online }) {
  const [copied, setCopied] = useState(false)
  const score = online?.final_score ?? data.risk_score
  const level = online?.final_level || data.risk_level
  const signs = online?.page_report?.found?.slice(0, 4) || data.findings.slice(0, 3).map((f) => f.type)
  const card = [`⚠ VERITAS: ${level} ${'risk'} (${score}/100)`, ...signs.map((s) => `• ${s}`),
    'Warning signs, not proof of fraud. Check with the official organisation before you pay or share details.'].join('\n')
  return (<p>
    <button onClick={() => navigator.clipboard.writeText(card).then(() => setCopied(true))}>{copied ? 'Copied' : 'Copy warning'}</button>{' '}
    <a href={`https://wa.me/?text=${encodeURIComponent(card)}`} target="_blank" rel="noreferrer">Share on WhatsApp</a>
  </p>)
}

const historyKey = (userId) => `veritas-history-${userId}`
export function loadHistory(userId) {
  try { return JSON.parse(localStorage.getItem(historyKey(userId))) || [] } catch { return [] }
}
export function saveHistory(list, userId) {
  try { localStorage.setItem(historyKey(userId), JSON.stringify(list)) } catch { /* storage full or blocked */ }
}
