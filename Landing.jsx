import { useRef, useState } from 'react'
import './landing.css'

// Welcome page shown before sign-in. Matches the Figma "Welcome page" frame.
const cx = 220
const fingers = Array.from({ length: 9 }, (_, i) => {
  const a = 10 + i * 12, top = 128 - i * 13, cy = top + a * 1.15, yb = 232 + (i % 3) * 9
  return { d: `M ${cx - a * 0.85} ${yb} C ${cx - a * 0.9} ${yb - 35} ${cx - a} ${cy + 30} ${cx - a} ${cy} C ${cx - a} ${top + a * 0.45} ${cx - a * 0.6} ${top} ${cx} ${top} C ${cx + a * 0.6} ${top} ${cx + a} ${top + a * 0.45} ${cx + a} ${cy} C ${cx + a} ${cy + 35} ${cx + a * 0.95} ${yb - 30} ${cx + a * 0.9} ${yb}`,
    dash: `${38 + i * 6} ${9 + (i % 2) * 3} ${14 + i * 2} 8` }
})
const ripples = Array.from({ length: 7 }, (_, i) => {
  const rx = 34 + i * 29, ry = 8 + i * 6.2, y = 372
  return `M ${cx - rx} ${y} C ${cx - rx} ${y - ry * 1.2} ${cx - rx * 0.3} ${y - ry * 0.7} ${cx} ${y - ry} C ${cx + rx * 0.5} ${y - ry * 1.35} ${cx + rx} ${y - ry * 0.5} ${cx + rx} ${y} C ${cx + rx} ${y + ry * 1.15} ${cx + rx * 0.4} ${y + ry * 0.75} ${cx} ${y + ry} C ${cx - rx * 0.55} ${y + ry * 1.3} ${cx - rx} ${y + ry * 0.6} ${cx - rx} ${y} Z`
})
let seed = 7
const rnd = () => (seed = (seed * 16807) % 2147483647) / 2147483647
const digits = Array.from({ length: 75 }, () => {
  const v = rnd() > 0.45 ? 1 : 0, k = rnd(), size = 8 + Math.round(rnd() * 5)
  return { v, size, x: cx - 92 + rnd() * 180, y: 232 + k * 145, o: 1 - k * 0.7 }
})
const SHIELD = 'M12 0L23 5L21 18L12 26L3 18L1 5ZM8 12H16V18H8ZM9.5 12V9C9.5 6 14.5 6 14.5 9V12'
const LOCK = 'M2 9H18V24H2ZM5 9V5C5-1 15-1 15 5V9'
const GLOBE = 'M0 12C0-4 24-4 24 12C24 28 0 28 0 12ZM0 12H24M12 0C4 7 4 17 12 24C20 17 20 7 12 0'
const icons = [[50, 80, SHIELD], [20, 170, LOCK], [78, 20, GLOBE], [366, 85, SHIELD], [396, 175, LOCK], [340, 18, GLOBE]]

function Logo() {
  return <svg className="lp-logo" viewBox="-8 0 128 112" role="img" aria-label="VERITAS">
    <defs><linearGradient id="lp-ring" gradientUnits="userSpaceOnUse" x1="20" y1="10" x2="92" y2="102"><stop offset="0" stopColor="#6A45E0" /><stop offset=".5" stopColor="#5B7BE8" /><stop offset="1" stopColor="#2FD3D9" /></linearGradient></defs>
    <g fill="none" stroke="url(#lp-ring)" strokeWidth="2.5" strokeLinecap="round"><path d="M7.5 43.9A50 50 0 0 1 104.5 43.9" /><path d="M104.5 68.1A50 50 0 0 1 7.5 68.1" /></g>
    <circle cx="95.4" cy="25.2" r="5" fill="#27C9D8" />
    <text x="57.7" y="63" textAnchor="middle">VERITAS</text>
  </svg>
}

function Art() {
  return <svg className="lp-art" viewBox="0 0 440 440" aria-hidden="true">
    <defs><linearGradient id="lp-fp" gradientUnits="userSpaceOnUse" x1="0" y1="20" x2="0" y2="245"><stop offset="0" stopColor="#F1E9FF" /><stop offset=".55" stopColor="#B69CFF" /><stop offset="1" stopColor="#6F55E6" /></linearGradient></defs>
    {ripples.map((d, i) => <path key={i} d={d} fill="none" stroke="#8B6CF0" strokeWidth="1.2" strokeOpacity={0.85 - i * 0.09} />)}
    {icons.map(([x, y, d], i) => <path key={i} d={d} transform={`translate(${x} ${y})`} fill="none" stroke="#9A7BE8" strokeWidth="1.3" />)}
    <g className="lp-finger">{fingers.map((f, i) => <path key={i} d={f.d} fill="none" stroke="url(#lp-fp)" strokeWidth="4.5" strokeLinecap="round" strokeDasharray={f.dash} />)}</g>
    {digits.map((n, i) => <text key={i} x={n.x} y={n.y} fontSize={n.size} fontWeight="600" fill="#D1C2FF" opacity={n.o}>{n.v}</text>)}
  </svg>
}

const SIGNS = {
  exclusive: ['exclusive internship', 'Words like “exclusive” make you feel chosen. Check who is offering it, on their official website.'],
  stipend: ['huge stipend', 'A big reward with no clear terms is used to lower your guard. Ask for the exact amount in writing.'],
  apply: ['Apply immediately', 'Pressure to act fast leaves less time to check who is really asking.'],
}

const STEPS = [
  ['Check', 'Paste a message, link, document or image.', 'Choose Email, Document, Link, Image or Text, add your content, then press the check button.'],
  ['Understand', 'See each warning sign and why it matters.', 'The report gives a risk level and lists each sign found. Inspect findings shows where it appears in your text. A low score does not prove something is safe.'],
  ['Connect', 'Spot items that share a domain on the threat map.', 'When several checks point to the same web address, the threat map links them so you can see the pattern.'],
]

export default function Landing({ onEnter }) {
  const [sign, setSign] = useState('apply'), [step, setStep] = useState(0)
  const dialog = useRef(null)
  const how = i => { setStep(i); dialog.current.showModal() }
  const signButton = id => <button type="button" className="lp-sign" aria-pressed={sign === id} onClick={() => setSign(id)}>{SIGNS[id][0]}</button>

  return <div className="lp"><div className="lp-wrap">
    <header className="lp-top">
      <Logo />
      <nav>
        <button type="button" className="lp-text" onClick={() => onEnter('signin')}>Sign in</button>
        <button type="button" className="lp-main" onClick={() => onEnter('signup')}>Create account</button>
      </nav>
    </header>
    <section className="lp-hero">
      <div>
        <p className="lp-kicker">CYBERSECURITY INTELLIGENCE</p>
        <h1>Trust less.<span>Verify more.</span></h1>
        <p className="lp-lead">Before you click, know what you’re dealing with.</p>
        <p className="lp-sub">Analyse suspicious messages, links and documents, and understand the warning signs before your next move.</p>
        <div className="lp-actions">
          <button type="button" className="lp-main" onClick={() => onEnter('signup')}>Explore VERITAS →</button>
          <button type="button" className="lp-ghost" aria-haspopup="dialog" onClick={() => how(0)}>How it works</button>
        </div>
      </div>
      <Art />
    </section>
    <section className="lp-demo">
      <p className="lp-kicker">INTERACTIVE SECURITY CHECK</p>
      <h2>Would you trust this message?</h2>
      <div className="lp-demo-grid">
        <p className="lp-message">Congratulations! You have been selected for an {signButton('exclusive')}. Earn a {signButton('stipend')}. {signButton('apply')} through this form!</p>
        <aside className="lp-note" aria-live="polite"><b>⚠ “{SIGNS[sign][0]}”</b><p>{SIGNS[sign][1]}</p><small>One warning sign alone does not prove fraud.</small></aside>
      </div>
    </section>
    <section className="lp-steps">
      {STEPS.map(([title, short], i) => <button type="button" key={title} aria-haspopup="dialog" onClick={() => how(i)}><b>{i + 1}&ensp;{title}</b><span>{short}</span></button>)}
    </section>
    <footer>Warning signs, not proof.</footer>
  </div>
  <dialog ref={dialog} className="lp-dialog" aria-label="How it works" onClick={e => e.target === dialog.current && dialog.current.close()}>
    <div>
      <button type="button" className="lp-close" aria-label="Close" onClick={() => dialog.current.close()}>✕</button>
      <h2>How it works</h2>
      <div className="lp-tabs">{STEPS.map(([title], i) => <button type="button" key={title} aria-pressed={step === i} onClick={() => setStep(i)}>{i + 1}. {title}</button>)}</div>
      <p className="lp-lead">{STEPS[step][1]}</p>
      <p>{STEPS[step][2]}</p>
      <div className="lp-actions">
        {step < 2 && <button type="button" className="lp-ghost" onClick={() => setStep(step + 1)}>Next step</button>}
        <button type="button" className="lp-main" onClick={() => onEnter('signup')}>Try it now</button>
      </div>
    </div>
  </dialog>
  </div>
}
