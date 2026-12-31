import {useState} from 'react'
import {authRequest} from './api.js'
import './landing.css'
export default function Auth({onLogin,initialSignup=false,onBack}) {
 const [signup,setSignup]=useState(initialSignup),[name,setName]=useState(''),[email,setEmail]=useState(''),[password,setPassword]=useState(''),[confirm,setConfirm]=useState(''),[show,setShow]=useState(false),[error,setError]=useState(''),[busy,setBusy]=useState(false)
 async function submit(e){e.preventDefault();setError('');if(signup&&password!==confirm){setError('Passwords do not match.');return}setBusy(true);try{onLogin(await authRequest(signup?'register':'login',{name,email,password}))}catch(e){setError(e.message)}finally{setBusy(false)}}
 return <div className="auth-page">
  {onBack&&<button type="button" className="secondary-btn auth-back" onClick={onBack}>← Home</button>}
  <section className="auth-brand">
   <div className="brand"><img src="/assets/veritas-logo.webp" alt="VERITAS" /></div>
   <svg className="auth-art" viewBox="0 0 500 400" aria-hidden="true">
    <defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stopColor="#9D92FF"/><stop offset=".55" stopColor="#6E8BF5"/><stop offset="1" stopColor="#38C2AD"/></linearGradient></defs>
    <path d="M250 200L90 90" stroke="#7D6EF0" strokeOpacity=".2"/><circle cx="90" cy="90" r="3.5" fill="#7D6EF0"/><path d="M250 200L60 230" stroke="#7D6EF0" strokeOpacity=".2"/><circle cx="60" cy="230" r="3.5" fill="#38C2AD"/><path d="M250 200L130 330" stroke="#7D6EF0" strokeOpacity=".2"/><circle cx="130" cy="330" r="3.5" fill="#7D6EF0"/><path d="M250 200L410 70" stroke="#7D6EF0" strokeOpacity=".2"/><circle cx="410" cy="70" r="3.5" fill="#38C2AD"/><path d="M250 200L450 210" stroke="#7D6EF0" strokeOpacity=".2"/><circle cx="450" cy="210" r="3.5" fill="#7D6EF0"/><path d="M250 200L380 340" stroke="#7D6EF0" strokeOpacity=".2"/><circle cx="380" cy="340" r="3.5" fill="#38C2AD"/>
    <circle cx="250" cy="200" r="178" fill="none" stroke="#7D6EF0" strokeOpacity=".16" strokeDasharray="2 10"/>
    <path d="M250 62L364 106V200C364 275 317 322 250 350C183 322 136 275 136 200V106Z" fill="#111629" stroke="url(#g)" strokeWidth="3" strokeLinejoin="round"/>
    <g fill="none" stroke="url(#g)" strokeWidth="6" strokeLinecap="round"><path d="M220.4 230.2A46 46 0 1 1 289.8 172"/><path d="M295.8 199A46 46 0 0 1 258 240.3"/><path d="M194.6 163A64 64 0 0 1 305.4 227"/><path d="M282 250.4A64 64 0 0 1 186.2 200.6"/><path d="M187.2 247.7A82 82 0 0 1 235.8 114.2"/><path d="M278 117.9A82 82 0 0 1 302.7 257.8"/></g>
    <circle cx="250" cy="195" r="29" fill="url(#g)"/><circle cx="250" cy="188" r="8" fill="#0E1423"/><path d="M246 192H254L258 211H242Z" fill="#0E1423"/>
   </svg>
   <div className="auth-copy"><h1>Welcome back to a safer digital world.</h1><p>Verify what matters. Stay ahead of digital threats.</p></div>
  </section>
  <section className="auth-right"><div className="auth-card">
   <div className="auth-switch"><button className={!signup?'active':''} onClick={()=>{setSignup(false);setError('')}}>Sign in</button><button className={signup?'active':''} onClick={()=>{setSignup(true);setError('')}}>Create account</button></div>
   <h2>{signup?'Create your account':'Sign in to VERITAS'}</h2><p>{signup?'Set up your secure workspace.':'Continue to your workspace.'}</p>
   <form onSubmit={submit}>
    {signup&&<label>Full name<input autoComplete="name" required value={name} onChange={e=>setName(e.target.value)} placeholder="Your name"/></label>}
    <label>Email address<input type="email" autoComplete="email" required value={email} onChange={e=>setEmail(e.target.value)} placeholder="you@example.com"/></label>
    <label>Password<div className="password-wrap"><input type={show?'text':'password'} autoComplete={signup?'new-password':'current-password'} minLength={10} required value={password} onChange={e=>setPassword(e.target.value)} placeholder="Enter your password"/><button type="button" onClick={()=>setShow(!show)}>{show?'Hide':'Show'}</button></div></label>
    {signup&&<label>Confirm password<input type={show?'text':'password'} autoComplete="new-password" minLength={10} required value={confirm} onChange={e=>setConfirm(e.target.value)} placeholder="Re-enter your password"/></label>}
    {signup&&<small className="hint">Use at least 10 characters.</small>}
    {error&&<p role="alert" className="error">{error}</p>}
    <button className="auth-submit" disabled={busy}>{busy?'Please wait…':signup?'Create account':'Sign in'}</button>
   </form>
   <button className="auth-switch-link" onClick={()=>{setSignup(!signup);setError('');setPassword('');setConfirm('')}}>{signup?'Already have an account? Sign in':'New to VERITAS? Create an account'}</button>
  </div><p className="auth-privacy">Your security and privacy matter.</p></section>
 </div>
}
