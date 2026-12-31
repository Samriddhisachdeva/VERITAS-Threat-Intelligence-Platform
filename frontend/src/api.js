// Relative URLs keep API calls and the HTTP-only session cookie on one origin.
export const BASE = (import.meta.env.VITE_API_BASE_URL || '').replace(/\/$/, '')

async function post(path, body) {
  const isFile = body instanceof FormData
  let res
  try {
    res = await fetch(`${BASE}/api/v1${path}`, {
      method: 'POST',
      credentials: 'include',
      headers: isFile ? undefined : { 'Content-Type': 'application/json' },
      body: isFile ? body : JSON.stringify(body),
    })
  } catch {
    throw new Error('Cannot reach the backend. Check that uvicorn is running.')
  }
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw Object.assign(new Error(data.detail?.message || `Request failed (${res.status})`), { detail: data.detail })
  return data
}

export function analyse(type, text, file) {
  if (type === 'email') return post('/analyse/email', { raw_email: text })
  if (type === 'text') return post('/analyse/text', { text })
  const form = new FormData()
  form.append('file', file)
  return post(`/analyse/${type}`, form)
}

export const investigate = (results) => post('/investigate', { analysis_results: results })

export const verify = text => post('/verify', { text: text.slice(0, 5000) })

export const verifyDocument = file => {
  const form = new FormData()
  form.append('file', file)
  return post('/verify/document', form)
}

export const verifyLink = url => post('/verify/link', { url })
export const verifyImage = file => {
  const form = new FormData()
  form.append('file', file)
  return post('/verify/image', form)
}


export async function authRequest(action, body) {
  let res
  try {
    res = await fetch(`${BASE}/api/v1/auth/${action}`, {
    method: body ? 'POST' : (action === 'logout' ? 'POST' : 'GET'),
    credentials: 'include',
    headers: body ? {'Content-Type':'application/json'} : undefined,
    body: body ? JSON.stringify(body) : undefined,
    })
  } catch {
    throw new Error('Cannot reach the backend. Check that uvicorn is running.')
  }
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error(typeof data.detail === 'string' ? data.detail : data.detail?.message || 'Please check your details.')
  return data
}
