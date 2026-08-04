import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import App from './App.jsx'

// Attach the session token consistently to every same-backend API request.
const nativeFetch = window.fetch.bind(window)
const API_BASE = import.meta.env.VITE_API_BASE || (import.meta.env.DEV ? 'http://localhost:8000/api/v1' : '')
window.fetch = (input, init = {}) => {
  if (!API_BASE) {
    return nativeFetch(input, init)
  }

  // Normalize input to a URL string for same-backend checks
  let urlStr
  if (typeof input === 'string') urlStr = input
  else if (input instanceof Request) urlStr = input.url
  else if (input instanceof URL) urlStr = input.toString()
  else urlStr = String(input)

  const token = localStorage.getItem('token')
  if (token && urlStr && urlStr.startsWith(API_BASE)) {
    // Prefer explicit init.headers; otherwise copy headers from Request instances only
    const headers = new Headers(init.headers || (input instanceof Request ? input.headers : undefined))
    headers.set('Authorization', `Bearer ${token}`)
    return nativeFetch(input, { ...init, headers })
  }
  return nativeFetch(input, init)
}

createRoot(document.getElementById('root')).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
