import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// The browser calls /api on its own origin. Vite forwards those requests to
// FastAPI during local development, keeping the session cookie same-origin.
export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      '/api': {
        target: process.env.VERITAS_API_TARGET || 'http://127.0.0.1:8000',
        changeOrigin: false,
      },
      '/health': {
        target: process.env.VERITAS_API_TARGET || 'http://127.0.0.1:8000',
        changeOrigin: false,
      },
    },
  },
})
