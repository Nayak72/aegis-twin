import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

// The dev server proxies /api to the local FastAPI backend (bound to 127.0.0.1).
export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: { chunkSizeWarningLimit: 1600 },
  test: { environment: 'jsdom', setupFiles: ['./src/test/setup.js'], globals: true, exclude: ['e2e/**', 'node_modules/**'] },
  server: {
    host: 'localhost',
    port: 5173,
    proxy: {
      '/api': {
        target: process.env.AEGIS_BACKEND || 'http://127.0.0.1:8000',
        changeOrigin: true,
        // Optional API token injected server-side by the dev proxy (never bundled into browser code).
        headers: process.env.AEGIS_API_TOKEN ? { Authorization: `Bearer ${process.env.AEGIS_API_TOKEN}` } : {},
      },
    },
  },
})
