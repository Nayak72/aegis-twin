// Playwright browser integration suite (system Chrome). Two projects share the same specs:
//  - fixture:  real Fixture-mode backend (offline GCP model)
//  - gcp-mock: MOCKED Live GCP backend (backend/tests/e2e_server.py: injected test adapter + scripted Cloud Audit Logs).
//              This is automated integration testing, never genuine Live GCP validation.
import { defineConfig } from '@playwright/test'
import path from 'node:path'

process.env.E2E_RUN ||= String(Date.now())
const ROOT = path.resolve(import.meta.dirname, '..')
const WORK = path.join(import.meta.dirname, 'e2e', '.work', process.env.E2E_RUN)
const PY = path.join(ROOT, 'backend', '.venv', process.platform === 'win32' ? path.join('Scripts', 'python.exe') : path.join('bin', 'python'))
const SERVER = path.join(ROOT, 'backend', 'tests', 'e2e_server.py')
const PORTS = { fixture: { api: 8121, web: 5181 }, 'gcp-mock': { api: 8123, web: 5182 } }

const servers = Object.entries(PORTS).flatMap(([name, p]) => [
  {
    command: `"${PY}" "${SERVER}" ${name === 'fixture' ? 'fixture' : 'gcp'} ${p.api} http://localhost:${p.web} "${path.join(WORK, name)}"`,
    url: `http://127.0.0.1:${p.api}/api/health`, reuseExistingServer: false, timeout: 60_000, cwd: ROOT,
  },
  {
    command: `npx vite --port ${p.web} --strictPort --bypass-lock`, url: `http://localhost:${p.web}`, reuseExistingServer: false, timeout: 60_000,
    env: { AEGIS_BACKEND: `http://127.0.0.1:${p.api}` },
  },
])

export default defineConfig({
  testDir: './e2e',
  fullyParallel: false,
  workers: 1, // one shared lab per project: specs run serially, exactly like a single operator
  timeout: 240_000,
  expect: { timeout: 30_000 },
  reporter: [['list'], ['json', { outputFile: 'test-results/e2e-results.json' }]],
  use: { channel: 'chrome', headless: true, trace: 'retain-on-failure', viewport: { width: 1440, height: 900 } },
  webServer: servers,
  projects: Object.entries(PORTS).map(([name, p]) => ({
    name, use: { baseURL: `http://localhost:${p.web}` }, metadata: { mode: name, work: path.join(WORK, name) },
  })),
})
