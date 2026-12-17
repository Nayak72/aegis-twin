// Browser integration suite. Runs once per project (fixture, gcp-mock). See playwright.config.js.
// gcp-mock is a mocked Live GCP backend: passing here is NOT genuine Live GCP validation.
import fs from 'node:fs'
import path from 'node:path'
import { expect, test } from '@playwright/test'
import {
  IDS, PAGES, isGcp, labContext, resetFromSidebar, runScenario, selectScenario, signIn, startFromHeader, statusBarRun, waitIdle, waitSettled,
} from './helpers'

test.describe.configure({ mode: 'serial' })

const counts = {}
const record = (k, n = 1) => { counts[k] = (counts[k] || 0) + n }

test.beforeEach(async ({ page }) => {
  await page.goto('/')
  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible()
  await signIn(page)
})

test.afterAll(async ({}, testInfo) => {
  fs.mkdirSync('test-results', { recursive: true })
  fs.writeFileSync(path.join('test-results', `e2e-counts-${testInfo.project.name}.json`), JSON.stringify(counts, null, 2))
})

test('4 scenarios x 7 pages: every page shows the active run without re-running it', async ({ page }) => {
  for (const sid of IDS) {
    const wf = await runScenario(page, sid)
    for (const [route, title] of PAGES) {
      await page.goto(route)
      await expect(page.getByRole('heading', { name: title, exact: true }).first()).toBeVisible()
      if (route === '/') await expect(page.getByText(new RegExp(`Lab running 0${IDS.indexOf(sid) + 1}`))).toBeVisible()
      else if (route === '/reports') await expect(page.getByText(wf.workflow_id).first()).toBeVisible()
      else await expect(statusBarRun(page)).toContainText(wf.run_id)
      if (route === '/cloud-twin') await expect(page.getByLabel('Snapshot summary')).toBeVisible()
      else if (route === '/threat-intelligence') await expect(page.getByText(/Supporting events/i).first()).toBeVisible()
      else if (route === '/analysis') await expect(page.getByText(/Attack paths/i).first()).toBeVisible()
      else if (route === '/simulator') await expect(page.getByText(/Risk reduction/i).first()).toBeVisible()
      else if (route === '/remediation') await expect(page.getByTestId('containment-stages')).toBeVisible()
      else if (route === '/reports') await expect(page.getByTestId('report-workflow-status')).toContainText('COMPLETED')
      await expect(page.getByTestId('workflow-timeline')).toContainText('Report ready')
      await expect(page.locator('body')).not.toContainText(/rehearsal/i)
      // Navigation never starts another workflow: the latest workflow is still the one that produced the run.
      expect((await labContext(page)).latest_workflow.workflow_id).toBe(wf.workflow_id)
      record('scenario_page_cells')
    }
  }
  expect(counts.scenario_page_cells).toBe(28)
})

test('12 ordered cross-scenario transitions (Eulerian sequence over all ordered pairs)', async ({ page }) => {
  const seq = [1, 2, 3, 4, 1, 3, 2, 4, 3, 1, 4, 2, 1].map((n) => IDS[n - 1])
  const pairs = new Set()
  let prev = await runScenario(page, seq[0])
  for (const sid of seq.slice(1)) {
    const wf = await runScenario(page, sid)
    const ctx = await labContext(page)
    expect(ctx.active_run_id).toBe(wf.run_id)
    expect(ctx.active_scenario_id).toBe(sid)
    // The previous scenario's run was archived (read-only history) by ARCHIVING_PREVIOUS_RUN
    const hist = await (await page.request.get(`/api/scenarios/${prev.scenario_id}/history`)).json()
    expect(hist.find((r) => r.run_id === prev.run_id)?.active).toBeFalsy()
    pairs.add(`${prev.scenario_id}->${sid}`)
    prev = wf
    record('ordered_transitions')
  }
  expect(pairs.size).toBe(12)
})

test('4 same-scenario reruns', async ({ page }) => {
  for (const sid of IDS) {
    const first = await runScenario(page, sid)
    const again = await runScenario(page, sid)
    expect(again.run_id).not.toBe(first.run_id)
    expect(again.workflow_id).not.toBe(first.workflow_id)
    record('same_scenario_reruns')
  }
})

test('4 post-scenario Lab Resets restore a verified baseline', async ({ page }) => {
  for (const sid of IDS) {
    await runScenario(page, sid)
    const reset = await resetFromSidebar(page)
    expect(['RESET_VERIFIED', 'RESET_VERIFIED_WITH_TEMPORARY_PROTECTION']).toContain(reset.outcome)
    const ctx = await labContext(page)
    expect(ctx.active_run_id).toBeNull()
    expect(['BASELINE_VERIFIED', 'BASELINE_WITH_TEMPORARY_PROTECTION']).toContain(ctx.lab_health)
    await page.goto('/cloud-twin')
    await selectScenario(page, sid)
    await expect(page.getByRole('radio', { name: 'Baseline' })).toBeChecked()
    await expect(statusBarRun(page)).toContainText('never executed')
    await expect(page.getByTestId('lab-health')).toContainText(/Baseline/)
    record('post_scenario_resets')
  }
})

test('workflow persists across navigation and page refresh mid-run', async ({ page }, testInfo) => {
  const hold = path.join(testInfo.project.metadata.work, 'hold_evidence')
  if (isGcp(testInfo)) fs.writeFileSync(hold, '1')
  try {
    const id = await startFromHeader(page, IDS[0])
    await page.goto('/analysis')
    await page.reload()
    await expect(page.getByTestId('workflow-timeline')).toBeVisible()
    expect((await labContext(page)).latest_workflow.workflow_id).toBe(id)
    await page.goto('/remediation')
    await page.reload()
    expect((await labContext(page)).latest_workflow.workflow_id).toBe(id)
  } finally { if (fs.existsSync(hold)) fs.unlinkSync(hold) }
  const ctx = await labContext(page)
  const wf = await waitSettled(page, ctx.latest_workflow.workflow_id)
  expect(wf.status).toBe('COMPLETED')
})

test('two tabs: simultaneous starts create exactly one workflow (server-side reservation)', async ({ page, context }, testInfo) => {
  await waitIdle(page)
  const page2 = await context.newPage()
  await page2.goto('/')
  for (const p of [page, page2]) await selectScenario(p, IDS[2])
  const count = async () => (await (await page.request.get('/api/workflows?limit=100')).json()).length
  const before = await count()
  const btn1 = page.locator(`header [data-testid="run-${IDS[2]}"]`)
  const btn2 = page2.locator(`header [data-testid="run-${IDS[2]}"]`)
  await expect(btn1).toBeEnabled()
  await expect(btn2).toBeEnabled()
  if (isGcp(testInfo)) {
    // Live GCP opens a preview dialog in each tab; confirm both, then submit both at once.
    for (const p of [page, page2]) {
      await p.locator(`header [data-testid="run-${IDS[2]}"]`).click()
      const dlg = p.getByRole('dialog')
      await dlg.getByPlaceholder('Name recorded with this approval').fill('e2e-operator')
      await dlg.getByLabel(/I have reviewed/).check()
      await expect(dlg.getByRole('button', { name: 'Authorize and start' })).toBeEnabled({ timeout: 30_000 })
    }
    await Promise.all([page, page2].map((p) => p.getByRole('dialog').getByRole('button', { name: 'Authorize and start' }).click()))
  } else {
    await Promise.all([btn1.click(), btn2.click()])
  }
  await expect.poll(count, { timeout: 30_000 }).toBe(before + 1)
  const ctx = await labContext(page)
  const wf = await waitSettled(page, (ctx.active_workflow || ctx.latest_workflow).workflow_id)
  expect(wf.status).toBe('COMPLETED')
  await page.waitForTimeout(1000)
  expect(await count()).toBe(before + 1) // the refused tab never started a second workflow
  // A late duplicate from the other tab with a new key while idle is a NEW intent and is allowed; with the SAME key it
  // replays the stored workflow instead of starting another one (idempotency).
  const csrf = ctx.operator_session?.csrf_token
  const h = { 'X-AegisTwin-Client': 'e2e', ...(csrf ? { 'X-AegisTwin-CSRF': csrf } : {}) }
  const key = `same-key-${Date.now()}`
  const first = await page2.request.post(`/api/scenarios/${IDS[0]}/workflow/start`, { data: { idempotency_key: key }, headers: h })
  const replay = await page2.request.post(`/api/scenarios/${IDS[0]}/workflow/start`, { data: { idempotency_key: key }, headers: h })
  expect(first.status()).toBe(202)
  expect((await replay.json()).workflow_id).toBe((await first.json()).workflow_id)
  const conflict = await page2.request.post(`/api/scenarios/${IDS[1]}/workflow/start`, { data: { idempotency_key: key }, headers: h })
  expect(conflict.status()).toBe(409)
  const started = (await first.json()).workflow_id
  const settled = await waitSettled(page, started, { allowPause: true })
  if (settled.status === 'WAITING_FOR_AUTHORIZATION') {
    await page2.request.post(`/api/workflows/${started}/cancel`, { data: { reason: 'e2e cleanup' }, headers: h })
    await waitSettled(page, started)
  }
  await page2.close()
})

test('historical browsing while a run is active, then Return to Active Run', async ({ page }) => {
  await runScenario(page, IDS[0])
  await runScenario(page, IDS[1])
  await page.goto('/reports')
  await page.getByTestId(`executions-${IDS[0]}`).click()
  await page.locator('[data-testid^="open-run-"]').first().click()
  await expect(page.getByTestId('historical-banner')).toBeVisible()
  await expect(page.getByLabel('Workspace status')).toContainText('historical')
  await page.getByRole('button', { name: 'Return to Active Run' }).click()
  await expect(page.getByTestId('historical-banner')).toHaveCount(0)
  const ctx = await labContext(page)
  await expect(statusBarRun(page)).toContainText(ctx.active_run_id)
})

test('legacy manual step endpoints and rehearsal routes cannot bypass the workflow', async ({ page }) => {
  const csrf = (await labContext(page)).operator_session?.csrf_token
  const h = { 'X-AegisTwin-Client': 'e2e', ...(csrf ? { 'X-AegisTwin-CSRF': csrf } : {}) }
  for (const step of ['run', 'analyze', 'simulate', 'verify']) {
    const r = await page.request.post(`/api/scenarios/${IDS[0]}/${step}`, { data: {}, headers: h })
    expect(r.status(), step).toBe(409)
    expect((await r.json()).error.code).toBe('use_universal_workflow')
  }
  const reh = await page.request.post(`/api/scenarios/${IDS[0]}/rehearsal-async`, { data: { idempotency_key: 'rehearsal-x-1' }, headers: h })
  expect(reh.status()).toBe(410)
})

test('responsive viewport, keyboard skip link and reduced motion', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' })
  await page.reload() // focus starts at the document, as for a fresh visit (sign-in moved focus to the header)
  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible()
  await page.keyboard.press('Tab')
  await expect(page.getByRole('link', { name: 'Skip to content' })).toBeFocused()
  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto('/reports')
  await page.getByRole('button', { name: 'Open navigation' }).click()
  await expect(page.getByRole('dialog', { name: 'Navigation' })).toBeVisible()
})

// ------------------------------------------------------------------ Live GCP (mocked) authorization & waits
test('mocked GCP: CSRF, signed-out operator and revoked sessions fail closed', async ({ page }, testInfo) => {
  test.skip(!isGcp(testInfo), 'operator authentication applies to Live GCP mode')
  const noCsrf = await page.request.post(`/api/scenarios/${IDS[0]}/workflow/start`, { data: { idempotency_key: 'csrf-missing-1' }, headers: { 'X-AegisTwin-Client': 'e2e' } })
  expect(noCsrf.status()).toBe(403)
  expect((await noCsrf.json()).error.code).toBe('csrf_validation_failed')
  await page.getByRole('button', { name: 'Sign out' }).click()
  await expect.poll(async () => (await labContext(page)).operator_session?.authenticated).toBe(false)
  await page.locator(`header [data-testid^="run-"]`).click()
  await expect(page.getByRole('dialog', { name: 'Operator sign-in' })).toBeVisible()
  const anon = await page.request.post(`/api/scenarios/${IDS[0]}/workflow/start`, { data: { idempotency_key: 'anon-start-1' }, headers: { 'X-AegisTwin-Client': 'e2e' } })
  expect(anon.status()).toBe(401)
})

test('mocked GCP: containment outside the envelope pauses, operator authorizes, outcome keeps disruption', async ({ page }, testInfo) => {
  test.skip(!isGcp(testInfo), 'containment authorization envelope applies to Live GCP mode')
  const id = await startFromHeader(page, IDS[3], { maxDisruption: 0.25 })
  const paused = await waitSettled(page, id, { allowPause: true })
  expect(paused.stage).toBe('WAITING_FOR_CONTAINMENT_AUTHORIZATION')
  await page.getByRole('button', { name: 'Review & authorize' }).first().click()
  const dlg = page.getByRole('dialog')
  await expect(dlg.getByText(/Legitimate service disruption/)).toBeVisible()
  await dlg.getByLabel('Maximum authorized disruption').fill('0.85')
  await dlg.getByPlaceholder('Name recorded with this approval').fill('e2e-operator')
  await dlg.getByLabel(/I have reviewed/).check()
  await dlg.getByRole('button', { name: 'Authorize containment' }).click()
  const done = await waitSettled(page, id)
  expect(done.status).toBe('COMPLETED')
  expect(done.stage_states.VALIDATING_CONTAINMENT_AUTHORIZATION.status).toBe('COMPLETED')
  expect(done.outcome).toBe('CONTAINED_WITH_DISRUPTION')
  expect(done.availability_status).toBe('FAIL')
})

test('mocked GCP: Lab Reset during WAITING_FOR_EVIDENCE cancels and preserves the run', async ({ page }, testInfo) => {
  test.skip(!isGcp(testInfo), 'live evidence waits apply to Live GCP mode')
  const hold = path.join(testInfo.project.metadata.work, 'hold_evidence')
  fs.writeFileSync(hold, '1')
  try {
    const id = await startFromHeader(page, IDS[0])
    await expect.poll(async () => (await labContext(page)).active_workflow?.status, { timeout: 60_000 }).toBe('WAITING_FOR_EVIDENCE')
    const runId = (await labContext(page)).active_run_id
    expect((await labContext(page)).mutation_eligibility.reset_requires_coordination).toBe(true)
    const reset = await resetFromSidebar(page)
    expect(reset.outcome).toBe('RESET_VERIFIED')
    const wf = await waitSettled(page, id)
    expect(wf.status).toBe('CANCELLED')
    expect(wf.run_id).toBe(runId)
    expect(wf.report_status).toBe('READY')
  } finally { fs.unlinkSync(hold) }
})

test('mocked GCP: Lab Reset during WAITING_FOR_AUTHORIZATION cancels cleanly', async ({ page }, testInfo) => {
  test.skip(!isGcp(testInfo), 'authorization waits apply to Live GCP mode')
  const id = await startFromHeader(page, IDS[2], { activationOnly: true })
  const paused = await waitSettled(page, id, { allowPause: true })
  expect(paused.stage).toBe('WAITING_FOR_CONTAINMENT_AUTHORIZATION')
  await expect(page.getByRole('button', { name: 'Review & authorize' }).first()).toBeVisible()
  const reset = await resetFromSidebar(page)
  expect(reset.outcome).toBe('RESET_VERIFIED')
  const wf = await waitSettled(page, id)
  expect(wf.status).toBe('CANCELLED')
})

test('mocked GCP: workflow cancelled before activation is reportable with run_id = null', async ({ page }, testInfo) => {
  test.skip(!isGcp(testInfo), 'pre-activation authorization applies to Live GCP mode')
  await waitIdle(page)
  const csrf = (await labContext(page)).operator_session.csrf_token
  const r = await page.request.post(`/api/scenarios/${IDS[0]}/workflow/start`, {
    data: { idempotency_key: `pre-activation-${Date.now()}` }, headers: { 'X-AegisTwin-Client': 'e2e', 'X-AegisTwin-CSRF': csrf },
  })
  expect(r.status()).toBe(202)
  const id = (await r.json()).workflow_id
  const paused = await waitSettled(page, id, { allowPause: true })
  expect(paused.stage).toBe('WAITING_FOR_ACTIVATION_AUTHORIZATION')
  await page.reload()
  await page.getByTestId('workflow-timeline').getByRole('button', { name: 'Cancel' }).click()
  const wf = await waitSettled(page, id)
  expect(wf.status).toBe('CANCELLED')
  expect(wf.run_id).toBeNull()
  await page.goto(`/reports?workflow=${id}`)
  await expect(page.getByText('no scenario run').first()).toBeVisible()
  await expect(page.getByTestId('report-workflow-status')).toHaveText('CANCELLED')
})
