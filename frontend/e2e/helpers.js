import { expect } from '@playwright/test'

export const IDS = [
  'excessive_storage_access',
  'risky_service_account_impersonation',
  'unauthorized_cloud_run_invocation',
  'abnormal_data_collection',
]
export const PAGES = [
  ['/', 'Overview'], ['/cloud-twin', 'Cloud Twin'], ['/threat-intelligence', 'Threat Intelligence'], ['/analysis', 'Attack Analysis'],
  ['/simulator', 'Containment Simulator'], ['/remediation', 'Remediation'], ['/reports', 'Reports'],
]
export const OPERATOR_SECRET = 'e2e-operator-secret' // test-only value of backend/tests/e2e_server.py

export const isGcp = (testInfo) => testInfo.project.name === 'gcp-mock'

export async function labContext(page) {
  const r = await page.request.get('/api/lab/context')
  expect(r.ok()).toBeTruthy()
  return r.json()
}

export async function signIn(page) {
  const ctx = await labContext(page)
  if (ctx.mode !== 'gcp') return
  if (!ctx.operator_session?.authenticated) {
    await page.getByRole('button', { name: 'Sign in' }).first().click()
    await page.getByLabel('Operator name').fill('e2e-operator')
    await page.getByLabel('Operator secret').fill(OPERATOR_SECRET)
    await page.getByRole('dialog').getByRole('button', { name: 'Sign in' }).click()
    await expect.poll(async () => (await labContext(page)).operator_session?.authenticated).toBe(true)
  }
  const after = await labContext(page)
  if (after.lab_health === 'BASELINE_UNVERIFIED') {
    await page.getByRole('button', { name: 'Reverify baseline' }).click()
    await expect.poll(async () => (await labContext(page)).lab_health, { timeout: 30_000 }).toBe('BASELINE_VERIFIED')
  }
}

export async function selectScenario(page, sid) {
  const trigger = page.getByRole('button', { name: /^Scenario:/ })
  await trigger.click()
  await page.getByRole('option').nth(IDS.indexOf(sid)).click()
  await expect.poll(() => page.evaluate(() => localStorage.getItem('aegis.scenario'))).toBe(sid)
}

export async function waitIdle(page) {
  await expect.poll(async () => {
    const c = await labContext(page)
    return !c.active_workflow && !c.reservation
  }, { timeout: 120_000 }).toBe(true)
}

// Start a scenario from the global header (works on every page). Live GCP: preview dialog + operator authorization.
export async function startFromHeader(page, sid, { maxDisruption, activationOnly = false } = {}) {
  await waitIdle(page)
  const before = (await labContext(page)).latest_workflow?.workflow_id || null
  await selectScenario(page, sid)
  const btn = page.locator(`header [data-testid="run-${sid}"]`)
  await expect(btn).toBeEnabled()
  await btn.click()
  const ctx = await labContext(page)
  if (ctx.mode === 'gcp') {
    const dlg = page.getByRole('dialog')
    await expect(dlg.getByText('Live GCP execution.')).toBeVisible()
    if (activationOnly) await dlg.getByLabel(/Activation only/).check()
    if (maxDisruption != null) await dlg.getByLabel('Maximum containment disruption').fill(String(maxDisruption))
    await dlg.getByPlaceholder('Name recorded with this approval').fill('e2e-operator')
    await dlg.getByLabel(/I have reviewed/).check()
    await expect(dlg.getByRole('button', { name: 'Authorize and start' })).toBeEnabled({ timeout: 30_000 })
    await dlg.getByRole('button', { name: 'Authorize and start' }).click()
  }
  let wf = null
  await expect.poll(async () => {
    const c = await labContext(page)
    wf = c.active_workflow || c.latest_workflow
    return wf && wf.workflow_id !== before && wf.scenario_id === sid ? wf.workflow_id : null
  }, { timeout: 60_000 }).not.toBeNull()
  return wf.workflow_id
}

export async function waitSettled(page, workflowId, { allowPause = false, timeout = 180_000 } = {}) {
  const deadline = Date.now() + timeout
  let wf = null
  while (Date.now() < deadline) {
    const r = await page.request.get(`/api/workflows/${workflowId}`)
    wf = await r.json()
    if (wf.stage === 'REPORT_READY' || (allowPause && wf.status === 'WAITING_FOR_AUTHORIZATION')) return wf
    // Expiry of a previous Scenario 2 credential changes the restoration plan.
    // The controller correctly asks the test operator to review it again.
    if (!allowPause && wf.stage === 'WAITING_FOR_ACTIVATION_AUTHORIZATION' && wf.status === 'WAITING_FOR_AUTHORIZATION') {
      await page.getByRole('button', { name: 'Review & authorize' }).first().click()
      const dlg = page.getByRole('dialog')
      await dlg.getByPlaceholder('Name recorded with this approval').fill('e2e-operator')
      await dlg.getByLabel(/I have reviewed/).check()
      await dlg.getByRole('button', { name: 'Authorize activation' }).click()
    }
    await page.waitForTimeout(400)
  }
  throw new Error(`workflow ${workflowId} did not settle: status=${wf?.status} stage=${wf?.stage} error=${wf?.error_message} `
    + `pending=${JSON.stringify(wf?.pending_authorization?.reason || null)} evidence=${JSON.stringify(wf?.evidence_progress || null)}`)
}

export async function runScenario(page, sid, opts) {
  const id = await startFromHeader(page, sid, opts)
  const wf = await waitSettled(page, id)
  expect(wf.status, `${sid}: ${wf.error_message}`).toBe('COMPLETED')
  expect(wf.security_status, `${sid}: ${wf.error_message}`).toBe('PASS')
  expect(['CONTAINED', 'CONTAINED_WITH_DISRUPTION']).toContain(wf.outcome)
  expect(wf.report_status).toBe('READY')
  expect(wf.run_id).toBeTruthy()
  return wf
}

export async function resetFromSidebar(page) {
  let reset
  for (let attempt = 0; attempt < 3; attempt++) {
    await expect.poll(async () => (await labContext(page)).mutation_eligibility?.can_reset, { timeout: 120_000 }).toBe(true)
    await page.getByRole('button', { name: 'Reset lab…' }).first().click()
    const dlg = page.getByRole('dialog')
    await expect(dlg.getByRole('heading', { name: /Reset the lab/ })).toBeVisible()
    await dlg.getByPlaceholder('Name recorded with this approval').fill('e2e-operator')
    await dlg.getByLabel(/I have reviewed/).check()
    const response = page.waitForResponse((r) => r.url().includes('/api/lab/reset') && r.request().method() === 'POST' && !r.url().includes('/preview'))
    await dlg.getByRole('button', { name: 'Reset lab' }).click()
    const resetResponse = await response
    const body = await resetResponse.json()
    if (resetResponse.ok()) { reset = body; break }
    expect(resetResponse.status(), JSON.stringify(body)).toBe(409)
    expect(body.error?.code, JSON.stringify(body)).toBe('stale_preview')
    await expect(dlg).toHaveCount(0)
    // A new preview must be opened and explicitly approved; never reuse a stale token.
  }
  expect(reset, 'Reset did not succeed after refreshing stale previews').toBeTruthy()
  await expect.poll(async () => {
    const c = await labContext(page)
    return !c.active_run && !c.active_workflow && ['BASELINE_VERIFIED', 'BASELINE_WITH_TEMPORARY_PROTECTION'].includes(c.lab_health)
  }, { timeout: 90_000 }).toBe(true)
  return reset
}

export const statusBarRun = (page) => page.getByLabel('Workspace status')
