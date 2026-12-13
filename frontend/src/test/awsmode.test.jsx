import { render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { executionMode, healthLabel, healthTone, resetFeedback, runFeedback } from '../lib/outcomes'

describe('monitoring status is authoritative', () => {
  it('maps PASS / FAIL / UNKNOWN and never renders UNKNOWN as a pass', () => {
    expect(healthTone({ status: 'PASS' })).toBe('ok')
    expect(healthTone({ status: 'FAIL' })).toBe('bad')
    expect(healthTone({ status: 'UNKNOWN' })).toBe('warn')
    expect(healthTone({ status: 'UNKNOWN', ok: true })).toBe('warn') // conflicting boolean ignored
    expect(healthTone({ status: 'PASS', ok: false })).toBe('ok')
    expect(healthTone({})).toBe('warn')
    expect(healthLabel({ status: 'UNKNOWN' })).toBe('UNKNOWN')
  })
})

describe('execution mode', () => {
  it('distinguishes fixture, dry run, live and disconnected', () => {
    expect(executionMode({ mode: 'fixture' }).id).toBe('fixture')
    expect(executionMode({ mode: 'aws', dry_run: true, aws_connection: 'connected' }).id).toBe('aws_dry_run')
    expect(executionMode({ mode: 'aws', dry_run: false, aws_connection: 'connected' })).toMatchObject({ id: 'aws_live', changesAws: true })
    expect(executionMode({ mode: 'aws', dry_run: false, aws_connection: 'disconnected' }).id).toBe('aws_disconnected')
    expect(executionMode({ mode: 'aws', execution_mode: { id: 'aws_disconnected', label: 'AWS identity not validated' } }).label).toBe('AWS identity not validated')
  })
})

describe('dry-run and activity feedback', () => {
  it('a dry run is never reported as an activation or reset', () => {
    const run = runFeedback({ status: 'DRY_RUN', run_id: null })
    expect(run.kind).toBe('info')
    expect(run.message).toMatch(/no AWS changes were made/)
    expect(resetFeedback({ status: 'DRY_RUN' }).message).toMatch(/no AWS changes were made/)
  })
  it('failed controlled activity is an error, not a started scenario', () => {
    const f = runFeedback({ status: 'ACTIVITY_FAILED', run_id: 'r1', run: { status: 'FAILED' }, activity_problems: [{ outcome: 'NO_TEST_CREDENTIALS' }] })
    expect(f.kind).toBe('error')
    expect(f.message).toMatch(/NOT executed/)
    expect(runFeedback({ status: 'ACTIVITY_PARTIAL', run_id: 'r1', run: { status: 'WAITING_FOR_EVIDENCE' }, activity_problems: [] }).kind).toBe('warn')
  })
})

vi.mock('../context/AppContext', () => ({ useApp: () => globalThis.__appState }))

describe('execution mode banner', () => {
  it('flags a disconnected AWS lab; the dry-run guard is shown by the lab control bar instead', async () => {
    const { default: Banner } = await import('../components/layout/ExecutionModeBanner')
    globalThis.__appState = { status: { mode: 'aws', dry_run: false, aws_connection: 'disconnected' } }
    const { unmount } = render(<Banner />)
    expect(screen.getByTestId('execution-mode-banner')).toBeInTheDocument()
    unmount()
    globalThis.__appState = { status: { mode: 'aws', dry_run: true, aws_connection: 'connected' } }
    render(<Banner />)
    expect(screen.queryByTestId('execution-mode-banner')).toBeNull()
  })
})
