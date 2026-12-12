import { lazy, Suspense, useCallback, useEffect, useState } from 'react'
import { Route, Routes, useLocation } from 'react-router-dom'
import ErrorBoundary from './components/ErrorBoundary'
import CommandPalette from './components/layout/CommandPalette'
import ExecutionModeBanner from './components/layout/ExecutionModeBanner'
import Header from './components/layout/Header'
import Sidebar from './components/layout/Sidebar'
import StatusBar from './components/layout/StatusBar'
import { EmptyState, SkeletonRows, cx } from './components/ui'
import { useApp } from './context/AppContext'

// Pages are code-split: Cytoscape loads only on the pages that draw graphs.
const Overview = lazy(() => import('./pages/Overview'))
const CloudTwin = lazy(() => import('./pages/CloudTwin'))
const ThreatIntelligence = lazy(() => import('./pages/ThreatIntelligence'))
const Analysis = lazy(() => import('./pages/Analysis'))
const Simulator = lazy(() => import('./pages/Simulator'))
const Remediation = lazy(() => import('./pages/Remediation'))
const Reports = lazy(() => import('./pages/Reports'))
const RehearsalWorkspace = lazy(() => import('./pages/RehearsalWorkspace'))

const SIDEBAR_KEY = 'aegis.sidebarCollapsed'
const WORKSPACE_ROUTES = new Set(['/cloud-twin', '/threat-intelligence', '/analysis', '/simulator', '/remediation'])

function useShowingRehearsal() {
  const { workflowMode, viewedWorkflow, scenarioId, workspaceView } = useApp()
  return workspaceView !== 'live' && workflowMode === 'aws_rehearsal' && viewedWorkflow?.scenario_id === scenarioId &&
    ['RUNNING', 'COMPLETED', 'FAILED', 'INTERRUPTED'].includes(viewedWorkflow.status)
}

function WorkspaceRoute({ section, children }) {
  const showingRehearsal = useShowingRehearsal()
  return showingRehearsal ? <RehearsalWorkspace section={section} /> : children
}

function Toasts() {
  const { toasts } = useApp()
  const tone = { info: 'bg-info', success: 'bg-ok', error: 'bg-bad', warn: 'bg-warn' }
  return (
    <div className="fixed bottom-4 right-4 z-[60] space-y-2 w-[360px] max-w-[calc(100vw-32px)]" aria-live="polite" role="status">
      {toasts.map((t) => (
        <div key={t.id} className="pop-enter flex items-start gap-2.5 rounded-lg border border-line bg-raised px-3 py-2.5 text-[13px] shadow-xl">
          <span className={cx('mt-1.5 w-1.5 h-1.5 rounded-full shrink-0', tone[t.kind] || tone.info)} aria-hidden /><span className="text-fg2">{t.message}</span>
        </div>
      ))}
    </div>
  )
}

export default function App() {
  const { pathname } = useLocation()
  const showingRehearsal = useShowingRehearsal()
  const [collapsed, setCollapsed] = useState(() => localStorage.getItem(SIDEBAR_KEY) === '1')
  const [drawer, setDrawer] = useState(false)
  const [palette, setPalette] = useState(false)
  const toggle = useCallback(() => setCollapsed((c) => { localStorage.setItem(SIDEBAR_KEY, c ? '0' : '1'); return !c }), [])
  useEffect(() => {
    const onKey = (e) => { if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); setPalette((p) => !p) } }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])
  useEffect(() => setDrawer(false), [pathname])
  return (
    <div className="flex h-full bg-bg text-fg">
      <a href="#main" className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-[70] bg-raised px-3 py-1.5 rounded-md">Skip to content</a>
      <div className="hidden md:flex shrink-0"><Sidebar collapsed={collapsed} onToggle={toggle} onSearch={() => setPalette(true)} /></div>
      {drawer && (
        <div className="md:hidden fixed inset-0 z-50 flex fade-enter" role="dialog" aria-modal="true" aria-label="Navigation">
          <div className="h-full"><Sidebar mobile onSearch={() => { setDrawer(false); setPalette(true) }} onNavigate={() => setDrawer(false)} /></div>
          <button type="button" aria-label="Close navigation" className="flex-1 bg-black/50" onClick={() => setDrawer(false)} />
        </div>
      )}
      <div className="flex-1 flex flex-col min-w-0">
        <Header onMenu={() => setDrawer(true)} />
        <ExecutionModeBanner />
        {WORKSPACE_ROUTES.has(pathname) && !showingRehearsal && <StatusBar />}
        <main id="main" className="flex-1 overflow-auto">
          <div key={pathname} className="page-enter px-3 py-4 sm:px-5 md:px-6 lg:px-7 lg:py-6 max-w-[1800px] mx-auto">
            <ErrorBoundary resetKey={pathname}>
            <Suspense fallback={<SkeletonRows rows={6} className="max-w-3xl" />}>
              <Routes>
                <Route path="/" element={<Overview />} />
                <Route path="/cloud-twin" element={<WorkspaceRoute section="cloud"><CloudTwin /></WorkspaceRoute>} />
                <Route path="/threat-intelligence" element={<WorkspaceRoute section="intelligence"><ThreatIntelligence /></WorkspaceRoute>} />
                <Route path="/analysis" element={<WorkspaceRoute section="analysis"><Analysis /></WorkspaceRoute>} />
                <Route path="/simulator" element={<WorkspaceRoute section="simulation"><Simulator /></WorkspaceRoute>} />
                <Route path="/remediation" element={<WorkspaceRoute section="remediation"><Remediation /></WorkspaceRoute>} />
                <Route path="/reports" element={<Reports />} />
                <Route path="*" element={<EmptyState title="Page not found">Use the sidebar or press Ctrl K.</EmptyState>} />
              </Routes>
            </Suspense>
            </ErrorBoundary>
          </div>
        </main>
      </div>
      <CommandPalette open={palette} onClose={() => setPalette(false)} />
      <Toasts />
    </div>
  )
}
