import { lazy, Suspense } from 'react'
import { Route, Routes } from 'react-router-dom'
import Header from './components/Header'
import Sidebar from './components/Sidebar'
import { Loading } from './components/ui'
import { useApp } from './context/AppContext'

// Pages are code-split: Cytoscape and Recharts load only on the pages that use them.
const Overview = lazy(() => import('./pages/Overview'))
const CloudTwin = lazy(() => import('./pages/CloudTwin'))
const ThreatIntelligence = lazy(() => import('./pages/ThreatIntelligence'))
const Simulator = lazy(() => import('./pages/Simulator'))
const Remediation = lazy(() => import('./pages/Remediation'))
const Reports = lazy(() => import('./pages/Reports'))

function Toasts() {
  const { toasts } = useApp()
  const tone = { info: 'border-accent/50', success: 'border-ok/50', error: 'border-bad/60', warn: 'border-warn/50' }
  return (
    <div className="fixed bottom-4 right-4 z-50 space-y-2 w-96 max-w-[90vw]" aria-live="polite">
      {toasts.map((t) => <div key={t.id} className={`rounded-lg border ${tone[t.kind]} bg-card px-3 py-2 text-sm shadow-xl`}>{t.message}</div>)}
    </div>
  )
}

export default function App() {
  return (
    <div className="flex h-full">
      <Sidebar />
      <div className="flex-1 flex flex-col min-w-0 relative">
        <Header />
        <main className="flex-1 overflow-auto p-4 md:p-6">
          <Suspense fallback={<Loading label="Loading page…" />}>
          <Routes>
            <Route path="/" element={<Overview />} />
            <Route path="/cloud-twin" element={<CloudTwin />} />
            <Route path="/threat-intelligence" element={<ThreatIntelligence />} />
            <Route path="/simulator" element={<Simulator />} />
            <Route path="/remediation" element={<Remediation />} />
            <Route path="/reports" element={<Reports />} />
            <Route path="*" element={<p className="text-muted">Page not found.</p>} />
          </Routes>
          </Suspense>
        </main>
      </div>
      <Toasts />
    </div>
  )
}
