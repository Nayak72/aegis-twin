import { fmtTime } from '../ui'

function OperationList({ title, operations }) {
  return <div className="mt-4">
    <h4 className="text-xs font-semibold text-fg">{title}</h4>
    {!operations.length ? <p className="text-xs text-muted mt-1">No operations in this plan.</p> :
      <ol className="mt-2 space-y-2">{operations.map((op, index) => <li key={index} className="border border-line-subtle rounded p-2 text-xs">
        <div className="font-medium break-all">{op.op} · {op.target}{op.policy_name ? ` · ${op.policy_name}` : ''}</div>
        <div className="text-muted break-all">{op.target_arn}{op.access_key_id ? ` · ${op.access_key_id}` : ''}</div>
        {op.description && <p className="mt-1">{op.description}</p>}
        <details className="mt-1"><summary className="cursor-pointer">View exact before and after</summary>
          <pre className="whitespace-pre-wrap break-all mt-2">{JSON.stringify({ before: op.before, after: op.after }, null, 2)}</pre>
        </details>
      </li>)}</ol>}
  </div>
}

export default function LiveScopeReview({ scope, error, loading, scenarioName }) {
  return <section aria-labelledby="live-scope-title" className="mt-4 border border-line rounded-lg bg-panel p-4">
    <h3 id="live-scope-title" className="font-medium">Live activation scope review · {scenarioName}</h3>
    <p className="text-xs text-muted mt-1">Review only. No AWS changes are made and this does not authorize a run. Full live workflow execution is not yet available.</p>
    {loading && <p role="status" className="text-xs mt-3">Discovering the lab and preparing the review…</p>}
    {error && <p role="alert" className="text-xs text-bad mt-3">Scope review failed: {error.message}</p>}
    {scope && <>
      <dl className="mt-3 grid sm:grid-cols-[160px_1fr] gap-1 text-xs break-all">
        <dt className="text-muted">Account · region</dt><dd>{scope.account} · {scope.region}</dd>
        <dt className="text-muted">Operator</dt><dd>{scope.operator_arn}</dd>
        <dt className="text-muted">Affected identity</dt><dd>{scope.affected_identity}</dd>
        <dt className="text-muted">Critical targets</dt><dd>{scope.critical_targets.join(', ') || 'None specified'}</dd>
        <dt className="text-muted">Previous run</dt><dd>{scope.previous_run || 'None'}</dd>
        <dt className="text-muted">Plan expires</dt><dd>{fmtTime(scope.expires_at)}</dd>
        <dt className="text-muted">Plan digest</dt><dd className="mono">{scope.activation_digest}</dd>
        <dt className="text-muted">Guardrail visibility</dt><dd>{scope.discovery.guardrail_visibility}</dd>
      </dl>
      {scope.discovery.authorization_uncertainty.length > 0 && <div className="text-xs text-warn mt-3">Authorization uncertainty: {scope.discovery.authorization_uncertainty.join('; ')}</div>}
      {scope.automatic_guardrail_check?.status !== 'PASS' && <p className="text-xs text-warn mt-2">Automatic containment guardrails are not established. Resolve authorization uncertainty before live setup.</p>}
      <p className="text-xs text-warn mt-3">Containment and potential service disruption have not been authorized or resolved in this review.</p>
      <OperationList title="Baseline restoration" operations={scope.baseline_restoration} />
      <OperationList title="Scenario setup" operations={scope.scenario_setup} />
      <details className="mt-3 text-xs"><summary className="cursor-pointer">Controlled activity, sessions and checks</summary>
        <pre className="whitespace-pre-wrap break-all mt-2">{JSON.stringify({ activity: scope.activity, known_sessions: scope.known_sessions, notes: scope.notes, preconditions: scope.preconditions, safety_checks: scope.safety_checks }, null, 2)}</pre>
      </details>
    </>}
  </section>
}
