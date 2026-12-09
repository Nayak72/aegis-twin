// Presentation helpers for the four canonical scenarios. Everything else comes from the backend registry.
export const SHORT_TITLES = {
  excessive_s3_access: 'Excessive S3 access',
  risky_role_assumption: 'Risky role assumption',
  unauthorized_lambda_permission: 'Unauthorized Lambda access',
  abnormal_data_collection: 'Abnormal data collection',
}
export const shortTitle = (s) => (s ? SHORT_TITLES[s.id] || s.title : '')
export const scenarioNumber = (s) => (s ? String(s.number).padStart(2, '0') : '--')

const TYPE_SERVICE = { S3_BUCKET: 'Amazon S3', DYNAMODB_TABLE: 'DynamoDB', LAMBDA_FUNCTION: 'Lambda' }
const CALL_SERVICE = { s3_get_object: ['Amazon S3'], assume_role_then_get_item: ['STS', 'DynamoDB'], invoke_lambda: ['Lambda'] }

// AWS services involved, derived from the scenario's activity and the discovered types of its critical targets.
export function scenarioServices(s, environment) {
  if (!s) return []
  const out = new Set(['IAM'])
  const acts = Array.isArray(s.aws_activity) ? s.aws_activity : []
  for (const a of acts) for (const svc of CALL_SERVICE[a.call] || []) out.add(svc)
  const resources = environment?.environment?.resources || []
  for (const t of s.critical_targets || []) {
    const r = resources.find((x) => x.id === t)
    if (r && TYPE_SERVICE[r.type]) out.add(TYPE_SERVICE[r.type])
  }
  return [...out]
}
