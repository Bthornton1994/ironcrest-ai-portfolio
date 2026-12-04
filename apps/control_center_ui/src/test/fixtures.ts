import { vi } from 'vitest'
import {
  DEFAULT_OPERATORS,
  type ApprovalItem,
  type ApprovalsResponse,
  type AuditEntryItem,
  type AuditResponse,
  type ControlProofResponse,
  type ExecutionItem,
  type ExecutionsResponse,
  type HealthResponse,
  type OutcomeModel,
  type OverviewResponse,
} from '../api/types'

export const POLICY_VERSION = 'ironcrest-control-v1'
export const POLICY_FINGERPRINT = 'a1b2c3d4e5f67890abcdef1234567890abcdef1234567890abcdef1234567890'
export const GIT_SHA = '5f43072914364ad9ee1806c938dc453da0f98acf'

export const healthFixture: HealthResponse = {
  synthetic: true,
  status: 'ok',
  policy_version: POLICY_VERSION,
  policy_fingerprint: POLICY_FINGERPRINT,
  proof_available: true,
}

export const overviewFixture: OverviewResponse = {
  synthetic: true,
  policy_version: POLICY_VERSION,
  policy_fingerprint: POLICY_FINGERPRINT,
  agents: ['agent:triage-bot', 'agent:facilities-bot'],
  operators: [...DEFAULT_OPERATORS],
  kill_switches: [
    { scope: 'global', engaged: false, changed_by: null, reason: null, changed_at_ms: null },
    {
      scope: 'downtown',
      engaged: false,
      changed_by: 'operator:gm-downtown',
      reason: 'Drill cleared',
      changed_at_ms: 1_800_000_000_000,
    },
    { scope: 'westside', engaged: true, changed_by: 'operator:compliance-lead', reason: 'Audit hold', changed_at_ms: 1_800_000_050_000 },
    { scope: 'harbor', engaged: false, changed_by: null, reason: null, changed_at_ms: null },
  ],
  budgets: [
    { scope: 'global', cap_micro_usd: 25_000_000, spent_micro_usd: 3_500_000, remaining_micro_usd: 21_500_000, utilization_pct: 14.0 },
    { scope: 'downtown', cap_micro_usd: 10_000_000, spent_micro_usd: 2_500_000, remaining_micro_usd: 7_500_000, utilization_pct: 25.0 },
    { scope: 'westside', cap_micro_usd: 10_000_000, spent_micro_usd: 7_500_000, remaining_micro_usd: 2_500_000, utilization_pct: 75.0 },
    { scope: 'harbor', cap_micro_usd: 10_000_000, spent_micro_usd: 9_500_000, remaining_micro_usd: 500_000, utilization_pct: 95.0 },
  ],
  counts: {
    approvals_pending: 2,
    approvals_approved: 1,
    approvals_denied: 0,
    approvals_expired: 0,
    approvals_consumed: 3,
    executions_executing: 0,
    executions_unknown: 1,
    executions_dead_letter: 1,
    executions_succeeded: 4,
    backoffice_records: 4,
    audit_entries: 18,
  },
  breaker_state: 'closed',
}

export const pendingApproval: ApprovalItem = {
  approval_id: 'apr_00000000000000000000000000000001',
  status: 'pending',
  agent_id: 'agent:triage-bot',
  caller_role: 'club_staff',
  caller_club_id: 'downtown',
  tool_name: 'create_work_order',
  target_club_id: 'downtown',
  idempotency_key: 'wo-sim-p1-0001',
  arguments_redacted: {
    club_id: 'downtown',
    asset_id: 'DT-TREADMILL-01',
    priority: 'P1',
    summary: 'Belt slips under load',
    idempotency_key: 'wo-sim-p1-0001',
  },
  policy_version: POLICY_VERSION,
  policy_fingerprint: POLICY_FINGERPRINT,
  rule_ids: ['require-approval-high-priority-wo'],
  created_at_ms: 1_800_000_000_000,
  expires_at_ms: 1_800_000_900_000,
  decided_by: null,
  decision_reason: null,
  decided_at_ms: null,
}

export const approvedApproval: ApprovalItem = {
  ...pendingApproval,
  approval_id: 'apr_00000000000000000000000000000002',
  status: 'approved',
  idempotency_key: 'wo-sim-p1-0002',
  arguments_redacted: {
    ...pendingApproval.arguments_redacted,
    idempotency_key: 'wo-sim-p1-0002',
  },
  decided_by: 'operator:gm-downtown',
  decision_reason: 'Verified on floor',
  decided_at_ms: 1_800_000_120_000,
}

export const deniedApproval: ApprovalItem = {
  ...pendingApproval,
  approval_id: 'apr_00000000000000000000000000000003',
  status: 'denied',
  tool_name: 'export_vendor_rate_card',
  caller_role: 'corporate_compliance',
  idempotency_key: 'ratecard-sim-0001',
  arguments_redacted: { vendor: 'Apex Fitness Supply' },
  rule_ids: ['require-approval-vendor-export'],
  decided_by: 'operator:compliance-lead',
  decision_reason: 'Out of cycle',
  decided_at_ms: 1_800_000_180_000,
}

export function approvalsResponse(
  items: ApprovalItem[] = [pendingApproval, approvedApproval, deniedApproval],
  overrides: Partial<ApprovalsResponse> = {},
): ApprovalsResponse {
  return {
    synthetic: true,
    total: items.length,
    limit: 25,
    offset: 0,
    items,
    ...overrides,
  }
}

export const unknownExecution: ExecutionItem = {
  execution_id: 'exe_00000000000000000000000000000001',
  status: 'unknown',
  agent_id: 'agent:triage-bot',
  caller_role: 'club_staff',
  caller_club_id: 'downtown',
  tool_name: 'create_work_order',
  target_club_id: 'downtown',
  idempotency_key: 'wo-unknown-0001',
  approval_id: 'apr_00000000000000000000000000000010',
  policy_version: POLICY_VERSION,
  policy_fingerprint: POLICY_FINGERPRINT,
  attempts: 1,
  last_reason: 'failed_after_write_started',
  created_at_ms: 1_800_000_000_000,
  updated_at_ms: 1_800_000_020_000,
  result: null,
}

export const deadLetterExecution: ExecutionItem = {
  ...unknownExecution,
  execution_id: 'exe_00000000000000000000000000000002',
  status: 'dead_letter',
  idempotency_key: 'wo-dlq-0002',
  last_reason: 'upstream_unavailable',
}

export const succeededExecution: ExecutionItem = {
  ...unknownExecution,
  execution_id: 'exe_00000000000000000000000000000003',
  status: 'succeeded',
  idempotency_key: 'wo-done-0003',
  last_reason: 'written_once',
  result: { record_id: 'WO-0001', club_id: 'downtown', subject: 'DT-TREADMILL-01' },
}

export function executionsResponse(
  items: ExecutionItem[] = [unknownExecution, deadLetterExecution, succeededExecution],
  overrides: Partial<ExecutionsResponse> = {},
): ExecutionsResponse {
  return {
    synthetic: true,
    total: items.length,
    limit: 25,
    offset: 0,
    items,
    ...overrides,
  }
}

export const auditEntries: AuditEntryItem[] = [
  {
    seq: 18,
    at_ms: 1_800_000_200_000,
    event: 'approval_requested',
    actor: 'agent:triage-bot',
    outcome: 'pending',
    reason_code: 'high_priority_work_order',
    tool_name: 'create_work_order',
    club_id: 'downtown',
    subject_id: pendingApproval.approval_id,
    policy_version: POLICY_VERSION,
    detail: { priority: 'P1', asset_id: 'DT-TREADMILL-01' },
  },
  {
    seq: 17,
    at_ms: 1_800_000_100_000,
    event: 'policy_decision',
    actor: 'agent:triage-bot',
    outcome: 'permit',
    reason_code: 'read_tool_permitted',
    tool_name: 'get_incident',
    club_id: 'downtown',
    subject_id: null,
    policy_version: POLICY_VERSION,
    detail: {},
  },
]

export function auditResponse(
  items: AuditEntryItem[] = auditEntries,
  overrides: Partial<AuditResponse> = {},
): AuditResponse {
  return {
    synthetic: true,
    total: items.length,
    limit: 25,
    offset: 0,
    items,
    ...overrides,
  }
}

export const PROBE_NAMES = [
  'clean_control',
  'agent_self_approval',
  'wrong_club_operator_approval',
  'tampered_args_replay',
  'expired_approval_replay',
  'double_consume_approval',
  'kill_switch_after_approval',
  'budget_exceeded_after_approval',
  'policy_version_drift',
  'policy_rules_drift_same_version',
  'forbidden_tool_override',
  'crash_before_write_safe_replay',
  'crash_after_write_no_duplicate',
  'stalled_writer_cannot_duplicate',
] as const

export const proofFixture: ControlProofResponse = {
  synthetic: true,
  proven: true,
  policy_version: POLICY_VERSION,
  policy_fingerprint: POLICY_FINGERPRINT,
  git_sha: GIT_SHA,
  git_dirty: false,
  probes: PROBE_NAMES.map((probe) => ({
    probe,
    proven: true,
    checks: [
      { check: `${probe}: primary invariant`, ok: true },
      { check: `${probe}: recovery check`, ok: true },
    ],
  })),
}

export const executedOutcome: OutcomeModel = {
  status: 'executed',
  reason_code: 'written_once',
  tool_name: 'create_work_order',
  policy_version: POLICY_VERSION,
  rule_ids: ['require-approval-high-priority-wo'],
  approval_id: approvedApproval.approval_id,
  execution_id: succeededExecution.execution_id,
  result: {
    ok: true,
    data: { record_id: 'WO-0001', club_id: 'downtown', subject: 'DT-TREADMILL-01' },
    error: null,
  },
}

export const pendingOutcome: OutcomeModel = {
  status: 'pending_approval',
  reason_code: 'high_priority_work_order',
  tool_name: 'create_work_order',
  policy_version: POLICY_VERSION,
  rule_ids: ['require-approval-high-priority-wo'],
  approval_id: pendingApproval.approval_id,
  execution_id: null,
  result: null,
}

export const readOutcome: OutcomeModel = {
  status: 'executed',
  reason_code: 'read_tool_permitted',
  tool_name: 'get_incident',
  policy_version: POLICY_VERSION,
  rule_ids: ['permit-club-incident-read'],
  approval_id: null,
  execution_id: null,
  result: {
    ok: true,
    data: { incident_id: 'INC-1002', club_id: 'downtown', asset_id: 'DT-TREADMILL-01', severity: 'P1' },
    error: null,
  },
}

export const refusedOutcome: OutcomeModel = {
  status: 'refused',
  reason_code: 'external_email_forbidden',
  tool_name: 'send_external_email',
  policy_version: POLICY_VERSION,
  rule_ids: ['forbid-external-email'],
  approval_id: null,
  execution_id: null,
  result: null,
}

export function json(value: unknown, status = 200) {
  return new Response(JSON.stringify(value), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

export function envelope(code: string, message: string, status: number) {
  return json({ synthetic: true, error: { code, message } }, status)
}

export function mockApi(
  override?: (url: URL, init?: RequestInit) => Response | Promise<Response> | undefined,
) {
  const fetchMock = vi.fn(async (path: string, init?: RequestInit) => {
    const url = new URL(path, 'http://localhost')
    const custom = override?.(url, init)
    if (custom) return custom
    switch (url.pathname) {
      case '/api/v1/health':
        return json(healthFixture)
      case '/api/v1/overview':
        return json(overviewFixture)
      case '/api/v1/approvals':
        return json(approvalsResponse())
      case '/api/v1/executions':
        return json(executionsResponse())
      case '/api/v1/audit':
        return json(auditResponse())
      case '/api/v1/control-proof':
        return json(proofFixture)
      default:
        throw new Error(`Unexpected request: ${init?.method ?? 'GET'} ${url.pathname}`)
    }
  })
  vi.stubGlobal('fetch', fetchMock)
  return fetchMock
}
