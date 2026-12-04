export const CLUBS = ['downtown', 'westside', 'harbor'] as const
export type ClubId = (typeof CLUBS)[number]

export const SCOPES = ['global', 'downtown', 'westside', 'harbor'] as const
export type ScopeId = (typeof SCOPES)[number]

export const CALLER_ROLES = ['club_staff', 'club_manager', 'corporate_compliance'] as const
export type CallerRole = (typeof CALLER_ROLES)[number]

export const OPERATOR_ROLES = ['club_manager', 'corporate_compliance'] as const
export type OperatorRole = (typeof OPERATOR_ROLES)[number]

export const APPROVAL_STATUSES = ['pending', 'approved', 'denied', 'expired', 'consumed'] as const
export type ApprovalStatus = (typeof APPROVAL_STATUSES)[number]

export const APPROVAL_TOOLS = [
  'create_work_order',
  'escalate_incident',
  'export_vendor_rate_card',
] as const
export type ApprovalToolName = (typeof APPROVAL_TOOLS)[number]

export const ALL_TOOLS = [
  'search_sops',
  'get_incident',
  'create_work_order',
  'escalate_incident',
  'export_vendor_rate_card',
  'send_external_email',
] as const
export type ToolName = (typeof ALL_TOOLS)[number]

export const EXECUTION_STATUSES = ['executing', 'unknown', 'dead_letter', 'succeeded'] as const
export type ExecutionStatus = (typeof EXECUTION_STATUSES)[number]

export const AUDIT_EVENTS = [
  'policy_decision',
  'approval_requested',
  'approval_decided',
  'approval_consumed',
  'approval_expired',
  'execution_admitted',
  'execution_result',
  'repeated_request',
  'request_refused',
  'kill_switch_changed',
  'budget_cap_changed',
  'dead_letter_replayed',
  'write_reconciled',
] as const

export type BreakerState = 'closed' | 'open' | 'half_open'

export type OutcomeStatus =
  | 'executed'
  | 'deduplicated'
  | 'pending_approval'
  | 'refused'
  | 'dead_lettered'
  | 'write_status_unknown'

interface Synthetic {
  synthetic: true
}

export interface ErrorEnvelope extends Synthetic {
  error: {
    code: string
    message: string
  }
}

export interface HealthResponse extends Synthetic {
  status: 'ok'
  policy_version: string
  policy_fingerprint: string
  proof_available: boolean
}

export interface OperatorInfo {
  operator_id: string
  role: OperatorRole
  club_id: ClubId
}

export interface KillSwitchItem {
  scope: ScopeId
  engaged: boolean
  changed_by: string | null
  reason: string | null
  changed_at_ms: number | null
}

export interface BudgetItem {
  scope: ScopeId
  cap_micro_usd: number
  spent_micro_usd: number
  remaining_micro_usd: number
  utilization_pct: number
}

export interface OverviewCounts {
  approvals_pending: number
  approvals_approved: number
  approvals_denied: number
  approvals_expired: number
  approvals_consumed: number
  executions_executing: number
  executions_unknown: number
  executions_dead_letter: number
  executions_succeeded: number
  backoffice_records: number
  audit_entries: number
}

export interface OverviewResponse extends Synthetic {
  policy_version: string
  policy_fingerprint: string
  agents: string[]
  operators: OperatorInfo[]
  kill_switches: KillSwitchItem[]
  budgets: BudgetItem[]
  counts: OverviewCounts
  breaker_state: BreakerState
}

export interface ApprovalItem {
  approval_id: string
  status: ApprovalStatus
  agent_id: string
  caller_role: CallerRole
  caller_club_id: ClubId
  tool_name: ApprovalToolName
  target_club_id: ClubId
  idempotency_key: string | null
  arguments_redacted: Record<string, unknown>
  policy_version: string
  policy_fingerprint: string
  rule_ids: string[]
  created_at_ms: number
  expires_at_ms: number
  decided_by: string | null
  decision_reason: string | null
  decided_at_ms: number | null
}

export interface ApprovalsResponse extends Synthetic {
  total: number
  limit: number
  offset: number
  items: ApprovalItem[]
}

export interface ApprovalMutationResponse extends Synthetic {
  approval: ApprovalItem
}

export interface ApprovalFilters {
  status: ApprovalStatus | ''
  club_id: ClubId | ''
  tool_name: ApprovalToolName | ''
}

export interface ExecutionItem {
  execution_id: string
  status: ExecutionStatus
  agent_id: string
  caller_role: CallerRole
  caller_club_id: ClubId
  tool_name: ApprovalToolName | string
  target_club_id: ClubId
  idempotency_key: string | null
  approval_id: string | null
  policy_version: string
  policy_fingerprint: string
  attempts: number
  last_reason: string | null
  created_at_ms: number
  updated_at_ms: number
  result: Record<string, unknown> | null
}

export interface ExecutionsResponse extends Synthetic {
  total: number
  limit: number
  offset: number
  items: ExecutionItem[]
}

export interface ExecutionFilters {
  status: ExecutionStatus | ''
  club_id: ClubId | ''
}

export interface OutcomeResult {
  ok: boolean
  data: Record<string, unknown> | null
  error: string | null
}

export interface OutcomeModel {
  status: OutcomeStatus
  reason_code: string
  tool_name: string
  policy_version: string
  rule_ids: string[]
  approval_id: string | null
  execution_id: string | null
  result: OutcomeResult | null
}

export interface SubmitRequest {
  agent_id: string
  caller_role: CallerRole
  caller_club_id: ClubId
  tool_name: string
  arguments: Record<string, unknown>
  idempotency_key?: string | null
}

export interface OutcomeResponse extends Synthetic {
  outcome: OutcomeModel
}

export interface ExecutionMutationResponse extends Synthetic {
  outcome: OutcomeModel
  execution: ExecutionItem
}

export interface KillSwitchMutationResponse extends Synthetic {
  kill_switch: KillSwitchItem
}

export interface BudgetMutationResponse extends Synthetic {
  budget: BudgetItem
}

export interface AuditEntryItem {
  seq: number
  at_ms: number
  event: string
  actor: string
  outcome: string
  reason_code: string
  tool_name: string | null
  club_id: string | null
  subject_id: string | null
  policy_version: string | null
  detail: Record<string, unknown>
}

export interface AuditResponse extends Synthetic {
  total: number
  limit: number
  offset: number
  items: AuditEntryItem[]
}

export interface AuditFilters {
  event: string
  outcome: string
  club_id: ClubId | ''
  tool_name: string
}

export interface ProbeCheck {
  check: string
  ok: boolean
}

export interface ProbeResult {
  probe: string
  proven: boolean
  checks: ProbeCheck[]
}

export interface ControlProofResponse extends Synthetic {
  proven: boolean
  policy_version: string
  policy_fingerprint: string
  git_sha: string
  git_dirty: boolean
  probes: ProbeResult[]
}

export type SessionVerificationState = 'unverified' | 'verified' | 'rejected'

export interface OperatorSession {
  operatorId: string
  credential: string
  role: OperatorRole
  clubId: ClubId
}

export const DEFAULT_AGENTS = ['agent:triage-bot', 'agent:facilities-bot'] as const

export const DEFAULT_OPERATORS: readonly OperatorInfo[] = [
  { operator_id: 'operator:gm-downtown', role: 'club_manager', club_id: 'downtown' },
  { operator_id: 'operator:gm-westside', role: 'club_manager', club_id: 'westside' },
  { operator_id: 'operator:compliance-lead', role: 'corporate_compliance', club_id: 'downtown' },
]
