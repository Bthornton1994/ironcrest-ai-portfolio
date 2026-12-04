import type {
  ApprovalFilters,
  ApprovalMutationResponse,
  ApprovalsResponse,
  AuditFilters,
  AuditResponse,
  BudgetMutationResponse,
  ControlProofResponse,
  ErrorEnvelope,
  ExecutionFilters,
  ExecutionMutationResponse,
  ExecutionsResponse,
  HealthResponse,
  KillSwitchMutationResponse,
  OperatorSession,
  OutcomeResponse,
  OverviewResponse,
  ScopeId,
  SubmitRequest,
} from './types'

export type OperatorCredentials = Pick<OperatorSession, 'operatorId' | 'credential'>

export class ApiClientError extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly status: number | null,
  ) {
    super(message)
    this.name = 'ApiClientError'
  }
}

export const SAFE_ERROR_MESSAGES: Readonly<Record<string, string>> = {
  operator_authentication_failed: 'Operator authentication failed.',
  operator_not_authorized: 'Operator is not authorized for this action.',
  tool_not_allowed_for_role: 'This tool is not allowed for the caller role.',
  external_email_forbidden: 'External email is forbidden by policy.',
  resource_out_of_scope: 'Requested resource is outside the caller club scope.',
  restricted_export_forbidden: 'Restricted export is forbidden by policy.',
  no_matching_permit: 'No policy rule permits this request.',
  approval_not_found: 'Approval record was not found.',
  execution_not_found: 'Execution record was not found.',
  unknown_tool: 'Tool is not registered.',
  unknown_agent: 'Agent is not registered.',
  idempotency_conflict: 'Idempotency key conflicts with an existing request.',
  idempotency_key_mismatch: 'Idempotency key does not match the request arguments.',
  approval_binding_mismatch: 'Request does not match the bound approval.',
  approval_expired: 'Approval has expired.',
  approval_pending: 'Approval is still pending operator decision.',
  approval_approved: 'This request was already approved.',
  approval_denied: 'Approval was denied.',
  approval_consumed: 'Approval has already been consumed.',
  policy_version_mismatch: 'Policy version has changed since this record was created.',
  policy_fingerprint_mismatch: 'Policy rules changed since this record was created.',
  kill_switch_global: 'Global kill switch is engaged.',
  kill_switch_club: 'Club kill switch is engaged.',
  budget_exceeded_global: 'Global budget cap has been exceeded.',
  budget_exceeded_club: 'Club budget cap has been exceeded.',
  write_status_unknown: 'Write status is unknown; reconcile before replaying.',
  not_dead_lettered: 'Execution is not in dead-letter state.',
  nothing_to_reconcile: 'Execution does not require reconciliation.',
  write_may_be_in_flight: 'Write may still be in flight; wait for the grace period.',
  execution_changed_concurrently: 'Execution changed concurrently; refresh and retry.',
  records_disagree: 'Control store and back-office records disagree.',
  operator_already_enrolled: 'Operator is already enrolled.',
  invalid_arguments: 'Request arguments failed schema validation.',
  invalid_idempotency_key: 'Idempotency key format is invalid.',
  invalid_scope: 'Target scope is invalid.',
  invalid_reason: 'Reason must be 1 to 280 characters.',
  invalid_budget_cap: 'Budget cap value is invalid.',
  invalid_request: 'The request payload was invalid.',
  bad_request: 'The request could not be accepted. Check the entered values and try again.',
  not_found: 'The requested control center resource was not found.',
  method_not_allowed: 'That HTTP method is not allowed for this endpoint.',
  internal_error: 'The Control Center API encountered an internal error.',
  proof_unavailable: 'Control proof artifact is unavailable.',
  proof_invalid: 'Control proof artifact is invalid.',
  storage_unavailable: 'Control Center storage is unavailable.',
  host_not_allowed: 'Request host is not allowed.',
  origin_not_allowed: 'Request origin is not allowed.',
  payload_too_large: 'Request payload exceeds the maximum allowed size.',
  unsupported_media_type: 'Unsupported media type; JSON is required.',
  cors_rejected: 'Cross-origin request was rejected.',
}

function isErrorEnvelope(value: unknown): value is ErrorEnvelope {
  if (
    !value ||
    typeof value !== 'object' ||
    !('synthetic' in value) ||
    value.synthetic !== true ||
    !('error' in value) ||
    !value.error ||
    typeof value.error !== 'object'
  ) {
    return false
  }
  return (
    'code' in value.error &&
    typeof value.error.code === 'string' &&
    'message' in value.error &&
    typeof value.error.message === 'string'
  )
}

const statusMessages: Record<number, string> = {
  401: 'Operator authentication failed.',
  403: 'Operator is not authorized for this action.',
  404: 'Requested record was not found.',
  409: 'Request conflicts with current control state.',
  422: 'The request payload was invalid.',
  503: 'Control Center API is unavailable.',
}

async function request<T>(path: string, signal: AbortSignal, init?: RequestInit): Promise<T> {
  let response: Response
  try {
    response = await fetch(`/api/v1${path}`, { ...init, redirect: 'error', signal })
  } catch (error) {
    if (signal.aborted) throw error
    if (error instanceof TypeError && /redirect/i.test(error.message)) {
      throw new ApiClientError(
        'redirect_blocked',
        'Redirect responses are blocked by the Control Center client.',
        null,
      )
    }
    throw new ApiClientError('offline', 'Cannot reach the local Control Center API.', null)
  }

  if (response.type === 'opaqueredirect' || (response.status >= 300 && response.status < 400)) {
    throw new ApiClientError(
      'redirect_blocked',
      'Redirect responses are blocked by the Control Center client.',
      response.status || null,
    )
  }

  const body: unknown = await response.json().catch(() => null)
  if (signal.aborted) signal.throwIfAborted()

  if (isErrorEnvelope(body)) {
    const code = body.error.code
    if (Object.prototype.hasOwnProperty.call(SAFE_ERROR_MESSAGES, code)) {
      throw new ApiClientError(code, SAFE_ERROR_MESSAGES[code], response.status)
    }
    throw new ApiClientError(
      'api_error',
      `The Control Center API rejected the request (HTTP ${response.status}).`,
      response.status,
    )
  }
  // Vite's proxy answers a refused connection with an empty 500; the API itself always sends an envelope.
  if (response.status === 500) {
    throw new ApiClientError('offline', 'Cannot reach the local Control Center API.', 500)
  }
  if (!response.ok) {
    throw new ApiClientError(
      'http_error',
      statusMessages[response.status] ??
        `The Control Center API rejected the request (HTTP ${response.status}).`,
      response.status,
    )
  }
  if (!body || typeof body !== 'object' || !('synthetic' in body) || body.synthetic !== true) {
    throw new ApiClientError(
      'invalid_response',
      'The Control Center API returned an invalid response.',
      response.status,
    )
  }
  return body as T
}

function buildQuery(entries: Record<string, string | number>): string {
  const params = new URLSearchParams()
  for (const [key, value] of Object.entries(entries)) {
    if (value !== '') params.set(key, String(value))
  }
  return params.toString()
}

function operatorHeaders(session: OperatorCredentials): Record<string, string> {
  return {
    'Content-Type': 'application/json',
    'X-Operator-Id': session.operatorId,
    'X-Operator-Credential': session.credential,
  }
}

export const api = {
  health: (signal: AbortSignal) => request<HealthResponse>('/health', signal),

  overview: (signal: AbortSignal) => request<OverviewResponse>('/overview', signal),

  approvals: (filters: ApprovalFilters, offset: number, limit: number, signal: AbortSignal) => {
    const query = buildQuery({
      status: filters.status,
      club_id: filters.club_id,
      tool_name: filters.tool_name,
      limit,
      offset,
    })
    return request<ApprovalsResponse>(`/approvals?${query}`, signal)
  },

  approveApproval: (
    approvalId: string,
    reason: string,
    session: OperatorCredentials,
    signal: AbortSignal,
  ) =>
    request<ApprovalMutationResponse>(`/approvals/${encodeURIComponent(approvalId)}/approve`, signal, {
      method: 'POST',
      headers: operatorHeaders(session),
      body: JSON.stringify({ reason }),
    }),

  denyApproval: (
    approvalId: string,
    reason: string,
    session: OperatorCredentials,
    signal: AbortSignal,
  ) =>
    request<ApprovalMutationResponse>(`/approvals/${encodeURIComponent(approvalId)}/deny`, signal, {
      method: 'POST',
      headers: operatorHeaders(session),
      body: JSON.stringify({ reason }),
    }),

  executeApproval: (approvalId: string, payload: SubmitRequest, signal: AbortSignal) =>
    request<OutcomeResponse>(`/approvals/${encodeURIComponent(approvalId)}/execute`, signal, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),

  executions: (filters: ExecutionFilters, offset: number, limit: number, signal: AbortSignal) => {
    const query = buildQuery({
      status: filters.status,
      club_id: filters.club_id,
      limit,
      offset,
    })
    return request<ExecutionsResponse>(`/executions?${query}`, signal)
  },

  replayExecution: (
    executionId: string,
    reason: string,
    session: OperatorCredentials,
    signal: AbortSignal,
  ) =>
    request<ExecutionMutationResponse>(`/executions/${encodeURIComponent(executionId)}/replay`, signal, {
      method: 'POST',
      headers: operatorHeaders(session),
      body: JSON.stringify({ reason }),
    }),

  reconcileExecution: (
    executionId: string,
    reason: string,
    session: OperatorCredentials,
    signal: AbortSignal,
  ) =>
    request<ExecutionMutationResponse>(
      `/executions/${encodeURIComponent(executionId)}/reconcile`,
      signal,
      {
        method: 'POST',
        headers: operatorHeaders(session),
        body: JSON.stringify({ reason }),
      },
    ),

  setKillSwitch: (
    scope: ScopeId,
    engaged: boolean,
    reason: string,
    session: OperatorCredentials,
    signal: AbortSignal,
  ) =>
    request<KillSwitchMutationResponse>(`/kill-switches/${encodeURIComponent(scope)}`, signal, {
      method: 'POST',
      headers: operatorHeaders(session),
      body: JSON.stringify({ engaged, reason }),
    }),

  setBudgetCap: (
    scope: ScopeId,
    capUsd: number,
    reason: string,
    session: OperatorCredentials,
    signal: AbortSignal,
  ) =>
    request<BudgetMutationResponse>(`/budgets/${encodeURIComponent(scope)}`, signal, {
      method: 'POST',
      headers: operatorHeaders(session),
      body: JSON.stringify({ cap_usd: capUsd, reason }),
    }),

  audit: (filters: AuditFilters, offset: number, limit: number, signal: AbortSignal) => {
    const query = buildQuery({
      event: filters.event,
      outcome: filters.outcome,
      club_id: filters.club_id,
      tool_name: filters.tool_name,
      limit,
      offset,
    })
    return request<AuditResponse>(`/audit?${query}`, signal)
  },

  controlProof: (signal: AbortSignal) => request<ControlProofResponse>('/control-proof', signal),

  submitRequest: (payload: SubmitRequest, signal: AbortSignal) =>
    request<OutcomeResponse>('/requests/submit', signal, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
}
