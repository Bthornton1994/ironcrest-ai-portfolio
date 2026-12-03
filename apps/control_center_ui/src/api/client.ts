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

let activeSessionCredential: string | null = null

export function setActiveSessionCredential(credential: string | null): void {
  activeSessionCredential = credential && credential.trim() ? credential : null
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

export function scrubSecrets(
  text: string,
  secrets: readonly (string | null | undefined)[],
): string {
  const candidates = new Set<string>()
  for (const raw of secrets) {
    if (!raw) continue
    const trimmed = raw.trim()
    if (!trimmed) continue
    candidates.add(raw)
    candidates.add(trimmed)
    candidates.add(encodeURIComponent(raw))
    candidates.add(encodeURIComponent(trimmed))
  }
  if (candidates.size === 0) return text
  const ordered = [...candidates].sort((a, b) => b.length - a.length)
  const pattern = new RegExp(ordered.map(escapeRegExp).join('|'), 'gi')
  return text.replace(pattern, '[REDACTED]')
}

export function scrubSecret(text: string, secret: string | null | undefined): string {
  return scrubSecrets(text, [secret])
}

function extractCredential(headers: HeadersInit | undefined): string | null {
  if (!headers) return null
  if (headers instanceof Headers) {
    return headers.get('X-Operator-Credential')
  }
  if (Array.isArray(headers)) {
    const match = headers.find(([key]) => key.toLowerCase() === 'x-operator-credential')
    return match ? match[1] : null
  }
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === 'x-operator-credential') return value
  }
  return null
}

async function request<T>(path: string, signal: AbortSignal, init?: RequestInit): Promise<T> {
  const secrets = [extractCredential(init?.headers), activeSessionCredential]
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
    throw new ApiClientError(
      scrubSecrets(body.error.code, secrets),
      scrubSecrets(body.error.message, secrets),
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
      statusMessages[response.status] ?? `Request failed (HTTP ${response.status}).`,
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
