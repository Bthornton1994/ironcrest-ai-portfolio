import type {
  Baseline, CaseDetail, CaseFilters, Cases, ErrorEnvelope, EvalResult,
  GateProof, Health, RunSpans, Runs, SeededDefect, TierName,
} from './types'

export class ApiError extends Error {
  constructor(message: string, readonly status: number | null, readonly code: string) {
    super(message)
    this.name = 'ApiError'
  }
}

function isErrorEnvelope(value: unknown): value is ErrorEnvelope {
  if (!value || typeof value !== 'object' || !('synthetic' in value) || value.synthetic !== true ||
      !('error' in value) || !value.error || typeof value.error !== 'object') return false
  return 'code' in value.error && typeof value.error.code === 'string' &&
    'message' in value.error && typeof value.error.message === 'string'
}

const statusMessages: Record<number, string> = {
  404: 'Requested data was not found.',
  409: 'An evaluation is already running.',
  422: 'The request was invalid.',
  503: 'Eval Lab API is unavailable.',
}

async function request<T>(path: string, signal: AbortSignal, init?: RequestInit): Promise<T> {
  let response: Response
  try {
    response = await fetch(`/api/v1${path}`, { ...init, signal })
  } catch (error) {
    if (signal.aborted) throw error
    throw new ApiError('Cannot reach the local Eval Lab API.', null, 'offline')
  }

  const body: unknown = await response.json().catch(() => null)
  if (signal.aborted) signal.throwIfAborted()
  if (isErrorEnvelope(body)) {
    throw new ApiError(body.error.message, response.status, body.error.code)
  }
  // Vite's proxy answers a refused connection with an empty 500; the API itself always sends an envelope.
  if (response.status === 500) {
    throw new ApiError('Cannot reach the local Eval Lab API.', 500, 'offline')
  }
  if (!response.ok) {
    throw new ApiError(
      statusMessages[response.status] ?? `Request failed (HTTP ${response.status}).`,
      response.status,
      'http_error',
    )
  }
  if (!body || typeof body !== 'object' || !('synthetic' in body) || body.synthetic !== true) {
    throw new ApiError('The Eval Lab API returned an invalid response.', response.status, 'invalid_response')
  }
  return body as T
}

export const api = {
  health: (signal: AbortSignal) => request<Health>('/health', signal),
  baseline: (signal: AbortSignal) => request<Baseline>('/baseline', signal),
  gateProof: (signal: AbortSignal) => request<GateProof>('/gate-proof', signal),
  cases: (filters: CaseFilters, offset: number, signal: AbortSignal) => {
    const params = new URLSearchParams({ limit: '50', offset: String(offset) })
    for (const [key, value] of Object.entries(filters)) {
      if (value !== '') params.set(key, String(value))
    }
    return request<Cases>(`/cases?${params}`, signal)
  },
  caseDetail: (caseId: string, tier: TierName, signal: AbortSignal) =>
    request<CaseDetail>(`/cases/${encodeURIComponent(caseId)}?${new URLSearchParams({ tier })}`, signal),
  runs: (signal: AbortSignal) => request<Runs>('/runs', signal),
  spans: (runId: string, caseId: string, offset: number, signal: AbortSignal) => {
    const params = new URLSearchParams({ case_id: caseId, limit: '200', offset: String(offset) })
    return request<RunSpans>(`/runs/${encodeURIComponent(runId)}/spans?${params}`, signal)
  },
  run: (defect: SeededDefect | null, signal: AbortSignal) => request<EvalResult>('/eval/run', signal, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ defect }),
  }),
}
