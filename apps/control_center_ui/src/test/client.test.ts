import { describe, expect, it } from 'vitest'
import { ApiClientError, api, scrubSecret, setActiveSessionCredential } from '../api/client'
import {
  approvedApproval,
  envelope,
  executedOutcome,
  json,
  mockApi,
  overviewFixture,
  pendingApproval,
  succeededExecution,
} from './fixtures'

const signal = new AbortController().signal
const session = {
  operatorId: 'operator:gm-downtown',
  credential: 'icop_test_secret_value_do_not_leak',
}

describe('Control Center API client', () => {
  it.each([401, 403, 404, 409, 422, 503])(
    'preserves code, message, and HTTP %i from error envelopes',
    async (status) => {
      mockApi(() => envelope('sample_code', 'Sample failure.', status))
      await expect(api.overview(signal)).rejects.toMatchObject({
        name: 'ApiClientError',
        code: 'sample_code',
        message: 'Sample failure.',
        status,
      })
    },
  )

  it('rejects responses missing synthetic: true and handles non-JSON proxy errors', async () => {
    mockApi(() => new Response('proxy unavailable', { status: 503 }))
    await expect(api.health(signal)).rejects.toMatchObject({
      name: 'ApiClientError',
      code: 'http_error',
      status: 503,
      message: 'Control Center API is unavailable.',
    })

    mockApi(() => new Response('<html>Vite page</html>', { status: 200 }))
    await expect(api.health(signal)).rejects.toMatchObject({
      name: 'ApiClientError',
      code: 'invalid_response',
      status: 200,
    })

    mockApi(() => json({ status: 'ok', synthetic: false }))
    await expect(api.health(signal)).rejects.toMatchObject({
      name: 'ApiClientError',
      code: 'invalid_response',
      status: 200,
    })
  })

  it.each([
    ['empty', () => new Response(null, { status: 500 })],
    ['plain-text', () => new Response('proxy error', { status: 500 })],
    ['non-envelope JSON', () => new Response('{}', { status: 500 })],
  ])('reports an offline API when proxy returns an %s HTTP 500', async (_, respond) => {
    mockApi(respond)
    await expect(api.overview(signal)).rejects.toMatchObject({
      name: 'ApiClientError',
      code: 'offline',
      status: 500,
      message: 'Cannot reach the local Control Center API.',
    })
  })

  it('preserves a genuine HTTP 500 error envelope and maps network errors to offline', async () => {
    mockApi(() => envelope('internal_error', 'Database locked.', 500))
    await expect(api.overview(signal)).rejects.toMatchObject({
      name: 'ApiClientError',
      code: 'internal_error',
      status: 500,
      message: 'Database locked.',
    })

    mockApi(() => Promise.reject(new TypeError('Failed to fetch')))
    await expect(api.overview(signal)).rejects.toMatchObject({
      name: 'ApiClientError',
      code: 'offline',
      status: null,
      message: 'Cannot reach the local Control Center API.',
    })
  })

  it('sends operator headers and Content-Type on operator mutations and never leaks credentials on error', async () => {
    const fetchMock = mockApi((url) => {
      if (url.pathname.endsWith('/approve')) {
        return json({ synthetic: true, approval: approvedApproval })
      }
      if (url.pathname.endsWith('/deny')) {
        return envelope('operator_authentication_failed', 'Invalid operator credentials.', 401)
      }
      if (url.pathname.includes('/kill-switches/')) {
        return json({ synthetic: true, kill_switch: overviewFixture.kill_switches[1] })
      }
      if (url.pathname.includes('/budgets/')) {
        return json({ synthetic: true, budget: overviewFixture.budgets[1] })
      }
      if (url.pathname.endsWith('/replay') || url.pathname.endsWith('/reconcile')) {
        return json({ synthetic: true, outcome: executedOutcome, execution: succeededExecution })
      }
    })

    await api.approveApproval('apr/01?', 'Approved by GM', session, signal)
    expect(fetchMock).toHaveBeenLastCalledWith('/api/v1/approvals/apr%2F01%3F/approve', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Operator-Id': session.operatorId,
        'X-Operator-Credential': session.credential,
      },
      body: JSON.stringify({ reason: 'Approved by GM' }),
      redirect: 'error',
      signal,
    })

    let caught: unknown
    try {
      await api.denyApproval(pendingApproval.approval_id, 'No', session, signal)
    } catch (error) {
      caught = error
    }
    expect(caught).toBeInstanceOf(ApiClientError)
    expect(JSON.stringify(caught)).not.toContain(session.credential)
    expect(String(caught)).not.toContain(session.credential)

    await api.setKillSwitch('downtown', true, 'Drill', session, signal)
    expect(fetchMock).toHaveBeenLastCalledWith('/api/v1/kill-switches/downtown', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Operator-Id': session.operatorId,
        'X-Operator-Credential': session.credential,
      },
      body: JSON.stringify({ engaged: true, reason: 'Drill' }),
      redirect: 'error',
      signal,
    })

    await api.setBudgetCap('global', 12.5, 'Monthly increase', session, signal)
    expect(fetchMock).toHaveBeenLastCalledWith('/api/v1/budgets/global', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Operator-Id': session.operatorId,
        'X-Operator-Credential': session.credential,
      },
      body: JSON.stringify({ cap_usd: 12.5, reason: 'Monthly increase' }),
      redirect: 'error',
      signal,
    })

    await api.reconcileExecution('exe/01', 'Checked ledger', session, signal)
    expect(fetchMock).toHaveBeenLastCalledWith('/api/v1/executions/exe%2F01/reconcile', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Operator-Id': session.operatorId,
        'X-Operator-Credential': session.credential,
      },
      body: JSON.stringify({ reason: 'Checked ledger' }),
      redirect: 'error',
      signal,
    })

    await api.replayExecution('exe/02', 'Upstream restored', session, signal)
    expect(fetchMock).toHaveBeenLastCalledWith('/api/v1/executions/exe%2F02/replay', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Operator-Id': session.operatorId,
        'X-Operator-Credential': session.credential,
      },
      body: JSON.stringify({ reason: 'Upstream restored' }),
      redirect: 'error',
      signal,
    })
  })

  it('sends Content-Type without operator headers for submitRequest and executeApproval', async () => {
    const fetchMock = mockApi(() => json({ synthetic: true, outcome: executedOutcome }))
    const payload = {
      agent_id: 'agent:triage-bot',
      caller_role: 'club_staff' as const,
      caller_club_id: 'downtown' as const,
      tool_name: 'get_incident',
      arguments: { incident_id: 'INC-1002' },
      idempotency_key: null,
    }

    await api.submitRequest(payload, signal)
    expect(fetchMock).toHaveBeenLastCalledWith('/api/v1/requests/submit', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      redirect: 'error',
      signal,
    })

    await api.executeApproval('apr_01', payload, signal)
    expect(fetchMock).toHaveBeenLastCalledWith('/api/v1/approvals/apr_01/execute', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      redirect: 'error',
      signal,
    })
  })

  it('builds filtered list queries omitting empty filters', async () => {
    const fetchMock = mockApi()
    await api.approvals({ status: 'pending', club_id: '', tool_name: 'create_work_order' }, 25, 25, signal)
    expect(fetchMock).toHaveBeenLastCalledWith(
      '/api/v1/approvals?status=pending&tool_name=create_work_order&limit=25&offset=25',
      { redirect: 'error', signal },
    )

    await api.executions({ status: 'dead_letter', club_id: 'westside' }, 0, 25, signal)
    expect(fetchMock).toHaveBeenLastCalledWith(
      '/api/v1/executions?status=dead_letter&club_id=westside&limit=25&offset=0',
      { redirect: 'error', signal },
    )

    await api.audit(
      { event: 'approval_decided', outcome: '', club_id: 'downtown', tool_name: '' },
      50,
      25,
      signal,
    )
    expect(fetchMock).toHaveBeenLastCalledWith(
      '/api/v1/audit?event=approval_decided&club_id=downtown&limit=25&offset=50',
      { redirect: 'error', signal },
    )
  })

  it('blocks HTTP redirects with redirect: error and fails closed without leaking credentials', async () => {
    const fetchMock = mockApi(() => Promise.reject(new TypeError('unexpected redirect')))
    let caught: unknown
    try {
      await api.setKillSwitch('downtown', true, 'Drill', session, signal)
    } catch (error) {
      caught = error
    }
    expect(fetchMock).toHaveBeenLastCalledWith(
      '/api/v1/kill-switches/downtown',
      expect.objectContaining({ redirect: 'error' }),
    )
    expect(caught).toMatchObject({
      name: 'ApiClientError',
      code: 'redirect_blocked',
      status: null,
    })
    expect(JSON.stringify(caught)).not.toContain(session.credential)
    expect(String(caught)).not.toContain(session.credential)

    mockApi(() => new Response(null, { status: 302, headers: { Location: 'https://evil.invalid' } }))
    await expect(api.setKillSwitch('downtown', true, 'Drill', session, signal)).rejects.toMatchObject({
      name: 'ApiClientError',
      code: 'redirect_blocked',
      status: 302,
    })
  })

  it('scrubs active operator credentials echoed in server error envelopes', async () => {
    mockApi(() =>
      envelope(
        'operator_authentication_failed',
        `Rejected credential ${session.credential} for ${session.operatorId}.`,
        401,
      ),
    )

    let caught: unknown
    try {
      await api.approveApproval(pendingApproval.approval_id, 'Checked', session, signal)
    } catch (error) {
      caught = error
    }
    expect(caught).toBeInstanceOf(ApiClientError)
    const err = caught as ApiClientError
    expect(err.status).toBe(401)
    expect(err.code).toBe('operator_authentication_failed')
    expect(err.message).toContain('[REDACTED]')
    expect(err.message).not.toContain(session.credential)
  })

  it('scrubs the active session credential on unauthenticated GET errors, case variations, outer whitespace, and multiple occurrences', async () => {
    const rawSecret = '  icop_MixedCase+Secret$42  '
    const trimmed = rawSecret.trim()
    setActiveSessionCredential(rawSecret)
    mockApi(() =>
      envelope(
        `err_${trimmed.toUpperCase()}`,
        `Echo 1: ${trimmed}; Echo 2: ${trimmed.toUpperCase()}; Echo 3: ${rawSecret}`,
        503,
      ),
    )

    let caught: unknown
    try {
      await api.audit({ event: '', outcome: '', club_id: '', tool_name: '' }, 0, 25, signal)
    } catch (error) {
      caught = error
    }
    expect(caught).toBeInstanceOf(ApiClientError)
    const err = caught as ApiClientError
    expect(err.status).toBe(503)
    expect(err.code).toBe('err_[REDACTED]')
    expect(err.message).toBe('Echo 1: [REDACTED]; Echo 2: [REDACTED]; Echo 3: [REDACTED]')
    expect(err.message.toLowerCase()).not.toContain(trimmed.toLowerCase())

    expect(scrubSecret('Keep normal text intact.', '   ')).toBe('Keep normal text intact.')
    setActiveSessionCredential(null)
  })

  it('fails closed without leaking credentials when server error fields are non-strings', async () => {
    setActiveSessionCredential(session.credential)
    mockApi(() =>
      json(
        {
          synthetic: true,
          error: {
            code: ['non_string', session.credential],
            message: { leaked: session.credential },
          },
        },
        422,
      ),
    )

    let caught: unknown
    try {
      await api.approvals({ status: '', club_id: '', tool_name: '' }, 0, 25, signal)
    } catch (error) {
      caught = error
    }
    expect(caught).toMatchObject({
      name: 'ApiClientError',
      code: 'http_error',
      status: 422,
      message: 'The request payload was invalid.',
    })
    expect(JSON.stringify(caught)).not.toContain(session.credential)
    expect(String(caught)).not.toContain(session.credential)
  })
})
