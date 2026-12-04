import { describe, expect, it } from 'vitest'
import { ApiClientError, SAFE_ERROR_MESSAGES, api } from '../api/client'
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
  it.each([
    [400, 'bad_request'],
    [401, 'operator_authentication_failed'],
    [403, 'operator_not_authorized'],
    [404, 'approval_not_found'],
    [404, 'not_found'],
    [405, 'method_not_allowed'],
    [409, 'approval_approved'],
    [409, 'write_may_be_in_flight'],
    [422, 'invalid_arguments'],
    [503, 'proof_unavailable'],
  ] as const)(
    'maps allowlisted HTTP %i code %s to its fixed safe message without copying server text',
    async (status, code) => {
      mockApi(() => envelope(code, 'Untrusted server detail that must never be shown.', status))
      await expect(api.overview(signal)).rejects.toMatchObject({
        name: 'ApiClientError',
        code,
        message: SAFE_ERROR_MESSAGES[code],
        status,
      })
    },
  )

  it('rejects unrecognized error codes with a fixed generic message without copying untrusted code or message', async () => {
    const echoed = 'icop_UnknownCodeEcho_1234'
    mockApi(() => envelope(`unrecognized_${echoed}`, `Echoed ${echoed} in message`, 422))
    let caught: unknown
    try {
      await api.overview(signal)
    } catch (error) {
      caught = error
    }
    expect(caught).toMatchObject({
      name: 'ApiClientError',
      code: 'api_error',
      message: 'The Control Center API rejected the request (HTTP 422).',
      status: 422,
    })
    expect(JSON.stringify(caught)).not.toContain(echoed)
    expect(String(caught)).not.toContain(echoed)
  })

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

  it('maps a genuine HTTP 500 internal_error envelope to its fixed safe message and network errors to offline', async () => {
    mockApi(() => envelope('internal_error', 'Raw traceback detail.', 500))
    await expect(api.overview(signal)).rejects.toMatchObject({
      name: 'ApiClientError',
      code: 'internal_error',
      status: 500,
      message: SAFE_ERROR_MESSAGES.internal_error,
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
        return envelope('operator_authentication_failed', `Bad key ${session.credential}`, 401)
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
    expect(caught).toMatchObject({
      code: 'operator_authentication_failed',
      message: SAFE_ERROR_MESSAGES.operator_authentication_failed,
      status: 401,
    })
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

  it('never leaks credentials echoed in deferred GET error envelopes in any case or encoding', async () => {
    let resolveResponse!: (res: Response) => void
    const deferred = new Promise<Response>((resolve) => {
      resolveResponse = resolve
    })
    mockApi(() => deferred)

    const pendingGet = api.audit(
      { event: '', outcome: '', club_id: '', tool_name: '' },
      0,
      25,
      signal,
    )
    const secret = 'icop_DeferredSecret+Race/42'
    resolveResponse(
      envelope(
        `leak_${secret}`,
        `Echo ${secret} / ${secret.toUpperCase()} / ${encodeURIComponent(secret)}`,
        503,
      ),
    )

    let caught: unknown
    try {
      await pendingGet
    } catch (error) {
      caught = error
    }
    expect(caught).toMatchObject({
      name: 'ApiClientError',
      code: 'api_error',
      status: 503,
      message: 'The Control Center API rejected the request (HTTP 503).',
    })
    const serialized = JSON.stringify(caught) + String(caught)
    expect(serialized.toLowerCase()).not.toContain(secret.toLowerCase())
    expect(serialized).not.toContain(encodeURIComponent(secret))
  })

  it('fails closed without leaking credentials when server error fields are non-strings', async () => {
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
