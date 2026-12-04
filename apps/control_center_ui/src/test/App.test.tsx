import { act, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import axe from 'axe-core'
import { describe, expect, it } from 'vitest'
import { App } from '../App'
import { SAFE_ERROR_MESSAGES } from '../api/client'
import '../styles.css'
import {
  POLICY_FINGERPRINT,
  POLICY_VERSION,
  PROBE_NAMES,
  approvalsResponse,
  approvedApproval,
  auditEntries,
  auditResponse,
  deadLetterExecution,
  deniedApproval,
  envelope,
  executedOutcome,
  executionsResponse,
  json,
  mockApi,
  overviewFixture,
  pendingApproval,
  pendingOutcome,
  proofFixture,
  readOutcome,
  refusedOutcome,
  succeededExecution,
  unknownExecution,
} from './fixtures'

function tab(name: string) {
  return screen.getByRole('tab', { name })
}

async function activateOperator(
  user: ReturnType<typeof userEvent.setup>,
  operatorId = 'operator:gm-downtown',
  credential = 'icop_demo_secret_token',
) {
  const sessionBar = screen.getByRole('region', { name: 'Operator session' })
  await user.selectOptions(within(sessionBar).getByLabelText('Operator'), operatorId)
  await user.type(within(sessionBar).getByLabelText('Credential'), credential)
  await user.click(within(sessionBar).getByRole('button', { name: 'Activate Session' }))
}

async function expectAccessible(container: Element, state: string) {
  const results = await axe.run(container, {
    runOnly: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'],
    rules: {
      'color-contrast': { enabled: false },
    },
  })
  expect(results.violations, state).toEqual([])
}

describe('Agent Control Center UI', () => {
  it('renders masthead metadata, KPI strip, kill switches, and budgets', async () => {
    mockApi()
    render(<App />)

    const header = screen.getByRole('banner')
    expect(within(header).getByRole('heading', { level: 1, name: 'Agent Control Center' })).toBeVisible()
    expect(within(header).getByText('SYNTHETIC DATA')).toBeVisible()
    expect(await within(header).findByText(POLICY_VERSION)).toBeVisible()
    const fp = within(header).getByText(POLICY_FINGERPRINT.slice(0, 12))
    expect(fp).toHaveAttribute('title', POLICY_FINGERPRINT)
    expect(within(header).getByText('closed')).toBeVisible()
    expect(within(header).getByText('14/14 Proven')).toBeVisible()

    const metrics = await screen.findByLabelText('Control Center metrics')
    expect(within(metrics).getByText('Pending Approvals').nextElementSibling).toHaveTextContent('2')
    expect(within(metrics).getByText('Unknown Writes').nextElementSibling).toHaveTextContent('1')
    expect(within(metrics).getByText('Dead Letters').nextElementSibling).toHaveTextContent('1')
    expect(within(metrics).getByText('Succeeded').nextElementSibling).toHaveTextContent('4')
    expect(within(metrics).getByText('Back-Office Records').nextElementSibling).toHaveTextContent('4')
    expect(within(metrics).getByText('Audit Entries').nextElementSibling).toHaveTextContent('18')

    const switches = screen.getByRole('table', { name: 'Kill switches' })
    expect(within(switches).getAllByRole('row')).toHaveLength(5)
    expect(within(switches).getByRole('row', { name: /westside.*Engaged/ })).toBeVisible()
    expect(within(switches).getByRole('row', { name: /downtown.*Not engaged/ })).toBeVisible()

    const budgets = screen.getByRole('table', { name: 'Budgets' })
    expect(within(budgets).getAllByRole('row')).toHaveLength(5)
    expect(within(budgets).getByRole('progressbar', { name: 'downtown budget utilization' })).toHaveAttribute(
      'aria-valuenow',
      '25',
    )
    const downtownBudgetRow = within(budgets).getByRole('row', { name: /downtown/ })
    expect(within(downtownBudgetRow).getByText('$2.50')).toBeVisible()
    expect(within(budgets).getByText('$25.00')).toBeVisible()
  })

  it('supports roving tab focus and ArrowLeft/ArrowRight/Home/End keyboard navigation', async () => {
    mockApi()
    const user = userEvent.setup()
    render(<App />)
    await screen.findByRole('table', { name: 'Kill switches' })

    tab('Overview').focus()
    expect(tab('Overview')).toHaveFocus()
    await user.keyboard('{ArrowLeft}')
    expect(tab('Proofs')).toHaveFocus()
    expect(tab('Proofs')).toHaveAttribute('aria-selected', 'true')
    expect(tab('Overview')).toHaveAttribute('tabindex', '-1')

    await user.keyboard('{Home}{ArrowRight}')
    expect(tab('Approvals')).toHaveFocus()
    expect(screen.getByRole('tabpanel', { name: 'Approvals' })).toBeVisible()

    await user.keyboard('{End}{ArrowRight}')
    expect(tab('Overview')).toHaveFocus()
    expect(tab('Overview')).toHaveAttribute('aria-selected', 'true')
  })

  it('keeps operator credentials strictly in memory and never persists to browser storage', async () => {
    mockApi()
    const user = userEvent.setup()
    render(<App />)
    await screen.findByRole('table', { name: 'Kill switches' })

    const sessionBar = screen.getByRole('region', { name: 'Operator session' })
    const credInput = within(sessionBar).getByLabelText('Credential')
    expect(credInput).toHaveAttribute('type', 'password')
    expect(credInput).toHaveAttribute('autocomplete', 'off')
    expect(within(sessionBar).getByText('In memory only')).toBeVisible()

    await user.click(within(sessionBar).getByRole('button', { name: 'Activate Session' }))
    expect(within(sessionBar).getByRole('alert')).toHaveTextContent(
      'Enter an operator credential to activate the session.',
    )
    expect(credInput).toHaveAttribute('aria-invalid', 'true')
    expect(credInput).toHaveAttribute('aria-describedby', 'session-error')
    expect(credInput).toHaveFocus()

    const secret = 'icop_in_memory_only_secret'
    await activateOperator(user, 'operator:compliance-lead', secret)
    expect(within(sessionBar).getByRole('status', { name: 'Session status' })).toHaveTextContent(
      'Credential set (unverified) operator:compliance-lead · corporate compliance · downtown',
    )
    expect(credInput).toHaveValue('')
    expect(window.localStorage.length).toBe(0)
    expect(window.sessionStorage.length).toBe(0)
    expect(document.cookie).toBe('')
    expect(window.location.search).toBe('')

    await user.click(within(sessionBar).getByRole('button', { name: 'Clear Session' }))
    expect(within(sessionBar).getByRole('status', { name: 'Session status' })).toHaveTextContent(
      'No active operator session',
    )
    expect(credInput).toHaveFocus()
  })

  it('toggles kill switches and updates budget caps with operator headers and preserves form state on 403', async () => {
    let switchError = true
    const fetchMock = mockApi((url, init) => {
      if (url.pathname === '/api/v1/kill-switches/downtown' && init?.method === 'POST') {
        if (switchError) {
          return envelope('operator_not_authorized', 'Manager cannot override compliance hold.', 403)
        }
        return json({
          synthetic: true,
          kill_switch: { ...overviewFixture.kill_switches[1], engaged: true, reason: 'Emergency stop' },
        })
      }
      if (url.pathname === '/api/v1/budgets/downtown' && init?.method === 'POST') {
        return json({
          synthetic: true,
          budget: { ...overviewFixture.budgets[1], cap_micro_usd: 15_000_000, remaining_micro_usd: 12_500_000 },
        })
      }
    })
    const user = userEvent.setup()
    render(<App />)
    await screen.findByRole('table', { name: 'Kill switches' })

    const ksReason = screen.getByLabelText('Reason (required) for downtown kill switch')
    await user.type(ksReason, 'Emergency stop')
    await user.click(screen.getByRole('button', { name: 'Engage downtown kill switch' }))
    expect(screen.getByRole('alert')).toHaveTextContent('Activate an operator session')
    expect(ksReason).toHaveValue('Emergency stop')

    await activateOperator(user, 'operator:gm-downtown', 'icop_gm_secret')
    await user.click(screen.getByRole('button', { name: 'Engage downtown kill switch' }))
    expect(await screen.findByRole('alert')).toHaveTextContent(
      SAFE_ERROR_MESSAGES.operator_not_authorized,
    )
    expect(ksReason).toHaveValue('Emergency stop')

    switchError = false
    await user.click(screen.getByRole('button', { name: 'Engage downtown kill switch' }))
    expect(await screen.findByText('Kill switch downtown engaged.')).toBeVisible()
    expect(ksReason).toHaveValue('')
    expect(screen.getByRole('region', { name: 'Operator session' })).toHaveTextContent('Verified')

    const ksCall = fetchMock.mock.calls.find(([path]) => path === '/api/v1/kill-switches/downtown')
    expect(ksCall?.[1]?.headers).toEqual({
      'Content-Type': 'application/json',
      'X-Operator-Id': 'operator:gm-downtown',
      'X-Operator-Credential': 'icop_gm_secret',
    })

    await activateOperator(user, 'operator:compliance-lead', 'icop_comp_secret')
    const capInput = screen.getByLabelText('Cap (USD) for downtown budget')
    await user.clear(capInput)
    await user.type(capInput, '15.00')
    await user.type(
      screen.getByLabelText('Reason (required) for downtown budget cap'),
      'Quarterly increase',
    )
    await user.click(screen.getByRole('button', { name: 'Update cap for downtown budget' }))
    expect(await screen.findByText('Budget cap for downtown updated to $15.00.')).toBeVisible()
    const budgetCall = fetchMock.mock.calls.find(([path]) => path === '/api/v1/budgets/downtown')
    expect(budgetCall?.[1]?.body).toBe(JSON.stringify({ cap_usd: 15, reason: 'Quarterly increase' }))
  })

  it('runs all 4 simulator presets and validates malformed JSON arguments', async () => {
    const fetchMock = mockApi((url, init) => {
      if (url.pathname !== '/api/v1/requests/submit' || init?.method !== 'POST') return
      const body = JSON.parse(String(init.body)) as { tool_name: string }
      if (body.tool_name === 'get_incident') return json({ synthetic: true, outcome: readOutcome })
      if (body.tool_name === 'send_external_email') return json({ synthetic: true, outcome: refusedOutcome })
      return json({ synthetic: true, outcome: pendingOutcome })
    })
    const user = userEvent.setup()
    render(<App />)
    await screen.findByRole('heading', { name: 'Agent Request Simulator' })

    await user.click(screen.getByRole('button', { name: 'Read Incident INC-1002' }))
    await user.click(screen.getByRole('button', { name: 'Submit request' }))
    const outcomePanel = await screen.findByRole('region', { name: 'Simulated Request Outcome' })
    expect(within(outcomePanel).getByText('read_tool_permitted')).toBeVisible()
    expect(within(outcomePanel).getByText(/INC-1002/)).toBeVisible()

    await user.click(screen.getByRole('button', { name: 'Send External Email' }))
    await user.click(screen.getByRole('button', { name: 'Submit request' }))
    const emailOutcomePanel = await screen.findByRole('region', {
      name: 'Simulated Request Outcome',
    })
    expect(within(emailOutcomePanel).getByText('external_email_forbidden')).toBeVisible()

    await user.click(screen.getByRole('button', { name: 'Rate Card Export' }))
    expect(screen.getByLabelText('Tool')).toHaveValue('export_vendor_rate_card')
    expect(screen.getByLabelText('Caller role')).toHaveValue('corporate_compliance')

    await user.click(screen.getByRole('button', { name: 'P1 Urgent Work Order' }))
    await user.click(screen.getByRole('button', { name: 'Submit request' }))
    const workOrderOutcomePanel = await screen.findByRole('region', {
      name: 'Simulated Request Outcome',
    })
    expect(within(workOrderOutcomePanel).getByText(pendingApproval.approval_id)).toBeVisible()

    const argsField = screen.getByLabelText('Arguments (JSON)')
    await user.clear(argsField)
    await user.type(argsField, '{{not valid json')
    await user.click(screen.getByRole('button', { name: 'Submit request' }))
    expect(screen.getByRole('alert')).toHaveTextContent('Arguments must be a valid JSON object.')
    expect(argsField).toHaveAttribute('aria-invalid', 'true')
    expect(argsField).toHaveFocus()
    expect(
      screen.queryByRole('region', { name: 'Simulated Request Outcome' }),
    ).not.toBeInTheDocument()
    expect(fetchMock.mock.calls.filter(([path]) => path === '/api/v1/requests/submit')).toHaveLength(3)
  })

  it('filters approvals, approves/denies with operator headers, and executes approved rows', async () => {
    const fetchMock = mockApi((url, init) => {
      if (url.pathname === '/api/v1/approvals') {
        if (url.searchParams.get('status') === 'denied') {
          return json(approvalsResponse([deniedApproval]))
        }
        return json(approvalsResponse())
      }
      if (url.pathname === `/api/v1/approvals/${pendingApproval.approval_id}/approve` && init?.method === 'POST') {
        return json({ synthetic: true, approval: { ...pendingApproval, status: 'approved' } })
      }
      if (url.pathname === `/api/v1/approvals/${pendingApproval.approval_id}/deny` && init?.method === 'POST') {
        return json({ synthetic: true, approval: { ...pendingApproval, status: 'denied' } })
      }
      if (url.pathname === `/api/v1/approvals/${approvedApproval.approval_id}/execute` && init?.method === 'POST') {
        return json({ synthetic: true, outcome: executedOutcome })
      }
    })
    const user = userEvent.setup()
    render(<App />)
    await activateOperator(user, 'operator:gm-downtown', 'icop_gm_secret')
    await user.click(tab('Approvals'))

    const table = await screen.findByRole('table', { name: 'Approvals' })
    expect(within(table).getAllByRole('row')).toHaveLength(4)

    await user.type(
      screen.getByLabelText(`Reason (required) for ${pendingApproval.approval_id}`),
      'Verified urgent belt slip',
    )
    await user.click(screen.getByRole('button', { name: `Approve ${pendingApproval.approval_id}` }))
    expect(await screen.findByText(`Approval ${pendingApproval.approval_id} approved.`)).toBeVisible()
    expect(screen.getByRole('heading', { level: 2, name: 'Approvals' })).toHaveFocus()

    await user.type(
      screen.getByLabelText(`Reason (required) for ${pendingApproval.approval_id}`),
      'Duplicate ticket',
    )
    await user.click(screen.getByRole('button', { name: `Deny ${pendingApproval.approval_id}` }))
    expect(await screen.findByText(`Approval ${pendingApproval.approval_id} denied.`)).toBeVisible()

    await user.click(
      screen.getByRole('button', { name: `Execute Approved ${approvedApproval.approval_id}` }),
    )
    const outcome = await screen.findByRole('region', { name: 'Approval Execution Outcome' })
    expect(within(outcome).getByRole('heading', { level: 3, name: 'Approval Execution Outcome' })).toBeVisible()
    expect(within(outcome).getByText('written_once')).toBeVisible()
    expect(within(outcome).getByText(/WO-0001/)).toBeVisible()

    const execCall = fetchMock.mock.calls.find(
      ([path]) => path === `/api/v1/approvals/${approvedApproval.approval_id}/execute`,
    )
    expect(JSON.parse(String(execCall?.[1]?.body))).toEqual({
      agent_id: approvedApproval.agent_id,
      caller_role: approvedApproval.caller_role,
      caller_club_id: approvedApproval.caller_club_id,
      tool_name: approvedApproval.tool_name,
      arguments: approvedApproval.arguments_redacted,
      idempotency_key: approvedApproval.idempotency_key,
    })

    const panel = screen.getByRole('tabpanel', { name: 'Approvals' })
    await user.selectOptions(within(panel).getByLabelText('Status'), 'denied')
    expect(await within(panel).findByText('Out of cycle')).toBeVisible()
  })

  it('reconciles unknown executions, replays dead letters, and handles 409 conflict without losing input', async () => {
    let reconcileConflict = true
    const fetchMock = mockApi((url, init) => {
      if (url.pathname === '/api/v1/executions' && url.searchParams.get('status') === 'succeeded') {
        return json(executionsResponse([succeededExecution]))
      }
      if (url.pathname === `/api/v1/executions/${unknownExecution.execution_id}/reconcile` && init?.method === 'POST') {
        if (reconcileConflict) {
          return envelope('write_may_be_in_flight', 'Wait for reconciliation grace period.', 409)
        }
        return json({
          synthetic: true,
          outcome: executedOutcome,
          execution: { ...unknownExecution, status: 'succeeded', result: succeededExecution.result },
        })
      }
      if (url.pathname === `/api/v1/executions/${deadLetterExecution.execution_id}/replay` && init?.method === 'POST') {
        return json({
          synthetic: true,
          outcome: executedOutcome,
          execution: { ...deadLetterExecution, status: 'succeeded', attempts: 2, result: succeededExecution.result },
        })
      }
    })
    const user = userEvent.setup()
    render(<App />)
    await activateOperator(user, 'operator:gm-downtown', 'icop_gm_secret')
    await user.click(tab('Executions'))

    const table = await screen.findByRole('table', { name: 'Executions' })
    expect(within(table).getByText('WO-0001')).toBeVisible()

    const unknownReason = screen.getByLabelText(`Reason (required) for ${unknownExecution.execution_id}`)
    await user.type(unknownReason, 'Verified back office')
    const overviewCallsBeforeConflict = fetchMock.mock.calls.filter(
      ([path]) => path === '/api/v1/overview',
    ).length
    await user.click(screen.getByRole('button', { name: `Reconcile ${unknownExecution.execution_id}` }))
    expect(await screen.findByRole('alert')).toHaveTextContent(
      SAFE_ERROR_MESSAGES.write_may_be_in_flight,
    )
    expect(unknownReason).toHaveValue('Verified back office')
    expect(
      fetchMock.mock.calls.filter(([path]) => path === '/api/v1/overview').length,
    ).toBeGreaterThan(overviewCallsBeforeConflict)

    reconcileConflict = false
    await user.click(screen.getByRole('button', { name: `Reconcile ${unknownExecution.execution_id}` }))
    const outcome = await screen.findByRole('region', { name: 'Execution Action Outcome' })
    expect(within(outcome).getByRole('heading', { level: 3, name: 'Execution Action Outcome' })).toBeVisible()
    expect(within(outcome).getByText('written_once')).toBeVisible()

    await user.type(
      screen.getByLabelText(`Reason (required) for ${deadLetterExecution.execution_id}`),
      'Upstream recovered',
    )
    await user.click(screen.getByRole('button', { name: `Replay ${deadLetterExecution.execution_id}` }))
    expect(
      await screen.findByText(`Execution ${deadLetterExecution.execution_id} replayed: executed.`),
    ).toBeVisible()

    const replayCall = fetchMock.mock.calls.find(
      ([path]) => path === `/api/v1/executions/${deadLetterExecution.execution_id}/replay`,
    )
    expect(replayCall?.[1]?.headers).toEqual({
      'Content-Type': 'application/json',
      'X-Operator-Id': 'operator:gm-downtown',
      'X-Operator-Credential': 'icop_gm_secret',
    })

    const panel = screen.getByRole('tabpanel', { name: 'Executions' })
    await user.selectOptions(within(panel).getByLabelText('Status'), 'succeeded')
    expect(await within(panel).findByText('1 execution')).toBeVisible()
  })

  it('filters and paginates audit entries and expands detail JSON', async () => {
    const fetchMock = mockApi((url) => {
      if (url.pathname !== '/api/v1/audit') return
      const offset = Number(url.searchParams.get('offset') ?? '0')
      if (url.searchParams.get('event') === 'approval_requested') {
        return json(auditResponse([auditEntries[0]], { total: 30, limit: 25, offset }))
      }
      return json(auditResponse(auditEntries, { total: 30, limit: 25, offset }))
    })
    const user = userEvent.setup()
    render(<App />)
    await user.click(tab('Audit'))

    const panel = screen.getByRole('tabpanel', { name: 'Audit' })
    expect(await within(panel).findByText('1–25 of 30 audit entries')).toBeVisible()
    await user.click(within(panel).getByRole('button', { name: 'Next' }))
    expect(await within(panel).findByText('26–30 of 30 audit entries')).toBeVisible()

    await user.selectOptions(within(panel).getByLabelText('Event'), 'approval_requested')
    expect(await within(panel).findByText('1–25 of 30 audit entries')).toBeVisible()
    await user.click(within(panel).getByText('JSON'))
    expect(within(panel).getByText(/DT-TREADMILL-01/)).toBeVisible()

    const auditCalls = fetchMock.mock.calls
      .map(([path]) => new URL(path, 'http://localhost'))
      .filter((url) => url.pathname === '/api/v1/audit')
    expect(auditCalls.at(-1)?.searchParams.get('event')).toBe('approval_requested')
    expect(auditCalls.at(-1)?.searchParams.get('offset')).toBe('0')
  })

  it('renders all 14 control probes and recovers cleanly from 503 proof_unavailable', async () => {
    let proofAvailable = false
    mockApi((url) => {
      if (url.pathname === '/api/v1/control-proof' && !proofAvailable) {
        return envelope('proof_unavailable', 'Control proof artifact has not been generated.', 503)
      }
    })
    const user = userEvent.setup()
    render(<App />)

    const header = screen.getByRole('banner')
    expect(await within(header).findByText('Unavailable')).toBeVisible()

    await user.click(tab('Proofs'))
    const panel = screen.getByRole('tabpanel', { name: 'Proofs' })
    expect(await within(panel).findByRole('alert')).toHaveTextContent(
      SAFE_ERROR_MESSAGES.proof_unavailable,
    )

    proofAvailable = true
    await user.click(within(panel).getByRole('button', { name: 'Retry control proofs' }))
    const table = await within(panel).findByRole('table', { name: 'Control probes' })
    expect(within(table).getAllByRole('row')).toHaveLength(15)
    for (const probe of PROBE_NAMES) {
      expect(within(table).getByRole('rowheader', { name: probe })).toBeVisible()
    }
    expect(within(header).getByText('14/14 Proven')).toBeVisible()
  })

  it('renders untrusted API strings as inert text with no HTML injection', async () => {
    const markup = '<img src=x onerror="window.pwn=1"><script>window.pwn=1</script>'
    mockApi((url) => {
      if (url.pathname === '/api/v1/approvals') {
        return json(
          approvalsResponse([
            { ...pendingApproval, arguments_redacted: { summary: markup } },
          ]),
        )
      }
      if (url.pathname === '/api/v1/control-proof') {
        return json({
          ...proofFixture,
          probes: [{ probe: markup, proven: true, checks: [{ check: markup, ok: true }] }],
        })
      }
    })
    const user = userEvent.setup()
    const { container } = render(<App />)

    await user.click(tab('Approvals'))
    expect(await screen.findByText(`summary=${markup}`)).toBeVisible()

    await user.click(tab('Proofs'))
    expect(await screen.findByRole('rowheader', { name: markup })).toBeVisible()
    expect(container.querySelector('img, script, [onerror]')).toBeNull()
  })

  it('passes axe-core WCAG 2.2 AA checks across all 5 tabs with populated data', async () => {
    mockApi((url, init) => {
      if (url.pathname === '/api/v1/requests/submit' && init?.method === 'POST') {
        return json({ synthetic: true, outcome: readOutcome })
      }
    })
    const user = userEvent.setup()
    const { container } = render(<App />)

    await screen.findByRole('table', { name: 'Kill switches' })
    await activateOperator(user)

    await user.click(screen.getByRole('button', { name: 'Read Incident INC-1002' }))
    await user.click(screen.getByRole('button', { name: 'Submit request' }))
    await screen.findByRole('region', { name: 'Simulated Request Outcome' })
    await expectAccessible(container, 'Overview tab')

    await user.click(tab('Approvals'))
    await screen.findByRole('table', { name: 'Approvals' })
    await expectAccessible(container, 'Approvals tab')

    await user.click(tab('Executions'))
    await screen.findByRole('table', { name: 'Executions' })
    await expectAccessible(container, 'Executions tab')

    await user.click(tab('Audit'))
    await screen.findByRole('table', { name: 'Audit log' })
    await expectAccessible(container, 'Audit tab')

    await user.click(tab('Proofs'))
    await screen.findByRole('table', { name: 'Control probes' })
    await expectAccessible(container, 'Proofs tab')
  }, 20_000)

  it('passes axe-core checks in loading, error, and empty states', async () => {
    mockApi(() => new Promise<Response>(() => {}))
    const loading = render(<App />)
    expect(screen.getByText('Loading overview…')).toBeVisible()
    await expectAccessible(loading.container, 'loading overview')
    loading.unmount()

    mockApi(() => new Response(null, { status: 500 }))
    const failed = render(<App />)
    await screen.findByRole('button', { name: 'Retry overview' })
    await expectAccessible(failed.container, 'failed overview')
    failed.unmount()

    mockApi((url) => {
      if (url.pathname === '/api/v1/approvals') return json(approvalsResponse([]))
    })
    const user = userEvent.setup()
    const empty = render(<App />)
    await user.click(tab('Approvals'))
    await screen.findByText('0 matching approvals.')
    await expectAccessible(empty.container, 'empty approvals')
  }, 15_000)

  it('preserves full micro-USD precision on sub-cent budget caps when updating with only a reason', async () => {
    const subCentOverview = {
      ...overviewFixture,
      budgets: overviewFixture.budgets.map((item) =>
        item.scope === 'downtown'
          ? {
              ...item,
              cap_micro_usd: 1_000,
              spent_micro_usd: 500,
              remaining_micro_usd: 500,
              utilization_pct: 50,
            }
          : item.scope === 'harbor'
            ? {
                ...item,
                cap_micro_usd: 1,
                spent_micro_usd: 0,
                remaining_micro_usd: 1,
                utilization_pct: 0,
              }
            : item,
      ),
    }
    const fetchMock = mockApi((url, init) => {
      if (url.pathname === '/api/v1/overview') return json(subCentOverview)
      if (url.pathname === '/api/v1/budgets/downtown' && init?.method === 'POST') {
        return json({ synthetic: true, budget: subCentOverview.budgets[1] })
      }
    })
    const user = userEvent.setup()
    render(<App />)

    const budgets = await screen.findByRole('table', { name: 'Budgets' })
    const downtownRow = within(budgets).getByRole('row', { name: /downtown/ })
    expect(within(downtownRow).getByText('$0.001')).toBeVisible()
    expect(within(budgets).getByLabelText('Cap (USD) for downtown budget')).toHaveValue(0.001)
    expect(within(budgets).getByLabelText('Cap (USD) for harbor budget')).toHaveValue(0.000001)

    await activateOperator(user, 'operator:compliance-lead', 'icop_comp_secret')
    await user.type(
      screen.getByLabelText('Reason (required) for downtown budget cap'),
      'Keep sub-cent cap',
    )
    await user.click(screen.getByRole('button', { name: 'Update cap for downtown budget' }))

    expect(await screen.findByText('Budget cap for downtown updated to $0.001.')).toBeVisible()
    const budgetCall = fetchMock.mock.calls.find(([path]) => path === '/api/v1/budgets/downtown')
    expect(JSON.parse(String(budgetCall?.[1]?.body))).toEqual({
      cap_usd: 0.001,
      reason: 'Keep sub-cent cap',
    })
  })

  it('recovers cleanly to the prior page when approving the lone item on the last approvals page', async () => {
    let approved = false
    const pageOneItem = {
      ...pendingApproval,
      approval_id: 'apr_00000000000000000000000000000011',
    }
    const pageTwoItem = {
      ...pendingApproval,
      approval_id: 'apr_00000000000000000000000000000026',
    }
    mockApi((url, init) => {
      if (url.pathname === '/api/v1/approvals') {
        const offset = Number(url.searchParams.get('offset') ?? '0')
        if (!approved) {
          return json(
            approvalsResponse(offset >= 25 ? [pageTwoItem] : [pageOneItem], {
              total: 26,
              limit: 25,
              offset,
            }),
          )
        }
        return json(
          approvalsResponse(offset >= 25 ? [] : [pageOneItem], {
            total: 25,
            limit: 25,
            offset,
          }),
        )
      }
      if (url.pathname === `/api/v1/approvals/${pageTwoItem.approval_id}/approve` && init?.method === 'POST') {
        approved = true
        return json({ synthetic: true, approval: { ...pageTwoItem, status: 'approved' } })
      }
    })

    const user = userEvent.setup()
    render(<App />)
    await activateOperator(user, 'operator:gm-downtown', 'icop_gm_secret')
    await user.click(tab('Approvals'))

    const panel = screen.getByRole('tabpanel', { name: 'Approvals' })
    expect(await within(panel).findByText(pageOneItem.approval_id)).toBeVisible()
    await user.click(within(panel).getByRole('button', { name: 'Next' }))
    expect(await within(panel).findByText(pageTwoItem.approval_id)).toBeVisible()

    await user.type(
      within(panel).getByLabelText(`Reason (required) for ${pageTwoItem.approval_id}`),
      'Last item approved',
    )
    await user.click(within(panel).getByRole('button', { name: `Approve ${pageTwoItem.approval_id}` }))

    expect(await within(panel).findByText(pageOneItem.approval_id)).toBeVisible()
    expect(within(panel).queryByText(pageTwoItem.approval_id)).not.toBeInTheDocument()
  })

  it('recovers cleanly to the prior page when replaying the lone item on the last executions page', async () => {
    let replayed = false
    const pageOneExec = {
      ...deadLetterExecution,
      execution_id: 'exe_00000000000000000000000000000011',
    }
    const pageTwoExec = {
      ...deadLetterExecution,
      execution_id: 'exe_00000000000000000000000000000026',
    }
    mockApi((url, init) => {
      if (url.pathname === '/api/v1/executions') {
        const offset = Number(url.searchParams.get('offset') ?? '0')
        if (!replayed) {
          return json(
            executionsResponse(offset >= 25 ? [pageTwoExec] : [pageOneExec], {
              total: 26,
              limit: 25,
              offset,
            }),
          )
        }
        return json(
          executionsResponse(offset >= 25 ? [] : [pageOneExec], {
            total: 25,
            limit: 25,
            offset,
          }),
        )
      }
      if (url.pathname === `/api/v1/executions/${pageTwoExec.execution_id}/replay` && init?.method === 'POST') {
        replayed = true
        return json({
          synthetic: true,
          outcome: executedOutcome,
          execution: { ...pageTwoExec, status: 'succeeded', result: succeededExecution.result },
        })
      }
    })

    const user = userEvent.setup()
    render(<App />)
    await activateOperator(user, 'operator:gm-downtown', 'icop_gm_secret')
    await user.click(tab('Executions'))

    const panel = screen.getByRole('tabpanel', { name: 'Executions' })
    expect(await within(panel).findByText(pageOneExec.execution_id)).toBeVisible()
    await user.click(within(panel).getByRole('button', { name: 'Next' }))
    expect(await within(panel).findByText(pageTwoExec.execution_id)).toBeVisible()

    await user.type(
      within(panel).getByLabelText(`Reason (required) for ${pageTwoExec.execution_id}`),
      'Replay last page item',
    )
    await user.click(within(panel).getByRole('button', { name: `Replay ${pageTwoExec.execution_id}` }))

    expect(await within(panel).findByText(pageOneExec.execution_id)).toBeVisible()
    expect(within(panel).queryByText(pageTwoExec.execution_id)).not.toBeInTheDocument()
  })

  it('displays only fixed safe messages when the server echoes operator credentials in error envelopes', async () => {
    const leakedSecret = 'icop_echoed_secret_9999'
    mockApi((url, init) => {
      if (url.pathname === '/api/v1/kill-switches/downtown' && init?.method === 'POST') {
        return envelope(
          'operator_authentication_failed',
          `Invalid credential: ${leakedSecret}`,
          401,
        )
      }
      if (url.pathname === '/api/v1/approvals') {
        return envelope(
          `unknown_${leakedSecret}`,
          `Backend failure echoing ${leakedSecret} and ${leakedSecret.toUpperCase()}`,
          503,
        )
      }
    })
    const user = userEvent.setup()
    render(<App />)
    await screen.findByRole('table', { name: 'Kill switches' })

    await activateOperator(user, 'operator:gm-downtown', leakedSecret)
    await user.type(screen.getByLabelText('Reason (required) for downtown kill switch'), 'Drill')
    await user.click(screen.getByRole('button', { name: 'Engage downtown kill switch' }))

    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent(SAFE_ERROR_MESSAGES.operator_authentication_failed)
    expect(alert.textContent?.toLowerCase()).not.toContain(leakedSecret.toLowerCase())
    const sessionBar = screen.getByRole('region', { name: 'Operator session' })
    expect(sessionBar).toHaveTextContent('Credential rejected')
    const credInput = within(sessionBar).getByLabelText('Credential')
    expect(credInput).toHaveAttribute('aria-invalid', 'true')
    expect(credInput).toHaveAttribute('aria-describedby', 'operator-session-status')
    expect(credInput).toHaveAccessibleDescription(/Credential rejected/)
    // Browsers describe with a label instead of the text, which the matcher above does not reproduce.
    expect(document.getElementById('operator-session-status')).not.toHaveAttribute('aria-label')

    await user.click(tab('Approvals'))
    const approvalsPanel = screen.getByRole('tabpanel', { name: 'Approvals' })
    const approvalsAlert = await within(approvalsPanel).findByRole('alert')
    expect(approvalsAlert).toHaveTextContent(
      'The Control Center API rejected the request (HTTP 503).',
    )
    expect(approvalsAlert.textContent?.toLowerCase()).not.toContain(leakedSecret.toLowerCase())
  })

  it('never leaks credentials across a deferred GET that starts before session activation and resolves before session clear', async () => {
    let resolveAudit!: (response: Response) => void
    const deferredAudit = new Promise<Response>((resolve) => {
      resolveAudit = resolve
    })
    mockApi((url) => {
      if (url.pathname === '/api/v1/audit') return deferredAudit
    })

    const user = userEvent.setup()
    render(<App />)
    await screen.findByRole('table', { name: 'Kill switches' })

    // 1. Start GET /api/v1/audit while NO operator session is active.
    await user.click(tab('Audit'))
    const auditPanel = screen.getByRole('tabpanel', { name: 'Audit' })
    expect(within(auditPanel).getByRole('status')).toHaveTextContent('Loading audit log…')

    // 2. Activate an operator session while GET /api/v1/audit is still in flight.
    const racedSecret = 'icop_DeferredRaceSecret_9911'
    await activateOperator(user, 'operator:gm-downtown', racedSecret)

    // 3. Resolve the deferred GET with an error envelope echoing the credential in both code and message.
    await act(async () => {
      resolveAudit(
        envelope(
          `audit_err_${racedSecret}`,
          `Server echoed ${racedSecret} and ${racedSecret.toUpperCase()}`,
          503,
        ),
      )
    })

    const auditAlert = await within(auditPanel).findByRole('alert')
    expect(auditAlert).toHaveTextContent('The Control Center API rejected the request (HTTP 503).')
    expect(auditAlert.textContent?.toLowerCase()).not.toContain(racedSecret.toLowerCase())

    // 4. Clear the operator session and verify the stored/rendered alert still never leaks the credential.
    const sessionBar = screen.getByRole('region', { name: 'Operator session' })
    await user.click(within(sessionBar).getByRole('button', { name: 'Clear Session' }))
    expect(within(sessionBar).getByRole('status', { name: 'Session status' })).toHaveTextContent(
      'No active operator session',
    )
    expect(within(auditPanel).getByRole('alert')).toHaveTextContent(
      'The Control Center API rejected the request (HTTP 503).',
    )
    expect(within(auditPanel).getByRole('alert').textContent?.toLowerCase()).not.toContain(
      racedSecret.toLowerCase(),
    )
  })

  it('displays failed probe count as total minus proven (1/14 Failed) and exposes full fingerprints via disclosure', async () => {
    const oneFailedProof = {
      ...proofFixture,
      proven: false,
      probes: proofFixture.probes.map((probe, idx) =>
        idx === 0
          ? { ...probe, proven: false, checks: [{ check: 'failed check', ok: false }] }
          : probe,
      ),
    }
    mockApi((url) => {
      if (url.pathname === '/api/v1/control-proof') return json(oneFailedProof)
    })
    const user = userEvent.setup()
    render(<App />)

    const header = screen.getByRole('banner')
    expect(await within(header).findByText('1/14 Failed')).toBeVisible()
    expect(within(header).queryByText('13/14 Failed')).not.toBeInTheDocument()

    await user.click(within(header).getByText(POLICY_FINGERPRINT.slice(0, 12)))
    expect(within(header).getByText(POLICY_FINGERPRINT)).toBeVisible()

    await user.click(tab('Proofs'))
    const panel = screen.getByRole('tabpanel', { name: 'Proofs' })
    expect(await within(panel).findByText('1/14 Failed')).toBeVisible()
    await user.click(within(panel).getByText(POLICY_FINGERPRINT.slice(0, 12)))
    expect(within(panel).getByText(POLICY_FINGERPRINT)).toBeVisible()
  })

  it('keeps separate action and list status regions so prior actions do not silence list counts', async () => {
    mockApi((url, init) => {
      if (url.pathname === `/api/v1/approvals/${pendingApproval.approval_id}/approve` && init?.method === 'POST') {
        return json({ synthetic: true, approval: { ...pendingApproval, status: 'approved' } })
      }
      if (url.pathname === '/api/v1/approvals') {
        if (url.searchParams.get('status') === 'denied') {
          return json(approvalsResponse([deniedApproval]))
        }
        return json(approvalsResponse())
      }
    })
    const user = userEvent.setup()
    render(<App />)
    await activateOperator(user)
    await user.click(tab('Approvals'))

    const panel = screen.getByRole('tabpanel', { name: 'Approvals' })
    await within(panel).findByRole('table', { name: 'Approvals' })
    await user.type(
      within(panel).getByLabelText(`Reason (required) for ${pendingApproval.approval_id}`),
      'Approved cleanly',
    )
    await user.click(within(panel).getByRole('button', { name: `Approve ${pendingApproval.approval_id}` }))

    expect(await within(panel).findByText(`Approval ${pendingApproval.approval_id} approved.`)).toBeVisible()
    const statuses = within(panel).getAllByRole('status')
    expect(statuses).toHaveLength(2)
    expect(statuses[0]).toHaveTextContent(`Approval ${pendingApproval.approval_id} approved.`)
    expect(statuses[1]).toHaveTextContent('3 approvals')
  })

  it('keeps pagination controls mounted and preserves focus on Next while the next page loads', async () => {
    let resolvePageTwo!: (response: Response) => void
    const deferredPageTwo = new Promise<Response>((resolve) => {
      resolvePageTwo = resolve
    })
    mockApi((url) => {
      if (url.pathname !== '/api/v1/audit') return
      const offset = Number(url.searchParams.get('offset') ?? '0')
      if (offset >= 25) return deferredPageTwo
      return json(auditResponse(auditEntries, { total: 30, limit: 25, offset: 0 }))
    })
    const user = userEvent.setup()
    render(<App />)
    await user.click(tab('Audit'))

    const panel = screen.getByRole('tabpanel', { name: 'Audit' })
    expect(await within(panel).findByText('1–25 of 30 audit entries')).toBeVisible()
    const nextButton = within(panel).getByRole('button', { name: 'Next' })
    nextButton.focus()
    await user.click(nextButton)

    // Pager stays mounted during load and Next keeps focus with aria-disabled="true"
    expect(within(panel).getByRole('button', { name: 'Next' })).toBe(nextButton)
    expect(nextButton).toHaveFocus()
    expect(nextButton).toHaveAttribute('aria-disabled', 'true')
    expect(within(panel).getByRole('status')).toHaveTextContent('Loading audit log…')

    await act(async () => {
      resolvePageTwo(json(auditResponse([auditEntries[0]], { total: 30, limit: 25, offset: 25 })))
    })
    expect(await within(panel).findByText('26–30 of 30 audit entries')).toBeVisible()
    expect(nextButton).toHaveFocus()
  })

  it('clears stale outcomes when a subsequent action fails and refreshes on Refresh button or 409 conflict', async () => {
    let execCount = 0
    const fetchMock = mockApi((url, init) => {
      if (url.pathname === `/api/v1/approvals/${approvedApproval.approval_id}/execute` && init?.method === 'POST') {
        execCount += 1
        if (execCount === 1) return json({ synthetic: true, outcome: executedOutcome })
        return envelope('approval_approved', 'Already approved.', 409)
      }
    })
    const user = userEvent.setup()
    render(<App />)
    await activateOperator(user, 'operator:gm-downtown', 'icop_keep_session')
    await user.click(tab('Approvals'))

    const panel = screen.getByRole('tabpanel', { name: 'Approvals' })
    await within(panel).findByRole('table', { name: 'Approvals' })

    const execBtn = within(panel).getByRole('button', {
      name: `Execute Approved ${approvedApproval.approval_id}`,
    })
    await user.click(execBtn)
    expect(await within(panel).findByRole('region', { name: 'Approval Execution Outcome' })).toBeVisible()

    const callsBefore409 = fetchMock.mock.calls.filter(([path]) => path === '/api/v1/overview').length
    await user.click(execBtn)
    expect(await within(panel).findByRole('alert')).toHaveTextContent(
      SAFE_ERROR_MESSAGES.approval_approved,
    )
    expect(
      within(panel).queryByRole('region', { name: 'Approval Execution Outcome' }),
    ).not.toBeInTheDocument()
    expect(
      fetchMock.mock.calls.filter(([path]) => path === '/api/v1/overview').length,
    ).toBeGreaterThan(callsBefore409)

    // Manual Refresh reloads data without clearing the in-memory session and announces Updated UTC time
    const callsBeforeManual = fetchMock.mock.calls.filter(
      ([path]) => path === '/api/v1/overview',
    ).length
    await user.click(screen.getByRole('button', { name: 'Refresh' }))
    expect(
      fetchMock.mock.calls.filter(([path]) => path === '/api/v1/overview').length,
    ).toBeGreaterThan(callsBeforeManual)
    expect(await screen.findByText(/Updated \d{2}:\d{2}:\d{2} UTC/)).toBeVisible()
    expect(screen.getByRole('region', { name: 'Operator session' })).toHaveTextContent(
      'operator:gm-downtown',
    )
  })

  it('clears the saved budget cap draft after a successful save so refreshed server values are not overwritten', async () => {
    let serverCapMicro = 10_000_000
    const fetchMock = mockApi((url, init) => {
      if (url.pathname === '/api/v1/overview') {
        return json({
          ...overviewFixture,
          budgets: overviewFixture.budgets.map((item) =>
            item.scope === 'downtown' ? { ...item, cap_micro_usd: serverCapMicro } : item,
          ),
        })
      }
      if (url.pathname === '/api/v1/budgets/downtown' && init?.method === 'POST') {
        const body = JSON.parse(String(init.body)) as { cap_usd: number }
        const savedMicro = Math.round(body.cap_usd * 1_000_000)
        // Simulate another compliance change raising the cap on the next refresh
        serverCapMicro = savedMicro === 15_000_000 ? 20_000_000 : savedMicro
        return json({
          synthetic: true,
          budget: { ...overviewFixture.budgets[1], cap_micro_usd: savedMicro },
        })
      }
    })

    const user = userEvent.setup()
    render(<App />)
    await screen.findByRole('table', { name: 'Budgets' })
    await activateOperator(user, 'operator:compliance-lead', 'icop_comp_secret')

    const capInput = screen.getByLabelText('Cap (USD) for downtown budget')
    await user.clear(capInput)
    await user.type(capInput, '15.00')
    await user.type(screen.getByLabelText('Reason (required) for downtown budget cap'), 'First save')
    await user.click(screen.getByRole('button', { name: 'Update cap for downtown budget' }))

    expect(await screen.findByText('Budget cap for downtown updated to $15.00.')).toBeVisible()
    // After refresh, input reflects the new server value (20.00), not stale 15.00 draft
    expect(await screen.findByDisplayValue('20.00')).toBe(capInput)

    await user.type(screen.getByLabelText('Reason (required) for downtown budget cap'), 'Second save')
    await user.click(screen.getByRole('button', { name: 'Update cap for downtown budget' }))
    expect(await screen.findByText('Budget cap for downtown updated to $20.00.')).toBeVisible()

    const budgetCalls = fetchMock.mock.calls.filter(([path]) => path === '/api/v1/budgets/downtown')
    expect(JSON.parse(String(budgetCalls.at(-1)?.[1]?.body))).toEqual({
      cap_usd: 20,
      reason: 'Second save',
    })
  })

  it('ignores late verification results from a prior session generation after switching operators', async () => {
    let resolveKillSwitch!: (response: Response) => void
    let resolveApprove!: (response: Response) => void
    const deferredKillSwitch = new Promise<Response>((resolve) => {
      resolveKillSwitch = resolve
    })
    const deferredApprove = new Promise<Response>((resolve) => {
      resolveApprove = resolve
    })

    mockApi((url, init) => {
      if (url.pathname === '/api/v1/kill-switches/downtown' && init?.method === 'POST') {
        return deferredKillSwitch
      }
      if (
        url.pathname === `/api/v1/approvals/${pendingApproval.approval_id}/approve` &&
        init?.method === 'POST'
      ) {
        return deferredApprove
      }
    })

    const user = userEvent.setup()
    render(<App />)
    await screen.findByRole('table', { name: 'Kill switches' })

    const sessionBar = screen.getByRole('region', { name: 'Operator session' })

    // (a) Session A starts kill switch, user switches to Session B before A succeeds
    await activateOperator(user, 'operator:gm-downtown', 'icop_session_a')
    await user.type(screen.getByLabelText('Reason (required) for downtown kill switch'), 'Drill A')
    await user.click(screen.getByRole('button', { name: 'Engage downtown kill switch' }))

    await activateOperator(user, 'operator:gm-westside', 'icop_session_b')
    expect(sessionBar).toHaveTextContent('Credential set (unverified)')

    await act(async () => {
      resolveKillSwitch(
        json({
          synthetic: true,
          kill_switch: { ...overviewFixture.kill_switches[1], engaged: true, reason: 'Drill A' },
        }),
      )
    })

    expect(sessionBar).toHaveTextContent('Credential set (unverified) operator:gm-westside')
    expect(sessionBar).not.toHaveTextContent('Verified')
    expect(screen.queryByText('Kill switch downtown engaged.')).not.toBeInTheDocument()

    // (b) Session B starts approval, user switches to Session C before B gets 401 rejected
    await user.click(tab('Approvals'))
    const panel = screen.getByRole('tabpanel', { name: 'Approvals' })
    await within(panel).findByRole('table', { name: 'Approvals' })
    await user.type(
      within(panel).getByLabelText(`Reason (required) for ${pendingApproval.approval_id}`),
      'Approve B',
    )
    await user.click(within(panel).getByRole('button', { name: `Approve ${pendingApproval.approval_id}` }))

    await activateOperator(user, 'operator:compliance-lead', 'icop_session_c')
    expect(sessionBar).toHaveTextContent('Credential set (unverified) operator:compliance-lead')

    await act(async () => {
      resolveApprove(envelope('operator_authentication_failed', 'Rejected B', 401))
    })

    expect(sessionBar).toHaveTextContent('Credential set (unverified) operator:compliance-lead')
    expect(sessionBar).not.toHaveTextContent('Credential rejected')
    expect(within(sessionBar).getByLabelText('Credential')).toHaveAttribute('aria-invalid', 'false')
    expect(within(panel).queryByRole('alert')).not.toBeInTheDocument()
  })

  it('keeps the saved budget cap visible and blocks stale re-saves while overview refresh is deferred', async () => {
    let overviewCalls = 0
    let resolveDeferredOverview!: (response: Response) => void
    const deferredOverview = new Promise<Response>((resolve) => {
      resolveDeferredOverview = resolve
    })

    const fetchMock = mockApi((url, init) => {
      if (url.pathname === '/api/v1/overview') {
        overviewCalls += 1
        if (overviewCalls === 1) return json(overviewFixture)
        return deferredOverview
      }
      if (url.pathname === '/api/v1/budgets/global' && init?.method === 'POST') {
        return json({
          synthetic: true,
          budget: {
            ...overviewFixture.budgets[0],
            cap_micro_usd: 15_000_000,
            remaining_micro_usd: 11_500_000,
          },
        })
      }
    })

    const user = userEvent.setup()
    render(<App />)
    await screen.findByRole('table', { name: 'Budgets' })
    await activateOperator(user, 'operator:compliance-lead', 'icop_comp_secret')

    const capInput = screen.getByLabelText('Cap (USD) for global budget')
    expect(capInput).toHaveValue(25)

    await user.clear(capInput)
    await user.type(capInput, '15.00')
    await user.type(screen.getByLabelText('Reason (required) for global budget cap'), 'Lower cap')
    const updateBtn = screen.getByRole('button', { name: 'Update cap for global budget' })
    await user.click(updateBtn)

    expect(await screen.findByText('Budget cap for global updated to $15.00.')).toBeVisible()
    // While deferred overview refresh is still in flight, input stays 15.00 (never snaps back to 25.00)
    expect(capInput).toHaveValue(15)
    expect(updateBtn).toHaveAttribute('aria-disabled', 'true')
    await user.click(updateBtn)
    expect(
      fetchMock.mock.calls.filter(([path]) => path === '/api/v1/budgets/global'),
    ).toHaveLength(1)

    await act(async () => {
      resolveDeferredOverview(
        json({
          ...overviewFixture,
          budgets: overviewFixture.budgets.map((item) =>
            item.scope === 'global'
              ? { ...item, cap_micro_usd: 15_000_000, remaining_micro_usd: 11_500_000 }
              : item,
          ),
        }),
      )
    })

    expect(await screen.findByRole('button', { name: 'Update cap for global budget' })).toHaveAttribute(
      'aria-disabled',
      'false',
    )
    expect(capInput).toHaveValue(15)
  })

  it('moves focus to the view heading on 409 conflicts and failed page loads, and clears prior action status on validation error', async () => {
    mockApi((url, init) => {
      if (url.pathname === `/api/v1/approvals/${pendingApproval.approval_id}/approve` && init?.method === 'POST') {
        return json({ synthetic: true, approval: { ...pendingApproval, status: 'approved' } })
      }
      if (url.pathname === `/api/v1/approvals/${approvedApproval.approval_id}/execute` && init?.method === 'POST') {
        return envelope('approval_approved', 'Conflict.', 409)
      }
      if (url.pathname === '/api/v1/audit') {
        const offset = Number(url.searchParams.get('offset') ?? '0')
        if (offset >= 25) return envelope('storage_unavailable', 'Audit store offline.', 503)
        return json(auditResponse(auditEntries, { total: 30, limit: 25, offset: 0 }))
      }
    })

    const user = userEvent.setup()
    render(<App />)
    expect(
      await screen.findByText(/releasing a kill switch engaged by compliance/i),
    ).toBeVisible()

    await activateOperator(user)
    await user.click(tab('Approvals'))
    const approvalsPanel = screen.getByRole('tabpanel', { name: 'Approvals' })
    await within(approvalsPanel).findByRole('table', { name: 'Approvals' })

    // Approve once -> success status appears; then click Approve with empty reason -> old success status is cleared
    await user.type(
      within(approvalsPanel).getByLabelText(`Reason (required) for ${pendingApproval.approval_id}`),
      'First approval',
    )
    await user.click(
      within(approvalsPanel).getByRole('button', { name: `Approve ${pendingApproval.approval_id}` }),
    )
    expect(
      await within(approvalsPanel).findByText(`Approval ${pendingApproval.approval_id} approved.`),
    ).toBeVisible()

    await user.click(
      within(approvalsPanel).getByRole('button', { name: `Approve ${pendingApproval.approval_id}` }),
    )
    expect(
      within(approvalsPanel).queryByText(`Approval ${pendingApproval.approval_id} approved.`),
    ).not.toBeInTheDocument()
    expect(within(approvalsPanel).getByRole('alert')).toHaveTextContent('Enter a reason')

    // Trigger 409 conflict on Execute Approved -> focus moves to Approvals heading
    await user.click(
      within(approvalsPanel).getByRole('button', {
        name: `Execute Approved ${approvedApproval.approval_id}`,
      }),
    )
    expect(await within(approvalsPanel).findByRole('alert')).toHaveTextContent(
      SAFE_ERROR_MESSAGES.approval_approved,
    )
    expect(within(approvalsPanel).getByRole('heading', { level: 2, name: 'Approvals' })).toHaveFocus()

    // Trigger failed page load on Audit while Next button holds focus -> focus moves to Audit heading
    await user.click(tab('Audit'))
    const auditPanel = screen.getByRole('tabpanel', { name: 'Audit' })
    expect(await within(auditPanel).findByText('1–25 of 30 audit entries')).toBeVisible()
    const nextButton = within(auditPanel).getByRole('button', { name: 'Next' })
    nextButton.focus()
    await user.click(nextButton)
    expect(await within(auditPanel).findByRole('alert')).toHaveTextContent(
      SAFE_ERROR_MESSAGES.storage_unavailable,
    )
    expect(within(auditPanel).getByRole('heading', { level: 2, name: 'Audit' })).toHaveFocus()
  })

  it.each([
    {
      view: 'Approvals',
      action: 'Approve',
      id: pendingApproval.approval_id,
      path: `/api/v1/approvals/${pendingApproval.approval_id}/approve`,
      list: '/api/v1/approvals',
      needsReason: true,
    },
    {
      view: 'Approvals',
      action: 'Execute Approved',
      id: approvedApproval.approval_id,
      path: `/api/v1/approvals/${approvedApproval.approval_id}/execute`,
      list: '/api/v1/approvals',
      needsReason: false,
    },
    {
      view: 'Executions',
      action: 'Replay',
      id: deadLetterExecution.execution_id,
      path: `/api/v1/executions/${deadLetterExecution.execution_id}/replay`,
      list: '/api/v1/executions',
      needsReason: true,
    },
  ])(
    'refreshes $view after a late 409 on $action from an earlier session without moving focus',
    async ({ view, action, id, path, list, needsReason }) => {
      let resolveAction!: (response: Response) => void
      const deferred = new Promise<Response>((resolve) => {
        resolveAction = resolve
      })
      const fetchMock = mockApi((url, init) =>
        url.pathname === path && init?.method === 'POST' ? deferred : undefined,
      )
      const listCalls = () =>
        fetchMock.mock.calls.filter(([called]) => called.split('?')[0] === list).length

      const user = userEvent.setup()
      render(<App />)
      await activateOperator(user, 'operator:gm-downtown', 'icop_session_a')
      await user.click(tab(view))
      const panel = screen.getByRole('tabpanel', { name: view })
      await within(panel).findByRole('table', { name: view })
      if (needsReason) {
        await user.type(within(panel).getByLabelText(`Reason (required) for ${id}`), 'Session A')
      }
      await user.click(within(panel).getByRole('button', { name: `${action} ${id}` }))

      await activateOperator(user, 'operator:compliance-lead', 'icop_session_b')
      const credInput = screen.getByLabelText('Credential')
      await user.click(credInput)
      const before = listCalls()

      await act(async () => {
        resolveAction(envelope('approval_approved', 'Conflict.', 409))
      })

      expect(listCalls()).toBe(before + 1)
      expect(credInput).toHaveFocus()
    },
  )

  it.each(['/api/v1/overview', '/api/v1/control-proof'])(
    'reports an incomplete manual refresh while %s is in error, and a time only when both load',
    async (failingPath) => {
      let failing = false
      mockApi((url) =>
        failing && url.pathname === failingPath
          ? envelope('storage_unavailable', 'Offline.', 503)
          : undefined,
      )
      const user = userEvent.setup()
      render(<App />)
      await screen.findByRole('table', { name: 'Kill switches' })
      const status = screen.getByRole('status', { name: 'Refresh status' })
      const refresh = screen.getByRole('button', { name: 'Refresh' })

      failing = true
      await user.click(refresh)
      await waitFor(() => expect(status).toHaveTextContent(/^Refresh incomplete$/))

      failing = false
      await user.click(refresh)
      await waitFor(() => expect(status).toHaveTextContent(/^Updated \d{2}:\d{2}:\d{2} UTC$/))
    },
  )

  it('drops the incomplete refresh message once a section Retry recovers', async () => {
    let failing = false
    mockApi((url) =>
      failing && url.pathname === '/api/v1/overview'
        ? envelope('storage_unavailable', 'Offline.', 503)
        : undefined,
    )
    const user = userEvent.setup()
    render(<App />)
    await screen.findByRole('table', { name: 'Kill switches' })
    const status = screen.getByRole('status', { name: 'Refresh status' })

    failing = true
    await user.click(screen.getByRole('button', { name: 'Refresh' }))
    await waitFor(() => expect(status).toHaveTextContent('Refresh incomplete'))

    failing = false
    await user.click(screen.getByRole('button', { name: 'Retry overview' }))
    await screen.findByRole('table', { name: 'Kill switches' })
    expect(status).toBeEmptyDOMElement()
  })
})
