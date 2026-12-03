import { act, render, screen, within } from '@testing-library/react'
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

    const secret = 'icop_in_memory_only_secret'
    await activateOperator(user, 'operator:compliance-lead', secret)
    expect(within(sessionBar).getByRole('status')).toHaveTextContent(
      'Active operator:compliance-lead · corporate compliance · downtown',
    )
    expect(credInput).toHaveValue('')
    expect(window.localStorage.length).toBe(0)
    expect(window.sessionStorage.length).toBe(0)
    expect(document.cookie).toBe('')
    expect(window.location.search).toBe('')

    await user.click(within(sessionBar).getByRole('button', { name: 'Clear Session' }))
    expect(within(sessionBar).getByRole('status')).toHaveTextContent('No active operator session')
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

    const ksReason = screen.getByLabelText('Reason for downtown kill switch')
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

    const ksCall = fetchMock.mock.calls.find(([path]) => path === '/api/v1/kill-switches/downtown')
    expect(ksCall?.[1]?.headers).toEqual({
      'Content-Type': 'application/json',
      'X-Operator-Id': 'operator:gm-downtown',
      'X-Operator-Credential': 'icop_gm_secret',
    })

    await activateOperator(user, 'operator:compliance-lead', 'icop_comp_secret')
    const capInput = screen.getByLabelText('Cap USD for downtown budget')
    await user.clear(capInput)
    await user.type(capInput, '15.00')
    await user.type(screen.getByLabelText('Reason for downtown budget cap'), 'Quarterly increase')
    await user.click(screen.getByRole('button', { name: 'Update downtown budget cap' }))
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
    expect(await within(outcomePanel).findByText('external_email_forbidden')).toBeVisible()

    await user.click(screen.getByRole('button', { name: 'Rate Card Export' }))
    expect(screen.getByLabelText('Tool')).toHaveValue('export_vendor_rate_card')
    expect(screen.getByLabelText('Caller role')).toHaveValue('corporate_compliance')

    await user.click(screen.getByRole('button', { name: 'P1 Urgent Work Order' }))
    await user.click(screen.getByRole('button', { name: 'Submit request' }))
    expect(await within(outcomePanel).findByText(pendingApproval.approval_id)).toBeVisible()

    const argsField = screen.getByLabelText('Arguments (JSON)')
    await user.clear(argsField)
    await user.type(argsField, '{{not valid json')
    await user.click(screen.getByRole('button', { name: 'Submit request' }))
    expect(screen.getByRole('alert')).toHaveTextContent('Arguments must be a valid JSON object.')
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
      screen.getByLabelText(`Decision reason for ${pendingApproval.approval_id}`),
      'Verified urgent belt slip',
    )
    await user.click(screen.getByRole('button', { name: `Approve ${pendingApproval.approval_id}` }))
    expect(await screen.findByText(`Approval ${pendingApproval.approval_id} approved.`)).toBeVisible()

    await user.type(
      screen.getByLabelText(`Decision reason for ${pendingApproval.approval_id}`),
      'Duplicate ticket',
    )
    await user.click(screen.getByRole('button', { name: `Deny ${pendingApproval.approval_id}` }))
    expect(await screen.findByText(`Approval ${pendingApproval.approval_id} denied.`)).toBeVisible()

    await user.click(
      screen.getByRole('button', { name: `Execute approved ${approvedApproval.approval_id}` }),
    )
    const outcome = await screen.findByRole('region', { name: 'Approval Execution Outcome' })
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

    const unknownReason = screen.getByLabelText(`Action reason for ${unknownExecution.execution_id}`)
    await user.type(unknownReason, 'Verified back office')
    await user.click(screen.getByRole('button', { name: `Reconcile ${unknownExecution.execution_id}` }))
    expect(await screen.findByRole('alert')).toHaveTextContent(
      SAFE_ERROR_MESSAGES.write_may_be_in_flight,
    )
    expect(unknownReason).toHaveValue('Verified back office')

    reconcileConflict = false
    await user.click(screen.getByRole('button', { name: `Reconcile ${unknownExecution.execution_id}` }))
    const outcome = await screen.findByRole('region', { name: 'Execution Action Outcome' })
    expect(within(outcome).getByText('written_once')).toBeVisible()

    await user.type(
      screen.getByLabelText(`Action reason for ${deadLetterExecution.execution_id}`),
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
    expect(within(budgets).getByLabelText('Cap USD for downtown budget')).toHaveValue(0.001)
    expect(within(budgets).getByLabelText('Cap USD for harbor budget')).toHaveValue(0.000001)

    await activateOperator(user, 'operator:compliance-lead', 'icop_comp_secret')
    await user.type(screen.getByLabelText('Reason for downtown budget cap'), 'Keep sub-cent cap')
    await user.click(screen.getByRole('button', { name: 'Update downtown budget cap' }))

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
      within(panel).getByLabelText(`Decision reason for ${pageTwoItem.approval_id}`),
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
      within(panel).getByLabelText(`Action reason for ${pageTwoExec.execution_id}`),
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
    await user.type(screen.getByLabelText('Reason for downtown kill switch'), 'Drill')
    await user.click(screen.getByRole('button', { name: 'Engage downtown kill switch' }))

    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent(SAFE_ERROR_MESSAGES.operator_authentication_failed)
    expect(alert.textContent?.toLowerCase()).not.toContain(leakedSecret.toLowerCase())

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
    expect(within(sessionBar).getByRole('status')).toHaveTextContent('No active operator session')
    expect(within(auditPanel).getByRole('alert')).toHaveTextContent(
      'The Control Center API rejected the request (HTTP 503).',
    )
    expect(within(auditPanel).getByRole('alert').textContent?.toLowerCase()).not.toContain(
      racedSecret.toLowerCase(),
    )
  })
})
