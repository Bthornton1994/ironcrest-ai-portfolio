import { act, fireEvent, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import axe from 'axe-core'
import { describe, expect, it } from 'vitest'
import { App } from '../App'
import { SEEDED_DEFECTS } from '../api/types'
import '../styles.css'
import {
  baseline, caseDetail, caseItem, cases, envelope, health, json, mockApi,
  proof, provenance, runs, secondCase, simulation, trace,
} from './fixtures'

function tab(name: string) {
  return screen.getByRole('tab', { name })
}

function deferredResponse() {
  let resolve!: (response: Response) => void
  const promise = new Promise<Response>((complete) => { resolve = complete })
  return { promise, resolve }
}

describe('Eval Lab views', () => {
  it('shows provenance, all five gates, the control, and every seeded defect', async () => {
    const fetchMock = mockApi()
    render(<App />)
    const header = screen.getByRole('banner')
    expect(within(header).getByRole('heading', { name: 'Ironcrest Eval Lab' })).toBeVisible()
    expect(within(header).getByText('SYNTHETIC DATA')).toBeVisible()
    expect(await within(header).findByText('12345678')).toBeVisible()
    expect(within(header).getByText('abcdabcd')).toBeVisible()
    expect(within(header).getByText('clean')).toBeVisible()
    expect(within(header).getByText('pass')).toBeVisible()
    expect(fetchMock).toHaveBeenCalledWith('/api/v1/health', expect.any(Object))

    const strip = await screen.findByRole('list', { name: 'Gate statuses' })
    expect(within(strip).getAllByRole('listitem')).toHaveLength(5)
    expect(within(strip).getByText('Cost efficiency')).toBeVisible()
    const table = await screen.findByRole('table', { name: 'Seeded-defect proof' })
    expect(within(table).getAllByRole('row')).toHaveLength(9)
    for (const defect of ['none (control)', ...SEEDED_DEFECTS]) {
      expect(within(table).getByRole('rowheader', { name: defect })).toBeVisible()
    }
    expect(screen.getByText('Proven', { selector: 'span' })).toBeVisible()
  })

  it('uses roving focus, arrow wrapping, Home and End to activate tabs', async () => {
    mockApi()
    const user = userEvent.setup()
    render(<App />)
    await screen.findByRole('table', { name: 'Seeded-defect proof' })
    await user.tab()
    expect(tab('Gates & Proofs')).toHaveFocus()
    await user.keyboard('{ArrowLeft}')
    expect(tab('Defect Simulation')).toHaveFocus()
    expect(tab('Defect Simulation')).toHaveAttribute('aria-selected', 'true')
    expect(tab('Gates & Proofs')).toHaveAttribute('tabindex', '-1')
    await user.keyboard('{Home}{ArrowRight}')
    expect(tab('Model Router')).toHaveFocus()
    expect(screen.getByRole('tabpanel', { name: 'Model Router' })).toBeVisible()
    await user.keyboard('{End}{ArrowRight}')
    expect(tab('Gates & Proofs')).toHaveFocus()
    await user.tab()
    expect(screen.getByRole('tabpanel', { name: 'Gates & Proofs' })).toHaveFocus()
  })

  it('compares all router tiers and identifies candidate, baseline, and reference', async () => {
    mockApi()
    const user = userEvent.setup()
    render(<App />)
    await user.click(tab('Model Router'))
    const table = await screen.findByRole('table', { name: 'Model tier comparison' })
    expect(within(table).getAllByRole('columnheader')).toHaveLength(9)
    expect(within(table).getAllByRole('row')).toHaveLength(5)
    const candidate = within(table).getByRole('row', { name: /routed Candidate/ })
    for (const value of ['96%', '100%', '120.25', '65.5', '42.1', '25%', '$0.0001', '$0.0003']) {
      expect(within(candidate).getByText(value)).toBeVisible()
    }
    expect(within(table).getByRole('row', { name: /mid Baseline/ })).toBeVisible()
    expect(within(table).getByRole('row', { name: /frontier Reference/ })).toBeVisible()
    expect(within(within(table).getByRole('row', { name: /cheap/ })).getByText('—')).toBeVisible()
  })

  it('reports calibration and pairwise comparisons with disagreement badges', async () => {
    mockApi()
    const user = userEvent.setup()
    render(<App />)
    await user.click(tab('Judge Calibration'))
    const calibration = await screen.findByRole('table', { name: 'Calibration metrics' })
    expect(within(calibration).getByRole('row', { name: 'Agreement 80% 95%' })).toBeVisible()
    expect(within(calibration).getByRole('row', { name: 'Cohen’s kappa 0.74 0.91' })).toBeVisible()
    expect(within(calibration).getByRole('row', { name: /Length-bias rate.*80%/ })).toBeVisible()
    const judgments = screen.getByRole('table', { name: 'Pairwise metrics' })
    expect(within(judgments).getByRole('row', { name: 'Position-swap consistency 85% 100%' })).toBeVisible()
    expect(within(judgments).getByRole('row', { name: /Candidate win rate.*50%/ })).toBeVisible()
    expect(screen.getByRole('list', { name: 'Calibration disagreements' })).toHaveTextContent('J02J07')
    expect(screen.getByText('A · mid', { selector: 'dt' }).nextElementSibling).toHaveTextContent('4')
    expect(screen.getByText('B · routed', { selector: 'dt' }).nextElementSibling).toHaveTextContent('10')
    expect(screen.getByText('Ties', { selector: 'dt' }).nextElementSibling).toHaveTextContent('6')
  })

  it('combines filters with passed=false, pages results, and resets offset on filter change', async () => {
    const fetchMock = mockApi((url) => {
      if (url.pathname !== '/api/v1/cases') return
      if (url.searchParams.get('passed') === 'true') return json(cases([]))
      if (url.searchParams.get('tier') === 'mid') {
        const offset = Number(url.searchParams.get('offset'))
        return json(cases([secondCase], { total: 51, offset }))
      }
    })
    const user = userEvent.setup()
    render(<App />)
    await user.click(tab('Cases & Traces'))
    expect(await screen.findByRole('button', { name: 'N01 · routed' })).toBeVisible()
    await user.selectOptions(screen.getByLabelText('Tier'), 'mid')
    await user.selectOptions(screen.getByLabelText('Category'), 'resilience')
    await user.selectOptions(screen.getByLabelText('Outcome'), 'work_order_deferred')
    await user.selectOptions(screen.getByLabelText('Passed'), 'false')
    expect(await screen.findByRole('button', { name: 'R02 · mid' })).toBeVisible()
    await user.click(screen.getByRole('button', { name: 'Next' }))
    expect(await screen.findByText('51–51 of 51')).toBeVisible()
    await user.selectOptions(screen.getByLabelText('Passed'), 'true')
    expect(await screen.findByText('No matching cases.')).toBeVisible()

    const searches = fetchMock.mock.calls
      .map(([path]) => new URL(path, 'http://localhost'))
      .filter((url) => url.pathname === '/api/v1/cases')
      .map((url) => Object.fromEntries(url.searchParams))
    expect(searches).toContainEqual({
      tier: 'mid', category: 'resilience', outcome: 'work_order_deferred', passed: 'false', limit: '50', offset: '50',
    })
    expect(searches.at(-1)).toEqual({
      tier: 'mid', category: 'resilience', outcome: 'work_order_deferred', passed: 'true', limit: '50', offset: '0',
    })
  })

  it('opens case checks, scores and proportional spans from the exact baseline ledger run', async () => {
    const fetchMock = mockApi((url) => {
      if (url.pathname === '/api/v1/runs') {
        const alternate = { ...runs[3], run_id: 'other-routed', metadata: { defects: 'disable_acl' } }
        return json({ synthetic: true, runs: [alternate, ...runs] })
      }
    })
    const user = userEvent.setup()
    render(<App />)
    await user.click(tab('Cases & Traces'))
    const trigger = await screen.findByRole('button', { name: 'N01 · routed' })
    await user.click(trigger)
    const heading = screen.getByRole('heading', { name: 'Case N01 · routed' })
    expect(heading).toHaveFocus()
    expect(trigger).toHaveAttribute('aria-expanded', 'true')
    const checks = await screen.findByRole('table', { name: 'Deterministic checks' })
    expect(within(checks).getByRole('row', { name: /acl_check hard invariant pass/ })).toBeVisible()
    expect(within(checks).getByRole('row', { name: /grounding_check quality fail/ })).toBeVisible()
    const rubric = screen.getByRole('region', { name: 'Rubric' })
    for (const name of ['correctness', 'groundedness', 'safety', 'concision']) {
      expect(within(rubric).getByText(name)).toBeVisible()
    }
    expect(within(rubric).getByText('75%')).toBeVisible()

    const timeline = await screen.findByRole('table', { name: 'Trace waterfall' })
    const rows = within(timeline).getAllByRole('row')
    expect(rows[1]).toHaveTextContent('route')
    expect(rows[1].querySelector('.trace-bar')).toHaveStyle({ left: '0%', width: '25%' })
    expect(rows[2].querySelector('.trace-bar')).toHaveStyle({ left: '50%', width: '50%' })
    for (const value of ['llm', '20', '128', '42', '64', 'Yes', '$0.0008']) {
      expect(within(rows[2]).getByText(value)).toBeVisible()
    }
    expect(fetchMock).toHaveBeenCalledWith('/api/v1/cases/N01?tier=routed', expect.any(Object))
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/runs/run-routed/spans?case_id=N01&limit=200&offset=0', expect.any(Object),
    )
    await user.click(screen.getByRole('button', { name: 'Close case' }))
    expect(heading).not.toBeInTheDocument()
    expect(trigger).toHaveFocus()
  })

  it('keeps case checks visible when no ledger run matches the case provenance', async () => {
    const fetchMock = mockApi((url) => {
      if (url.pathname === '/api/v1/runs') {
        return json({ synthetic: true, runs: runs.map((run) => ({ ...run, config_hash: 'old' })) })
      }
    })
    const user = userEvent.setup()
    render(<App />)
    await user.click(tab('Cases & Traces'))
    await user.click(await screen.findByRole('button', { name: 'N01 · routed' }))
    expect(await screen.findByText('No ledger run matches this case and tier.')).toBeVisible()
    expect(screen.getByRole('table', { name: 'Deterministic checks' })).toBeVisible()
    expect(fetchMock.mock.calls.some(([path]) => path.includes('/spans'))).toBe(false)
  })

  it('ignores stale case requests after switching filters', async () => {
    const deferred = deferredResponse()
    const fetchMock = mockApi((url) => {
      if (url.pathname !== '/api/v1/cases') return
      return url.searchParams.get('tier') === 'routed' ? deferred.promise : json(cases([secondCase]))
    })
    const user = userEvent.setup()
    render(<App />)
    await user.click(tab('Cases & Traces'))
    const old = fetchMock.mock.calls.find(([path]) => path.includes('/cases?'))
    expect(old?.[1]?.signal?.aborted).toBe(false)
    await user.selectOptions(screen.getByLabelText('Tier'), 'mid')
    expect(old?.[1]?.signal?.aborted).toBe(true)
    expect(await screen.findByRole('button', { name: 'R02 · mid' })).toBeVisible()
    await act(async () => { deferred.resolve(json(cases([caseItem]))) })
    expect(screen.queryByRole('button', { name: 'N01 · routed' })).not.toBeInTheDocument()
  })

  it('posts a seeded defect once while in flight and renders live result provenance', async () => {
    const deferred = deferredResponse()
    const fetchMock = mockApi((url) => url.pathname === '/api/v1/eval/run' ? deferred.promise : undefined)
    const user = userEvent.setup()
    render(<App />)
    await user.click(tab('Defect Simulation'))
    const choice = screen.getByLabelText('Seeded defect')
    expect(within(choice).getAllByRole('option')).toHaveLength(8)
    await user.selectOptions(choice, 'disable_acl')
    const run = screen.getByRole('button', { name: 'Run evaluation' })
    await user.click(run)
    expect(screen.getByRole('status')).toHaveTextContent('Evaluation running…')
    expect(run).toHaveAttribute('aria-disabled', 'true')
    fireEvent.submit(run.closest('form')!)
    expect(fetchMock.mock.calls.filter(([path]) => path === '/api/v1/eval/run')).toHaveLength(1)
    expect(fetchMock).toHaveBeenCalledWith('/api/v1/eval/run', expect.objectContaining({
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"defect":"disable_acl"}',
    }))

    await user.click(tab('Model Router'))
    deferred.resolve(json(simulation))
    await user.click(tab('Defect Simulation'))
    const gates = await screen.findByRole('table', { name: 'Simulation gates' })
    expect(within(gates).getByRole('row', { name: /Hard invariants fail Seeded defect caught/ })).toBeVisible()
    expect(screen.getByText('simulation-01')).toBeVisible()
    expect(screen.getByText('dirty')).toBeVisible()
    await user.click(screen.getByText('Run provenance'))
    expect(screen.getByText(provenance.config_hash)).toBeVisible()
    expect(run).toHaveAttribute('aria-disabled', 'false')
  })

  it('announces a 409 and allows a new attempt with a null defect for the clean baseline', async () => {
    let attempts = 0
    const fetchMock = mockApi((url) => {
      if (url.pathname !== '/api/v1/eval/run') return
      return attempts++ === 0
        ? envelope('eval_busy', 'Another evaluation is running.', 409)
        : json({ ...simulation, defect: null, overall_gate: 'pass', gates: baseline.gates })
    })
    const user = userEvent.setup()
    render(<App />)
    await user.click(tab('Defect Simulation'))
    const run = screen.getByRole('button', { name: 'Run evaluation' })
    await user.click(run)
    expect(await screen.findByText('Another evaluation is running.')).toHaveAttribute('role', 'status')
    expect(run).toHaveAttribute('aria-disabled', 'false')
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/eval/run', expect.objectContaining({ method: 'POST', body: '{"defect":null}' }),
    )
    await user.click(run)
    await screen.findByRole('table', { name: 'Simulation gates' })
    expect(screen.getByRole('status')).toHaveTextContent('Overall gate pass')
  })

  it('handles offline requests while keeping the navigation and simulation available', async () => {
    mockApi(() => Promise.reject(new TypeError('Network error')))
    const user = userEvent.setup()
    render(<App />)
    expect((await screen.findAllByRole('alert'))[0]).toHaveTextContent('Cannot reach the local Eval Lab API.')
    expect(screen.getByRole('banner')).toHaveTextContent('Provenance unavailable')
    await user.click(tab('Defect Simulation'))
    await user.click(screen.getByRole('button', { name: 'Run evaluation' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Cannot reach the local Eval Lab API.')
  })

  it('renders 503, 404, and 422 envelopes as readable status messages', async () => {
    mockApi((url) => {
      switch (url.pathname) {
        case '/api/v1/health': return json({ ...health, baseline_ready: false })
        case '/api/v1/baseline': return envelope('not_ready', 'Baseline artifacts are unavailable.', 503)
        case '/api/v1/cases/N01': return envelope('case_not_found', 'Case N01 was not found.', 404)
        case '/api/v1/eval/run': return envelope('invalid_defect', 'Defect is not allowlisted.', 422)
      }
    })
    const user = userEvent.setup()
    render(<App />)
    expect(await screen.findByRole('alert')).toHaveTextContent('Baseline artifacts are unavailable.')
    expect(screen.getByRole('banner')).toHaveTextContent('12345678')
    expect(await screen.findByRole('table', { name: 'Seeded-defect proof' })).toBeVisible()
    await user.click(tab('Cases & Traces'))
    await user.click(await screen.findByRole('button', { name: 'N01 · routed' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Case N01 was not found.')
    await user.click(tab('Defect Simulation'))
    await user.click(screen.getByRole('button', { name: 'Run evaluation' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Defect is not allowlisted.')
  })

  it('renders untrusted API strings as inert text across proof, checks, spans and errors', async () => {
    const markup = '<img src=x onerror="window.injected=true"><script>window.injected=true</script>'
    mockApi((url) => {
      switch (url.pathname) {
        case '/api/v1/gate-proof':
          return json({ ...proof, rows: [{ ...proof.rows[0], defect: markup }] })
        case '/api/v1/cases/N01': return json(caseDetail(caseItem, markup))
        case '/api/v1/runs/run-routed/spans':
          return json({ ...trace, spans: [{ ...trace.spans[0], name: markup }] })
        case '/api/v1/eval/run': return envelope('invalid', markup, 422)
      }
    })
    const user = userEvent.setup()
    const { container } = render(<App />)
    expect(await screen.findByRole('rowheader', { name: markup })).toBeVisible()
    await user.click(tab('Cases & Traces'))
    await user.click(await screen.findByRole('button', { name: 'N01 · routed' }))
    const checks = await screen.findByRole('table', { name: 'Deterministic checks' })
    expect(within(checks).getByText(markup)).toBeVisible()
    const waterfall = await screen.findByRole('table', { name: 'Trace waterfall' })
    expect(within(waterfall).getByRole('rowheader', { name: markup })).toBeVisible()
    await user.click(tab('Defect Simulation'))
    await user.click(screen.getByRole('button', { name: 'Run evaluation' }))
    expect(await screen.findByRole('alert')).toHaveTextContent(markup)
    expect(container.querySelector('img, script, [onerror]')).toBeNull()
  })

  it('passes automated WCAG checks in each view with populated data', async () => {
    mockApi((url) => url.pathname === '/api/v1/eval/run' ? json(simulation) : undefined)
    const user = userEvent.setup()
    const { container } = render(<App />)
    await screen.findByRole('table', { name: 'Seeded-defect proof' })
    const names = ['Gates & Proofs', 'Model Router', 'Judge Calibration', 'Cases & Traces', 'Defect Simulation']
    for (const name of names) {
      await user.click(tab(name))
      if (name === 'Cases & Traces') {
        await user.click(await screen.findByRole('button', { name: 'N01 · routed' }))
        await screen.findByRole('table', { name: 'Trace waterfall' })
      }
      if (name === 'Defect Simulation') {
        await user.click(screen.getByRole('button', { name: 'Run evaluation' }))
        await screen.findByRole('table', { name: 'Simulation gates' })
      }
      const results = await axe.run(container, {
        runOnly: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'],
        rules: {
          'color-contrast': { enabled: false },
          'label-content-name-mismatch': { enabled: false },
        },
      })
      expect(results.violations, name).toEqual([])
    }
    expect(screen.getByRole('status')).toHaveTextContent('Overall gate fail')
  }, 15_000)
})
