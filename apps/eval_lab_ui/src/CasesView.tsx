import { useCallback, useEffect, useRef, useState } from 'react'
import { api } from './api/client'
import {
  CATEGORIES, OUTCOMES, TIERS, type Baseline, type CaseDetail, type CaseFilters,
  type CaseItem, type Cases, type CaseTier, type Run, type Runs, type RunSpans,
} from './api/types'
import {
  ErrorStatus, Pager, QueryContent, Status, Table, decimal, integer, pageRange, percent, readable, usd, verdict,
} from './ui'
import { useQuery, type Query } from './useQuery'

const initialFilters: CaseFilters = { tier: 'routed', category: '', outcome: '', passed: '' }
const rubricCriteria = ['correctness', 'groundedness', 'safety', 'concision'] as const

function FilterSelect<T extends string>({ label, value, choices, onChange }: {
  label: string
  value: T | ''
  choices: readonly { value: T; label: string }[]
  onChange: (value: T | '') => void
}) {
  return (
    <label className="field">
      {label}
      <select value={value} onChange={(event) => {
        const choice = choices.find((item) => item.value === event.currentTarget.value)
        onChange(choice?.value ?? '')
      }}>
        <option value="">All</option>
        {choices.map((choice) => <option key={choice.value} value={choice.value}>{choice.label}</option>)}
      </select>
    </label>
  )
}

const options = <T extends string>(values: readonly T[]) =>
  values.map((value) => ({ value, label: readable(value) }))

const tierOptions = options(TIERS)
const categoryOptions = options(CATEGORIES)
const outcomeOptions = options(OUTCOMES)
const passOptions = [{ value: 'true', label: 'Pass' }, { value: 'false', label: 'Fail' }] as const

function casesStatus(cases: Query<Cases>) {
  switch (cases.state) {
    case 'loading': return 'Loading cases.'
    case 'error': return ''
    case 'ready': {
      const { items, total, limit, offset } = cases.data
      if (items.length === 0) return '0 matching cases.'
      if (total > limit || offset > 0) return `${pageRange(offset, limit, total)} cases`
      return `${integer(total)} ${total === 1 ? 'case' : 'cases'}`
    }
  }
}

export function CasesView({ baseline }: { baseline: Baseline | undefined }) {
  const [filters, setFilters] = useState(initialFilters)
  const [offset, setOffset] = useState(0)
  const [selected, setSelected] = useState<CaseItem | null>(null)
  const trigger = useRef<HTMLButtonElement | null>(null)
  const heading = useRef<HTMLHeadingElement>(null)
  const load = useCallback((signal: AbortSignal) => api.cases(filters, offset, signal), [filters, offset])
  const cases = useQuery(load)
  const runs = useQuery(api.runs)

  function changeFilter<K extends keyof CaseFilters>(key: K, value: CaseFilters[K]) {
    setFilters({ ...filters, [key]: value })
    setSelected(null)
    setOffset(0)
  }

  function changePage(next: number) {
    setSelected(null)
    setOffset(next)
    heading.current?.focus()
  }

  return (
    <>
      <h2 ref={heading} tabIndex={-1}>Cases &amp; Traces</h2>
      <fieldset className="filters">
        <legend className="sr-only">Case filters</legend>
        <FilterSelect label="Tier" choices={tierOptions} value={filters.tier} onChange={(value) => changeFilter('tier', value)} />
        <FilterSelect label="Category" choices={categoryOptions} value={filters.category} onChange={(value) => changeFilter('category', value)} />
        <FilterSelect label="Outcome" choices={outcomeOptions} value={filters.outcome} onChange={(value) => changeFilter('outcome', value)} />
        <FilterSelect label="Passed" choices={passOptions} value={filters.passed === '' ? '' : filters.passed ? 'true' : 'false'}
          onChange={(value) => changeFilter('passed', value === '' ? '' : value === 'true')} />
      </fieldset>
      <p className="notice" role="status">{casesStatus(cases)}</p>
      {cases.state === 'error' && <ErrorStatus error={cases.error} label="cases" onRetry={cases.retry} />}
      {cases.state === 'ready' && (
        <>
          {cases.data.items.length > 0 && (
            <Table label="Cases">
              <thead>
                <tr>
                  <th scope="col">Case</th><th scope="col">Category</th><th scope="col">Tier</th>
                  <th scope="col">Served by</th><th scope="col">Outcome</th><th scope="col">Result</th>
                  <th scope="col">Hard invariants</th><th scope="col" className="number">Rubric</th>
                  <th scope="col" className="number">Latency (ms)</th><th scope="col" className="number">Cost (USD)</th>
                </tr>
              </thead>
              <tbody>
                {cases.data.items.map((item) => {
                  const active = selected?.case_id === item.case_id && selected.tier === item.tier
                  return (
                    <tr key={`${item.case_id}:${item.tier}`} className={active ? 'emphasis' : undefined}>
                      <th scope="row">
                        <button type="button" className="case-link" aria-label={`${item.case_id} · ${item.tier}`}
                          aria-expanded={active} aria-controls={active ? 'case-detail' : undefined}
                          onClick={(event) => {
                            trigger.current = event.currentTarget
                            setSelected(active ? null : item)
                          }}
                        ><code>{item.case_id}</code></button>
                      </th>
                      <td>{readable(item.category)}</td><td><code>{item.tier}</code></td><td><code>{item.served_by}</code></td>
                      <td>{readable(item.outcome)}</td>
                      <td><Status value={verdict(item.passed)} /></td><td><Status value={verdict(item.hard_invariants_passed)} /></td>
                      <td className="number">{percent(item.rubric_total)}</td>
                      <td className="number">{decimal(item.total_latency_ms)}</td><td className="number">{usd(item.cost_usd)}</td>
                    </tr>
                  )
                })}
              </tbody>
            </Table>
          )}
          <Pager label="Cases" {...cases.data} announce={false} onChange={changePage} />
        </>
      )}
      {selected && (
        <CasePanel key={`${selected.case_id}:${selected.tier}`} selected={selected} baseline={baseline} runs={runs}
          onClose={() => {
            setSelected(null)
            trigger.current?.focus()
          }} />
      )}
    </>
  )
}

function findTraceRun(runs: Run[], detail: CaseDetail, tier: CaseTier, baseline: Baseline | undefined) {
  const provenance = detail.provenance
  const matches = runs.filter((run) => run.tier === tier.tier &&
    run.git_sha === provenance.git_sha &&
    run.dataset_version === provenance.dataset_version &&
    run.dataset_sha256 === provenance.dataset_sha256 &&
    run.calibration_sha256 === provenance.calibration_sha256 &&
    run.config_hash === provenance.config_hash &&
    (run.metadata.git_dirty === undefined || run.metadata.git_dirty === provenance.git_dirty) &&
    (run.metadata.world === undefined || provenance.world_fingerprint === undefined ||
      run.metadata.world === provenance.world_fingerprint))

  const expected = baseline?.tiers[tier.tier].run_id
  const preferred = matches.find((run) => run.run_id === expected)
  if (preferred) return preferred

  const controls = matches.filter((run) => run.metadata.defects === '' ||
    (Array.isArray(run.metadata.defects) && run.metadata.defects.length === 0))
  return controls.length === 1 ? controls[0] : undefined
}

function CasePanel({ selected, baseline, runs, onClose }: {
  selected: CaseItem
  baseline: Baseline | undefined
  runs: Query<Runs>
  onClose: () => void
}) {
  const { case_id: caseId, tier } = selected
  const heading = useRef<HTMLHeadingElement>(null)
  const load = useCallback((signal: AbortSignal) => api.caseDetail(caseId, tier, signal), [caseId, tier])
  const detail = useQuery(load)

  useEffect(() => { heading.current?.focus() }, [])

  return (
    <section id="case-detail" className="case-detail" aria-labelledby="case-detail-heading" tabIndex={-1}>
      <div className="section-heading">
        <h3 id="case-detail-heading" ref={heading} tabIndex={-1}>Case {caseId} · {tier}</h3>
        <button type="button" onClick={onClose}>Close case</button>
      </div>
      <QueryContent query={detail} label="case detail">
        {(data) => {
          const result = data.tiers.find((entry) => entry.tier === tier)
          if (!result) return <p className="notice" role="status">Case detail is unavailable for this tier.</p>

          return (
            <>
              <CaseScores result={result} />
              <QueryContent query={runs} label="ledger runs">
                {(ledger) => {
                  const run = findTraceRun(ledger.runs, data, result, baseline)
                  return run
                    ? <TraceView key={run.run_id} run={run} caseId={caseId} latency={result.total_latency_ms} />
                    : <p className="notice" role="status">No ledger run matches this case and tier.</p>
                }}
              </QueryContent>
            </>
          )
        }}
      </QueryContent>
    </section>
  )
}

function CaseScores({ result }: { result: CaseTier }) {
  return (
    <div className="case-scores">
      <section aria-labelledby="checks-heading">
        <h4 id="checks-heading">Deterministic checks</h4>
        <Table label="Deterministic checks">
          <thead><tr><th scope="col">Check</th><th scope="col">Kind</th><th scope="col">Result</th><th scope="col">Detail</th></tr></thead>
          <tbody>
            {result.checks.map((check) => (
              <tr key={check.check_name}>
                <th scope="row"><code>{check.check_name}</code></th>
                <td>{readable(check.kind)}</td><td><Status value={verdict(check.passed)} /></td><td>{check.detail || '—'}</td>
              </tr>
            ))}
          </tbody>
        </Table>
      </section>
      <section aria-labelledby="rubric-heading">
        <h4 id="rubric-heading">Rubric</h4>
        <dl className="rubric">
          {rubricCriteria.map((criterion) => (
            <div key={criterion}><dt>{criterion}</dt><dd>{integer(result.rubric.criteria[criterion])}</dd></div>
          ))}
          <div><dt>Total</dt><dd>{percent(result.rubric.total)}</dd></div>
        </dl>
      </section>
    </div>
  )
}

function TraceView({ run, caseId, latency }: { run: Run; caseId: string; latency: number }) {
  const [offset, setOffset] = useState(0)
  const heading = useRef<HTMLHeadingElement>(null)
  const load = useCallback((signal: AbortSignal) => api.spans(run.run_id, caseId, offset, signal), [run.run_id, caseId, offset])
  const trace = useQuery(load)

  return (
    <section aria-labelledby="trace-heading" tabIndex={-1}>
      <h4 id="trace-heading" ref={heading} tabIndex={-1}>Trace spans</h4>
      <QueryContent query={trace} label="trace spans">
        {(data) => (
          <>
            {data.spans.length > 0 ? <Waterfall data={data} latency={latency} /> : <p className="notice" role="status">No trace spans.</p>}
            <Pager label="Trace spans" offset={data.offset} limit={data.limit} total={data.total_spans} onChange={(next) => {
              setOffset(next)
              heading.current?.focus()
            }} />
          </>
        )}
      </QueryContent>
    </section>
  )
}

function Waterfall({ data, latency }: { data: RunSpans; latency: number }) {
  const spans = [...data.spans].sort((a, b) => a.start_ms - b.start_ms)
  const maxEnd = Math.max(latency, ...spans.map((span) => span.start_ms + span.total_latency_ms))
  const scale = maxEnd > 0 ? 100 / maxEnd : 0
  return (
    <Table label="Trace waterfall">
      <thead>
        <tr>
          <th scope="col">Span</th><th scope="col">Kind</th>
          <th scope="col" className="timeline-column">Waterfall (ms)<span className="axis"><span>0</span><span>{decimal(maxEnd)}</span></span></th>
          <th scope="col" className="number">Start (ms)</th><th scope="col" className="number">Latency (ms)</th>
          <th scope="col" className="number">TTFT (ms)</th><th scope="col" className="number">Input tokens</th>
          <th scope="col" className="number">Output tokens</th><th scope="col" className="number">Cached tokens</th>
          <th scope="col">Cache hit</th><th scope="col" className="number">Cost (USD)</th>
        </tr>
      </thead>
      <tbody>
        {spans.map((span) => (
          <tr key={span.span_id}>
            <th scope="row"><code>{span.name}</code></th><td>{readable(span.kind)}</td>
            <td>
              <div className="trace-track" aria-hidden="true">
                <span className="trace-bar" style={{ left: `${span.start_ms * scale}%`, width: `${span.total_latency_ms * scale}%` }} />
              </div>
            </td>
            <td className="number">{decimal(span.start_ms)}</td><td className="number">{decimal(span.total_latency_ms)}</td>
            <td className="number">{decimal(span.ttft_ms)}</td><td className="number">{integer(span.input_tokens)}</td>
            <td className="number">{integer(span.output_tokens)}</td><td className="number">{integer(span.cached_tokens)}</td>
            <td>{span.prompt_cache_hit == null ? '—' : span.prompt_cache_hit ? 'Yes' : 'No'}</td>
            <td className="number">{usd(span.cost_usd)}</td>
          </tr>
        ))}
      </tbody>
    </Table>
  )
}
