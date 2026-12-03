import { useEffect, useRef, useState, type FormEvent } from 'react'
import { api, ApiError } from './api/client'
import { SEEDED_DEFECTS, type Baseline, type EvalResult, type SeededDefect } from './api/types'
import { ErrorStatus, InlineProvenance, Status, Table, gateName } from './ui'

type Simulation =
  | { state: 'idle' | 'running' }
  | { state: 'done'; result: EvalResult }
  | { state: 'error'; error: unknown }

export function SimulationView({ baseline }: { baseline: Baseline | undefined }) {
  const [defect, setDefect] = useState<SeededDefect | ''>('')
  const [simulation, setSimulation] = useState<Simulation>({ state: 'idle' })
  const inFlight = useRef<AbortController | null>(null)
  const running = simulation.state === 'running'
  const error = simulation.state === 'error' ? simulation.error : null
  const conflict = error instanceof ApiError && error.status === 409 ? error : null

  useEffect(() => () => inFlight.current?.abort(), [])

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (inFlight.current) return
    const controller = new AbortController()
    inFlight.current = controller
    setSimulation({ state: 'running' })
    try {
      const result = await api.run(defect || null, controller.signal)
      if (!controller.signal.aborted) setSimulation({ state: 'done', result })
    } catch (error) {
      if (!controller.signal.aborted) setSimulation({ state: 'error', error })
    } finally {
      inFlight.current = null
    }
  }

  return (
    <>
      <h2>Defect Simulation</h2>
      <form className="simulation-form" onSubmit={submit}>
        <label className="field">
          Seeded defect
          <select value={defect} disabled={running} onChange={(event) => {
            const value = event.currentTarget.value
            setDefect(SEEDED_DEFECTS.find((item) => item === value) ?? '')
          }}>
            <option value="">Clean baseline</option>
            {SEEDED_DEFECTS.map((item) => <option key={item} value={item}>{item}</option>)}
          </select>
        </label>
        <button type="submit" className="primary" aria-disabled={running}>Run evaluation</button>
      </form>
      <p className={conflict ? 'notice busy' : 'notice'} role="status">
        {running && 'Evaluation running…'}
        {conflict?.message}
        {simulation.state === 'done' && <>Overall gate <Status value={simulation.result.overall_gate} /></>}
      </p>
      {simulation.state === 'error' && !conflict && <ErrorStatus error={error} />}
      {simulation.state === 'done' && <SimulationResult result={simulation.result} baseline={baseline} />}
    </>
  )
}

function SimulationResult({ result, baseline }: { result: EvalResult; baseline: Baseline | undefined }) {
  const provenance = result.provenance
  return (
    <section className="simulation-result" aria-labelledby="simulation-result-heading">
      <div className="section-heading">
        <h3 id="simulation-result-heading">{result.defect ?? 'Clean baseline'}</h3>
      </div>
      <div className="result-provenance">
        <code>{result.run_tag}</code>
        <InlineProvenance provenance={provenance} />
      </div>
      <Table label="Simulation gates">
        <thead>
          <tr><th scope="col">Gate</th><th scope="col">Baseline</th><th scope="col">Simulated</th><th scope="col">Detail</th></tr>
        </thead>
        <tbody>
          {result.gates.map((gate) => {
            const before = baseline?.gates.find((item) => item.gate === gate.gate)?.status
            const changed = before !== undefined && before !== gate.status
            return (
              <tr key={gate.gate} className={changed ? 'changed' : undefined}>
                <th scope="row">{gateName(gate.gate)}</th>
                <td>{before ? <Status value={before} /> : '—'}</td>
                <td><Status value={gate.status} />{changed && <> <span className="change">Changed</span></>}</td>
                <td>{gate.detail}</td>
              </tr>
            )
          })}
        </tbody>
      </Table>
      <details>
        <summary>Run provenance</summary>
        <dl className="hashes">
          <div><dt>Commit</dt><dd><code>{provenance.git_sha}</code></dd></div>
          <div><dt>Dataset SHA-256</dt><dd><code>{provenance.dataset_sha256}</code></dd></div>
          <div><dt>Calibration SHA-256</dt><dd><code>{provenance.calibration_sha256}</code></dd></div>
          <div><dt>Config hash</dt><dd><code>{provenance.config_hash}</code></dd></div>
          {provenance.world_fingerprint && (
            <div><dt>World fingerprint</dt><dd><code>{provenance.world_fingerprint}</code></dd></div>
          )}
        </dl>
      </details>
    </section>
  )
}
