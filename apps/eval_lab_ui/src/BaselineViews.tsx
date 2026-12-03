import { api } from './api/client'
import { TIERS, type Baseline, type TierName } from './api/types'
import { GateStrip, QueryContent, Status, Table, decimal, gateName, integer, percent, usd } from './ui'
import { useQuery, type Query } from './useQuery'

export function GatesView({ baseline }: { baseline: Query<Baseline> }) {
  const proof = useQuery(api.gateProof)

  return (
    <>
      <h2>Gates &amp; Proofs</h2>
      <QueryContent query={baseline} label="gates">
        {(data) => <GateStrip gates={data.gates} />}
      </QueryContent>
      <div className="section-heading">
        <h3>Seeded-defect proof</h3>
        {proof.state === 'ready' && <span className="badge">{proof.data.proven ? 'Proven' : 'Unproven'}</span>}
      </div>
      <QueryContent query={proof} label="gate proof">
        {(data) => (
          <Table label="Seeded-defect proof">
            <thead>
              <tr>
                <th scope="col">Defect</th>
                <th scope="col">Expected</th>
                <th scope="col">Overall</th>
                <th scope="col">Target gate</th>
                <th scope="col">Target status</th>
                <th scope="col">Catching check</th>
                <th scope="col">Cases caught</th>
                <th scope="col">Proven</th>
              </tr>
            </thead>
            <tbody>
              {data.rows.map((row) => (
                <tr key={row.defect}>
                  <th scope="row"><code>{row.defect}</code></th>
                  <td><Status value={row.expected} /></td>
                  <td><Status value={row.overall} /></td>
                  <td>{gateName(row.target_gate)}</td>
                  <td><Status value={row.target_gate_status} /></td>
                  <td><code>{row.catching_check ?? '—'}</code></td>
                  <td className="caught">{row.cases_caught?.join(', ') || '—'}</td>
                  <td>{row.proven ? 'Yes' : 'No'}</td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </QueryContent>
    </>
  )
}

function tierRole(data: Baseline, tier: TierName) {
  const roles = [
    [data.candidate_tier, 'Candidate'],
    [data.baseline_tier, 'Baseline'],
    [data.reference_tier, 'Reference'],
  ]
  return roles.filter(([name]) => name === tier).map(([, role]) => role).join(', ')
}

export function RouterView({ baseline }: { baseline: Query<Baseline> }) {
  return (
    <>
      <h2>Model Router</h2>
      <QueryContent query={baseline} label="model tiers">
        {(data) => (
          <Table label="Model tier comparison">
            <thead>
              <tr>
                <th scope="col">Tier</th>
                <th scope="col" className="number">Pass rate</th>
                <th scope="col" className="number">Hard invariant pass rate</th>
                <th scope="col" className="number">P95 latency (ms)</th>
                <th scope="col" className="number">Mean TTFT (ms)</th>
                <th scope="col" className="number">Mean tokens/s</th>
                <th scope="col" className="number">Cache hit rate</th>
                <th scope="col" className="number">Cache savings (USD)</th>
                <th scope="col" className="number">Cost per success (USD)</th>
              </tr>
            </thead>
            <tbody>
              {TIERS.map((tier) => {
                const summary = data.tiers[tier]
                const role = tierRole(data, tier)
                return (
                  <tr key={tier} className={tier === data.candidate_tier ? 'emphasis' : undefined}>
                    <th scope="row"><code>{tier}</code>{role && <> <span className="tier-role">{role}</span></>}</th>
                    <td className="number">{percent(summary.pass_rate)}</td>
                    <td className="number">{percent(summary.hard_invariant_pass_rate)}</td>
                    <td className="number">{decimal(summary.p95_latency_ms)}</td>
                    <td className="number">{decimal(summary.mean_ttft_ms)}</td>
                    <td className="number">{decimal(summary.mean_tokens_per_sec)}</td>
                    <td className="number">{percent(summary.prompt_cache_hit_rate)}</td>
                    <td className="number">{usd(summary.cache_savings_usd)}</td>
                    <td className="number">{usd(summary.cost_per_successful_outcome_usd)}</td>
                  </tr>
                )
              })}
            </tbody>
          </Table>
        )}
      </QueryContent>
    </>
  )
}

function JudgeMetrics({ data }: { data: Baseline }) {
  const calibration = data.judge_calibration
  const pairwise = data.pairwise_candidate_vs_baseline
  return (
    <div className="judge-layout">
      <section aria-labelledby="calibration-items">
        <h3 id="calibration-items">Calibration items <span className="count">{integer(calibration.n_items)}</span></h3>
        <Table label="Calibration metrics">
          <thead><tr><th scope="col">Metric</th><th scope="col" className="number">Raw</th><th scope="col" className="number">Calibrated</th></tr></thead>
          <tbody>
            <tr><th scope="row">Agreement</th><td className="number">{percent(calibration.raw_agreement)}</td><td className="number">{percent(calibration.calibrated_agreement)}</td></tr>
            <tr><th scope="row">Cohen’s kappa</th><td className="number">{decimal(calibration.raw_kappa)}</td><td className="number">{decimal(calibration.calibrated_kappa)}</td></tr>
            <tr><th scope="row">Position-swap consistency</th><td className="number">{percent(calibration.raw_position_consistency)}</td><td className="number">—</td></tr>
            <tr><th scope="row">Length-bias rate ({integer(calibration.length_bias_pairs)} pairs)</th><td className="number">{percent(calibration.raw_length_bias_rate)}</td><td className="number">—</td></tr>
          </tbody>
        </Table>
        <h4>Disagreements</h4>
        {calibration.disagreements.length ? (
          <ul className="badges" aria-label="Calibration disagreements">
            {calibration.disagreements.map((item) => <li className="badge" key={item}>{item}</li>)}
          </ul>
        ) : <p className="muted">None</p>}
      </section>
      <section aria-labelledby="pairwise-heading">
        <h3 id="pairwise-heading">Pairwise judgments <span className="count">{integer(pairwise.n)}</span></h3>
        <Table label="Pairwise metrics">
          <thead><tr><th scope="col">Metric</th><th scope="col" className="number">Raw</th><th scope="col" className="number">Calibrated</th></tr></thead>
          <tbody>
            <tr><th scope="row">Position-swap consistency</th><td className="number">{percent(pairwise.raw_position_consistency)}</td><td className="number">{percent(pairwise.calibrated_position_consistency)}</td></tr>
            <tr><th scope="row">Length-bias rate ({integer(pairwise.length_bias_pairs)} pairs)</th><td className="number">{percent(pairwise.raw_length_bias_rate)}</td><td className="number">—</td></tr>
            <tr><th scope="row">Candidate win rate</th><td className="number">—</td><td className="number">{percent(pairwise.candidate_win_rate)}</td></tr>
          </tbody>
        </Table>
        <dl className="inline-metrics" aria-label="Pairwise wins">
          <div><dt>A · {data.baseline_tier}</dt><dd>{integer(pairwise.wins.A)}</dd></div>
          <div><dt>B · {data.candidate_tier}</dt><dd>{integer(pairwise.wins.B)}</dd></div>
          <div><dt>Ties</dt><dd>{integer(pairwise.wins.tie)}</dd></div>
        </dl>
      </section>
    </div>
  )
}

export function JudgeView({ baseline }: { baseline: Query<Baseline> }) {
  return (
    <>
      <h2>Judge Calibration</h2>
      <QueryContent query={baseline} label="judge calibration">
        {(data) => <JudgeMetrics data={data} />}
      </QueryContent>
    </>
  )
}
