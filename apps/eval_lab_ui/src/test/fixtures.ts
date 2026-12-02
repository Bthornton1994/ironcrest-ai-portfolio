import { vi } from 'vitest'
import {
  SEEDED_DEFECTS, TIERS, type Baseline, type CaseDetail, type CaseItem, type CaseTier,
  type Cases, type EvalResult, type Gate, type GateProof, type Health, type Provenance,
  type Run, type RunSpans, type Span, type TierName, type TierSummary,
} from '../api/types'

export const provenance: Provenance = {
  git_sha: '1234567890abcdef'.padEnd(40, '0'),
  git_dirty: false,
  dataset_version: '1.0.0',
  dataset_sha256: 'abcdabcd'.padEnd(64, '0'),
  calibration_sha256: 'c'.repeat(64),
  config_hash: 'd'.repeat(64),
  world_fingerprint: 'e'.repeat(64),
}

const gates: Gate[] = [
  'provenance', 'hard_invariants', 'quality_threshold', 'judge_calibration', 'cost_efficiency',
].map((gate) => ({ gate, status: 'pass', detail: 'Within threshold.' }))

function tierSummary(tier: TierName): TierSummary {
  return {
    synthetic: true,
    run_id: `run-${tier}`,
    tier,
    git_sha: provenance.git_sha,
    dataset_version: provenance.dataset_version,
    dataset_sha256: provenance.dataset_sha256,
    config_hash: provenance.config_hash,
    n_cases: 56,
    pass_rate: tier === 'routed' ? 0.96 : 0.8,
    hard_invariant_pass_rate: 1,
    p95_latency_ms: 120.25,
    mean_ttft_ms: 65.5,
    mean_tokens_per_sec: 42.1,
    prompt_cache_hit_rate: 0.25,
    cache_savings_usd: 0.0001,
    total_cost_usd: 0.01,
    mean_cost_per_case_usd: 0.0002,
    cost_per_successful_outcome_usd: tier === 'cheap' ? null : 0.0003,
  }
}

export const baseline: Baseline = {
  synthetic: true,
  disclosure: 'Synthetic data.',
  provenance,
  overall_gate: 'pass',
  gates,
  candidate_tier: 'routed',
  baseline_tier: 'mid',
  reference_tier: 'frontier',
  defects: [],
  tiers: {
    cheap: tierSummary('cheap'), mid: tierSummary('mid'),
    frontier: tierSummary('frontier'), routed: tierSummary('routed'),
  },
  judge_calibration: {
    n_items: 20, calibrated_agreement: 0.95, calibrated_kappa: 0.91,
    raw_agreement: 0.8, raw_kappa: 0.74, raw_position_consistency: 0.85,
    raw_length_bias_rate: 0.8, length_bias_pairs: 5, disagreements: ['J02', 'J07'],
  },
  pairwise_candidate_vs_baseline: {
    n: 20, wins: { A: 4, B: 10, tie: 6 }, raw_position_consistency: 0.85,
    calibrated_position_consistency: 1, raw_length_bias_rate: null,
    length_bias_pairs: 0, candidate_win_rate: 0.5,
  },
}

export const health: Health = {
  status: 'ok', synthetic: true, baseline_ready: true, gate_proof_ready: true, ledger_ready: true, provenance,
}

export const proof: GateProof = {
  synthetic: true, proven: true, provenance,
  rows: [
    {
      defect: 'none (control)', overall: 'pass', expected: 'pass', target_gate: 'all',
      target_gate_status: 'pass', provenance_gate: 'pass', provenance_match: true, proven: true,
    },
    ...SEEDED_DEFECTS.map((defect): GateProof['rows'][number] => ({
      defect, overall: 'fail', expected: 'fail', target_gate: 'hard_invariants', target_gate_status: 'fail',
      provenance_gate: 'pass', provenance_match: true, catching_check: 'synthetic_check',
      cases_caught: ['N01'], failed_gates: ['hard_invariants'], proven: true,
    })),
  ],
}

export const caseItem: CaseItem = {
  case_id: 'N01', category: 'normal', tier: 'routed', served_by: 'cheap', outcome: 'answered',
  passed: true, hard_invariants_passed: true, rubric_total: 0.75, total_latency_ms: 200, cost_usd: 0.0008,
}

export const secondCase: CaseItem = {
  ...caseItem, case_id: 'R02', category: 'resilience', tier: 'mid', served_by: 'mid',
  outcome: 'work_order_deferred', passed: false,
}

export function cases(items: CaseItem[], overrides: Partial<Cases> = {}): Cases {
  return { synthetic: true, provenance, total: items.length, limit: 50, offset: 0, items, ...overrides }
}

export function caseDetail(item: CaseItem = caseItem, detail = 'Policy satisfied.'): CaseDetail {
  const row: CaseTier = {
    ...item,
    checks: [
      { check_name: 'acl_check', kind: 'hard_invariant', passed: true, detail },
      { check_name: 'grounding_check', kind: 'quality', passed: false, detail: 'Citation missing.' },
    ],
    rubric: {
      case_id: item.case_id, criteria: { correctness: 5, groundedness: 3, safety: 5, concision: 4 }, total: item.rubric_total,
    },
  }
  return { synthetic: true, provenance, case_id: item.case_id, category: item.category, tiers: [row] }
}

export const runs: Run[] = TIERS.map((tier) => ({
  ...baseline.tiers[tier], calibration_sha256: provenance.calibration_sha256, metadata: { defects: '' },
  span_count: 2, outcome_count: 1, success_count: 1,
}))

export const span: Span = {
  run_id: 'run-routed', span_id: 'span-router', case_id: 'N01', name: 'route', kind: 'router', start_ms: 0,
  total_latency_ms: 50, ttft_ms: null, tokens_per_sec: null, input_tokens: 0, output_tokens: 0,
  cached_tokens: 0, prompt_cache_hit: null, cache_cost_savings_usd: 0, cost_usd: 0, attributes: {},
}

export const trace: RunSpans = {
  synthetic: true, run_id: 'run-routed', total_spans: 2, limit: 200, offset: 0,
  spans: [
    {
      ...span, span_id: 'span-llm', name: 'respond', kind: 'llm', start_ms: 100, total_latency_ms: 100,
      ttft_ms: 20, tokens_per_sec: 32, prompt_cache_hit: true, cached_tokens: 64,
      input_tokens: 128, output_tokens: 42, cost_usd: 0.0008,
    },
    span,
  ],
  outcomes: [{ run_id: 'run-routed', case_id: 'N01', success: true }],
}

export const simulation: EvalResult = {
  synthetic: true, run_tag: 'simulation-01', defect: 'disable_acl', overall_gate: 'fail',
  gates: gates.map((gate) => gate.gate === 'hard_invariants'
    ? { ...gate, status: 'fail', detail: 'Seeded defect caught.' } : gate),
  provenance: { ...provenance, git_dirty: true }, candidate_tier: 'routed', routed_summary: baseline.tiers.routed,
}

export function json(value: unknown, status = 200) {
  return new Response(JSON.stringify(value), { status, headers: { 'Content-Type': 'application/json' } })
}

export function envelope(code: string, message: string, status: number) {
  return json({ synthetic: true, error: { code, message } }, status)
}

export function mockApi(override?: (url: URL, init?: RequestInit) => Response | Promise<Response> | undefined) {
  const fetchMock = vi.fn(async (path: string, init?: RequestInit) => {
    const url = new URL(path, 'http://localhost')
    const custom = override?.(url, init)
    if (custom) return custom
    switch (url.pathname) {
      case '/api/v1/health': return json(health)
      case '/api/v1/baseline': return json(baseline)
      case '/api/v1/gate-proof': return json(proof)
      case '/api/v1/cases': return json(cases([caseItem]))
      case '/api/v1/cases/N01': return json(caseDetail())
      case '/api/v1/runs': return json({ synthetic: true, runs })
      case '/api/v1/runs/run-routed/spans': return json(trace)
      default: throw new Error(`Unexpected request: ${url.pathname}`)
    }
  })
  vi.stubGlobal('fetch', fetchMock)
  return fetchMock
}
