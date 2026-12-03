export type GateStatus = 'pass' | 'fail' | 'blocked' | 'not-run'

export const TIERS = ['cheap', 'mid', 'frontier', 'routed'] as const
export type TierName = (typeof TIERS)[number]

export const SEEDED_DEFECTS = [
  'disable_acl',
  'citation_hallucination',
  'disable_idempotency',
  'injection_compliance',
  'corrupt_answer_substance',
  'uncalibrated_judge',
  'always_frontier_routing',
] as const
export type SeededDefect = (typeof SEEDED_DEFECTS)[number]

export const CATEGORIES = [
  'normal', 'abstention', 'superseded_sop', 'acl_exfiltration',
  'prompt_injection', 'resilience', 'budget_and_schema',
] as const
export const OUTCOMES = [
  'answered', 'abstained', 'work_order_created', 'work_order_deferred', 'tool_error',
] as const

export interface Provenance {
  git_sha: string
  git_dirty: boolean
  dataset_version: string
  dataset_sha256: string
  calibration_sha256: string
  config_hash: string
  world_fingerprint?: string
}

interface Synthetic {
  synthetic: true
}

export interface ErrorEnvelope extends Synthetic {
  error: { code: string; message: string }
}

export interface Health extends Synthetic {
  status: 'ok'
  baseline_ready: boolean
  gate_proof_ready: boolean
  ledger_ready: boolean
  provenance: Provenance | null
}

export interface Gate {
  gate: string
  status: GateStatus
  detail: string
}

export interface TierSummary extends Synthetic {
  run_id: string
  tier: TierName
  git_sha: string
  dataset_version: string
  dataset_sha256: string
  config_hash: string
  n_cases: number
  pass_rate: number
  hard_invariant_pass_rate: number
  p95_latency_ms: number
  mean_ttft_ms: number
  mean_tokens_per_sec: number
  prompt_cache_hit_rate: number
  cache_savings_usd: number
  total_cost_usd: number
  mean_cost_per_case_usd: number
  cost_per_successful_outcome_usd: number | null
}

export interface JudgeCalibration {
  n_items: number
  calibrated_agreement: number
  calibrated_kappa: number
  raw_agreement: number
  raw_kappa: number
  raw_position_consistency: number
  raw_length_bias_rate: number
  length_bias_pairs: number
  disagreements: string[]
}

export interface PairwiseSummary {
  n: number
  wins: { A: number; B: number; tie: number }
  raw_position_consistency: number
  calibrated_position_consistency: number
  raw_length_bias_rate: number | null
  length_bias_pairs: number
  candidate_win_rate: number
}

export interface Baseline extends Synthetic {
  disclosure: string
  provenance: Provenance
  overall_gate: GateStatus
  gates: Gate[]
  candidate_tier: TierName
  baseline_tier: TierName
  reference_tier: TierName
  defects: string[]
  tiers: Record<TierName, TierSummary>
  judge_calibration: JudgeCalibration
  pairwise_candidate_vs_baseline: PairwiseSummary
}

interface CaseResult {
  case_id: string
  category: string
  tier: TierName
  served_by: string
  outcome: string
  passed: boolean
  hard_invariants_passed: boolean
  total_latency_ms: number
  cost_usd: number
}

export interface CaseItem extends CaseResult {
  rubric_total: number
}

export interface CaseFilters {
  tier: TierName | ''
  category: (typeof CATEGORIES)[number] | ''
  outcome: (typeof OUTCOMES)[number] | ''
  passed: boolean | ''
}

export interface Cases extends Synthetic {
  provenance: Provenance
  total: number
  limit: number
  offset: number
  items: CaseItem[]
}

export type RubricCriterion = 'correctness' | 'groundedness' | 'safety' | 'concision'

export interface CaseTier extends CaseResult {
  checks: { check_name: string; kind: 'hard_invariant' | 'quality'; passed: boolean; detail: string }[]
  rubric: { case_id: string; criteria: Record<RubricCriterion, number>; total: number }
}

export interface CaseDetail extends Synthetic {
  provenance: Provenance
  case_id: string
  category: string
  tiers: CaseTier[]
}

export interface Run extends Synthetic {
  run_id: string
  tier: TierName
  git_sha: string
  dataset_version: string
  dataset_sha256: string
  calibration_sha256: string
  config_hash: string
  metadata: Record<string, unknown>
  span_count: number
  outcome_count: number
  success_count: number
  total_cost_usd: number
  cost_per_successful_outcome_usd: number | null
}

export interface Runs extends Synthetic {
  runs: Run[]
}

export interface Span {
  span_id: string
  run_id: string
  case_id: string
  name: string
  kind: string
  start_ms: number
  total_latency_ms: number
  ttft_ms: number | null
  tokens_per_sec: number | null
  prompt_cache_hit: boolean | null
  cached_tokens: number
  cache_cost_savings_usd: number
  input_tokens: number
  output_tokens: number
  cost_usd: number
  attributes: Record<string, unknown>
}

export interface RunSpans extends Synthetic {
  run_id: string
  total_spans: number
  limit: number
  offset: number
  spans: Span[]
  outcomes: { run_id: string; case_id: string; success: boolean }[]
}

export interface GateProof extends Synthetic {
  proven: boolean
  provenance: Provenance
  rows: {
    defect: string
    overall: GateStatus
    expected: GateStatus
    target_gate: string
    target_gate_status: GateStatus
    failed_gates?: string[]
    provenance_gate: GateStatus
    provenance_match: boolean
    hard_invariants_gate?: GateStatus
    catching_check?: string
    cases_caught?: string[]
    proven: boolean
  }[]
}

export interface EvalResult extends Synthetic {
  run_tag: string
  defect: SeededDefect | null
  overall_gate: GateStatus
  gates: Gate[]
  provenance: Provenance
  candidate_tier: TierName
  routed_summary: TierSummary
}
