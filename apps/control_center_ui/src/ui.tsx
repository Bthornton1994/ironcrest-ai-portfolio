import type { ReactNode } from 'react'
import { ApiClientError, scrubSecret } from './api/client'
import type { OutcomeModel } from './api/types'
import type { Query } from './useQuery'

const integerFormat = new Intl.NumberFormat('en-US')
const usdFormat = new Intl.NumberFormat('en-US', {
  style: 'currency',
  currency: 'USD',
  minimumFractionDigits: 2,
  maximumFractionDigits: 6,
})
const pctFormat = new Intl.NumberFormat('en-US', { maximumFractionDigits: 1 })

export const integer = (value: number) => integerFormat.format(value)
export const usdFromMicro = (microUsd: number) => usdFormat.format(microUsd / 1_000_000)

export function microUsdToInput(microUsd: number): string {
  const negative = microUsd < 0
  const abs = Math.round(Math.abs(microUsd))
  const whole = Math.floor(abs / 1_000_000)
  const frac = String(abs % 1_000_000).padStart(6, '0')
  const trimmed = frac.replace(/0+$/, '')
  const decimals = trimmed.length < 2 ? frac.slice(0, 2) : trimmed
  return `${negative ? '-' : ''}${whole}.${decimals}`
}

export const formatPct = (pct: number) => `${pctFormat.format(pct)}%`
export const readable = (value: string) => value.replaceAll('_', ' ')
export const shortFingerprint = (value: string) => value.slice(0, 12)

export function formatUtc(ms: number | null): string {
  if (ms == null) return '—'
  return `${new Date(ms).toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, '')} UTC`
}

export function errorMessage(error: unknown, secret?: string | null): string {
  const raw =
    error instanceof ApiClientError
      ? error.message
      : error instanceof Error && error.message
        ? error.message
        : 'Request failed.'
  return scrubSecret(raw, secret)
}

export type BadgeTone = 'ok' | 'warn' | 'danger' | 'neutral'

const statusToneMap: Record<string, BadgeTone> = {
  executed: 'ok',
  succeeded: 'ok',
  approved: 'ok',
  closed: 'ok',
  running: 'ok',
  proven: 'ok',
  pass: 'ok',
  permit: 'ok',
  ok: 'ok',
  released: 'ok',
  write_found: 'ok',
  pending: 'warn',
  pending_approval: 'warn',
  require_approval: 'warn',
  half_open: 'warn',
  unknown: 'warn',
  write_status_unknown: 'warn',
  expired: 'warn',
  executing: 'warn',
  admitted: 'warn',
  denied: 'danger',
  refused: 'danger',
  dead_letter: 'danger',
  dead_lettered: 'danger',
  open: 'danger',
  engaged: 'danger',
  failed: 'danger',
  fail: 'danger',
  forbid: 'danger',
  no_write_found: 'danger',
  consumed: 'neutral',
  deduplicated: 'neutral',
  unavailable: 'neutral',
}

export function statusTone(value: string): BadgeTone {
  return Object.hasOwn(statusToneMap, value) ? statusToneMap[value] : 'neutral'
}

export function StatusBadge({
  value,
  label,
  tone,
}: {
  value: string
  label?: string
  tone?: BadgeTone
}) {
  return <span className={`badge tone-${tone ?? statusTone(value)}`}>{label ?? readable(value)}</span>
}

export function ErrorStatus({
  error,
  label,
  secret,
  onRetry,
}: {
  error: unknown
  label?: string
  secret?: string | null
  onRetry?: () => void
}) {
  const message = (
    <p className="notice error" role="alert">
      {errorMessage(error, secret)}
    </p>
  )
  if (!onRetry) return message
  return (
    <div className="load-error">
      {message}
      <button
        type="button"
        aria-label={label && `Retry ${label}`}
        onClick={(event) => {
          event.currentTarget.closest('section')?.focus()
          onRetry()
        }}
      >
        Retry
      </button>
    </div>
  )
}

export function QueryContent<T>({
  query,
  label,
  secret,
  children,
}: {
  query: Query<T>
  label: string
  secret?: string | null
  children: (data: T) => ReactNode
}) {
  switch (query.state) {
    case 'loading':
      return (
        <p className="notice" role="status">
          Loading {label}…
        </p>
      )
    case 'error':
      return <ErrorStatus error={query.error} label={label} secret={secret} onRetry={query.retry} />
    case 'ready':
      return children(query.data)
  }
}

export function Table({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="table-scroll" role="region" aria-label={label} tabIndex={0}>
      <table aria-label={label}>{children}</table>
    </div>
  )
}

export const pageRange = (offset: number, limit: number, total: number) =>
  total === 0
    ? '0 of 0'
    : offset >= total
      ? `0 shown of ${integer(total)}`
      : `${integer(offset + 1)}–${integer(Math.min(offset + limit, total))} of ${integer(total)}`

export function Pager({
  offset,
  limit,
  total,
  label,
  announce = true,
  onChange,
}: {
  offset: number
  limit: number
  total: number
  label: string
  announce?: boolean
  onChange: (offset: number) => void
}) {
  if (total <= limit && offset === 0) return null
  return (
    <nav className="pager" aria-label={`${label} pagination`}>
      <button type="button" onClick={() => onChange(Math.max(0, offset - limit))} disabled={offset === 0}>
        Previous
      </button>
      <span role={announce ? 'status' : undefined}>{pageRange(offset, limit, total)}</span>
      <button
        type="button"
        onClick={() => onChange(offset + limit)}
        disabled={offset + limit >= total}
      >
        Next
      </button>
    </nav>
  )
}

export function OutcomePanel({ title, outcome }: { title: string; outcome: OutcomeModel }) {
  return (
    <section className="outcome-panel" aria-label={title}>
      <div className="section-heading">
        <h4>{title}</h4>
        <StatusBadge value={outcome.status} />
      </div>
      <dl className="outcome-meta">
        <div>
          <dt>Reason code</dt>
          <dd>
            <code>{outcome.reason_code}</code>
          </dd>
        </div>
        <div>
          <dt>Tool</dt>
          <dd>
            <code>{outcome.tool_name}</code>
          </dd>
        </div>
        <div>
          <dt>Policy</dt>
          <dd>
            <code>{outcome.policy_version}</code>
          </dd>
        </div>
        {outcome.rule_ids.length > 0 && (
          <div>
            <dt>Rules</dt>
            <dd>
              <code>{outcome.rule_ids.join(', ')}</code>
            </dd>
          </div>
        )}
        {outcome.approval_id && (
          <div>
            <dt>Approval ID</dt>
            <dd>
              <code>{outcome.approval_id}</code>
            </dd>
          </div>
        )}
        {outcome.execution_id && (
          <div>
            <dt>Execution ID</dt>
            <dd>
              <code>{outcome.execution_id}</code>
            </dd>
          </div>
        )}
      </dl>
      {outcome.result && (
        <div className="outcome-result">
          <div className="inline-metrics">
            <div>
              <span className="muted">Result</span>{' '}
              <StatusBadge value={outcome.result.ok ? 'ok' : 'fail'} label={outcome.result.ok ? 'ok' : 'error'} />
            </div>
            {outcome.result.error && (
              <div>
                <span className="muted">Error</span> <code>{outcome.result.error}</code>
              </div>
            )}
          </div>
          {outcome.result.data && (
            <pre className="json-block">
              <code>{JSON.stringify(outcome.result.data, null, 2)}</code>
            </pre>
          )}
        </div>
      )}
    </section>
  )
}

export function formatArgsSummary(args: Record<string, unknown>): string {
  const entries = Object.entries(args)
  if (entries.length === 0) return '—'
  return entries
    .map(([key, value]) => `${key}=${typeof value === 'string' ? value : JSON.stringify(value)}`)
    .join(', ')
}
