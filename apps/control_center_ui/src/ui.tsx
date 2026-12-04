import { Fragment, useEffect, useRef, type ReactNode } from 'react'
import { ApiClientError } from './api/client'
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

/** An identifier such as send_external_email that wraps after an underscore when its column is narrow. */
export function WrappingCode({ value }: { value: string }) {
  return (
    <code>
      {value.split(/(?<=_)/).map((part, index) => (
        <Fragment key={index}>
          {index > 0 && <wbr />}
          {part}
        </Fragment>
      ))}
    </code>
  )
}

export function formatUtc(ms: number | null): string {
  if (ms == null) return '—'
  return `${new Date(ms).toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, '')} UTC`
}

export function formatUtcTime(ms: number): string {
  return `${new Date(ms).toISOString().slice(11, 19)} UTC`
}

export function errorMessage(error: unknown): string {
  if (error instanceof ApiClientError) return error.message
  if (error instanceof Error && error.message) return error.message
  return 'Request failed.'
}

export type BadgeTone = 'ok' | 'warn' | 'danger' | 'neutral'

const statusToneMap: Record<string, BadgeTone> = {
  executed: 'ok',
  succeeded: 'ok',
  approved: 'ok',
  closed: 'ok',
  running: 'ok',
  not_engaged: 'ok',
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
  unverified: 'neutral',
}

export function statusTone(value: string): BadgeTone {
  return Object.hasOwn(statusToneMap, value) ? statusToneMap[value] : 'neutral'
}

export function proofStatusSummary(
  proven: boolean,
  probes: readonly { proven: boolean }[],
): { tone: BadgeTone; value: string; label: string } {
  const total = probes.length
  const passed = probes.filter((item) => item.proven).length
  const failed = total - passed
  if (proven && failed === 0) {
    return {
      tone: 'ok',
      value: 'proven',
      label: `${integer(passed)}/${integer(total)} Proven`,
    }
  }
  return {
    tone: 'danger',
    value: 'failed',
    label: `${integer(failed)}/${integer(total)} Failed`,
  }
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

export function FingerprintDisclosure({
  value,
  shortLength = 12,
  label,
}: {
  value: string
  shortLength?: number
  label: string
}) {
  return (
    <details className="fingerprint-disclosure">
      <summary aria-label={`${label}: ${value.slice(0, shortLength)} (expand full hash)`}>
        <code title={value}>{value.slice(0, shortLength)}</code>
      </summary>
      <code className="full-hash">{value}</code>
    </details>
  )
}

export function ErrorStatus({
  error,
  label,
  id,
  scrollOnMount = false,
  onRetry,
}: {
  error: unknown
  label?: string
  id?: string
  scrollOnMount?: boolean
  onRetry?: () => void
}) {
  const messageRef = useRef<HTMLParagraphElement | null>(null)

  useEffect(() => {
    if (scrollOnMount) {
      messageRef.current?.scrollIntoView?.({ block: 'nearest' })
    }
  }, [scrollOnMount])

  const message = (
    <p ref={messageRef} id={id} className="notice error" role="alert">
      {errorMessage(error)}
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
  children,
}: {
  query: Query<T>
  label: string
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
      return <ErrorStatus error={query.error} label={label} onRetry={query.retry} />
    case 'ready':
      return children(query.data)
  }
}

export function Table({
  label,
  className,
  children,
}: {
  label: string
  className?: string
  children: ReactNode
}) {
  return (
    <div className="table-scroll" role="region" aria-label={label} tabIndex={0}>
      <table className={className} aria-label={label}>
        {children}
      </table>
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
  loading = false,
  announce = true,
  onChange,
}: {
  offset: number
  limit: number
  total: number
  label: string
  loading?: boolean
  announce?: boolean
  onChange: (offset: number) => void
}) {
  if (total <= limit && offset === 0) return null
  const prevDisabled = loading || offset === 0
  const nextDisabled = loading || offset + limit >= total
  return (
    <nav className="pager" aria-label={`${label} pagination`}>
      <button
        type="button"
        aria-disabled={prevDisabled}
        onClick={() => {
          if (!prevDisabled) onChange(Math.max(0, offset - limit))
        }}
      >
        Previous
      </button>
      <span role={announce ? 'status' : undefined}>{pageRange(offset, limit, total)}</span>
      <button
        type="button"
        aria-disabled={nextDisabled}
        onClick={() => {
          if (!nextDisabled) onChange(offset + limit)
        }}
      >
        Next
      </button>
    </nav>
  )
}

export function OutcomePanel({
  title,
  outcome,
  headingLevel = 3,
}: {
  title: string
  outcome: OutcomeModel
  headingLevel?: 3 | 4
}) {
  return (
    <section className="outcome-panel" aria-label={title}>
      <div className="section-heading">
        {headingLevel === 3 ? <h3>{title}</h3> : <h4>{title}</h4>}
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
