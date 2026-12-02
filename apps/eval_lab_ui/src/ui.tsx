import type { ReactNode } from 'react'
import { ApiError } from './api/client'
import type { Gate, GateStatus, Provenance } from './api/types'
import type { Query } from './useQuery'

const integerFormat = new Intl.NumberFormat('en-US')
const decimalFormat = new Intl.NumberFormat('en-US', { maximumFractionDigits: 2 })
const percentFormat = new Intl.NumberFormat('en-US', { style: 'percent', maximumFractionDigits: 2 })
const usdFormat = new Intl.NumberFormat('en-US', {
  style: 'currency', currency: 'USD', minimumFractionDigits: 2, maximumFractionDigits: 8,
})

export const integer = (value: number) => integerFormat.format(value)
export const decimal = (value: number | null) => value == null ? '—' : decimalFormat.format(value)
export const percent = (value: number | null) => value == null ? '—' : percentFormat.format(value)
export const usd = (value: number | null) => value == null ? '—' : usdFormat.format(value)

export const readable = (value: string) => value.replaceAll('_', ' ')
export const verdict = (passed: boolean): GateStatus => passed ? 'pass' : 'fail'

const gateNames: Record<string, string> = {
  provenance: 'Provenance',
  hard_invariants: 'Hard invariants',
  quality_threshold: 'Quality threshold',
  judge_calibration: 'Judge calibration',
  cost_efficiency: 'Cost efficiency',
  all: 'All gates',
}

export const gateName = (gate: string) => Object.hasOwn(gateNames, gate) ? gateNames[gate] : readable(gate)

export function Status({ value }: { value: GateStatus }) {
  return <span className={`badge gate-${value}`}>{value === 'not-run' ? 'Not run' : value}</span>
}

export function InlineProvenance({ provenance }: { provenance: Provenance }) {
  return (
    <>
      <span className="provenance-item">
        <span className="muted">Commit</span> <code>{provenance.git_sha.slice(0, 8)}</code>{' '}
        <span className={provenance.git_dirty ? 'dirty' : 'muted'}>{provenance.git_dirty ? 'dirty' : 'clean'}</span>
      </span>
      <span className="provenance-item">
        <span className="muted">Dataset</span> {provenance.dataset_version}{' '}
        <code>{provenance.dataset_sha256.slice(0, 8)}</code>
      </span>
    </>
  )
}

export function GateStrip({ gates }: { gates: Gate[] }) {
  return (
    <ul className="gate-strip" aria-label="Gate statuses">
      {Object.keys(gateNames).filter((name) => name !== 'all').map((name) => {
        const gate = gates.find((item) => item.gate === name)
        return (
          <li key={name}>
            <Status value={gate?.status ?? 'not-run'} />
            <span>{gateName(name)}</span>
          </li>
        )
      })}
    </ul>
  )
}

export function ErrorStatus({ error }: { error: unknown }) {
  return <p className="notice error" role="alert">{error instanceof ApiError ? error.message : 'Request failed.'}</p>
}

export function QueryContent<T>({ query, label, children }: {
  query: Query<T>; label: string; children: (data: T) => ReactNode
}) {
  switch (query.state) {
    case 'loading': return <p className="notice" role="status">Loading {label}…</p>
    case 'error': return <ErrorStatus error={query.error} />
    case 'ready': return children(query.data)
  }
}

export function Table({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="table-scroll" role="region" aria-label={label} tabIndex={0}>
      <table aria-label={label}>{children}</table>
    </div>
  )
}

export function Pager({ offset, limit, total, label, onChange }: {
  offset: number; limit: number; total: number; label: string; onChange: (offset: number) => void
}) {
  if (total <= limit && offset === 0) return null
  return (
    <nav className="pager" aria-label={`${label} pagination`}>
      <button type="button" onClick={() => onChange(Math.max(0, offset - limit))} disabled={offset === 0}>
        Previous
      </button>
      <span role="status">{integer(Math.min(offset + 1, total))}–{integer(Math.min(offset + limit, total))} of {integer(total)}</span>
      <button type="button" onClick={() => onChange(offset + limit)} disabled={offset + limit >= total}>
        Next
      </button>
    </nav>
  )
}
