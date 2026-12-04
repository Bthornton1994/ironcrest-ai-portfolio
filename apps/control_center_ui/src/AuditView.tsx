import { useCallback, useEffect, useRef, useState } from 'react'
import { api } from './api/client'
import { ALL_TOOLS, AUDIT_EVENTS, CLUBS, type AuditFilters, type ClubId } from './api/types'
import {
  ErrorStatus,
  Pager,
  StatusBadge,
  Table,
  formatUtc,
  integer,
  pageRange,
  WrappingCode,
} from './ui'
import { useQuery } from './useQuery'

const PAGE_LIMIT = 25

export function AuditView({ refreshKey }: { refreshKey: number }) {
  const [filters, setFilters] = useState<AuditFilters>({
    event: '',
    outcome: '',
    club_id: '',
    tool_name: '',
  })
  const [offset, setOffset] = useState(0)
  const headingRef = useRef<HTMLHeadingElement | null>(null)
  const prevStateRef = useRef<string>('loading')

  const loadAudit = useCallback(
    (signal: AbortSignal) => api.audit(filters, offset, PAGE_LIMIT, signal),
    [filters, offset],
  )
  const query = useQuery(loadAudit, refreshKey, { keepPreviousData: true })

  useEffect(() => {
    const prev = prevStateRef.current
    prevStateRef.current = query.state
    if (
      prev !== 'error' &&
      query.state === 'error' &&
      (document.activeElement === document.body || document.activeElement === null)
    ) {
      headingRef.current?.focus()
    }
  }, [query.state])

  useEffect(() => {
    if (
      query.state === 'ready' &&
      !query.refreshing &&
      query.data.items.length === 0 &&
      query.data.total > 0 &&
      offset >= query.data.total
    ) {
      const limit = Math.max(1, query.data.limit || PAGE_LIMIT)
      setOffset(Math.max(0, Math.floor((query.data.total - 1) / limit) * limit))
    }
  }, [query, offset])

  function updateFilter<K extends keyof AuditFilters>(key: K, value: AuditFilters[K]) {
    setFilters((current) => ({ ...current, [key]: value }))
    setOffset(0)
  }

  const listSummary =
    query.state === 'loading' || query.refreshing
      ? 'Loading audit log…'
      : query.state === 'error'
        ? ''
        : query.data.total === 0
          ? '0 matching audit entries.'
          : query.data.total <= query.data.limit && query.data.offset === 0
            ? `${integer(query.data.total)} ${query.data.total === 1 ? 'audit entry' : 'audit entries'}`
            : `${pageRange(query.data.offset, query.data.limit, query.data.total)} audit entries`

  return (
    <>
      <h2 ref={headingRef} tabIndex={-1}>
        Audit
      </h2>
      <fieldset className="filters">
        <legend className="sr-only">Filter audit entries</legend>
        <label className="field">
          Event
          <select
            value={filters.event}
            onChange={(event) => updateFilter('event', event.currentTarget.value)}
          >
            <option value="">All</option>
            {AUDIT_EVENTS.map((item) => (
              <option key={item} value={item}>
                {item}
              </option>
            ))}
          </select>
        </label>
        <label className="field">
          Club
          <select
            value={filters.club_id}
            onChange={(event) => updateFilter('club_id', event.currentTarget.value as ClubId | '')}
          >
            <option value="">All</option>
            {CLUBS.map((item) => (
              <option key={item} value={item}>
                {item}
              </option>
            ))}
          </select>
        </label>
        <label className="field">
          Tool
          <select
            value={filters.tool_name}
            onChange={(event) => updateFilter('tool_name', event.currentTarget.value)}
          >
            <option value="">All</option>
            {ALL_TOOLS.map((item) => (
              <option key={item} value={item}>
                {item}
              </option>
            ))}
          </select>
        </label>
      </fieldset>

      <p className="notice" role="status">
        {listSummary}
      </p>

      {query.state === 'error' && (
        <ErrorStatus error={query.error} label="audit log" onRetry={query.retry} />
      )}

      {query.state === 'ready' && query.data.items.length > 0 && (
        <Table label="Audit log" className="compact-table audit-table">
          <thead>
            <tr>
              <th scope="col" className="number">
                Seq
              </th>
              <th scope="col">Timestamp</th>
              <th scope="col">Event</th>
              <th scope="col">Actor</th>
              <th scope="col">Outcome</th>
              <th scope="col">Reason Code</th>
              <th scope="col">Tool</th>
              <th scope="col">Club</th>
              <th scope="col">Subject</th>
              <th scope="col">Detail</th>
            </tr>
          </thead>
          <tbody>
            {query.data.items.map((entry) => {
              const hasDetail = Object.keys(entry.detail).length > 0
              return (
                <tr key={entry.seq}>
                  <th scope="row" className="number">
                    {integer(entry.seq)}
                  </th>
                  <td>{formatUtc(entry.at_ms)}</td>
                  <td>
                    <code>{entry.event}</code>
                  </td>
                  <td>
                    <code>{entry.actor}</code>
                  </td>
                  <td>
                    <StatusBadge value={entry.outcome} />
                  </td>
                  <td className="wrap-cell">
                    <WrappingCode value={entry.reason_code} />
                  </td>
                  <td className="wrap-cell">{entry.tool_name ? <WrappingCode value={entry.tool_name} /> : '—'}</td>
                  <td>{entry.club_id ?? '—'}</td>
                  <td className="wrap-cell">{entry.subject_id ? <code>{entry.subject_id}</code> : '—'}</td>
                  <td>
                    {hasDetail ? (
                      <details>
                        <summary>JSON</summary>
                        <pre className="json-block">
                          <code>{JSON.stringify(entry.detail, null, 2)}</code>
                        </pre>
                      </details>
                    ) : (
                      '—'
                    )}
                  </td>
                </tr>
              )
            })}
          </tbody>
        </Table>
      )}

      {query.state === 'ready' && (query.data.total > 0 || offset > 0) && (
        <Pager
          offset={query.data.offset}
          limit={query.data.limit}
          total={query.data.total}
          label="Audit"
          loading={query.refreshing}
          announce={false}
          onChange={setOffset}
        />
      )}
    </>
  )
}
