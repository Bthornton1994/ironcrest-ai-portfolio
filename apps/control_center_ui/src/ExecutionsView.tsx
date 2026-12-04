import { useCallback, useEffect, useRef, useState } from 'react'
import { ApiClientError, api } from './api/client'
import {
  CLUBS,
  EXECUTION_STATUSES,
  type ClubId,
  type ExecutionFilters,
  type ExecutionItem,
  type ExecutionStatus,
  type OperatorSession,
  type OutcomeModel,
} from './api/types'
import {
  ErrorStatus,
  OutcomePanel,
  Pager,
  StatusBadge,
  Table,
  integer,
  pageRange,
  readable,
} from './ui'
import { useQuery } from './useQuery'

const PAGE_LIMIT = 25

function backofficeRecordId(item: ExecutionItem): string {
  if (item.status !== 'succeeded' || !item.result) return '—'
  const recordId = item.result.record_id
  return typeof recordId === 'string' && recordId.length > 0 ? recordId : '—'
}

export function ExecutionsView({
  session,
  sessionGen,
  refreshKey,
  onMutated,
  onAuthResult,
}: {
  session: OperatorSession | null
  sessionGen: number
  refreshKey: number
  onMutated: () => void
  onAuthResult: (generation: number, state: 'verified' | 'rejected') => void
}) {
  const [filters, setFilters] = useState<ExecutionFilters>({ status: '', club_id: '' })
  const [offset, setOffset] = useState(0)
  const [reasons, setReasons] = useState<Record<string, string>>({})
  const [busyId, setBusyId] = useState<string | null>(null)
  const [invalidId, setInvalidId] = useState<string | null>(null)
  const [actionErrorState, setActionErrorState] = useState<{ error: unknown; seq: number } | null>(
    null,
  )
  const [actionStatus, setActionStatus] = useState('')
  const [lastOutcome, setLastOutcome] = useState<OutcomeModel | null>(null)
  const controllerRef = useRef<AbortController | null>(null)
  const headingRef = useRef<HTMLHeadingElement | null>(null)
  const reasonRefs = useRef<Record<string, HTMLInputElement | null>>({})
  const latestSessionGenRef = useRef(sessionGen)
  latestSessionGenRef.current = sessionGen
  const prevStateRef = useRef<string>('loading')

  useEffect(() => () => controllerRef.current?.abort(), [])

  const loadExecutions = useCallback(
    (signal: AbortSignal) => api.executions(filters, offset, PAGE_LIMIT, signal),
    [filters, offset],
  )
  const query = useQuery(loadExecutions, refreshKey, { keepPreviousData: true })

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

  function setActionError(error: unknown) {
    setActionErrorState((current) => ({ error, seq: (current?.seq ?? 0) + 1 }))
  }

  function updateFilter<K extends keyof ExecutionFilters>(key: K, value: ExecutionFilters[K]) {
    setFilters((current) => ({ ...current, [key]: value }))
    setOffset(0)
    setActionStatus('')
    setActionErrorState(null)
    setInvalidId(null)
  }

  async function runAction(item: ExecutionItem, action: 'reconcile' | 'replay') {
    if (busyId !== null) return
    setLastOutcome(null)
    setActionStatus('')
    setActionErrorState(null)
    if (!session) {
      setInvalidId(null)
      setActionError(
        new Error(
          `Activate an operator session before ${action === 'reconcile' ? 'reconciling' : 'replaying'} executions.`,
        ),
      )
      return
    }
    const reason = (reasons[item.execution_id] ?? '').trim()
    if (!reason) {
      setInvalidId(item.execution_id)
      setActionError(
        new Error(
          `Enter a reason before ${action === 'reconcile' ? 'reconciling' : 'replaying'} ${item.execution_id}.`,
        ),
      )
      reasonRefs.current[item.execution_id]?.focus()
      return
    }

    const requestGen = sessionGen
    const controller = new AbortController()
    controllerRef.current = controller
    setBusyId(item.execution_id)
    setInvalidId(null)

    try {
      const response =
        action === 'reconcile'
          ? await api.reconcileExecution(item.execution_id, reason, session, controller.signal)
          : await api.replayExecution(item.execution_id, reason, session, controller.signal)
      if (!controller.signal.aborted) {
        onAuthResult(requestGen, 'verified')
        if (requestGen === latestSessionGenRef.current) {
          setReasons((prev) => ({ ...prev, [item.execution_id]: '' }))
          setLastOutcome(response.outcome)
          setActionStatus(
            `Execution ${response.execution.execution_id} ${action === 'reconcile' ? 'reconciled' : 'replayed'}: ${response.outcome.status}.`,
          )
          headingRef.current?.focus()
        }
        onMutated()
      }
    } catch (error) {
      if (!controller.signal.aborted) {
        if (error instanceof ApiClientError) {
          if (error.status === 401 || error.code === 'operator_authentication_failed') {
            onAuthResult(requestGen, 'rejected')
          } else if (error.status === 409) {
            if (requestGen === latestSessionGenRef.current) headingRef.current?.focus()
            onMutated()
          }
        }
        if (requestGen === latestSessionGenRef.current) {
          setActionError(error)
        }
      }
    } finally {
      if (controllerRef.current === controller) controllerRef.current = null
      setBusyId(null)
    }
  }

  const listSummary =
    query.state === 'loading' || query.refreshing
      ? 'Loading executions…'
      : query.state === 'error'
        ? ''
        : query.data.total === 0
          ? '0 matching executions.'
          : query.data.total <= query.data.limit && query.data.offset === 0
            ? `${integer(query.data.total)} ${query.data.total === 1 ? 'execution' : 'executions'}`
            : `${pageRange(query.data.offset, query.data.limit, query.data.total)} executions`

  return (
    <>
      <h2 ref={headingRef} tabIndex={-1}>
        Executions
      </h2>
      <fieldset className="filters">
        <legend className="sr-only">Filter executions</legend>
        <label className="field">
          Status
          <select
            value={filters.status}
            onChange={(event) => updateFilter('status', event.currentTarget.value as ExecutionStatus | '')}
          >
            <option value="">All</option>
            {EXECUTION_STATUSES.map((item) => (
              <option key={item} value={item}>
                {readable(item)}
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
      </fieldset>

      {actionErrorState != null && (
        <ErrorStatus
          key={actionErrorState.seq}
          id="executions-action-error"
          error={actionErrorState.error}
          scrollOnMount
        />
      )}
      <p className="notice" role="status">
        {actionStatus}
      </p>
      <p className="notice" role="status">
        {listSummary}
      </p>

      {query.state === 'error' && (
        <ErrorStatus error={query.error} label="executions" onRetry={query.retry} />
      )}

      {query.state === 'ready' && query.data.items.length > 0 && (
        <Table label="Executions" className="compact-table">
          <thead>
            <tr>
              <th scope="col">Execution ID</th>
              <th scope="col">Status</th>
              <th scope="col">Tool</th>
              <th scope="col">Club</th>
              <th scope="col" className="number">
                Attempts
              </th>
              <th scope="col">Last Reason</th>
              <th scope="col">Back-Office Record</th>
              <th scope="col">Actions</th>
            </tr>
          </thead>
          <tbody>
            {query.data.items.map((item) => {
              const isBusy = busyId === item.execution_id
              const isInvalid = invalidId === item.execution_id
              const canReconcile = item.status === 'unknown' || item.status === 'executing'
              const canReplay = item.status === 'dead_letter'
              const record = backofficeRecordId(item)
              return (
                <tr key={item.execution_id}>
                  <th scope="row" className="wrap-cell">
                    <code>{item.execution_id}</code>
                  </th>
                  <td>
                    <StatusBadge value={item.status} />
                  </td>
                  <td>
                    <code>{item.tool_name}</code>
                  </td>
                  <td>{item.target_club_id}</td>
                  <td className="number">{integer(item.attempts)}</td>
                  <td>{item.last_reason ? <code>{item.last_reason}</code> : '—'}</td>
                  <td>{record === '—' ? '—' : <code>{record}</code>}</td>
                  <td>
                    {canReconcile || canReplay ? (
                      <div className="inline-action">
                        <label className="inline-field">
                          <span>
                            Reason (required)
                            <span className="sr-only"> for {item.execution_id}</span>
                          </span>
                          <input
                            ref={(element) => {
                              reasonRefs.current[item.execution_id] = element
                            }}
                            type="text"
                            maxLength={280}
                            value={reasons[item.execution_id] ?? ''}
                            readOnly={isBusy}
                            aria-invalid={isInvalid}
                            aria-describedby={isInvalid ? 'executions-action-error' : undefined}
                            onChange={(event) => {
                              const value = event.currentTarget.value
                              setReasons((prev) => ({ ...prev, [item.execution_id]: value }))
                              if (isInvalid) setInvalidId(null)
                            }}
                          />
                        </label>
                        {canReconcile && (
                          <button
                            type="button"
                            className="primary"
                            aria-label={`Reconcile ${item.execution_id}`}
                            aria-disabled={busyId !== null}
                            onClick={() => void runAction(item, 'reconcile')}
                          >
                            {isBusy ? 'Reconciling…' : 'Reconcile'}
                          </button>
                        )}
                        {canReplay && (
                          <button
                            type="button"
                            className="primary"
                            aria-label={`Replay ${item.execution_id}`}
                            aria-disabled={busyId !== null}
                            onClick={() => void runAction(item, 'replay')}
                          >
                            {isBusy ? 'Replaying…' : 'Replay'}
                          </button>
                        )}
                      </div>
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
          label="Executions"
          loading={query.refreshing}
          announce={false}
          onChange={setOffset}
        />
      )}

      {lastOutcome && (
        <OutcomePanel title="Execution Action Outcome" outcome={lastOutcome} headingLevel={3} />
      )}
    </>
  )
}
